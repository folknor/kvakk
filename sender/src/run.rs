//! One run of the sender, as a scheduled task starts it, and what it sends:
//! a fresh heartbeat (periodic runs), and queued posts, oldest first
//! (contract "Order on the wire", "Resending").

use std::{
    cell::Cell,
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::{
    capture,
    config::Config,
    defender,
    error::{Error, Result},
    files::{self, Claim},
    http::{Client, Outcome},
    log::log,
    posts::{self, Envelope, REPORTER, VERSION},
    root::Root,
    state, tailnet, time,
};

/// How long a heartbeat waits for capture.lock to read the read times.
const READ_TIMES_WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Every 5 minutes: fresh heartbeat, drain, capture, drain.
    Periodic,
    /// On an event trigger: capture, send what was just captured, then
    /// the queue; no heartbeat.
    Events,
}

impl Mode {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "periodic" => Some(Self::Periodic),
            "events" => Some(Self::Events),
            _ => None,
        }
    }

    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Periodic => "periodic",
            Self::Events => "events",
        }
    }
}

pub(crate) struct Run {
    pub(crate) root: Root,
    pub(crate) config: Config,
    pub(crate) host: String,
    /// `None` when nothing is sent: no token on the public route, or
    /// `--no-send`. Everything is then queued.
    client: Option<Client>,
    started: Instant,
    /// Whether the host is the automatic tailnet name, and whether it is
    /// confirmed yet.
    auto_name: bool,
    name_confirmed: Cell<bool>,
}

impl Run {
    /// Sets up a run from the state folder. Fails before anything is
    /// captured when the config is unusable or no host name is known.
    pub(crate) fn new(root: Root, no_send: bool) -> Result<Self> {
        let config = Config::read(&root.file("config.json"))?;
        for d in [root.queue(), root.rejected()] {
            std::fs::create_dir_all(&d)?;
        }
        let (host, client, auto_name, confirmed) = if config.tailnet {
            let (host, auto, confirmed) = match &config.host {
                Some(h) => (h.clone(), false, false),
                None => {
                    let (h, c) = tailnet::resolve(&root)?;
                    (h, true, c)
                }
            };
            (host, Some(Client::new(&config.url, None)?), auto, confirmed)
        } else {
            let host = config.host.clone().unwrap_or_default();
            let token = crate::http::read_token(&root.file("token"))?;
            let client = token
                .map(|t| Client::new(&config.url, Some(&t)))
                .transpose()?;
            (host, client, false, false)
        };
        Ok(Self {
            root,
            host,
            client: if no_send { None } else { client },
            started: Instant::now(),
            auto_name,
            name_confirmed: Cell::new(confirmed),
            config,
        })
    }

    /// Past capture's part of the run budget: start no more reading. The last
    /// quarter is for sending what was read, which a channel always behind
    /// would otherwise keep from ever going out.
    pub(crate) fn capture_over(&self) -> bool {
        self.started.elapsed() > self.config.budget * 3 / 4
    }

    /// Sends what earlier runs left in the queue before reading more, so that
    /// a run that overruns or is killed in a read has sent something: for a
    /// quarter of the run budget, and not past its half, so that reading gets
    /// its part after a slow heartbeat too. A failure must not keep the
    /// channels from being read.
    fn drain_first(&self) {
        let budget = self.config.budget;
        let until = (self.started.elapsed() + budget / 4).min(budget / 2);
        if let Err(e) = self.drain(None, until) {
            log!("queue not sent before the capture: {e}");
        }
    }

    /// Posts one body and logs the outcome with when it went out and how
    /// long it took, so the log answers which posts reached kvakk.
    fn send(&self, kind: &str, id: &str, bytes: &[u8], events: usize) -> Outcome {
        let Some(client) = &self.client else {
            return Outcome::Retry;
        };
        let out = time::format_utc(time::now());
        let t = Instant::now();
        let (outcome, seen) = client.post(kind, id, bytes, events);
        log!(
            "send {kind} {id}: out {out}, {} ms, {seen} {}",
            t.elapsed().as_millis(),
            outcome.word()
        );
        if outcome == Outcome::Stored && self.auto_name && !self.name_confirmed.get() {
            self.name_confirmed.set(tailnet::confirm(&self.root, bytes));
        }
        outcome
    }

    /// The periodic run: a fresh heartbeat first, outside the queue and
    /// without any lock, then what the queue holds, if kvakk answered, then
    /// capture, then the queue.
    pub(crate) fn periodic(&self) -> Result<()> {
        let hb = self.heartbeat()?;
        let bytes = serde_json::to_vec(&hb)?;
        let outcome = self.send("heartbeat", &hb.envelope.id, &bytes, 0);
        match outcome {
            Outcome::Stored => {}
            Outcome::Rejected | Outcome::Split => {
                let name = posts::queue_name(0, "heartbeat", &hb.envelope.id);
                files::write_durable(&self.root.rejected().join(name), &bytes)?;
            }
            Outcome::Retry => {
                posts::enqueue(&self.root, "heartbeat", &hb.envelope.id, &bytes)?;
            }
        }
        if outcome != Outcome::Retry {
            self.drain_first();
        }
        capture::capture(self, capture::PERIODIC_WAIT)?;
        self.drain(None, self.config.budget)
    }

    /// The event run: capture, this run's own posts first, then the queue
    /// oldest first.
    pub(crate) fn events(&self) -> Result<()> {
        let mine = capture::capture(self, capture::EVENTS_WAIT)?;
        if !mine.is_empty() {
            self.drain(Some(&mine), self.config.budget)?;
        }
        self.drain(None, self.config.budget)
    }

    /// Sends the queue oldest first, or only `only` (this run's own posts),
    /// stopping at the first post that must wait or that another run holds,
    /// so order holds, and once the run is `until` old.
    fn drain(&self, only: Option<&[PathBuf]>, until: Duration) -> Result<()> {
        let files = match only {
            Some(paths) => paths.iter().filter(|p| p.exists()).cloned().collect(),
            None => files::json_files(&self.root.queue())?,
        };
        for f in files {
            if self.started.elapsed() > until || self.client.is_none() {
                return Ok(());
            }
            if matches!(self.send_queued(&f)?, None | Some(Outcome::Retry)) {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Sends one queued file, holding its claim until its move is done.
    /// `None` when another run holds it; `Some(Stored)` when it is gone.
    fn send_queued(&self, path: &Path) -> Result<Option<Outcome>> {
        let Some((kind, id)) = posts::parse_name(path) else {
            log!("queue: unexpected file {}, left alone", path.display());
            return Ok(Some(Outcome::Stored));
        };
        let mut file = match files::claim(path)? {
            Claim::Held(f) => f,
            Claim::Gone => return Ok(Some(Outcome::Stored)),
            Claim::Busy => return Ok(None),
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let post = (kind == "events")
            .then(|| serde_json::from_slice::<QueuedPost>(&bytes).ok())
            .flatten();
        let count = post.as_ref().map_or(0, |p| p.events.len());
        let outcome = self.send(kind, &id, &bytes, count);
        match outcome {
            Outcome::Stored => std::fs::remove_file(path)?,
            Outcome::Rejected => {
                let name = path
                    .file_name()
                    .ok_or_else(|| Error::new("queue file without a name"))?;
                files::move_durable(path, &self.root.rejected().join(name))?;
            }
            Outcome::Split => {
                let post = post.ok_or_else(|| Error::new("a split post that does not parse"))?;
                self.split(&post)?;
                // After both halves are durable.
                std::fs::remove_file(path)?;
            }
            Outcome::Retry => {}
        }
        drop(file);
        Ok(Some(outcome))
    }

    /// Splits a post kvakk refused as too large into two new posts with new
    /// ids, under the parent's host and boot, not today's: the events stay
    /// with the name and the boot they were queued under.
    fn split(&self, post: &QueuedPost) -> Result<()> {
        let (a, b) = post.events.split_at(post.events.len() / 2);
        for half in [a, b] {
            let raw: Vec<&str> = half.iter().map(|e| e.get()).collect();
            let (id, bytes) = posts::event_post(&post.host, post.boot.as_deref(), &raw)?;
            posts::enqueue(&self.root, "events", &id, &bytes)?;
        }
        Ok(())
    }

    fn heartbeat(&self) -> Result<Heartbeat> {
        // Defender and Tailscale first: a read and its retry can take
        // minutes, and `sent` must still be within two minutes of arrival
        // (contract "Fresh").
        let defender = defender::report(self.config.defender_retry);
        let tailscale = tailnet::version();
        Ok(Heartbeat {
            envelope: Envelope::new(&self.host)?,
            queue: files::json_files(&self.root.queue())?.len(),
            rejected: files::json_files(&self.root.rejected())?.len(),
            read: self.read_times(),
            defender,
            version: Version {
                reporter: Reporter {
                    name: REPORTER,
                    version: VERSION,
                },
                tailscale,
            },
        })
    }

    /// The read times for a heartbeat: configured channels only, in the
    /// exact form the sender writes; `None` when none or unreadable (the
    /// field is optional, and a heartbeat never fails over it). Read under
    /// capture.lock, held only for the read; while a capture holds it, this
    /// heartbeat goes without `read` and a later one carries it.
    fn read_times(&self) -> Option<BTreeMap<String, String>> {
        let text = match self.read_state_text() {
            Ok(t) => t?,
            Err(e) => {
                log!("read times unavailable: {e}");
                return None;
            }
        };
        let v: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                log!("read times unavailable: {e}");
                return None;
            }
        };
        let read = state::times(&v["read"]);
        let out: BTreeMap<String, String> = self
            .config
            .channels
            .iter()
            .filter_map(|(ch, _)| {
                let t = read.get(ch)?;
                time::parse_exact(t).map(|_| (ch.clone(), t.clone()))
            })
            .collect();
        (!out.is_empty()).then_some(out)
    }

    fn read_state_text(&self) -> Result<Option<String>> {
        let Some(lock) = files::lock(&self.root.capture_lock(), READ_TIMES_WAIT)? else {
            return Ok(None);
        };
        let path = self.root.state();
        let text = if path.exists() {
            Some(files::read_text(&path)?)
        } else {
            None
        };
        drop(lock);
        Ok(text)
    }
}

/// A queued events post as far as a drain reads it.
#[derive(Deserialize)]
struct QueuedPost {
    #[serde(default)]
    host: String,
    #[serde(default)]
    boot: Option<String>,
    events: Vec<Box<RawValue>>,
}

#[derive(Serialize)]
struct Heartbeat {
    #[serde(flatten)]
    envelope: Envelope,
    queue: usize,
    rejected: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    read: Option<BTreeMap<String, String>>,
    defender: defender::Report,
    version: Version,
}

#[derive(Serialize)]
struct Version {
    reporter: Reporter,
    #[serde(skip_serializing_if = "Option::is_none")]
    tailscale: Option<String>,
}

#[derive(Serialize)]
struct Reporter {
    name: &'static str,
    version: &'static str,
}
