//! One run of the sender, as a scheduled task starts it, and what it sends:
//! a fresh heartbeat (periodic runs), and queued posts: events posts never tried
//! first, whichever run captured them, then the oldest (contract "Order on the
//! wire", "Resending").

use std::{
    cell::Cell,
    collections::{BTreeMap, HashSet},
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
    event::WireEvent,
    files::{self, Claim},
    http::{Client, Outcome},
    log::log,
    posts::{self, Envelope, Queued, REPORTER, VERSION},
    root::Root,
    state, tailnet, time,
};

/// How long a heartbeat waits for capture.lock to read the read times.
const READ_TIMES_WAIT: Duration = Duration::from_secs(2);
/// How old a run gets before it starts no more posts and no turn but its
/// first. The task's limit is 5 minutes, and a request may take 30 seconds.
const LAST_START: Duration = Duration::from_secs(260);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Every 5 minutes: fresh heartbeat, drain, capture, drain.
    Periodic,
    /// On an event trigger: capture, drain; no heartbeat.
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
    /// How old the run was when its budget began to count, and the budget.
    budget: Cell<(Duration, Duration)>,
    /// Whether the host is the automatic tailnet name, and whether it is
    /// confirmed yet.
    auto_name: bool,
    name_confirmed: Cell<bool>,
}

impl Run {
    /// Sets up a run from the state folder. Fails before anything is
    /// captured when the config is unusable or no host name is known.
    pub(crate) fn new(root: Root, no_send: bool) -> Result<Self> {
        let started = Instant::now();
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
            started,
            budget: Cell::new((Duration::ZERO, config.budget)),
            auto_name,
            name_confirmed: Cell::new(confirmed),
            config,
        })
    }

    /// The run budget, or what the task's limit leaves of it.
    fn budget_left(&self) -> Duration {
        let left = LAST_START.saturating_sub(self.started.elapsed());
        self.config.budget.min(left)
    }

    /// The budget counts from here, once capture.lock is had or given up: what
    /// came before (Defender, the heartbeat, the lock) is waiting, and must not
    /// take the time to read from the channels.
    pub(crate) fn start_budget(&self) {
        self.budget
            .set((self.started.elapsed(), self.budget_left()));
    }

    /// Past capture's part of the run budget: start no more reading. The last
    /// quarter is for sending what was read, which a channel always behind
    /// would otherwise keep from ever going out.
    pub(crate) fn capture_over(&self) -> bool {
        let (from, budget) = self.budget.get();
        self.started.elapsed() > from + budget * 3 / 4
    }

    /// Sends what earlier runs left in the queue before reading more, so that
    /// a run that overruns or is killed in a read has sent something: for as
    /// long as a quarter of the run budget. A failure must not keep the
    /// channels from being read.
    fn drain_first(&self) {
        let until = self.started.elapsed() + self.budget_left() / 4;
        if let Err(e) = self.drain(until) {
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
    /// capture, then the queue. A failure of one part does not keep the others
    /// from their work, and is the run's in the end.
    pub(crate) fn periodic(&self) -> Result<()> {
        let beat = self.beat();
        match &beat {
            Ok(Outcome::Retry) => {}
            Ok(_) => self.drain_first(),
            Err(e) => log!("heartbeat failed: {e}"),
        }
        let captured = self.collect(capture::PERIODIC_WAIT);
        let drained = self.drain(self.last_until());
        beat.and(captured).and(drained)
    }

    /// Builds the heartbeat and sends it, or queues it if kvakk did not answer.
    fn beat(&self) -> Result<Outcome> {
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
        Ok(outcome)
    }

    /// The event run: capture, then the queue.
    pub(crate) fn events(&self) -> Result<()> {
        let captured = self.collect(capture::EVENTS_WAIT);
        let drained = self.drain(self.last_until());
        captured.and(drained)
    }

    /// Captures. What a capture finds in the way of its reading, such as a turn
    /// the run before was killed in, it reports and ends with, so that the word
    /// is sent before a read that may never return, ahead of the queue; then it
    /// is made again. Fails with the first thing that went wrong.
    fn collect(&self, wait: Duration) -> Result<()> {
        let mut result = Ok(());
        let mut told = capture::Told::default();
        loop {
            let done = capture::capture(self, wait, &mut told);
            self.send_unqueued(&done.unqueued);
            result = result.and(done.failed.map_or(Ok(()), Err));
            if let Err(e) = self.send_ahead(&done.urgent) {
                log!("report not sent ahead: {e}");
            }
            if !done.again {
                return result;
            }
        }
    }

    /// Posts reports of the sender about itself that the queue did not take,
    /// once and without keeping them (contract "Stopped reads").
    fn send_unqueued(&self, reports: &[WireEvent]) {
        if reports.is_empty() {
            return;
        }
        let post = reports
            .iter()
            .map(|e| serde_json::to_string(e).map_err(Error::from))
            .collect::<Result<Vec<_>>>()
            .and_then(|events| {
                posts::event_post(&self.host, crate::boot::time().as_deref(), &events)
            });
        match post {
            Ok((id, bytes)) => {
                if self.send("events", &id, &bytes, reports.len()) != Outcome::Stored {
                    log!("report neither queued nor stored: {id}");
                }
            }
            Err(e) => log!("report neither queued nor sent: {e}"),
        }
    }

    /// When the last drain ends: with the budget, but after a quarter of it at
    /// the soonest, so that reading that overran leaves it something.
    fn last_until(&self) -> Duration {
        let (from, budget) = self.budget.get();
        (from + budget).max(self.started.elapsed() + self.budget_left() / 4)
    }

    /// Sends these posts before anything else, whatever the time, until one must
    /// wait.
    fn send_ahead(&self, paths: &[PathBuf]) -> Result<()> {
        for path in paths {
            if self.client.is_none() || self.send_queued(path, false)? != Sent::Done {
                break;
            }
        }
        Ok(())
    }

    /// Sends the queue until the run is `until` old: the events posts nobody has
    /// tried yet, by number, then the oldest post there is. The folder is listed
    /// again before each, so a post any run captures meanwhile goes before the
    /// backlog, and no run has to live to send what it captured.
    ///
    /// A new post that must wait, that another run holds or that cannot be read
    /// keeps no other new one back. Among the rest order holds: they end at the
    /// first such post.
    fn drain(&self, until: Duration) -> Result<()> {
        let mut result = Ok(());
        // New posts had here, so that none is picked as new twice.
        let mut picked = HashSet::new();
        // Posts had here that the rest end at if they are still there.
        let mut passed = HashSet::new();
        let mut backlog = true;
        let mut listed = false;
        while self.client.is_some() && self.started.elapsed() <= until {
            let queue = match posts::queued(&self.root.queue()) {
                Ok(queue) => queue,
                Err(e) => return result.and(Err(e)),
            };
            if !listed {
                listed = true;
                for path in &queue.unexpected {
                    log!("queue: unexpected file {}, left alone", path.display());
                }
            }
            let new = queue
                .posts
                .iter()
                .find(|p| p.new && !picked.contains(&p.path));
            let oldest = queue.posts.first();
            let oldest = oldest.filter(|p| backlog && !passed.contains(&p.path));
            let Some(Queued { path, .. }) = new.or(oldest) else {
                break;
            };
            let sent = self.send_queued(path, new.is_some());
            if new.is_some() {
                picked.insert(path.clone());
            } else {
                backlog = matches!(sent, Ok(Sent::Done));
            }
            if new.is_none() || !matches!(sent, Ok(Sent::Held)) {
                passed.insert(path.clone());
            }
            result = result.and(sent.map(|_| ()));
        }
        result
    }

    /// Sends one queued file, holding its claim until its move is done, or
    /// until it is marked as tried. `new` is for a post picked as never tried:
    /// one that another run has tried since is left as if that run held it.
    fn send_queued(&self, path: &Path, new: bool) -> Result<Sent> {
        let (kind, id) = posts::parse_name(path)
            .ok_or_else(|| Error::new(format!("not a queue file: {}", path.display())))?;
        let mut file = match files::claim(path)? {
            Claim::Held(f) => f,
            Claim::Gone => return Ok(Sent::Done),
            Claim::Busy => return Ok(Sent::Held),
        };
        let mark = posts::tried_mark(path);
        if new && mark.is_file() {
            return Ok(Sent::Held);
        }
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
            Outcome::Retry => {
                // Not flushed: a mark that is lost costs one more early try.
                if kind == "events"
                    && let Err(e) = std::fs::File::create(&mark)
                {
                    log!("{id} not marked as tried: {e}");
                }
                return Ok(Sent::Waits);
            }
        }
        // One that stays is deleted by a later listing.
        std::fs::remove_file(&mark).ok();
        drop(file);
        Ok(Sent::Done)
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

/// What came of sending a queued file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// It is out of the queue, by this run or another.
    Done,
    /// Another run has it, or has just had it.
    Held,
    /// kvakk did not take it, so it stays.
    Waits,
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
