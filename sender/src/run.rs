//! One run of the sender, as a scheduled task starts it, and what it sends:
//! a fresh heartbeat (periodic runs), and queued posts: events posts never tried
//! first, whichever run captured them, then the oldest under a name kvakk does
//! not refuse (contract "Order on the wire", "Resending").

use std::{
    cell::{Cell, RefCell},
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
    state,
    tailnet::{self, Host},
    time,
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
    pub(crate) host: Host,
    /// `None` when nothing is sent: no token on the public route, or
    /// `--no-send`. Everything is then queued.
    client: Option<Client>,
    started: Instant,
    /// How old the run was when its budget began to count, and the budget.
    budget: Cell<(Duration, Duration)>,
    aside: RefCell<Aside>,
}

/// What this run's drains pass over: the queued posts under a name that kvakk
/// refused in this run, or whose confirmation could not be written. Nothing
/// more comes of them now, and those behind them must not wait for a human.
#[derive(Default)]
struct Aside {
    /// Lowercased; `None` for posts that name no host.
    names: HashSet<Option<String>>,
    posts: HashSet<PathBuf>,
}

impl Aside {
    fn key(host: Option<&str>) -> Option<String> {
        host.map(str::to_ascii_lowercase)
    }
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
        // The config gives a host unless it is the tailnet's.
        let host = match &config.host {
            Some(name) => Host::Given(name.clone()),
            None => Host::automatic(&root)?,
        };
        let client = if config.tailnet {
            Some(Client::new(&config.url, None)?)
        } else {
            crate::http::read_token(&root.file("token"))?
                .map(|t| Client::new(&config.url, Some(&t)))
                .transpose()?
        };
        Ok(Self {
            root,
            host,
            client: if no_send { None } else { client },
            started,
            budget: Cell::new((Duration::ZERO, config.budget)),
            aside: RefCell::default(),
            config,
        })
    }

    /// The run budget, or what the task's limit leaves of it.
    fn budget_left(&self) -> Duration {
        let age = self.started.elapsed();
        // Off Windows the conformance suite can spend the task allowance
        // before capture.lock without holding a test up for four minutes.
        #[cfg(not(windows))]
        let age = if std::env::var_os("KVAKK_STUB_AGED").is_some() {
            age + Duration::from_secs(260)
        } else {
            age
        };
        let left = LAST_START.saturating_sub(age);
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
    /// long it took, so the log answers which posts reached kvakk. What the
    /// answer says of the name the post carries is kept.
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
        let set_aside = match outcome {
            Outcome::Stored if self.host.settled().is_none() => {
                let host = posts::host_of(bytes);
                if self.host.stored(host.as_deref()) {
                    return outcome;
                }
                host
            }
            Outcome::Forbidden => {
                let host = posts::host_of(bytes);
                self.host.refused(host.as_deref());
                host
            }
            _ => return outcome,
        };
        let name = set_aside.as_deref().unwrap_or_default();
        let key = Aside::key(set_aside.as_deref());
        if self.aside.borrow_mut().names.insert(key) {
            log!("queue: posts under the name '{name}' stay and are passed over in this run");
        }
        if outcome == Outcome::Stored {
            return Outcome::Unconfirmed;
        }
        outcome
    }

    /// The periodic run: a fresh heartbeat first, then what the queue holds, if
    /// kvakk answered for good, then capture, then the queue. A failure of one
    /// part does not keep the others from their work, and is the run's in the
    /// end.
    pub(crate) fn periodic(&self) -> Result<()> {
        let beat = self.beat();
        match &beat {
            Ok(false) => {}
            Ok(true) => self.drain_first(),
            Err(e) => log!("heartbeat failed: {e}"),
        }
        let captured = self.collect(capture::PERIODIC_WAIT);
        let drained = self.drain(self.last_until());
        beat.and(captured).and(drained)
    }

    /// Builds the heartbeat and sends it, outside the queue and without any
    /// lock, or queues it if kvakk did not take it. Under an automatic name not
    /// confirmed yet it is queued before it is sent: kvakk binds the node to the
    /// name of the first post it stores, and if the answer is lost and the run
    /// killed, that very post must still be there to be asked about again.
    /// Whether kvakk's answer settled what becomes of it.
    fn beat(&self) -> Result<bool> {
        let hb = self.heartbeat()?;
        let Some(host) = self.host.settled() else {
            let path = posts::enqueue(&self.root, "heartbeat", |held| {
                hb.post(&self.host.name(held)?)
            })?;
            return Ok(self.client.is_some() && self.send_queued(&path, false)? == Sent::Done);
        };
        let (id, bytes) = hb.post(host)?;
        match self.send("heartbeat", &id, &bytes, 0) {
            Outcome::Stored => {}
            Outcome::Rejected | Outcome::Split => {
                let name = posts::queue_name(0, "heartbeat", &id);
                files::write_durable(&self.root.rejected().join(name), &bytes)?;
            }
            Outcome::Unconfirmed | Outcome::Forbidden | Outcome::Retry => {
                posts::enqueue(&self.root, "heartbeat", |_| Ok((id, bytes)))?;
                return Ok(false);
            }
        }
        Ok(true)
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
                let host = self.host.now(&self.root)?;
                posts::event_post(&host, crate::boot::time().as_deref(), false, &events)
            });
        match post {
            Ok((id, bytes)) => {
                let sent = self.send("events", &id, &bytes, reports.len());
                if !matches!(sent, Outcome::Stored | Outcome::Unconfirmed) {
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
            if self.client.is_none() || self.send_queued(path, true)? != Sent::Done {
                break;
            }
        }
        Ok(())
    }

    /// Sends the queue until the run is `until` old: the events posts nobody has
    /// tried yet, by number, then the oldest post there is that is not set aside
    /// ([`Aside`]). The folder is listed again after each request, so a post any
    /// run captures meanwhile goes before the backlog, and no run has to live to
    /// send what it captured.
    ///
    /// A new post that must wait, that another run holds or that cannot be read
    /// keeps no other new one back. Among the rest order holds: they end at the
    /// first such post, but for those set aside.
    ///
    /// Posts of firewall events keep their order as far as [`FirewallOrder`]
    /// says, since kvakk judges each by what the ones before it held: a new one
    /// with an older one of its kind in the queue goes after that one, and both
    /// after every other new post.
    fn drain(&self, until: Duration) -> Result<()> {
        let mut result = Ok(());
        // New posts had here, so that none is picked as new twice.
        let mut picked = HashSet::new();
        // Posts had here that the rest end at if they are still there.
        let mut passed = HashSet::new();
        let mut order = FirewallOrder::default();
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
            if let Some(post) = self.next_new(&queue.posts, &picked, &order) {
                let path = &post.path;
                let sent = self.send_queued(path, post.new);
                if post.firewall {
                    order.had(post, &sent);
                }
                if post.new {
                    picked.insert(path.clone());
                }
                if !matches!(sent, Ok(Sent::Held)) {
                    passed.insert(path.clone());
                }
                result = result.and(sent.map(|_| ()));
                continue;
            }
            let (more, sent) = self.send_oldest(&queue.posts, &mut passed, until);
            result = result.and(sent);
            if !more {
                break;
            }
        }
        result
    }

    /// The post to send before the rest: the first that nobody has tried, but
    /// for one of firewall events with an older one in the queue that leads
    /// ([`Queued::leads`]), and where only such are left, that older one.
    fn next_new<'a>(
        &self,
        posts: &'a [Queued],
        picked: &HashSet<PathBuf>,
        order: &FirewallOrder,
    ) -> Option<&'a Queued> {
        // One set aside had its early try in this run, though its mark could
        // not be made.
        let aside = &self.aside.borrow().posts;
        let new = |p: &&Queued| p.new && !picked.contains(&p.path) && !aside.contains(&p.path);
        let first = (posts.iter()).find(|p| {
            p.leads && !order.waits && !aside.contains(&p.path) && !order.exempt.contains(&p.path)
        });
        let goes = |p: &&Queued| !p.firewall || first.is_some_and(|f| f.path == p.path);
        (posts.iter().filter(new).find(goes))
            .or_else(|| first.filter(|_| posts.iter().any(|p| p.firewall && new(&p))))
    }

    /// Sends the oldest of these posts that is not set aside. Whether to go on
    /// with the rest: not after one that stays, or is there though it was had
    /// before, unless it is set aside.
    fn send_oldest(
        &self,
        posts: &[Queued],
        passed: &mut HashSet<PathBuf>,
        until: Duration,
    ) -> (bool, Result<()>) {
        for Queued { path, .. } in posts {
            if self.aside.borrow().posts.contains(path) {
                continue;
            }
            // Many can be passed over, each read once a run.
            if passed.contains(path) || self.started.elapsed() > until {
                break;
            }
            let sent = self.send_queued(path, false);
            if matches!(sent, Ok(Sent::Skipped)) {
                continue;
            }
            passed.insert(path.clone());
            let more = matches!(sent, Ok(Sent::Done | Sent::Aside));
            return (more, sent.map(|_| ()));
        }
        (false, Ok(()))
    }

    /// Sends one queued file, holding its claim until its move is done, or
    /// until it is marked as tried. `new` is for a post picked as never tried:
    /// one that another run has tried since is left as if that run held it. Any
    /// other is not sent under a name that is set aside.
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
        if !new && !self.aside.borrow().names.is_empty() {
            let key = Aside::key(posts::host_of(&bytes).as_deref());
            let mut aside = self.aside.borrow_mut();
            if aside.names.contains(&key) {
                aside.posts.insert(path.to_owned());
                return Ok(Sent::Skipped);
            }
        }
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
                self.split(&post, posts::is_firewall(&id))?;
                // After both halves are durable.
                std::fs::remove_file(path)?;
            }
            Outcome::Unconfirmed | Outcome::Forbidden | Outcome::Retry => {
                if kind == "events"
                    && let Err(e) = posts::mark_tried(&mark)
                {
                    log!("{id} not marked as tried: {e}");
                }
                if outcome == Outcome::Retry {
                    return Ok(Sent::Waits);
                }
                self.aside.borrow_mut().posts.insert(path.to_owned());
                return Ok(Sent::Aside);
            }
        }
        // One that stays is deleted by a later listing.
        std::fs::remove_file(&mark).ok();
        drop(file);
        Ok(Sent::Done)
    }

    /// Splits a post kvakk refused as too large into two new posts with new
    /// ids, under the parent's host and boot, not today's: the events stay
    /// with the name and the boot they were queued under, and with `firewall`,
    /// the kind.
    fn split(&self, post: &QueuedPost, firewall: bool) -> Result<()> {
        let (a, b) = post.events.split_at(post.events.len() / 2);
        for half in [a, b] {
            let raw: Vec<&str> = half.iter().map(|e| e.get()).collect();
            posts::enqueue(&self.root, "events", |_| {
                posts::event_post(&post.host, post.boot.as_deref(), firewall, &raw)
            })?;
        }
        Ok(())
    }

    /// What the heartbeat says. Its envelope is made after it
    /// ([`Heartbeat::post`]): a Defender read and its retry can take minutes,
    /// and `sent` must still be within two minutes of arrival (contract
    /// "Fresh").
    fn heartbeat(&self) -> Result<Heartbeat> {
        let defender = defender::report(self.config.defender_retry);
        let tailscale = tailnet::version();
        Ok(Heartbeat {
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

/// How a drain keeps the posts of firewall events in order: the oldest goes
/// first, but for these.
#[derive(Default)]
struct FirewallOrder {
    /// One did not go at its first try, or another run has it: the newer ones
    /// are left to the next drain, or to that run. The network of a host that
    /// starts often comes up between two requests.
    waits: bool,
    /// Those that did not go again or cannot be read, which must not keep the
    /// newer ones back for good. The first are marked, so that no later drain
    /// tries them ahead either and spends its time on that.
    exempt: HashSet<PathBuf>,
}

impl FirewallOrder {
    /// Takes in what came of sending `post`, the oldest.
    fn had(&mut self, post: &Queued, sent: &Result<Sent>) {
        match sent {
            // Out of the queue, or set aside and no longer counted.
            Ok(Sent::Done | Sent::Aside | Sent::Skipped) => {}
            Ok(Sent::Held) => self.waits = true,
            Ok(Sent::Waits) if post.new => self.waits = true,
            Ok(Sent::Waits) | Err(_) => {
                self.exempt.insert(post.path.clone());
            }
        }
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
    /// It stays, and it and the others under its name are set aside for this
    /// run.
    Aside,
    /// Not sent: its name was set aside before.
    Skipped,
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

/// A heartbeat but for its envelope.
#[derive(Serialize)]
struct Heartbeat {
    queue: usize,
    rejected: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    read: Option<BTreeMap<String, String>>,
    defender: defender::Report,
    version: Version,
}

impl Heartbeat {
    /// The post for `host`, sent now: its id and its bytes.
    fn post(&self, host: &str) -> Result<(String, Vec<u8>)> {
        #[derive(Serialize)]
        struct Post<'a> {
            #[serde(flatten)]
            envelope: &'a Envelope,
            #[serde(flatten)]
            heartbeat: &'a Heartbeat,
        }
        let envelope = Envelope::new(host)?;
        let bytes = serde_json::to_vec(&Post {
            envelope: &envelope,
            heartbeat: self,
        })?;
        Ok((envelope.id, bytes))
    }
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
