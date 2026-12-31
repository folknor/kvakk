//! The one ordered commit path (the sender contract, "The answers", steps 5
//! to 7): retry recognition, the decisions written with each record, the
//! append and its sync, and the arrival time all happen on one thread, one
//! request at a time, in store order. A live commit checks its frame with
//! the same check replay runs before it appends, and folds the checked
//! result in only once the append succeeded; replay after a restart checks
//! and folds the stored frames the same way ([`Index::apply`]), so kvakk's
//! view of the past is the same either way and never holds a frame replay
//! would refuse. Writer state outside the index (the digest's 401
//! baseline) likewise moves only once its frame is stored.
//!
//! An append I/O failure ends the process so the next start can recover
//! the journal and publish any complete frame left by the failed append;
//! the unit deploy writes restarts it. The exception is a write the disk had
//! no room for: the journal rolls it back to its synced end and kvakk stays
//! up, answering new posts 503 with the store degraded in health until an
//! append succeeds, and deciding nothing new while a due silence or summary
//! cannot be stored. A frame that fails the check before
//! append poisons the store: new posts are answered 503, health is
//! degraded ([`StoreHealth`]), and stored retries still get their answers.
//! Oversized frames are refused before I/O and leave the store writable;
//! an oversized digest is refused once for its slot and degrades health
//! until a digest is stored.
//!
//! The rules' decisions ([`crate::rules`]) are made here too, before the
//! append, from the index and the host's config at that moment, and written
//! into the record; the index takes them in only once the append succeeded.
//! What the host's earlier posts say of an events post is asked of each
//! history once, without moving it, and only the stored frame moves it.
//!
//! The dead-man's ([`crate::deadman`]) silences are committed here as well,
//! before each command is decided, so they take their place in store order
//! ahead of the post they precede.
//!
//! So are R5's ([`crate::dedup`]): each record's dedup decisions are made
//! as it is committed, and summaries of windows that ended are committed by
//! the same settling as silences.
//!
//! So is R6's daily digest ([`crate::digest`]), committed by the same
//! settling once its slot is due.
//!
//! What a committed frame alerts on is published as it commits
//! ([`crate::publish`]): rendered from the stored frame, with host keys in
//! their configured spelling, and pushed to the subscribers' shared log
//! without waiting on any of them. Replay renders the recent frames'
//! publications and they are published again when kvakk starts serving, so a frame committed
//! just before a crash still reaches a reconnecting phone.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};

use crate::{
    auth::Unauthorized,
    body::Body,
    config::Defender,
    content::{self, Accepted, Endpoint, EventFacts, Identity, Prepared},
    contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER},
    deadman::Deadman,
    dedup::{Delta, ReplayError, Windows},
    digest::{Look, Recent},
    identity,
    journal::{AppendError, Journal},
    publish::{self, Outbox, Replayed},
    record::Quiet,
    record::{
        Dedup, Detail, Digest, Effect, Enrollment, Frame, Key, Observation, Outcome, PeerRefusal,
        Post, Principal, Record, Seen, Uncleared, Verdict, Watched, What, key_bytes,
        unreadable_report,
    },
    roster::Roster,
    rules::{self, Class, Fields, Kind, StateFinding, StateRule},
    settings::{self, FirewallOperation, RuleEvidence},
    storage::Storage,
    time::Ticks,
    timing::Timing,
};

#[cfg(test)]
use crate::time::TICKS_PER_MINUTE;

/// How far a heartbeat's `sent` may be from its arrival and still be fresh.
///
/// The protocol fixes this at two minutes. Silence records store the late
/// count and latest offset, not the threshold, and the dead-man's alert
/// text renders them with this constant, on replay as well. Replay also
/// rebuilds a host's pending late evidence from stored heartbeat decisions,
/// so a silence committed after a change would carry late counts judged
/// under both thresholds and describe them all with the new one. Any change
/// to the threshold, including making it configurable, must preserve the
/// threshold used to judge both stored silences and pending evidence.
pub(crate) const FRESH: Ticks = 2 * crate::time::TICKS_PER_MINUTE;

use crate::dedup::FLAG_NEAR;

/// How long, by kvakk's arrival times, a stored platform update stays
/// evidence for a later post's flag set: a late batch never matches an
/// update the store took in long before, whatever the sender's clock says.
/// Nothing else bounds the evidence, since the contract promises the match.
const UPDATE_EVIDENCE: Ticks = 10 * crate::time::TICKS_PER_MINUTE;

/// The new platform updates one stored post brought: what a later post's
/// network sensor flag sets are judged against.
struct Updates {
    /// Its frame's arrival.
    arrival: Ticks,
    /// Their sender `time`s, from the stored body.
    times: Vec<Ticks>,
}

impl Updates {
    /// Whether they are evidence at `at`: arrived within [`UPDATE_EVIDENCE`]
    /// of it, either way, so ones that came under a clock since set back by
    /// more than that explain nothing.
    fn holds(&self, at: Ticks) -> bool {
        self.arrival.abs_diff(at) <= UPDATE_EVIDENCE.unsigned_abs()
    }
}

/// What the writer answers a post.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Answer {
    /// Stored. `counts` for `events`: new and known. `mail_open` for a
    /// heartbeat: the host's mail alerts open as the store stands when it
    /// answers, an exact retry included, so it is never replayed from the
    /// stored post.
    Stored {
        id: String,
        counts: Option<(u32, u32)>,
        mail_open: Vec<crate::contract::Mail>,
    },
    /// The envelope was refused for these problems; ingress words the
    /// refusal body ([`crate::text::envelope_refusal`]).
    Refused(Vec<crate::content::Problem>),
    /// The encoded record exceeds the journal limit. Nothing was stored.
    TooLarge,
    /// Not stored. Answered as a bare 503 whatever the cause, a store out
    /// of space included: see `watcher::probe::judge` for why the cause is
    /// not typed for the watcher.
    Unavailable,
    /// A tailnet post refused at commit for its node's identity: 403,
    /// the refusal recorded (true) or known unrecorded (false).
    Forbidden(bool),
    /// A note whose `id` its machine already stored with another body: 409,
    /// nothing stored or published.
    Conflict,
    /// A new note past its machine's budget ([`crate::note::BUDGET`]): 429,
    /// nothing stored.
    Busy,
}

/// Which listener's identity a post came with.
#[derive(Debug, Clone)]
pub(crate) enum Via {
    /// A token, on the public listener.
    Token,
    /// A pinned or enrolled node, by its stable ID.
    Node(String),
    /// A node admitted to enroll, by its stable ID.
    Provisional(String),
}

/// What the tailnet listener's step 1 asks the writer about a node.
pub(crate) struct Admission {
    pub(crate) node: String,
    /// Its tailnet name, as WhoIs gave it.
    pub(crate) name: Option<String>,
    /// The host key and class of the `[[host]]` pinning it, if any.
    pub(crate) pin: Option<(String, Class)>,
    pub(crate) seen: Seen,
    /// Its `Hostinfo.OS`.
    pub(crate) os: Option<String>,
}

/// The writer's answer to an [`Admission`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admitted {
    /// The node is this host, and may name it by any of `names`.
    Host { key: String, names: Vec<String> },
    /// The node may enroll under `key` with its first accepted post.
    Provisional { key: String },
    /// Refused: recorded (true) or known unrecorded (false).
    Refused(bool),
    /// Nothing could be stored: 503.
    Unavailable,
}

/// The latest evidence admitted for a node that is not watched: what its
/// enrollment will take, at most [`PENDING_MAX`] at a time, each for
/// [`PENDING_FOR`] after its admission.
struct Pending {
    key: String,
    seen: Seen,
    os: Option<String>,
    at: Ticks,
}

/// How long a provisional admission's evidence lasts: twice the request
/// budget, so a post queued within its budget finds it.
const PENDING_FOR: Ticks = crate::time::ticks_from_seconds(30);

/// The most nodes admitted to enroll at once.
const PENDING_MAX: usize = 1024;

enum CommitError {
    TooLarge,
    /// The disk had no room; nothing was stored and a later commit may
    /// succeed.
    Full,
    Unavailable,
}

/// The store's facts for heartbeat health. Only the writer, in this
/// module, sets them; ingress reads them through [`Self::problems`].
#[derive(Default)]
pub(crate) struct StoreHealth {
    /// A frame failed the check before append: nothing more is stored
    /// until restart.
    poisoned: AtomicBool,
    /// The last append was refused for want of space and rolled back;
    /// cleared by the next append that succeeds, whatever its size.
    full: AtomicBool,
    /// The last digest due was refused as oversized; cleared when a
    /// digest is stored.
    digest_refused: AtomicBool,
    /// A refusal is known to have gone unrecorded; until restart. Ingress
    /// sets it too, for one that never got here.
    refusal_lost: AtomicBool,
}

impl StoreHealth {
    /// What the store is failing at now, in the contract's words.
    pub(crate) fn problems(&self) -> Vec<&'static str> {
        let mut p = Vec::new();
        if self.is_poisoned() || self.full.load(Ordering::Relaxed) {
            p.push(crate::contract::health_problem::STORE);
        }
        if self.digest_refused.load(Ordering::Relaxed) {
            p.push(crate::contract::health_problem::DIGEST);
        }
        if self.refusal_is_lost() {
            p.push(crate::contract::health_problem::REFUSAL);
        }
        p
    }

    fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Relaxed)
    }

    pub(crate) fn lose_refusal(&self) {
        self.refusal_lost.store(true, Ordering::Relaxed);
    }

    pub(crate) fn refusal_is_lost(&self) -> bool {
        self.refusal_lost.load(Ordering::Relaxed)
    }

    fn mark_poisoned(&self) {
        self.poisoned.store(true, Ordering::Relaxed);
    }

    fn set_full(&self, full: bool) {
        self.full.store(full, Ordering::Relaxed);
    }

    fn set_digest_refused(&self, refused: bool) {
        self.digest_refused.store(refused, Ordering::Relaxed);
    }
}

/// Host (or machine) and global slots, held until the writer finishes
/// with the body even if the handler stops waiting for its answer.
pub(crate) type BodySlots = (OwnedSemaphorePermit, OwnedSemaphorePermit);

pub(crate) enum Command {
    Post {
        host: String,
        endpoint: Endpoint,
        body: Vec<u8>,
        prepared: Prepared,
        /// The identity it came with.
        via: Via,
        permits: BodySlots,
        reply: oneshot::Sender<Answer>,
    },
    /// A machine's note, read and conforming ([`crate::note`]).
    Note {
        machine: crate::config::Machine,
        body: Vec<u8>,
        note: crate::note::Note,
        permits: BodySlots,
        reply: oneshot::Sender<Answer>,
    },
    /// The tailnet listener's step 1 for a node: its class observation is
    /// stored if it changed, and the writer says who it is.
    Admit {
        admission: Admission,
        reply: oneshot::Sender<Admitted>,
    },
    /// A refusal to record. The 403 stands either way. The writer confirms
    /// a durable commit or closes the channel so ingress can mark degraded
    /// health.
    Refusal {
        record: Record,
        done: oneshot::Sender<()>,
    },
    /// kvakk is about to serve: store the publication identity if there is
    /// none, publish the replayed frames again, and settle the old watch
    /// before committing a changed watch. Answer with the position just
    /// after replay so the journal includes new publications from settlement.
    Start {
        done: oneshot::Sender<Result<u64, String>>,
    },
    /// Wakes an idle writer to check the dead-man's deadlines.
    Tick,
    /// Ends the writer once every command queued before it is done:
    /// acknowledged, then nothing queued after it is served.
    Stop { done: oneshot::Sender<()> },
}

/// What kvakk knows from the store, rebuilt by replay.
///
/// `posts` and `events` have an entry for every distinct post and event stored,
/// until their host's name goes to another node ([`Self::purge`]), and no age
/// ends one: the contract recognises a retry and a repeat however old. So
/// memory grows with the store, and so does replay, which reads all of it.
/// Keeping them on disk instead was weighed and put off, on measurement:
/// `reference/performance.md`, "When disk-backed indexes are warranted".
pub(crate) struct Index {
    /// Signatures older than this alert (R3), as configured.
    signatures_stale: Ticks,
    /// The fill thresholds (`[storage]`), as configured.
    storage: Storage,
    /// Every stored post's answer and `id`.
    posts: posts::Posts,
    /// Every event identity stored, per host: what the histories below have
    /// taken in, so kept and dropped with them.
    events: HashMap<String, HashSet<Identity>>,
    /// Unmatched linked tokens, scoped to the current host binding.
    links: HashMap<String, crate::logins::Links>,
    /// Unlocks that back or stand against a known logon's reconnect, scoped
    /// likewise.
    unlocks: HashMap<String, crate::unlocks::Unlocks>,
    /// Per host, the threats (`rule <RuleId> <property hash>`) of every
    /// stored IPBan rule event ([`Kind::IpBanRuleChanged`] and
    /// [`Kind::IpBanRewrite`]), from stored kinds in journal order: a new
    /// one whose threat is here is a rewrite seen before (owner's ruling,
    /// 2026-12-15). It grows with distinct rules and hashes, like `events`.
    ipban: HashMap<String, HashSet<String>>,
    /// Per host, each firewall `RuleId` a stored new rule event named
    /// (kvakk#27), true while every add or change of it stored was a
    /// package add ([`crate::settings::package_rule`]) of no family judged by
    /// its own rule alone ([`settings::FirewallFamily`]), false once any other
    /// add or change named it, which stays false. Read from the stored
    /// bodies, whatever kind each event was stored as, so an add stored
    /// before package adds were counted is evidence too. Order-free: the
    /// result depends only on which events were stored. It grows with
    /// distinct rule IDs, like `ipban`.
    package_rules: HashMap<String, HashMap<String, bool>>,
    /// Per host, what its firewall rules were last reported to be.
    firewall: HashMap<String, crate::firewall::Firewall>,
    /// Per host, when its SQL Server services changed. Which of their stops
    /// wait for a restart to end is [`Self::windows`]' alone.
    sql: HashMap<String, crate::sqlstop::SqlServers>,
    /// Per host, the stored new platform updates
    /// ([`Kind::DefenderPlatformUpdate`]) by the post that brought them, in
    /// store order. None once a frame of any host was stored at an arrival
    /// they no longer [hold](Updates::holds) at ([`Self::retire`]).
    updates: HashMap<String, Vec<Updates>>,
    /// Per (host, channel as stored threat), the latest `time` of any
    /// stored new `kvakk-sender` 2, read from the stored body. A heartbeat
    /// ends that channel's gap episode only with a `read` time strictly
    /// later, so a pass that finished before the failure, whatever its
    /// heartbeat's `sent`, never calls the channel readable again. Raw
    /// sender times on both sides: a sender clock stepped back can delay
    /// or advance a clearing, the same inversion [`Self::becomes_current`]
    /// accepts. Never capped, since a rewritten failure time would make an
    /// older pass look newer. It grows with distinct channels a host
    /// failed to read.
    unreadable: HashMap<(String, String), Ticks>,
    /// Each host's current heartbeat (the contract's "current state"): the
    /// fresh one with the latest `sent`, the later in the store among
    /// equals. None once a frame of any host was stored at an arrival it no
    /// longer [holds](Current::holds) at ([`Self::retire`]), until the next.
    current: HashMap<String, Current>,
    /// Each watched host's liveness (R4), from every fresh heartbeat by
    /// arrival, apart from `current`'s choice by `sent`, and every node the
    /// store has bound and every name's owner: the fold `kvakk --hosts`
    /// shares.
    pub(crate) roster: Roster,
    /// R5's open windows.
    windows: Windows,
    /// The store's publication identity, once written.
    identity: Option<[u8; 16]>,
    /// What the daily digest counts.
    recent: Recent,
    /// Each client's open quiet episodes: the live keys of the warning
    /// state rules its current heartbeats opened and none has yet shown
    /// over, so each is counted once per opening (`reference/requirements.md`,
    /// point 17). Built only from the stored `opened` and `ended` of client
    /// posts, and dropped for a host a committed watch does not hold as a
    /// client, so a count is once per opening within one continuous client
    /// period.
    quiet: HashMap<String, Vec<What>>,
    /// Every stored note's body digest by (machine key, `id`): a resend with
    /// the same digest is a retry, with another a conflict.
    notes: HashMap<(String, String), [u8; 32]>,
    /// Per machine key, the arrivals of its latest [`crate::note::BUDGET`]
    /// notes in store order, oldest first: its budget.
    note_arrivals: HashMap<String, std::collections::VecDeque<Ticks>>,
}

/// What the queue rule compares, and the state a digest shows.
#[derive(Clone)]
struct Current {
    sent: Ticks,
    queue: u64,
    findings: Vec<StateFinding>,
    /// What the same heartbeat's `version` reported, from its stored body,
    /// so a digest compares the heartbeat whose state it shows.
    versions: crate::lag::Versions,
}

impl Current {
    /// Whether it can still be current state at `at`: not once its `sent`
    /// lies further ahead of kvakk's clock than freshness allows. That
    /// clock has then been set back, and keeping the sample would let no
    /// correctly dated heartbeat replace it until the clock reached it
    /// again.
    fn holds(&self, at: Ticks) -> bool {
        self.sent <= at.saturating_add(FRESH)
    }
}

/// A configured host as the writer needs it.
pub(crate) struct HostView {
    pub(crate) name: String,
    pub(crate) defender: Defender,
    /// Its pinned class. Posts are judged by the class the committed watch
    /// holds, which startup stores from this.
    pub(crate) class: Class,
    /// The stable ID of the tailnet node it pins, if any.
    pub(crate) node: Option<String>,
}

/// A post, decided: the record to commit, the live R5 windows its recovery
/// evidence closes and its collection-gap inputs.
struct Decision {
    post: Box<Post>,
    closing: Vec<Key>,
    gaps: Box<Gaps>,
}

/// What a post brings to the holds ([`crate::dedup`]): its held reports'
/// and held network sensor flags' keys with each one's sender `time`, in
/// record order, and the held keys its evidence resolves, with the
/// evidence's time: a channel read again, a platform update for a flag, a
/// service running again, or a firewall rule put back.
#[derive(Default)]
struct Gaps {
    held: Vec<(Key, Ticks)>,
    reads: Vec<(Key, Ticks)>,
    /// Pending holds of SQL Server stops and firewall rule deletes the post
    /// shows cannot be resolved:
    /// they page in its own frame, before its alerts.
    ended: Vec<Key>,
}

#[cfg(test)]
impl Default for Index {
    fn default() -> Self {
        Self::new(crate::timing::DEFAULT, crate::storage::DEFAULT)
    }
}

impl Index {
    /// An empty index deciding under `timing`, which replay needs from the
    /// first frame: the digest's history is bucketed by its slot. Fill is
    /// judged against `storage` from here on.
    pub(crate) fn new(timing: Timing, storage: Storage) -> Self {
        Self {
            signatures_stale: timing.signatures_stale,
            storage,
            posts: posts::Posts::default(),
            events: HashMap::new(),
            links: HashMap::new(),
            unlocks: HashMap::new(),
            ipban: HashMap::new(),
            package_rules: HashMap::new(),
            firewall: HashMap::new(),
            sql: HashMap::new(),
            updates: HashMap::new(),
            unreadable: HashMap::new(),
            current: HashMap::new(),
            roster: Roster::new(Deadman::new(timing.silent_after, timing.absent_after)),
            windows: Windows::new(timing.dedup_window, timing.gap_grace),
            identity: None,
            recent: Recent::new(timing.digest_at),
            quiet: HashMap::new(),
            notes: HashMap::new(),
            note_arrivals: HashMap::new(),
        }
    }

    /// Whether `machine` has spent its budget at `now`: its
    /// [`crate::note::BUDGET`]th latest note, by store order, arrived within
    /// [`crate::note::BUDGET_WINDOW`] before `now`, or after it (kvakk's
    /// clock since set back).
    fn note_budget_spent(&self, machine: &str, now: Ticks) -> bool {
        self.note_arrivals.get(machine).is_some_and(|a| {
            a.len() >= crate::note::BUDGET
                && a.front()
                    .is_some_and(|&first| now.saturating_sub(first) < crate::note::BUDGET_WINDOW)
        })
    }

    /// Folds one committed frame in: [`Self::check`], then [`Self::fold`].
    /// An error changes nothing.
    pub(crate) fn apply(&mut self, frame: &Frame) -> Result<(), ReplayError> {
        let delta = self.check(frame)?;
        self.fold(frame, delta);
        Ok(())
    }

    /// Checks a frame's stored decisions against the index, changing
    /// nothing. The writer runs it before appending, replay before folding,
    /// so the one check decides both.
    fn check(&self, frame: &Frame) -> Result<Delta, ReplayError> {
        self.check_class(frame)
            .and_then(|()| self.check_note(frame))
            .map_err(|reason| ReplayError::for_frame(frame, None, reason))?;
        self.windows.transition(frame)
    }

    /// A note is stored only as the writer stores one: never a second
    /// under a machine's `id`, never one past the machine's budget at its
    /// arrival.
    fn check_note(&self, frame: &Frame) -> Result<(), &'static str> {
        let Record::Note(n) = &frame.record else {
            return Ok(());
        };
        if self
            .notes
            .contains_key(&(n.machine.clone(), n.note.id.clone()))
        {
            return Err("note id stored twice");
        }
        if self.note_budget_spent(&n.machine, frame.arrival) {
            return Err("note past its machine's budget");
        }
        Ok(())
    }

    /// A post is judged by the class the committed watch holds for its
    /// host, and a client post's quiet episodes move only as the index
    /// allows: none but on a fresh heartbeat that became current, an ending
    /// only of an open episode, an opening only of a warning finding the
    /// post holds and not already open.
    fn check_class(&self, frame: &Frame) -> Result<(), &'static str> {
        let Record::Post(p) = &frame.record else {
            return Ok(());
        };
        // An enrolling post is judged by the class it enrolls at, and
        // enrolls only a host not watched.
        let class = match &p.enrolled {
            Some(_) if self.roster.deadman.class(&p.host).is_some() => {
                return Err("enrollment of a watched host");
            }
            Some(e) => e.class,
            None => self.roster.deadman.class(&p.host).unwrap_or(Class::Server),
        };
        if p.class() != class {
            return Err("post class differs from the watched class");
        }
        let Some(q) = &p.client else {
            return Ok(());
        };
        let findings = match p.outcome.detail() {
            Some(Detail::Heartbeat {
                current: true,
                findings,
                ..
            }) => findings,
            _ if q.ended.is_empty() && q.opened.is_empty() => return Ok(()),
            _ => return Err("quiet episodes moved by a post that is no current heartbeat"),
        };
        // Each list as the record decoder accepts it: no key twice.
        for list in [&q.ended, &q.opened] {
            if list.iter().enumerate().any(|(i, w)| list[..i].contains(w)) {
                return Err("quiet episode listed twice");
            }
        }
        let open = self.quiet.get(&p.host);
        let is_open = |w: &What| open.is_some_and(|o| o.contains(w));
        if !q.ended.iter().all(is_open) {
            return Err("quiet episode ended that was not open");
        }
        for w in &q.opened {
            if is_open(w) && !q.ended.contains(w) {
                return Err("quiet episode opened that was open");
            }
            let held = findings
                .iter()
                .any(|f| rules::quieted(Class::Client, f.rule().severity()) && f.what(true) == *w);
            if !held {
                return Err("quiet episode opened without its finding");
            }
        }
        Ok(())
    }

    /// Takes in a frame [`Self::check`] passed, with the delta it returned
    /// against this same state. Never fails: the frame is on disk by now, so
    /// a panic here, an integer overflow included, would come again at every
    /// start.
    fn fold(&mut self, frame: &Frame, delta: Delta) {
        // First, whatever the record: the writer decided a current heartbeat
        // in this frame against what is left, and it takes its place after.
        // One stored before heartbeats were retired for good may have been
        // decided against one dropped here, and stays as stored.
        self.retire(frame.arrival);
        self.windows.fold(delta);
        self.recent.apply(frame);
        // Liveness and bindings: a host a watch gives to another node
        // starts afresh, nothing of its predecessor's decided on again.
        for key in self.roster.fold(frame) {
            self.purge(&key);
        }
        let p = match &frame.record {
            Record::Post(p) => p,
            Record::Watch(hosts) => {
                self.fold_watch(hosts);
                return;
            }
            Record::Observed(o) => {
                if o.effect == Effect::Rise && o.seen.resolved.is_some() {
                    // A server's period as a client is over: a return to
                    // client counts its warnings afresh.
                    self.quiet.remove(&o.host);
                }
                return;
            }
            Record::Identity(id) => {
                self.identity.get_or_insert(*id);
                return;
            }
            Record::Note(n) => {
                self.notes
                    .entry((n.machine.clone(), n.note.id.clone()))
                    .or_insert(n.digest);
                let arrivals = self.note_arrivals.entry(n.machine.clone()).or_default();
                arrivals.push_back(frame.arrival);
                while arrivals.len() > crate::note::BUDGET {
                    arrivals.pop_front();
                }
                return;
            }
            Record::Silence(_)
            | Record::PathRefused(..)
            | Record::HostRefused { .. }
            | Record::PeerRefused { .. }
            | Record::Summaries(_)
            | Record::GapPages(_)
            | Record::Digest(_) => return,
        };
        self.posts.fold(p);
        self.fold_quiet(p);
        match &p.outcome {
            Outcome::Refused(_) => {}
            Outcome::Accepted { detail, .. } => match &**detail {
                Detail::Events(verdicts) => {
                    self.fold_events(p, (frame.arrival, frame.seq), verdicts);
                }
                // The stored decision, never decided again.
                Detail::Heartbeat {
                    current: true,
                    sent,
                    queue: Some(queue),
                    findings,
                    ..
                } => {
                    // A reported past failure is not current state.
                    let c = Current {
                        sent: *sent,
                        queue: *queue,
                        findings: findings
                            .iter()
                            .filter(|f| !f.rule().historical())
                            .cloned()
                            .collect(),
                        versions: crate::lag::extract(&p.body),
                    };
                    self.current.insert(p.host.clone(), c);
                }
                Detail::Heartbeat { .. } => {}
            },
        }
    }

    /// Index only committed events, both live and during replay.
    fn fold_events(&mut self, p: &Post, at: (Ticks, u64), verdicts: &[Verdict]) {
        let (arrival, _) = at;
        let known = self.events.entry(p.host.clone()).or_default();
        for v in verdicts {
            if let Verdict::New(f) = v {
                known.insert(f.identity);
            }
        }
        for (i, token) in crate::logins::tokens(verdicts, &p.body) {
            if let Verdict::New(f) = &verdicts[i] {
                let links = self.links.entry(p.host.clone()).or_default();
                links.fold(token, f.kind);
            }
        }
        // The answers are the stored decisions; only the state moves.
        self.unlocks
            .entry(p.host.clone())
            .or_default()
            .take(verdicts, &p.body);
        let ipban = self.ipban.entry(p.host.clone()).or_default();
        for v in verdicts {
            if let Verdict::New(f) = v
                && let Some(threat) = ipban_threat(f)
            {
                ipban.insert(threat.to_owned());
            }
        }
        let owned = self.package_rules.entry(p.host.clone()).or_default();
        for e in rule_evidence(verdicts, &p.body) {
            fold_rule(owned, e.rule, e.evidence);
        }
        self.firewall
            .entry(p.host.clone())
            .or_default()
            .take(verdicts, &p.body, at);
        self.sql
            .entry(p.host.clone())
            .or_default()
            .take(verdicts, &p.body, arrival);
        let times = crate::dedup::update_times(verdicts, &p.body);
        if !times.is_empty() {
            self.updates
                .entry(p.host.clone())
                .or_default()
                .push(Updates { arrival, times });
        }
        for (channel, at) in unreadable_reports(verdicts, &p.body) {
            let latest = self
                .unreadable
                .entry((p.host.clone(), channel))
                .or_insert(at);
            *latest = (*latest).max(at);
        }
    }

    /// Takes in a committed watch, after the roster has.
    fn fold_watch(&mut self, hosts: &[Watched]) {
        // A host watched again starts with no current heartbeat. Its
        // first current sample has no queue baseline to prove recovery
        // from an old queue-growth window. That window follows normal R5
        // settlement and expires unless a later sample proves recovery
        // while it is open. Other live rules can recover from the first
        // sample alone.
        self.current
            .retain(|host, _| hosts.iter().any(|w| &w.key == host));
        self.quiet.retain(|host, _| {
            hosts
                .iter()
                .any(|w| &w.key == host && w.class == Class::Client)
        });
    }

    /// Drops everything kept under host `key` outside the roster, which
    /// dropped its liveness itself: retries, event identities, IPBan
    /// threats, package rule evidence, firewall rules, SQL Server stops,
    /// platform update evidence, failure times, current state,
    /// quiet episodes, digest history and every R5 window, episode and
    /// hold. Run after the roster folded the watch, so it must not touch
    /// the liveness the new watch just started.
    fn purge(&mut self, key: &str) {
        self.posts.purge(key);
        self.events.remove(key);
        self.links.remove(key);
        self.unlocks.remove(key);
        self.ipban.remove(key);
        self.package_rules.remove(key);
        self.firewall.remove(key);
        self.sql.remove(key);
        self.updates.remove(key);
        self.unreadable.retain(|(host, _), _| host != key);
        self.current.remove(key);
        self.quiet.remove(key);
        self.recent.forget(key);
        self.windows.purge(&Principal::Host(key.to_owned()));
    }

    /// Moves a client post's quiet episodes as stored: those it ended,
    /// then those it opened.
    fn fold_quiet(&mut self, p: &Post) {
        if let Some(q) = &p.client
            && !(q.ended.is_empty() && q.opened.is_empty())
        {
            let open = self.quiet.entry(p.host.clone()).or_default();
            open.retain(|w| !q.ended.contains(w));
            open.extend(q.opened.iter().cloned());
        }
    }

    /// Drops, for good, every host's current heartbeat that does not
    /// [hold](Current::holds) at the committed `arrival`. Every host's,
    /// since it is kvakk's own clock that was set back. Dropped and not only
    /// passed over, or it would be current again, over newer heartbeats,
    /// once the clock came back within the margin. The arrival is stored, so
    /// replay drops the same ones. A clock reading at which nothing was
    /// stored drops none, since replay could not know of it. Episodes and
    /// quiet openings stay: they are ended by evidence, not by a clock.
    ///
    /// A store written before this rule can hold a fresh heartbeat stored as
    /// not current because of a sample dropped here. It stays not current,
    /// so its host has no current state until its next one.
    ///
    /// Every host's platform update evidence goes the same way once it does
    /// not [hold](Updates::holds), grown old or left ahead of the clock: only
    /// passed over, it would explain a flag again when the clock came back to
    /// it, hours after it was received. One record stored under a clock
    /// briefly wrong by more than that drops it too, and a flag it would have
    /// explained waits and may warn: the safe side.
    fn retire(&mut self, arrival: Ticks) {
        self.current.retain(|_, c| c.holds(arrival));
        self.updates.retain(|_, kept| {
            kept.retain(|u| u.holds(arrival));
            !kept.is_empty()
        });
    }

    /// `host`'s current heartbeat for a decision at `at`, whose frame, once
    /// committed, will [`retire`](Self::retire) the ones passed over here.
    fn current_at(&self, host: &str, at: Ticks) -> Option<&Current> {
        self.current.get(host).filter(|c| c.holds(at))
    }

    /// A fresh heartbeat sent at `sent`, arriving at `at`, would become
    /// current: every later record is later in the store, so equal `sent`
    /// goes to it.
    ///
    /// Order is by the sender's `sent`, not by when it observed what it
    /// reports. A sender clock stepped back, combined with an earlier
    /// heartbeat reaching the writer after a later one, can therefore let
    /// the older observation become current and end a live alert (a
    /// watcher `ok` ending a newer `send-failed`, or any other state rule)
    /// while the sender still holds the condition, with no bound on when a
    /// heartbeat reporting it becomes current again. Accepted rather than
    /// fixed: arrival order fails under in-flight delay instead, and only a
    /// sender-side ordered sequence would order both cases, a contract
    /// change across both senders. Comparing against the opening finding's
    /// `sent` changes nothing (the stale one is still later), and an
    /// unfenced fallback from a per-run sequence to `sent` across runs is
    /// not transitive. The inversion needs a complete heartbeat held before
    /// the writer queue past the watcher's next probe, which no ordinary
    /// path does, the original condition having alerted either way.
    fn becomes_current(&self, host: &str, sent: Ticks, at: Ticks) -> bool {
        self.current_at(host, at).is_none_or(|c| sent >= c.sent)
    }

    /// The answer stored with a byte-identical earlier body, if any, for a
    /// body that now reads as `prepared`.
    ///
    /// Posts are recognised, here and by [`Self::reused`], under every name
    /// the host's node still owns: a post queued before a pin renamed the
    /// host is sent again with the same bytes, and is the same post. Events
    /// are not ([`Self::events`]): a known event is one this host's history
    /// has judged and learned from, and what one name's learned another's
    /// has not. Taken for known there, a firewall rule's retarget would
    /// not stand against counting that rule's delete. A body resent on the
    /// token route under a renamed host's old name never comes here: ingest
    /// refuses it.
    ///
    /// A store from before this rule can hold one body under two names; the
    /// current name's answer is given.
    fn retry(
        &self,
        host: &str,
        endpoint: Endpoint,
        body: &[u8],
        prepared: &Prepared,
    ) -> Option<Answer> {
        let names = self.roster.nodes.stored_under(host);
        self.posts.retry(names, endpoint, body, prepared)
    }

    /// Whether an accepted post of `host` was stored under `id` before.
    fn reused(&self, host: &str, endpoint: Endpoint, id: &str) -> bool {
        let names = self.roster.nodes.stored_under(host);
        self.posts.reused(names, endpoint, id)
    }

    /// Decides a post that is no [`Self::retry`]: the record to commit.
    fn decide(
        &self,
        host: String,
        endpoint: Endpoint,
        body: Vec<u8>,
        prepared: Prepared,
        at: (Ticks, Defender),
        enroll: Option<Box<Enrollment>>,
    ) -> Decision {
        let (arrival, defender) = at;
        let body = Body::from(body);
        // An enrolling post is judged by the class it enrolls at.
        let class = enroll
            .as_ref()
            .map(|e| e.class)
            .or_else(|| self.roster.deadman.class(&host));
        let digest = content::digest(&body);
        let outcome = match prepared {
            Prepared::Refused(problems) => Outcome::Refused(problems),
            Prepared::Accepted(a) => {
                let a = *a;
                let first = !self.reused(&host, endpoint, &a.id);
                let server = class.unwrap_or(Class::Server) == Class::Server;
                let (detail, closing, gaps) = match &a.sample {
                    Some(sample) => {
                        let detail = self.heartbeat(&host, &a, sample, first, (arrival, defender));
                        let (closing, gaps) =
                            self.shown_over(&host, &detail, sample, &a.read, arrival);
                        (detail, closing, gaps)
                    }
                    None => {
                        let (verdicts, gaps) = self.events(&host, &a, &body, arrival, server);
                        (Detail::Events(verdicts), Vec::new(), gaps)
                    }
                };
                let client = (class == Some(Class::Client))
                    .then(|| self.quiet(&host, &detail, a.sample.as_ref(), arrival));
                let id = a.id;
                let post = Post {
                    host,
                    endpoint,
                    digest,
                    outcome: Outcome::Accepted {
                        id,
                        reused: !first,
                        findings: a.findings,
                        detail: Box::new(detail),
                    },
                    body,
                    client,
                    enrolled: enroll,
                };
                return Decision {
                    post: Box::new(post),
                    closing,
                    gaps: Box::new(gaps),
                };
            }
        };
        // A refused envelope enrolls nothing.
        let client = (self.roster.deadman.class(&host) == Some(Class::Client)).then(Quiet::default);
        let post = Post {
            host,
            endpoint,
            digest,
            outcome,
            body,
            client,
            enrolled: None,
        };
        Decision {
            post: Box::new(post),
            closing: Vec::new(),
            gaps: Box::default(),
        }
    }

    /// What a heartbeat that became current shows to be over: the keys whose
    /// episode it ends, and the holds it resolves.
    fn shown_over(
        &self,
        host: &str,
        detail: &Detail,
        sample: &rules::Sample,
        read: &[(String, Ticks)],
        arrival: Ticks,
    ) -> (Vec<Key>, Gaps) {
        let mut gaps = Gaps::default();
        let Detail::Heartbeat {
            current: true,
            findings,
            ..
        } = detail
        else {
            return (Vec::new(), gaps);
        };
        let baseline = self.current_at(host, arrival).map(|c| c.queue);
        let mut closing: Vec<Key> = rules::recovered(sample, findings, baseline)
            .into_iter()
            .map(|what| Key::new(Principal::Host(host.to_owned()), what))
            .collect();
        for (key, at) in self.read_again(host, read) {
            if self.windows.pending(&key).is_some() {
                gaps.reads.push((key, at));
            } else {
                closing.push(key);
            }
        }
        (closing, gaps)
    }

    /// The unreadable-channel keys of `host` that the channels `read` show
    /// over, each read in a complete pass that finished after the channel's
    /// latest reported failure, with that pass's time: such a read resolves
    /// a hold pending, or ends the episode of a gap paged.
    fn read_again(&self, host: &str, read: &[(String, Ticks)]) -> Vec<(Key, Ticks)> {
        read.iter()
            .filter(|(channel, at)| {
                self.unreadable
                    .get(&(host.to_owned(), channel.clone()))
                    .is_some_and(|failed| at > failed)
            })
            .filter_map(|(channel, at)| {
                let what = What::unreadable(channel.clone())?;
                Some((Key::new(Principal::Host(host.to_owned()), what), *at))
            })
            .collect()
    }

    /// A client post's quiet episodes: for a heartbeat that became current,
    /// the open ones its sample shows over (the same positive evidence that
    /// ends an alerted rule's episode, [`rules::recovered`]), then each
    /// warning finding (after the fill raise, so a reading held critical is
    /// not one) whose live key is not open after those. Nothing for any
    /// other post: a non-current heartbeat's warnings are neither alerted
    /// nor counted.
    fn quiet(
        &self,
        host: &str,
        detail: &Detail,
        sample: Option<&rules::Sample>,
        arrival: Ticks,
    ) -> Quiet {
        let (
            Detail::Heartbeat {
                current: true,
                findings,
                ..
            },
            Some(sample),
        ) = (detail, sample)
        else {
            return Quiet::default();
        };
        let open = self.quiet.get(host);
        let baseline = self.current_at(host, arrival).map(|c| c.queue);
        // A repeated pool guid can list one resource twice; each key once.
        let mut ended: Vec<What> = Vec::new();
        for w in rules::recovered(sample, findings, baseline) {
            if open.is_some_and(|o| o.contains(&w)) && !ended.contains(&w) {
                ended.push(w);
            }
        }
        let mut opened: Vec<What> = Vec::new();
        for f in findings {
            let what = f.what(true);
            let still_open = open.is_some_and(|o| o.contains(&what)) && !ended.contains(&what);
            if rules::quieted(Class::Client, f.rule().severity())
                && !still_open
                && !opened.contains(&what)
            {
                opened.push(what);
            }
        }
        Quiet { ended, opened }
    }

    /// A heartbeat's freshness (only the first copy under an id,
    /// conforming, with `sent` within [`FRESH`] of arrival) and state
    /// findings.
    fn heartbeat(
        &self,
        host: &str,
        a: &Accepted,
        sample: &rules::Sample,
        first: bool,
        (arrival, defender): (Ticks, Defender),
    ) -> Detail {
        let fresh =
            first && a.findings.is_empty() && a.sent.abs_diff(arrival) <= FRESH.unsigned_abs();
        // A fresh heartbeat conforms, so its `queue` is there and it is
        // current state exactly as `apply` will take it.
        let current =
            fresh && sample.queue.is_some() && self.becomes_current(host, a.sent, arrival);
        let mut findings = rules::state(
            sample,
            defender,
            arrival,
            (self.signatures_stale, self.storage),
        );
        // Fill pages once per level per episode: a current reading at
        // warning while the resource's critical episode is open stays
        // critical, so stepping down pages nothing. Decided here, where the
        // episodes are, and stored, so replay never decides it again.
        if current {
            for f in &mut findings {
                if let Some(up) = f.raised()
                    && self
                        .windows
                        .episode_open(&Key::new(Principal::Host(host.to_owned()), up.what(true)))
                {
                    *f = up;
                }
            }
        }
        let mut drained = None;
        if let (true, Some(to)) = (current, sample.queue)
            && let Some(c) = self.current_at(host, arrival)
            && c.queue > 0
        {
            if to > 0 {
                findings.push(StateFinding::QueueBacklog { from: c.queue, to });
            } else if !self.queue_warned(host, c) {
                drained = Some(c.queue);
            }
        }
        Detail::Heartbeat {
            fresh,
            sent: a.sent,
            back: fresh && self.roster.deadman.silent(host),
            current,
            queue: sample.queue,
            findings,
            drained,
        }
    }

    /// Whether the posts `host`'s current heartbeat `c` held are part of a
    /// queue warning: `c` carries a queue finding, or one is still owed,
    /// whatever the host's class now, an R5 episode open from when it was a
    /// server or a quiet opening from when it was a client. A queue back at
    /// zero then clears the warning rather than counting as a drain, even
    /// where a lost baseline left the reading before `c` unknown.
    fn queue_warned(&self, host: &str, c: &Current) -> bool {
        const QUEUE: [StateRule; 2] = [StateRule::QueueGrowing, StateRule::QueueBacklog];
        let live = |rule| What::State { rule, live: true };
        c.findings.iter().any(|f| QUEUE.contains(&f.rule()))
            || QUEUE.into_iter().any(|rule| {
                self.windows
                    .episode_open(&Key::new(Principal::Host(host.to_owned()), live(rule)))
                    || self
                        .quiet
                        .get(host)
                        .is_some_and(|open| open.contains(&live(rule)))
            })
    }

    /// Decides an events post: each event's verdict, and what the post brings
    /// to the holds. What the host's histories say of it is asked of each
    /// once, before the append, and none moves for it: the index takes in the
    /// stored frame alone ([`Self::fold_events`]), live and on replay alike.
    fn events(
        &self,
        host: &str,
        a: &Accepted,
        body: &Body,
        arrival: Ticks,
        server: bool,
    ) -> (Vec<Verdict>, Gaps) {
        let mut verdicts = self.recognised(host, a, arrival);
        let (undone, unanswered) =
            self.firewall_history(host, a, &mut verdicts, body, (arrival, server));
        let mut reads = self.flag_resolutions(host, &verdicts, body);
        self.sensor_flags(host, a, &mut verdicts, body, (arrival, server), &reads);
        // Of a client too: a stop held while it was a server still waits, and
        // what its services do is known when it is one again.
        let none = crate::sqlstop::SqlServers::default();
        let sql = self.sql.get(host).unwrap_or(&none).judge(
            self.windows.stopped(host),
            &verdicts,
            body,
            arrival,
        );
        if server {
            self.hold_sql_stops(host, &mut verdicts, &sql, arrival);
        }
        self.logon_history(host, &mut verdicts, body);
        let key = |name| {
            let what = What::sql_stop(name)?;
            Some(Key::new(Principal::Host(host.to_owned()), what))
        };
        let recovered = sql.recovered.into_iter();
        reads.extend(recovered.filter_map(|(name, at)| Some((key(name)?, at))));
        reads.extend(undone);
        let stopped = sql.ended.into_iter().filter_map(key);
        let gaps = Gaps {
            held: held_reports(host, &verdicts, body),
            reads,
            ended: stopped.chain(unanswered).collect(),
        };
        (verdicts, gaps)
    }

    /// Each event's verdict by itself, and by whether it, its IPBan rule's
    /// threat or its channel's failure is known already.
    fn recognised(&self, host: &str, a: &Accepted, arrival: Ticks) -> Vec<Verdict> {
        let stored = self.events.get(host);
        let seen = self.ipban.get(host);
        let mut here = HashSet::new();
        let mut seen_here: HashSet<String> = HashSet::new();
        // A channel's unreadable reports in one post are all held or all
        // alerted: the first decides, from the index as it stands.
        let mut gaps_here: HashMap<String, bool> = HashMap::new();
        a.events
            .iter()
            .map(|e| match e {
                None => Verdict::Malformed,
                // Identity first: a duplicate never teaches or consults the
                // IPBan memory.
                Some(f) if stored.is_some_and(|s| s.contains(&f.identity)) => Verdict::Known,
                Some(f) if !here.insert(f.identity) => Verdict::Known,
                Some(f) => {
                    let mut f = f.clone();
                    if let Some(threat) = ipban_threat(&f).map(str::to_owned) {
                        // Seen in history, or earlier in this same post.
                        if seen.is_some_and(|s| s.contains(&threat)) || seen_here.contains(&threat)
                        {
                            f.kind = Kind::IpBanRewrite;
                        }
                        seen_here.insert(threat);
                    }
                    if let Some(channel) = unreadable_report(&f).map(str::to_owned) {
                        let held = *gaps_here.entry(channel.clone()).or_insert_with(|| {
                            What::unreadable(channel).is_some_and(|what| {
                                let key = Key::new(Principal::Host(host.to_owned()), what);
                                self.windows.holding(&key, arrival)
                            })
                        });
                        if held {
                            f.kind = Kind::CollectionGapHeld;
                        }
                    }
                    Verdict::New(f)
                }
            })
            .collect()
    }

    /// Counts the firewall rule events that the host's history of its rules
    /// shows to be routine: only of those no rule matched, whose warning is
    /// not the last word. That bounds what is counted, never what the
    /// histories learn from. A package's delete is one also where the other
    /// would count it. On a server, a delete that a later post may answer is
    /// held ([`Self::settle_firewall`]). Returns the pending holds that the
    /// post resolves, each with its answer's time, and those it ends.
    fn firewall_history(
        &self,
        host: &str,
        a: &Accepted,
        verdicts: &mut [Verdict],
        body: &Body,
        (arrival, server): (Ticks, bool),
    ) -> (Vec<(Key, Ticks)>, Vec<Key>) {
        let deleted = self.package_deletes(host, verdicts, body);
        let none = crate::firewall::Firewall::default();
        let firewall = self.firewall.get(host).unwrap_or(&none);
        // The frame is not stored yet, so it has the number of none that is.
        let judged = firewall.judge(verdicts, body, (arrival, u64::MAX));
        let packages = deleted.into_iter().map(|i| (i, Kind::PackageRuleDeleted));
        let waits = judged.waits.iter().filter(|_| server);
        let waits = waits.map(|&i| (i, Kind::FirewallDeleteHeld));
        for (i, kind) in packages.chain(judged.kinds.iter().copied()).chain(waits) {
            if a.unmatched.contains(&i)
                && let Some(Verdict::New(f)) = verdicts.get_mut(i)
                && f.kind == Kind::FirewallChanged
            {
                f.kind = kind;
            }
        }
        self.settle_firewall(host, verdicts, &judged, arrival)
    }

    /// Decides the deletes in `verdicts` that would be held, and the pending
    /// holds of `host` (kvakk#75), so that replay takes the frame: a hold is
    /// of one delete, and a key in a frame warns, or waits, or neither. A
    /// delete warns instead of waiting where its key has a window open,
    /// another delete in the post, or a hold that the post does not resolve,
    /// which can be left over from before a hole in the history. What resolves
    /// a hold is the answer to its very delete, also where the rule is then
    /// deleted once more: that delete warns by itself. Any other hold ends
    /// where a warning is under its key or nothing can answer it any more.
    fn settle_firewall(
        &self,
        host: &str,
        verdicts: &mut [Verdict],
        judged: &crate::firewall::Judged,
        arrival: Ticks,
    ) -> (Vec<(Key, Ticks)>, Vec<Key>) {
        let undone: HashMap<_, _> = judged.undone.iter().copied().collect();
        let key = |f: &EventFacts| {
            let mut held = f.clone();
            held.kind = Kind::FirewallDeleteHeld;
            let what = What::held_warning(&held)?;
            Some(Key::new(Principal::Host(host.to_owned()), what))
        };
        let mut waiting = HashMap::new();
        for v in &*verdicts {
            if let Verdict::New(f) = v
                && f.kind == Kind::FirewallDeleteHeld
                && let Some(key) = key(f)
            {
                *waiting.entry(key_bytes(&key).to_vec()).or_insert(0) += 1;
            }
        }
        let mut warned: HashSet<Vec<u8>> = HashSet::new();
        // Those that cannot wait warn, and then whatever shares their keys.
        for last in [false, true] {
            for v in &mut *verdicts {
                let Verdict::New(f) = v else { continue };
                let held = f.kind == Kind::FirewallDeleteHeld;
                if !held && f.kind != Kind::FirewallChanged {
                    continue;
                }
                let key = key(f);
                let waits = held
                    && key.as_ref().is_some_and(|key| {
                        let bytes = key_bytes(key);
                        let pending = self.windows.pending(key);
                        waiting.get(bytes) == Some(&1)
                            && self.windows.can_hold_warning(key, arrival)
                            && pending.is_none_or(|p| undone.contains_key(&p.place))
                            && !(last && warned.contains(bytes))
                    });
                if !waits {
                    f.kind = Kind::FirewallChanged;
                    warned.extend(key.map(|k| key_bytes(&k).to_vec()));
                }
            }
        }
        let (mut resolved, mut ended) = (Vec::new(), Vec::new());
        for (key, p) in self.windows.firewall_holds(host) {
            if let Some(&at) = undone.get(&p.place) {
                resolved.push((key.clone(), at));
            } else if warned.contains(key_bytes(key)) || judged.voided.contains(&p.place) {
                ended.push(key.clone());
            }
        }
        (resolved, ended)
    }

    /// Counts the reconnects a known logon's unlock backs, and the second
    /// half of each logon.
    fn logon_history(&self, host: &str, verdicts: &mut [Verdict], body: &Body) {
        let none = crate::unlocks::Unlocks::default();
        let unlocks = self.unlocks.get(host).unwrap_or(&none);
        for (i, counted) in unlocks.judge(verdicts, body) {
            if let Verdict::New(f) = &mut verdicts[i] {
                if counted {
                    f.kind = Kind::KnownLogon;
                } else {
                    f.threat = None;
                }
            }
        }
        let tokens = crate::logins::tokens(verdicts, body);
        if !tokens.is_empty() {
            // Speculate on a copy. Only the committed frame advances the index.
            let mut links = self.links.get(host).cloned().unwrap_or_default();
            for (i, token) in tokens {
                if links.pair(token)
                    && let Verdict::New(f) = &mut verdicts[i]
                {
                    // Keep a staff row label so replay can distinguish staff from
                    // notices; a program logon's R5 key is no label.
                    if f.kind == Kind::ProgramLogon {
                        f.threat = None;
                    }
                    f.kind = Kind::LinkedLogon;
                }
            }
        }
    }

    /// Counts the stops whose service is back in the same post, and holds
    /// those that wait for it (kvakk#62): none whose warning's key has a
    /// window open, or another stop in this post that warns, or a hold this
    /// post ends, since a key either warns or waits.
    fn hold_sql_stops(
        &self,
        host: &str,
        verdicts: &mut [Verdict],
        judged: &crate::sqlstop::Judged,
        arrival: Ticks,
    ) {
        for &(i, kind) in &judged.kinds {
            if let Some(Verdict::New(f)) = verdicts.get_mut(i) {
                f.kind = kind;
            }
        }
        let warns: HashSet<String> = verdicts
            .iter()
            .filter_map(|v| match v {
                Verdict::New(f) if f.kind == Kind::SqlServerStopped => f.threat.clone(),
                _ => None,
            })
            .chain(judged.ended.iter().cloned())
            .collect();
        for v in verdicts {
            let Verdict::New(f) = v else { continue };
            if f.kind != Kind::SqlServerStopHeld {
                continue;
            }
            let free = f.threat.as_ref().is_some_and(|t| !warns.contains(t))
                && What::held_warning(f).is_some_and(|what| {
                    let key = Key::new(Principal::Host(host.to_owned()), what);
                    self.windows.can_hold_warning(&key, arrival)
                });
            if !free {
                f.kind = Kind::SqlServerStopped;
            }
        }
    }

    /// Which events delete a package's own rule (kvakk#27): a new delete by
    /// `svchost.exe` as SYSTEM whose `RuleId` is the package's, by the stored evidence or a package add in this post
    /// with a lower event log `record` (the same channel, so the add came
    /// first), and no add or change in this post names that ID otherwise.
    /// A delete carries no program path, so the rule ID is the only link to
    /// the package. Evidence that arrives after the delete cannot reach back: a later
    /// retarget warns on its own.
    fn package_deletes(&self, host: &str, verdicts: &[Verdict], body: &Body) -> Vec<usize> {
        let evidence = rule_evidence(verdicts, body);
        let tainted: HashSet<&str> = evidence
            .iter()
            .filter(|e| e.evidence == RuleEvidence::Taint)
            .map(|e| e.rule.as_str())
            .collect();
        let owned = self.package_rules.get(host);
        let added_before = |rule: &str, record: u64| {
            evidence
                .iter()
                .any(|e| e.evidence == RuleEvidence::Package && e.rule == rule && e.record < record)
        };
        evidence
            .iter()
            .filter(|e| e.evidence == RuleEvidence::Delete)
            .filter(|e| {
                let known = owned.and_then(|o| o.get(e.rule.as_str())).copied();
                !tainted.contains(e.rule.as_str())
                    && known != Some(false)
                    && (known == Some(true) || added_before(&e.rule, e.record))
            })
            .map(|e| e.at)
            .collect()
    }
}

/// Each new firewall rule event's evidence about which rule IDs a package
/// owns (kvakk#27), read from the post's body.
fn rule_evidence(verdicts: &[Verdict], body: &Body) -> Vec<Evidence> {
    verdicts
        .iter()
        .enumerate()
        .filter_map(|(i, v)| match v {
            Verdict::New(f) if f.channel == FIREWALL_CHANNEL && f.provider == FIREWALL_PROVIDER => {
                Some((i, FirewallOperation::from_id(f.id)?))
            }
            _ => None,
        })
        .filter_map(|(i, operation)| {
            let event = body.events().get(i)?;
            let pairs: Vec<(&str, &str)> = crate::rules::event_fields(event).collect();
            let fields = Fields(&pairs);
            let (rule, evidence) = settings::package_evidence(operation, fields)?;
            let record = event.get("record").and_then(serde_json::Value::as_u64)?;
            Some(Evidence {
                at: i,
                record,
                rule: rule.to_owned(),
                evidence,
            })
        })
        .collect()
}

/// One new firewall rule event's [`RuleEvidence`], with its event log
/// `record`, which content checked at commit, and its index in the post.
struct Evidence {
    at: usize,
    record: u64,
    rule: String,
    evidence: RuleEvidence,
}

/// Folds one event's [`RuleEvidence`] into a host's package rule IDs: a
/// package add claims an ID nothing else named, anything else that adds
/// or changes it taints it for good, and a delete changes nothing.
fn fold_rule(owned: &mut HashMap<String, bool>, rule: String, evidence: RuleEvidence) {
    match evidence {
        RuleEvidence::Package => {
            owned.entry(rule).or_insert(true);
        }
        RuleEvidence::Taint => {
            owned.insert(rule, false);
        }
        RuleEvidence::Delete => {}
    }
}

impl Index {
    /// The pending flag holds of `host` an events post resolves: a new
    /// platform update in it within [`FLAG_NEAR`] of every flag a hold took
    /// in, the earliest such update being the evidence stored.
    fn flag_resolutions(&self, host: &str, verdicts: &[Verdict], body: &Body) -> Vec<(Key, Ticks)> {
        let updates = crate::dedup::update_times(verdicts, body);
        if updates.is_empty() {
            return Vec::new();
        }
        let near = |u: Ticks, t: Ticks| u.abs_diff(t) <= FLAG_NEAR.unsigned_abs();
        self.windows
            .flag_holds(host)
            .filter_map(|(key, p)| {
                let u = updates
                    .iter()
                    .filter(|&&u| near(u, p.first) && near(u, p.last))
                    .min()?;
                Some((key.clone(), *u))
            })
            .collect()
    }

    /// Judges the new 5007s setting Defender's network sensor flag
    /// (kvakk#15), those the rules judged [`Kind::DefenderChanged`] under a
    /// flag's warning key.
    ///
    /// A set of Defender's own form ([`settings::update_flag`]) within
    /// [`FLAG_NEAR`] of a platform update's time counts at once
    /// ([`Kind::DefenderUpdateFlag`]): one this post carries, stored before
    /// or not and wherever it sits, or one of the host's evidence. On a
    /// server, one without an update is held for one still to come
    /// ([`Kind::DefenderUpdateFlagHeld`]), unless a window is open on its
    /// key. On a client its warning is counted, never alerted, so there is
    /// nothing to hold.
    ///
    /// Any other change under the key (another old side, the same new value)
    /// warns, but never beside a hold, since replay refuses a mark on a held
    /// key: it joins one pending that this post does not resolve, or one a
    /// set in this post opens, whatever their order in it. It opens none.
    ///
    /// Settling has paged every hold past its grace at this arrival, so
    /// `resolutions` ([`Self::flag_resolutions`]) are just what the frame
    /// resolves.
    fn sensor_flags(
        &self,
        host: &str,
        a: &Accepted,
        verdicts: &mut [Verdict],
        body: &Body,
        (arrival, server): (Ticks, bool),
        resolutions: &[(Key, Ticks)],
    ) {
        let mut waiting: Vec<(usize, Key)> = verdicts
            .iter()
            .enumerate()
            .filter_map(|(i, v)| match v {
                Verdict::New(f) if f.kind == Kind::DefenderChanged => {
                    let mut held = f.clone();
                    held.kind = Kind::DefenderUpdateFlagHeld;
                    let what = What::held_warning(&held)?;
                    Some((i, Key::new(Principal::Host(host.to_owned()), what)))
                }
                _ => None,
            })
            .collect();
        if waiting.is_empty() {
            return;
        }
        let events = body.events();
        let updates = self.update_evidence(host, a, events, arrival);
        let mut judge = |i: usize, kind: Kind| {
            if let Some(Verdict::New(f)) = verdicts.get_mut(i) {
                f.kind = kind;
            }
        };
        // The keys a set in this post waits under, opening a hold if none is
        // pending.
        let mut opening: HashSet<Vec<u8>> = HashSet::new();
        waiting.retain(|(i, key)| {
            let Some(at) = own_flag_time(events, *i) else {
                return true;
            };
            if near_any(&updates, at) {
                judge(*i, Kind::DefenderUpdateFlag);
                return false;
            }
            if self.windows.can_hold_warning(key, arrival) {
                opening.insert(key_bytes(key).to_vec());
            }
            true
        });
        if !server || waiting.is_empty() {
            return;
        }
        let resolved: HashSet<&[u8]> = resolutions.iter().map(|(key, _)| key_bytes(key)).collect();
        for (i, key) in waiting {
            let bytes = key_bytes(&key);
            let joins = self.windows.pending(&key).is_some() && !resolved.contains(bytes);
            if (joins || opening.contains(bytes))
                && let Some(Verdict::New(f)) = verdicts.get_mut(i)
            {
                f.kind = Kind::DefenderUpdateFlagHeld;
            }
        }
    }

    /// The times of the platform updates a flag set arriving at `arrival` is
    /// judged against, sorted: every one its post carries, known ones too,
    /// and the host's stored evidence.
    fn update_evidence(
        &self,
        host: &str,
        a: &Accepted,
        events: &[serde_json::Value],
        arrival: Ticks,
    ) -> Vec<Ticks> {
        let carried = a
            .events
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.as_ref()
                    .is_some_and(|f| f.kind == Kind::DefenderPlatformUpdate)
            })
            .filter_map(|(i, _)| crate::dedup::event_time(events, i));
        let stored = self
            .updates
            .get(host)
            .into_iter()
            .flatten()
            .filter(|u| u.holds(arrival))
            .flat_map(|u| u.times.iter().copied());
        let mut times: Vec<Ticks> = carried.chain(stored).collect();
        times.sort_unstable();
        times.dedup();
        times
    }
}

/// Whether one of the sorted `updates` is within [`FLAG_NEAR`] of `at`.
fn near_any(updates: &[Ticks], at: Ticks) -> bool {
    let first = updates.partition_point(|&u| u < at.saturating_sub(FLAG_NEAR));
    updates
        .get(first)
        .is_some_and(|&u| u <= at.saturating_add(FLAG_NEAR))
}

/// The sender `time` of the event at `i` if it is a network sensor flag set
/// of Defender's own form ([`settings::update_flag`]).
fn own_flag_time(events: &[serde_json::Value], i: usize) -> Option<Ticks> {
    let event = events.get(i)?;
    let old = rules::field(event, "Old Value")?;
    let new = rules::field(event, "New Value")?;
    settings::update_flag(old, new)
        .then(|| crate::dedup::event_time(events, i))
        .flatten()
}

/// An IPBan rule event's threat, the key the IPBan memory holds: its rule
/// and property hash. Only the two IPBan rule kinds have one; their
/// classification already requires a well-formed `RuleId`.
fn ipban_threat(f: &EventFacts) -> Option<&str> {
    matches!(f.kind, Kind::IpBanRuleChanged | Kind::IpBanRewrite)
        .then_some(f.threat.as_deref())
        .flatten()
}

/// Each new `kvakk-sender` 2 naming a channel, as (its stored threat, its
/// `time` from the stored body). Content checked the `time` at commit, so
/// a stored body always has it.
fn unreadable_reports(verdicts: &[Verdict], body: &Body) -> Vec<(String, Ticks)> {
    verdicts
        .iter()
        .enumerate()
        .filter_map(|(i, v)| match v {
            Verdict::New(f) => Some((i, unreadable_report(f)?)),
            _ => None,
        })
        .filter_map(|(i, channel)| {
            let at = crate::dedup::event_time(body.events(), i)?;
            Some((channel.to_owned(), at))
        })
        .collect()
}

/// Each new held report ([`Kind::CollectionGapHeld`]) or held warning (a
/// network sensor flag set or a SQL Server stop) as its key and its
/// sender `time`, in record order. Content checked the `time` at commit;
/// a report's that would not read again counts from the epoch, and a flag
/// is held only with a readable one.
fn held_reports(host: &str, verdicts: &[Verdict], body: &Body) -> Vec<(Key, Ticks)> {
    verdicts
        .iter()
        .enumerate()
        .filter_map(|(i, v)| match v {
            Verdict::New(f) if f.kind == Kind::CollectionGapHeld => {
                Some((i, What::unreadable(unreadable_report(f)?.to_owned())?))
            }
            Verdict::New(f) => Some((i, What::held_warning(f)?)),
            _ => None,
        })
        .map(|(i, what)| {
            let at = crate::dedup::event_time(body.events(), i).unwrap_or(0);
            (Key::new(Principal::Host(host.to_owned()), what), at)
        })
        .collect()
}

/// The answer a post gets as it is stored, and every exact resend of it from
/// what [`posts`] kept.
fn answer(p: &Post) -> Answer {
    match &p.outcome {
        Outcome::Refused(problems) => Answer::Refused(problems.clone()),
        Outcome::Accepted { id, detail, .. } => Answer::Stored {
            id: id.clone(),
            counts: detail.counts(),
            mail_open: Vec::new(),
        },
    }
}

/// Delivers a completion value; a caller that stopped waiting is routine.
fn notify<T>(tx: oneshot::Sender<T>, value: T) {
    drop(tx.send(value));
}

/// The writer's state, owned by its thread.
pub(crate) struct Writer {
    journal: Journal,
    index: Index,
    health: Arc<StoreHealth>,
    /// The configured hosts by key.
    hosts: HashMap<String, HostView>,
    /// When this process started, stored with each silence.
    started: Ticks,
    outbox: Arc<Outbox>,
    unauthorized: Arc<Unauthorized>,
    /// The 401 total at the last digest this process stored and when that was.
    /// Process-local like the total itself, by choice ([`Unauthorized`]):
    /// startup resets the baseline to zero at `started`, what the run before
    /// counted after its last digest is in none, and each digest's
    /// `unauthorized_since` names the interval it covers.
    reported: (u64, Ticks),
    /// Slots whose digest was refused as oversized, skipped for the rest of
    /// this run even if the clock goes back to one of them. A later digest
    /// still counts a missed slot from the durable anchor. At most one entry
    /// per slot, so it grows by at most one a day of run.
    oversized_digest_slots: BTreeSet<Ticks>,
    /// Publications replay kept for publishing again, until [`Self::start`].
    retained: Replayed,
    /// kvakk's clock, read for every arrival: [`crate::time::now`], or a
    /// test's own.
    clock: Box<dyn FnMut() -> Ticks + Send>,
    /// While startup settles the old watch before storing a changed one:
    /// the configured classes, by which retained hosts are judged (their
    /// silences and the digest's class), so neither contradicts the watch
    /// about to be stored. Removed hosts, and those whose name goes to
    /// another node, are not here: they keep their stored class, and their
    /// pending holds page at once.
    settling_as: Option<HashMap<String, Class>>,
    /// Stable IDs `[tailnet] forget` lists: left out of the watch.
    forget: HashSet<String>,
    /// The latest evidence admitted for each node not watched, by stable
    /// ID, in writer order: what its enrollment takes.
    pending: HashMap<String, Pending>,
    /// Stable IDs `[[machine]]` pins: never a host while pinned.
    machines: HashSet<String>,
}

/// What the writer shares with the rest of kvakk.
pub(crate) struct Links {
    pub(crate) health: Arc<StoreHealth>,
    pub(crate) outbox: Arc<Outbox>,
    pub(crate) unauthorized: Arc<Unauthorized>,
}

impl Writer {
    /// `retained` are the publications of the replayed frames recent enough
    /// to publish again, given their ids once the store's identity is known.
    pub(crate) fn new(
        journal: Journal,
        index: Index,
        links: Links,
        hosts: HashMap<String, HostView>,
        retained: Replayed,
    ) -> Self {
        Self::with_clock(
            journal,
            index,
            links,
            hosts,
            retained,
            Box::new(crate::time::now),
        )
    }

    /// [`Self::new`] reading `clock` for every arrival.
    fn with_clock(
        journal: Journal,
        index: Index,
        links: Links,
        hosts: HashMap<String, HostView>,
        retained: Replayed,
        mut clock: Box<dyn FnMut() -> Ticks + Send>,
    ) -> Self {
        let started = clock();
        Self {
            journal,
            index,
            health: links.health,
            hosts,
            started,
            outbox: links.outbox,
            unauthorized: links.unauthorized,
            reported: (0, started),
            oversized_digest_slots: BTreeSet::new(),
            retained,
            clock,
            settling_as: None,
            forget: HashSet::new(),
            pending: HashMap::new(),
            machines: HashSet::new(),
        }
    }

    /// The stable IDs `[tailnet] forget` lists.
    pub(crate) fn forgetting(mut self, forget: HashSet<String>) -> Self {
        self.forget = forget;
        self
    }

    /// The stable IDs `[[machine]]` pins.
    pub(crate) fn with_machines(mut self, machines: HashSet<String>) -> Self {
        self.machines = machines;
        self
    }

    /// Commits a conforming note, or says why not: an exact resend gets
    /// the answer its original got, an `id` the machine stored with another
    /// body is a conflict, and a new note past the machine's budget is
    /// refused. Nothing but the note is decided: it opens no R5 window
    /// and is about no host.
    fn note(
        &mut self,
        machine: &crate::config::Machine,
        body: Vec<u8>,
        note: crate::note::Note,
    ) -> Answer {
        let digest = content::digest(&body);
        let stored = Answer::Stored {
            id: note.id.clone(),
            counts: None,
            mail_open: Vec::new(),
        };
        if let Some(earlier) = self
            .index
            .notes
            .get(&(machine.key.clone(), note.id.clone()))
        {
            return if *earlier == digest {
                stored
            } else {
                Answer::Conflict
            };
        }
        let Some(arrival) = self.settle() else {
            return Answer::Unavailable;
        };
        if self.index.note_budget_spent(&machine.key, arrival) {
            return Answer::Busy;
        }
        let record = Record::Note(crate::record::Note {
            machine: machine.key.clone(),
            name: machine.name.clone(),
            digest,
            note,
            body,
        });
        match self.commit(record, arrival, &[]) {
            Ok(frame) => {
                self.publish(&frame);
                stored
            }
            Err(CommitError::TooLarge) => Answer::TooLarge,
            Err(CommitError::Full | CommitError::Unavailable) => Answer::Unavailable,
        }
    }

    /// Serves commands until every sender is gone or a stop arrives. Takes
    /// the queue and drops it on return, so nothing more can be committed;
    /// the writer itself stays with the caller, whose drop of a large index
    /// can take longer than a stop allows.
    pub(crate) fn run(&mut self, mut rx: mpsc::Receiver<Command>) {
        while let Some(cmd) = rx.blocking_recv() {
            match cmd {
                Command::Post {
                    host,
                    endpoint,
                    body,
                    prepared,
                    via,
                    permits,
                    reply,
                } => {
                    let answer = self.post(host, endpoint, body, prepared, &via);
                    drop(permits);
                    // A client that went away still had its post committed.
                    notify(reply, answer);
                }
                Command::Note {
                    machine,
                    body,
                    note,
                    permits,
                    reply,
                } => {
                    let answer = self.note(&machine, body, note);
                    drop(permits);
                    notify(reply, answer);
                }
                Command::Admit { admission, reply } => {
                    let admitted = self.admit(&admission);
                    notify(reply, admitted);
                }
                Command::Refusal { record, done } => {
                    // Closing `done` unanswered says it is unrecorded.
                    if self.refuse_record(record) {
                        // A handler that went away has nothing left to answer.
                        notify(done, ());
                    }
                }
                Command::Start { done } => {
                    let started = self.start(crate::entropy::bytes);
                    // The caller stops waiting only if it is gone itself.
                    notify(done, started);
                }
                Command::Tick => {
                    // A failed settlement is tried again on the next command.
                    let _settled = self.settle();
                }
                Command::Stop { done } => {
                    // The caller stops waiting only if it is gone itself.
                    notify(done, ());
                    return;
                }
            }
        }
    }

    /// Draws and stores a publication identity only for a store without one.
    /// Stores the whole configured watch in one frame when it changes.
    ///
    /// Either commit refused for space fails the start, and systemd starts
    /// kvakk again every 5 s until there is room. A restricted mode could
    /// serve exact retries and replayed publications while deciding nothing
    /// until the watch is stored; declined for simplicity, since it could
    /// store nothing new either and the watcher reports an unreachable
    /// receiver.
    fn start(
        &mut self,
        draw_identity: impl FnOnce() -> Result<[u8; 16], String>,
    ) -> Result<u64, String> {
        if self.index.identity.is_none() {
            let bytes = draw_identity()?;
            let arrival = (self.clock)();
            self.commit(Record::Identity(bytes), arrival, &[])
                .map_err(|_| "cannot store the publication identity")?;
        }
        if let Some(identity) = self.index.identity {
            let drafts = std::mem::take(&mut self.retained);
            self.outbox.replay(
                drafts
                    .into_iter()
                    .map(|(d, deadline)| (d.finish(&identity), deadline))
                    .collect(),
            );
        }
        let after_replay = self.outbox.end();
        let keys = self.watch_entries()?;
        if self.index.roster.deadman.changed(&keys)
            || self.index.roster.nodes.watch() != keys.as_slice()
        {
            // Settle at the arrival of the replacement, while the old
            // watch can still record a silence due during downtime:
            // retained hosts by their new class, removed ones, and those
            // given to another node, by their stored class. What is held
            // under those pages now: a renamed host is one removed here,
            // and nothing under the new name ends a hold of the old one.
            let replaced = self.index.roster.nodes.replaced(&keys);
            self.settling_as = Some(
                keys.iter()
                    .filter(|w| !replaced.contains(&w.key))
                    .map(|w| (w.key.clone(), w.class))
                    .collect(),
            );
            let settled = self.settle();
            self.settling_as = None;
            let arrival =
                settled.ok_or("cannot settle the old watch before storing the new one")?;
            let previous: HashSet<String> =
                self.index.recent.watched().map(str::to_owned).collect();
            let previous_count = previous.len();
            let added_count = keys.iter().filter(|w| !previous.contains(&w.key)).count();
            let removed = self.index.roster.deadman.removed_hosts(&keys);
            let removed_count = removed.len();
            let silent_removed = removed
                .iter()
                .map(|entry| entry.1)
                .filter(|silent| *silent)
                .count();
            let next_count = keys.len();
            self.commit(Record::Watch(keys), arrival, &[])
                .map_err(|_| "cannot store the watched set")?;
            crate::log::info!(
                "store",
                "watch changed from {previous_count} to {next_count} hosts: {added_count} added, {removed_count} removed, {silent_removed} of them silent"
            );
            for host in self
                .index
                .recent
                .watched()
                .filter(|host| !previous.contains(*host))
            {
                crate::log::info!("store", "watch added host {host}");
            }
            for (host, silent) in removed {
                if silent {
                    crate::log::info!(
                        "store",
                        "watch removed silent host {host}; its silence ended without a back message"
                    );
                } else {
                    crate::log::info!("store", "watch removed host {host}");
                }
            }
        }
        Ok(after_replay)
    }

    /// The watch the config and the store make, sorted by key: every
    /// configured host with its pin, then every enrolled node still bound
    /// to its own name, watched and not forgotten, at the class it is
    /// watched at. A host removed from the config whose node is bound stays
    /// as an enrolled host: unpinning makes it one, forgetting drops it. An
    /// error if the names in the store rule the config out
    /// ([`identity::Identities::admits`]).
    fn watch_entries(&self) -> Result<Vec<Watched>, String> {
        let ids = &self.index.roster.nodes;
        ids.admits(
            self.hosts
                .iter()
                .map(|(key, h)| (h.name.as_str(), key.as_str(), h.node.as_deref())),
            self.machines.iter().map(String::as_str),
            &self.forget,
        )?;
        let mut out = Vec::new();
        for (key, h) in &self.hosts {
            out.push(Watched {
                key: key.clone(),
                class: h.class,
                node: h.node.clone(),
                defender: Some(h.defender),
            });
        }
        let pinned: HashSet<&str> = self
            .hosts
            .values()
            .filter_map(|h| h.node.as_deref())
            .collect();
        for w in ids.watch() {
            let Some(id) = &w.node else { continue };
            if self.hosts.contains_key(&w.key)
                || pinned.contains(id.as_str())
                || self.forget.contains(id)
                || ids.owner(&w.key) != Some(id.as_str())
            {
                continue;
            }
            out.push(Watched {
                key: w.key.clone(),
                class: self.index.roster.deadman.class(&w.key).unwrap_or(w.class),
                node: Some(id.clone()),
                defender: ids.defender(&w.key).or(w.defender),
            });
        }
        // Enrolled since the last watch: watched now, not yet in a watch.
        for key in self.index.recent.watched() {
            if out.iter().any(|w| w.key == key) {
                continue;
            }
            let Some(id) = ids.owner(key) else { continue };
            let enrolled = ids.node(id).is_some_and(|n| n.key == key);
            if !enrolled || pinned.contains(id) || self.forget.contains(id) {
                continue;
            }
            out.push(Watched {
                key: key.to_owned(),
                class: self
                    .index
                    .roster
                    .deadman
                    .class(key)
                    .unwrap_or(Class::Server),
                node: Some(id.to_owned()),
                defender: ids.defender(key),
            });
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    /// The tailnet listener's step 1 for a node, decided in store order
    /// (`reference/protocol.md`, "The tailnet listener"). Settles first;
    /// stores the node's class observation if it changed, and any refusal;
    /// says who the node is.
    fn admit(&mut self, a: &Admission) -> Admitted {
        let Some(arrival) = self.settle() else {
            return Admitted::Unavailable;
        };
        self.pending
            .retain(|_, p| arrival.abs_diff(p.at) <= PENDING_FOR.unsigned_abs());
        if let Some((key, pin)) = &a.pin {
            if !self.observe(a, key, Some(*pin), *pin, arrival) {
                return Admitted::Unavailable;
            }
            return Admitted::Host {
                key: key.clone(),
                names: self.names(&a.node, key),
            };
        }
        let ids = &self.index.roster.nodes;
        let bound = ids.node(&a.node).map(|n| n.key.clone());
        if let Some(key) = &bound
            && ids.owner(key) == Some(a.node.as_str())
            && let Some(watched) = self.index.roster.deadman.class(key)
        {
            let stored = ids.node(&a.node).and_then(|n| n.seen);
            let none = a.seen.resolved.is_none();
            if stored != Some((None, a.seen)) {
                let effect = identity::effect(stored, None, a.seen, watched);
                // An observation that cannot be stored answers 503, even
                // one that would refuse.
                if !self.observe(a, key, None, watched, arrival) {
                    return Admitted::Unavailable;
                }
                if effect == Effect::DropNone {
                    return Admitted::Refused(true);
                }
            }
            if none {
                return Admitted::Refused(self.refuse(&a.node, PeerRefusal::Unclassed, a));
            }
            return Admitted::Host {
                key: key.clone(),
                names: self.names(&a.node, key),
            };
        }
        if a.seen.resolved.is_none() {
            if let Some(p) = self.pending.get_mut(&a.node) {
                p.seen = a.seen;
            }
            return Admitted::Refused(self.refuse(&a.node, PeerRefusal::NoClass, a));
        }
        let key = match bound.or_else(|| identity::candidate(a.name.as_deref())) {
            Some(key) => key,
            None => return Admitted::Refused(self.refuse(&a.node, PeerRefusal::Unnamed, a)),
        };
        if !self.name_free(&key, &a.node) {
            return Admitted::Refused(self.refuse(&a.node, PeerRefusal::NameTaken, a));
        }
        if !self.pending.contains_key(&a.node) && self.pending.len() >= PENDING_MAX {
            return Admitted::Unavailable;
        }
        self.pending.insert(
            a.node.clone(),
            Pending {
                key: key.clone(),
                seen: a.seen,
                os: a.os.clone(),
                at: arrival,
            },
        );
        Admitted::Provisional { key }
    }

    /// Stores `a`'s observation of the node bound to `key` if it differs
    /// from the last one stored, with what it decides against the class
    /// `watched` the host is judged by; false if it could not be stored. A
    /// rise is settled at once, so its due silence or escalation is stored
    /// before any later heartbeat.
    fn observe(
        &mut self,
        a: &Admission,
        key: &str,
        pin: Option<Class>,
        watched: Class,
        arrival: Ticks,
    ) -> bool {
        let stored = self.index.roster.nodes.node(&a.node).and_then(|n| n.seen);
        if stored == Some((pin, a.seen)) {
            return true;
        }
        let effect = identity::effect(stored, pin, a.seen, watched);
        // A class regained, from tags, owner or a pin, ends the episode
        // its loss opened.
        let closing = if a.seen.resolved.is_some() || pin.is_some() {
            self.unclassed_open(&a.node)
        } else {
            Vec::new()
        };
        let record = Record::Observed(Observation {
            node: a.node.clone(),
            host: key.to_owned(),
            pin,
            seen: a.seen,
            effect,
        });
        match self.commit(record, arrival, &closing) {
            Ok(frame) => self.publish(&frame),
            Err(_) => return false,
        }
        if effect == Effect::Rise {
            // A failed settlement stays due: every later command settles.
            let _settled = self.settle();
        }
        true
    }

    /// The key of node `id`'s lost-class episode, if it is open.
    fn unclassed_open(&self, id: &str) -> Vec<Key> {
        let key = Key::new(Principal::Node(id.to_owned()), What::Unclassed);
        if self.index.windows.episode_open(&key) {
            vec![key]
        } else {
            Vec::new()
        }
    }

    /// Every name the node `id` bound to `key` is accepted under.
    fn names(&self, id: &str, key: &str) -> Vec<String> {
        let mut names = self.index.roster.nodes.names(id);
        if !names.iter().any(|n| n == key) {
            names.insert(0, key.to_owned());
        }
        names
    }

    /// Whether node `id` may take `key`: not configured, and either owned
    /// by it or with no past at all.
    fn name_free(&self, key: &str, id: &str) -> bool {
        let ids = &self.index.roster.nodes;
        !self.hosts.contains_key(key)
            && match ids.owner(key) {
                Some(owner) => owner == id,
                None => !ids.known(key),
            }
    }

    /// Stores a refusal of node `id` for `why`; whether it was stored.
    fn refuse(&mut self, id: &str, why: PeerRefusal, a: &Admission) -> bool {
        let record = Record::PeerRefused {
            peer: Principal::Node(id.to_owned()),
            why,
            name: a.name.clone(),
        };
        self.refuse_record(record)
    }

    fn refuse_record(&mut self, record: Record) -> bool {
        // Said here, whoever still waits for the answer.
        if let Some(arrival) = self.settle()
            && let Ok(frame) = self.commit(record, arrival, &[])
        {
            self.publish(&frame);
            return true;
        }
        self.health.lose_refusal();
        false
    }

    /// A tailnet post's node checked again at commit, before its retry is
    /// looked up: the enrollment it makes, if any, or the answer that
    /// ends it. A pinned node is always eligible under its pin.
    fn eligible(&mut self, host: &str, via: &Via) -> Result<Option<Box<Enrollment>>, Answer> {
        let refuse = |w: &mut Self, id: &str, why| {
            let record = Record::PeerRefused {
                peer: Principal::Node(id.to_owned()),
                why,
                name: None,
            };
            Err(Answer::Forbidden(w.refuse_record(record)))
        };
        match via {
            Via::Token => Ok(None),
            Via::Node(id) => {
                let pinned =
                    self.hosts.get(host).and_then(|h| h.node.as_deref()) == Some(id.as_str());
                let lost = self
                    .index
                    .roster
                    .nodes
                    .node(id)
                    .and_then(|n| n.seen)
                    .is_some_and(|(pin, seen)| pin.is_none() && seen.resolved.is_none());
                if !pinned && lost {
                    return refuse(self, id, PeerRefusal::Unclassed);
                }
                Ok(None)
            }
            Via::Provisional(id) => {
                let ids = &self.index.roster.nodes;
                let enrolled = ids
                    .node(id)
                    .filter(|n| {
                        ids.owner(&n.key) == Some(id.as_str())
                            && self.index.roster.deadman.class(&n.key).is_some()
                    })
                    .map(|n| n.key.clone());
                let again = ids.node(id).is_some();
                if let Some(key) = enrolled {
                    // Enrolled meanwhile, by another of its posts.
                    return if key == host {
                        self.eligible(host, &Via::Node(id.clone()))
                    } else {
                        refuse(self, id, PeerRefusal::OtherName)
                    };
                }
                // Evidence past its time is none: the sender resends and is
                // admitted afresh.
                let now = (self.clock)();
                let Some(p) = self
                    .pending
                    .get(id)
                    .filter(|p| now.abs_diff(p.at) <= PENDING_FOR.unsigned_abs())
                else {
                    return Err(Answer::Unavailable);
                };
                let (seen, defender) = (p.seen, identity::defender_for(p.os.as_deref()));
                let same = p.key == host;
                let Some(class) = seen.resolved else {
                    return refuse(self, id, PeerRefusal::NoClass);
                };
                if !same {
                    return refuse(self, id, PeerRefusal::OtherName);
                }
                if !self.name_free(host, id) {
                    return refuse(self, id, PeerRefusal::NameTaken);
                }
                Ok(Some(Box::new(Enrollment {
                    node: id.clone(),
                    class,
                    defender,
                    again,
                    seen,
                })))
            }
        }
    }

    /// Commits every silence due, then returns the arrival the next
    /// decision is made at: sampled again after each round of commits, so
    /// a host that fell due during the syncs is committed first, and no
    /// decision rests on a sample older than the work before it. Bounded by
    /// the watched hosts, each of which can go silent once. On a poisoned
    /// store it returns a fresh sample and commits nothing.
    ///
    /// Pages for pending holds ([`crate::dedup`]) come next, after the
    /// silences: a hold measures from its report, a silence from the last
    /// fresh heartbeat, so either can fall due first. A page that fails to
    /// commit ends the pass like a silence.
    ///
    /// R5 summaries ([`crate::dedup`]) are settled the same way, after the
    /// silences: one bounded batch per round, so silences fallen due while
    /// a batch synced go first. Bounded too: a summarised window ends or
    /// rolls with nothing counted, so it is not due again until a new
    /// occurrence.
    ///
    /// At most one digest per call: a clock going back and forth across a
    /// slot would otherwise make digests due again and again within it.
    /// A silence or summary that fails to commit ends this pass with `None`:
    /// a later decision reads them (a heartbeat's "back", R5's open
    /// windows), so nothing new may be decided until they are stored. A
    /// digest refused as oversized is skipped for its slot, and one refused
    /// for want of disk space waits for the next pass; either way deadlines
    /// are checked again and the pass goes on. The durable digest baseline
    /// stays put.
    ///
    /// No disk reserve keeps room for silences while posts are shed: shed
    /// posts include heartbeats, so the silences it would store on time
    /// would be kvakk's own refusal reported as hosts gone quiet.
    fn settle(&mut self) -> Option<Ticks> {
        if self.health.is_poisoned() {
            return Some((self.clock)());
        }
        let mut digested = false;
        // Set once a digest listing version lag was refused as too large:
        // retry without the version comparisons to keep the rest of the digest.
        let mut without_lag = false;
        loop {
            let arrival = (self.clock)();
            let due = self.index.roster.deadman.due_with(
                arrival,
                self.started,
                self.settling_as.as_ref(),
            );
            if due.is_empty() {
                // Holds whose grace ended page before anything new is
                // decided: a late heartbeat then finds the gap paged and
                // ends its episode, and a report joins the page's window. So
                // does every hold of a host the watch about to be stored
                // does not retain, which could end its hold no more.
                let pages = self
                    .index
                    .windows
                    .pages_due(arrival, self.settling_as.as_ref());
                if !pages.is_empty() {
                    let count = pages.len();
                    match self.commit(Record::GapPages(pages), arrival, &[]) {
                        Ok(frame) => {
                            crate::log::info!(
                                "store",
                                "committed pages for pending holds: {count}"
                            );
                            self.publish(&frame);
                        }
                        Err(_) => return None,
                    }
                    continue;
                }
                let windows = self.index.windows.due(arrival);
                let mut reported = None;
                let mut summary_count = None;
                let record = if !windows.is_empty() {
                    summary_count = Some(windows.len());
                    Record::Summaries(windows)
                } else if let Some((slot, skipped)) = self.index.recent.due(arrival)
                    && !digested
                    && !self.oversized_digest_slots.contains(&slot)
                {
                    digested = true;
                    let (digest, report) = self.due_digest(slot, skipped, arrival, without_lag);
                    reported = Some(report);
                    Record::Digest(digest)
                } else {
                    return Some(arrival);
                };
                match self.commit(record, arrival, &[]) {
                    Ok(frame) => {
                        if let Some(count) = summary_count {
                            crate::log::info!(
                                "store",
                                "committed {count} dedup summaries in one batch"
                            );
                        }
                        // The 401 baseline moves only with a stored digest.
                        if let Some((slot, total, host_count, _)) = reported {
                            self.reported = (total, arrival);
                            self.health.set_digest_refused(false);
                            crate::log::info!(
                                "store",
                                "committed daily digest for slot {} with {host_count} hosts",
                                crate::time::show(slot)
                            );
                        }
                        self.publish(&frame);
                    }
                    Err(error) => {
                        let (slot, _, _, lagging) = reported?;
                        match error {
                            CommitError::TooLarge if lagging => {
                                crate::log::warning!(
                                    "store",
                                    "daily digest for {} is too large to store with version lag; deciding it again without",
                                    crate::time::show(slot)
                                );
                                without_lag = true;
                                digested = false;
                            }
                            CommitError::TooLarge => {
                                self.oversized_digest_slots.insert(slot);
                                self.health.set_digest_refused(true);
                            }
                            // No later decision reads the digest, so posts
                            // go on; it stays due for the next pass. Silences
                            // and summaries fallen due meanwhile are still
                            // settled first.
                            CommitError::Full => {}
                            CommitError::Unavailable => return None,
                        }
                        continue;
                    }
                }
                continue;
            }
            for s in due {
                match self.commit(Record::Silence(s), arrival, &[]) {
                    Ok(frame) => self.publish(&frame),
                    Err(_) => return None,
                }
            }
        }
    }

    /// The digest settle commits for `slot`, without version lag if
    /// `without_lag`, and what settle reports of it: the slot, the 401
    /// total, the host count and whether it lists any lag.
    fn due_digest(
        &self,
        slot: Ticks,
        skipped: u32,
        arrival: Ticks,
        without_lag: bool,
    ) -> (Digest, (Ticks, u64, usize, bool)) {
        let (digest, total) = self.digest(slot, skipped, arrival, without_lag);
        let lagging = digest.hosts.iter().any(|h| !h.lag.is_empty());
        // The store's journal lines are operator diagnostics, not owner
        // text, so they stay here rather than in text.rs.
        if skipped > 0 {
            crate::log::warning!(
                "store",
                "daily digest for {} has {skipped} earlier slots without a stored digest",
                crate::time::show(slot)
            );
        }
        let host_count = digest.hosts.len();
        (digest, (slot, total, host_count, lagging))
    }

    /// The digest for `slot`, decided now, with the 401 total it was counted
    /// up to. [`crate::digest`] picks the hosts, their order and their log
    /// clears; this only looks each one up. Changes nothing; the caller
    /// moves the baseline to that total once the digest is stored.
    fn digest(
        &self,
        slot: Ticks,
        skipped: u32,
        arrival: Ticks,
        without_lag: bool,
    ) -> (Digest, u64) {
        let hosts = self.index.recent.hosts(slot, |k| Look {
            name: self.display_name(k).to_owned(),
            class: self
                .settling_as
                .as_ref()
                .and_then(|c| c.get(k).copied())
                .or_else(|| self.index.roster.deadman.class(k))
                .unwrap_or(Class::Server),
            silent: self.index.roster.deadman.silent(k),
            // The state shown is the last heartbeat that became current.
            // After the host's clock steps back, its later fresh heartbeats
            // carry an earlier `sent` and do not replace it, so the state
            // shown can predate the last fresh heartbeat until one overtakes
            // it or it is retired. Considered and kept: a narrow edge, and
            // the digest says when the host was last heard.
            state: self
                .index
                .current_at(k, arrival)
                .map(|c| c.findings.clone()),
            // The same heartbeat's versions: compared, like the state, as
            // the fleet stands when the digest is committed.
            versions: if without_lag {
                None
            } else {
                self.index
                    .current_at(k, arrival)
                    .map(|c| c.versions.clone())
            },
            uncleared: self.uncleared(k, arrival),
        });
        let total = self.unauthorized.total();
        let (before, since) = self.reported;
        let digest = Digest {
            slot,
            skipped,
            unauthorized: total.saturating_sub(before),
            unauthorized_since: since,
            hosts,
        };
        (digest, total)
    }

    /// The alerts about `host` whose episodes are open and that its current
    /// heartbeat, if it has one at `at`, shows no finding for. What a
    /// heartbeat leaves out ends nothing, so a pool exported, a filesystem or
    /// channel its reporter was told to leave alone, or a mail check no
    /// longer reported can be owed a clearing with nothing in current state.
    /// So can the lost class of the node bound to it, whose posts are refused
    /// while its last heartbeat stays current.
    ///
    /// Left out is an alert on a rule the host's Defender expectation has
    /// taken back: its current state is judged without it, and on a host
    /// without Defender no heartbeat could ever clear one of no Defender.
    /// What the client filter only counted opened no episode and is not here
    /// either.
    fn uncleared(&self, host: &str, at: Ticks) -> Vec<Uncleared> {
        let current = self.index.current_at(host, at);
        let defender = self.defender(host);
        let applies = |what: &What| match what {
            What::State { rule, .. } => rule.applies(defender),
            _ => true,
        };
        let subject = Principal::Host(host.to_owned());
        let node = self.index.roster.nodes.bound(host);
        let node = node.map(|id| Principal::Node(id.to_owned()));
        [Some(subject), node]
            .iter()
            .flatten()
            .flat_map(|subject| self.index.windows.uncleared(subject))
            .filter(|u| applies(&u.what))
            .filter(|u| !current.is_some_and(|c| c.findings.iter().any(|f| f.shows(&u.what))))
            .collect()
    }

    /// The Defender expectation `host` is judged by: its config's, for an
    /// enrolled host the store's, and else the strictest. While startup
    /// settles the old watch, a host that does not stay the same host is
    /// judged by the store's.
    fn defender(&self, host: &str) -> Defender {
        let stays = self
            .settling_as
            .as_ref()
            .is_none_or(|s| s.contains_key(host));
        self.hosts
            .get(host)
            .filter(|_| stays)
            .map(|h| h.defender)
            .or_else(|| self.index.roster.nodes.defender(host))
            .unwrap_or(Defender::Present { tamper: true })
    }

    fn post(
        &mut self,
        host: String,
        endpoint: Endpoint,
        body: Vec<u8>,
        prepared: Prepared,
        via: &Via,
    ) -> Answer {
        let principal = host.clone();
        let mut answer = self.decide_post(host, endpoint, body, prepared, via);
        if let (Endpoint::Heartbeat, Answer::Stored { mail_open, .. }) = (endpoint, &mut answer) {
            *mail_open = self.mail_open(&principal);
        }
        answer
    }

    /// `host`'s mail alerts whose live episode is open: what a watcher
    /// must still prove (`reference/protocol.md`, "The answer carries
    /// kvakk's health"). Read after the commit, so a heartbeat that opens
    /// one lists it and one that clears it does not.
    fn mail_open(&self, host: &str) -> Vec<crate::contract::Mail> {
        [
            (
                rules::StateRule::MailCheckFailed,
                crate::contract::Mail::CheckFailed,
            ),
            (
                rules::StateRule::MailSendFailed,
                crate::contract::Mail::SendFailed,
            ),
        ]
        .into_iter()
        .filter(|(rule, _)| {
            self.index.windows.episode_open(&Key::new(
                Principal::Host(host.to_owned()),
                What::State {
                    rule: *rule,
                    live: true,
                },
            ))
        })
        .map(|(_, mail)| mail)
        .collect()
    }

    fn decide_post(
        &mut self,
        host: String,
        endpoint: Endpoint,
        body: Vec<u8>,
        prepared: Prepared,
        via: &Via,
    ) -> Answer {
        // A tailnet post's node is checked again first, in store order,
        // before its retry is looked up: an answer stored for another
        // identity is never its.
        let enroll = match self.eligible(&host, via) {
            Ok(enroll) => enroll,
            Err(answer) => return answer,
        };
        // Settled first, at this exact arrival: a heartbeat's "back" reads
        // the dead-man's silence, so every silence due by now must already
        // be committed. Only this path decides "back". An exact retry decides
        // nothing new, so it is answered from the stored post even while
        // settlement cannot be stored; a node enrolling again stays
        // unwatched until a post of its own is stored.
        if let Some(earlier) = self.index.retry(&host, endpoint, &body, &prepared) {
            return earlier;
        }
        let Some(arrival) = self.settle() else {
            return Answer::Unavailable;
        };
        let defender = enroll
            .as_ref()
            .map_or_else(|| self.defender(&host), |e| e.defender);
        let at = (arrival, defender);
        let Decision {
            post,
            mut closing,
            gaps,
        } = self
            .index
            .decide(host, endpoint, body, prepared, at, enroll);
        // An enrollment again, with a class, ends the node's lost-class
        // episode.
        if let Some(e) = &post.enrolled {
            closing.extend(self.unclassed_open(&e.node));
        }
        let answer = answer(&post);
        match self.commit_with(Record::Post(*post), arrival, &closing, &gaps) {
            Ok(frame) => {
                self.publish(&frame);
                answer
            }
            Err(CommitError::TooLarge) => Answer::TooLarge,
            Err(CommitError::Full | CommitError::Unavailable) => Answer::Unavailable,
        }
    }

    /// Appends one record with its R5 dedup decisions. `closing` lists
    /// the live windows its recovery evidence ends, and `arrival` is when
    /// the record's decisions were made.
    fn commit(
        &mut self,
        record: Record,
        arrival: Ticks,
        closing: &[Key],
    ) -> Result<Frame, CommitError> {
        self.commit_with(record, arrival, closing, &Gaps::default())
    }

    /// [`Self::commit`] with a post's collection-gap inputs.
    fn commit_with(
        &mut self,
        record: Record,
        arrival: Ticks,
        closing: &[Key],
        gaps: &Gaps,
    ) -> Result<Frame, CommitError> {
        if self.health.is_poisoned() {
            return Err(CommitError::Unavailable);
        }
        let mut frame = Frame {
            seq: self.journal.next_seq(),
            arrival,
            record,
            dedup: Dedup::default(),
        };
        // Held stops the post shows cannot recover page in its frame, before
        // its own alerts, so that one it brings under the same key counts in
        // their window, and no page is stored without its evidence.
        frame.dedup.ended = self.index.windows.pages_of(&gaps.ended);
        let keys = frame.mark_keys();
        frame.dedup = Dedup {
            ended: std::mem::take(&mut frame.dedup.ended),
            ..self.index.windows.decide(&keys, closing, arrival)
        };
        self.index
            .windows
            .decide_gaps(&mut frame.dedup, &gaps.held, &gaps.reads, arrival);
        // Checked as replay will check it, before it is durable: a decision
        // replay would refuse is a kvakk bug, and storing it would refuse
        // every later start. Poisoned rather than skipped, so it shows as
        // degraded health and the settling that produced it is not retried
        // on every command.
        let delta = match self.index.check(&frame) {
            Ok(delta) => delta,
            Err(e) => {
                crate::log::error!(
                    "store",
                    "refusing frame that replay would reject: {e}; storing nothing more until restart"
                );
                self.health.mark_poisoned();
                return Err(CommitError::Unavailable);
            }
        };
        match self.journal.append(&frame) {
            Ok(()) => self.health.set_full(false),
            Err(AppendError::Full(e)) => {
                // The journal is the synced store it was before this
                // append, so kvakk stays up, degraded, rather than exit
                // into a restart loop on a disk that is still full. The
                // record is not lost: a post is answered 503 and its sender
                // keeps it, and a settlement stays due.
                crate::log::error!(
                    "store",
                    "no room for frame {} ({}): {e}; nothing stored, will try again",
                    frame.seq,
                    frame.record.kind()
                );
                self.health.set_full(true);
                return Err(CommitError::Full);
            }
            Err(AppendError::TooLarge) => {
                crate::log::error!(
                    "store",
                    "refusing frame {} ({}): encoded payload exceeds the journal size limit",
                    frame.seq,
                    frame.record.kind()
                );
                return Err(CommitError::TooLarge);
            }
            Err(AppendError::Io(e)) => {
                // A failed sync can leave a complete frame in the journal.
                // Replay must recover it before we serve again, so its
                // decisions reach the index and subscribers in store order.
                // The unit deploy writes has Restart=always (RestartSec=5),
                // so systemd starts kvakk again; nothing here retries.
                crate::log::error!(
                    "store",
                    "append of frame {} ({}) to {} at offset {} failed: {e}; exiting for journal recovery",
                    frame.seq,
                    frame.record.kind(),
                    crate::data::path(crate::data::DataFile::Store).display(),
                    self.journal.end()
                );
                std::process::exit(1);
            }
        }
        self.index.fold(&frame, delta);
        Ok(frame)
    }

    fn display_name<'a>(&'a self, key: &'a str) -> &'a str {
        self.hosts.get(key).map_or(key, |h| h.name.as_str())
    }

    /// Publishes what a committed frame alerts on (never a digest), with each
    /// host in its configured spelling (its stored key if no longer
    /// configured). Never waits on a subscriber. Before the identity is
    /// stored nothing is published; [`Self::start`] stores it before any
    /// post is taken, and publishes what replay kept.
    fn publish(&self, frame: &Frame) {
        let Some(identity) = &self.index.identity else {
            return;
        };
        let name = |key: &str| self.display_name(key).to_owned();
        self.outbox.push(publish::render(frame, identity, &name));
    }
}

mod posts;

#[cfg(test)]
mod cost;
#[cfg(test)]
mod generate;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::Semaphore;

    use super::*;
    use crate::{
        content,
        journal::tests::dir,
        json::parse_object,
        time::{TICKS_PER_DAY, ticks_from_seconds},
    };

    fn links() -> Links {
        Links {
            health: Arc::default(),
            outbox: Arc::default(),
            unauthorized: Arc::default(),
        }
    }

    /// The rules [`prepared`] judges every host by.
    fn fixed_rules() -> crate::site::HostRules {
        crate::site::HostRules::with(
            crate::logins::tests::known(&["TESTDOMAIN02\\userb"], &[("LAB\\adm", "192.0.2.5")]),
            Vec::new(),
            Some("C:\\Program Files\\IPBan\\Example.IPBan.exe"),
        )
    }

    fn prepared(endpoint: Endpoint, body: &str) -> Prepared {
        content::prepare(
            endpoint,
            &parse_object(body.as_bytes()).expect("object"),
            &fixed_rules(),
        )
    }

    /// The tests' clock: fixed, and far from the 06:00 digest slot, so no
    /// freshness, dead-man or digest decision depends on when they run.
    fn noon() -> Ticks {
        crate::time::parse("2026-12-14T12:00:00Z").expect("time")
    }

    fn at_noon(
        journal: Journal,
        index: Index,
        hosts: HashMap<String, HostView>,
        retained: Replayed,
    ) -> Writer {
        Writer::with_clock(journal, index, links(), hosts, retained, Box::new(noon))
    }

    fn writer(name: &str) -> (Writer, std::path::PathBuf) {
        let d = dir(name);
        let mut index = Index::default();
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let journal = Journal::open(&store, |f| index.apply(&f)).expect("open");
        (
            at_noon(journal, index, HashMap::new(), Replayed::default()),
            d,
        )
    }

    #[test]
    fn replay_refuses_a_checksummed_mark_without_a_window() {
        use crate::record::{Mark, Principal, What};

        let d = dir("ledger-damaged-dedup");
        let mut index = Index::default();
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let mut journal = Journal::open(&store, |f| index.apply(&f)).expect("open");
        let principal = Principal::Host("qa".to_owned());
        let frame = Frame {
            seq: journal.next_seq(),
            arrival: noon(),
            record: Record::PathRefused(principal.clone(), None),
            dedup: Dedup {
                marks: vec![Mark {
                    key: Key::new(principal, What::PathRefused),
                    opened: None,
                    counted: 1,
                }],
                ..Dedup::default()
            },
        };
        journal.append(&frame).expect("append checksummed frame");
        drop(journal);

        let path = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let stored = std::fs::read(&path).expect("stored bytes");
        let result = Journal::open(&path, |f| index.apply(&f));
        let Err(error) = result else {
            panic!("replay accepted damaged frame")
        };
        assert!(error.contains("damaged frame at offset 0: invalid dedup count-only mark"));
        let seq = frame.seq;
        let arrival = frame.arrival;
        assert!(
            error.contains(&format!(
                "sequence {seq} arrival_ticks {arrival} record path refusal mark 0)"
            )),
            "{error}"
        );
        // The key's host never reaches the journal through this error.
        assert!(
            !error.contains("qa") && !error.contains("716104"),
            "{error}"
        );
        assert_eq!(std::fs::read(path).expect("unchanged store"), stored);
    }

    /// A writer at `d` deciding under `timing`, reading `clock`.
    fn timed(
        d: &std::path::Path,
        timing: crate::timing::Timing,
        clock: &Arc<std::sync::atomic::AtomicI64>,
    ) -> Writer {
        let mut index = Index::new(timing, crate::storage::DEFAULT);
        let store = crate::data::in_dir(d, crate::data::DataFile::Store);
        let journal = Journal::open(&store, |f| index.apply(&f)).expect("open");
        let clock = Arc::clone(clock);
        Writer::with_clock(
            journal,
            index,
            links(),
            HashMap::new(),
            Replayed::default(),
            Box::new(move || clock.load(Ordering::Relaxed)),
        )
    }

    fn reopen(d: &std::path::Path) -> Writer {
        let mut index = Index::default();
        let store = crate::data::in_dir(d, crate::data::DataFile::Store);
        let journal = Journal::open(&store, |f| index.apply(&f)).expect("open");
        at_noon(journal, index, HashMap::new(), Replayed::default())
    }

    fn send(w: &mut Writer, endpoint: Endpoint, body: &str) -> Answer {
        let p = prepared(endpoint, body);
        w.post(
            "qa".to_owned(),
            endpoint,
            body.as_bytes().to_vec(),
            p,
            &Via::Token,
        )
    }

    fn hb(id: &str, sent: &str, queue: u32) -> String {
        format!(
            r#"{{"id":"{id}","host":"qa","sent":"{sent}","sender":"s","queue":{queue},"rejected":0}}"#
        )
    }

    fn ev(id: &str, records: &[u32]) -> String {
        let events: Vec<String> = records
            .iter()
            .map(|r| {
                format!(
                    r#"{{"channel":"Security","provider":"P","id":1102,"record":{r},"time":"2026-12-10T20:14:03Z","level":4,"fields":[]}}"#
                )
            })
            .collect();
        format!(
            r#"{{"id":"{id}","host":"qa","sent":"2026-12-10T20:14:05Z","sender":"s","events":[{}]}}"#,
            events.join(",")
        )
    }

    fn stored(id: &str, counts: Option<(u32, u32)>) -> Answer {
        Answer::Stored {
            id: id.to_owned(),
            counts,
            mail_open: Vec::new(),
        }
    }

    fn frames(d: &std::path::Path) -> Vec<Frame> {
        let mut v = Vec::new();
        let store = crate::data::in_dir(d, crate::data::DataFile::Store);
        drop(
            Journal::open(&store, |f| {
                v.push(f);
                Ok(())
            })
            .expect("open"),
        );
        v
    }

    #[test]
    fn retries_store_once_and_answer_the_same() {
        let (mut w, d) = writer("ledger-retry");
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1, 2, 1])),
            stored("a", Some((2, 1)))
        );
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1, 2, 1])),
            stored("a", Some((2, 1)))
        );
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("b", &[2, 3])),
            stored("b", Some((1, 1)))
        );
        drop(w);
        assert_eq!(frames(&d).len(), 2);
        let mut w = reopen(&d);
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1, 2, 1])),
            stored("a", Some((2, 1)))
        );
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("c", &[3, 4])),
            stored("c", Some((1, 1)))
        );
        drop(w);
        assert_eq!(frames(&d).len(), 3);
    }

    #[test]
    fn each_asr_rules_first_block_notifies_and_its_repeats_are_counted() {
        const LSASS: &str = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
        const OFFICE: &str = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84";
        let d = dir("ledger-asr-rules");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        let ids = |ids: &[&str]| {
            let pairs: Vec<_> = ids.iter().map(|id| ["ID", *id]).collect();
            serde_json::json!(pairs).to_string()
        };
        // Each block, and whether it notifies.
        let blocks = [
            (ids(&[LSASS]), true),
            (ids(&[&LSASS.to_ascii_uppercase()]), false),
            (ids(&[OFFICE]), true),
            (ids(&[OFFICE]), false),
            (ids(&[]), true),
            (ids(&["junk"]), true),
            (ids(&["other junk"]), false),
            (ids(&[LSASS, OFFICE]), true),
        ];
        for (i, (fields, _)) in blocks.iter().enumerate() {
            let at = noon() + Ticks::try_from(i).expect("i") * TICKS_PER_MINUTE;
            clock.store(at, Ordering::Relaxed);
            let body = format!(
                r#"{{"id":"a{i}","host":"qa","sent":"2026-12-14T12:00:05Z","sender":"s","events":[{{"channel":"{}","provider":"{}","id":1121,"record":{i},"time":"2026-12-14T12:00:03Z","level":3,"fields":{fields}}}]}}"#,
                crate::contract::channels::DEFENDER_CHANNEL,
                crate::contract::channels::DEFENDER_PROVIDER
            );
            assert!(matches!(
                send(&mut w, Endpoint::Events, &body),
                Answer::Stored { .. }
            ));
        }
        drop(w);
        let stored = frames(&d);
        let alerts: Vec<Vec<String>> = stored
            .iter()
            .filter(|f| matches!(f.record, Record::Post(_)))
            .map(|f| crate::text::alerts(f).into_iter().map(|a| a.text).collect())
            .collect();
        let notified: Vec<bool> = alerts.iter().map(|a| !a.is_empty()).collect();
        let expected: Vec<bool> = blocks.iter().map(|(_, n)| *n).collect();
        assert_eq!(notified, expected, "{alerts:?}");
        assert!(alerts[0][0].contains("credential stealing"), "{alerts:?}");
        assert!(alerts[7][0].contains("ID repeated"), "{alerts:?}");
        assert!(!alerts[7][0].contains("stealing"), "{alerts:?}");

        // Past the window, each rule is summarised under its own name.
        clock.store(noon() + 2 * crate::time::TICKS_PER_HOUR, Ordering::Relaxed);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.settle();
        drop(w);
        let summaries: Vec<String> = frames(&d)
            .iter()
            .filter(|f| matches!(f.record, Record::Summaries(_)))
            .flat_map(crate::text::alerts)
            .map(|a| a.text)
            .collect();
        assert_eq!(summaries.len(), 3, "{summaries:?}");
        for name in ["credential stealing", "injecting", "defect: ID invalid"] {
            assert!(summaries.iter().any(|s| s.contains(name)), "{summaries:?}");
        }
    }

    /// kvakk#56: under the LSASS rule each program and user pages by itself,
    /// whichever way round Defender writes the two paths; a listed one is
    /// only counted, a digest later, whatever the config says by then.
    #[test]
    fn each_unknown_programs_lsass_block_notifies_and_a_known_ones_is_counted() {
        use crate::asr::{
            LSASS,
            tests::{BLOCK, PROGRAM, USER, block_with, listing},
        };
        let rules = crate::site::HostRules::default()
            .with_lsass(listing(&[(PROGRAM, USER)]).expect("valid"));
        let dumper = "C:\\Users\\Public\\d.exe";
        let agent = block_with("Path", "C:\\Agent\\a.exe");
        let swapped = [
            BLOCK[0],
            ("Path", LSASS),
            ("Process Name", dumper),
            BLOCK[3],
        ];
        let steps = [
            (BLOCK.to_vec(), false),
            (agent.clone(), true),
            (block_with("Path", dumper), true),
            (swapped.to_vec(), false),
            (agent, false),
            (block_with("User", "SRV\\adm"), true),
            (block_with("Process Name", "C:\\y.exe"), true),
            (BLOCK.to_vec(), false),
        ];
        let (mut w, d) = server_01_writer("ledger-known-lsass");
        w.start(|| Ok([1; 16])).expect("start");
        for (r, (fields, _)) in steps.iter().enumerate() {
            let body = serde_json::json!({
                "id": format!("p{r}"), "host": "qa", "sent": "2026-12-10T20:14:05Z",
                "sender": "s", "events": [{
                    "channel": crate::contract::channels::DEFENDER_CHANNEL,
                    "provider": crate::contract::channels::DEFENDER_PROVIDER,
                    "id": 1121, "record": r, "time": "2026-12-10T20:14:03Z", "level": 3,
                    "fields": fields,
                }],
            })
            .to_string();
            let p = content::prepare(
                Endpoint::Events,
                &parse_object(body.as_bytes()).expect("object"),
                &rules,
            );
            w.post(
                "qa".to_owned(),
                Endpoint::Events,
                body.into_bytes(),
                p,
                &Via::Token,
            );
            drop(w);
            w = reopen(&d);
        }
        drop(w);
        let blocks = |f: &[Frame]| -> Vec<Vec<String>> {
            f.iter()
                .filter(|f| !new_kinds(f).is_empty())
                .map(|f| crate::text::alerts(f).into_iter().map(|a| a.text).collect())
                .collect()
        };
        let alerts = blocks(&frames(&d));
        let heard: Vec<bool> = alerts.iter().map(|a| !a.is_empty()).collect();
        assert_eq!(heard, steps.map(|s| s.1), "{alerts:?}");
        assert!(
            alerts[2][0].contains("\"C:\\Users\\Public\\d.exe\" tried to open"),
            "{alerts:?}"
        );
        // Past every window and the next digest's slot, with no entry left.
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon() + TICKS_PER_DAY));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.settle();
        drop(w);
        let f = frames(&d);
        let summaries: Vec<String> = f
            .iter()
            .filter(|f| matches!(f.record, Record::Summaries(_)))
            .flat_map(crate::text::alerts)
            .map(|a| a.text)
            .collect();
        assert_eq!(summaries.len(), 2, "{summaries:?}");
        for program in [dumper, "C:\\Agent\\a.exe"] {
            assert!(
                summaries
                    .iter()
                    .any(|s| s.starts_with("1 more") && s.contains(program)),
                "{summaries:?}"
            );
        }
        let rows: Vec<_> = f
            .iter()
            .filter_map(|f| match &f.record {
                Record::Digest(d) => Some(d.hosts.iter().flat_map(|h| h.lsass.clone())),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].count, 2);
        assert_eq!(
            crate::asr::access_parts(&rows[0].access).map(|(p, u, _)| (p, u)),
            Some((PROGRAM, USER))
        );
    }

    /// A post of 1121s with these fields, their record numbers from `record`
    /// on, prepared under `rules`.
    fn asr_post(
        record: usize,
        blocks: &[Vec<(&str, &str)>],
        rules: &crate::site::HostRules,
    ) -> (Vec<u8>, Prepared) {
        let events: Vec<_> = blocks
            .iter()
            .enumerate()
            .map(|(i, fields)| {
                serde_json::json!({
                    "channel": crate::contract::channels::DEFENDER_CHANNEL,
                    "provider": crate::contract::channels::DEFENDER_PROVIDER,
                    "id": 1121, "record": record + i, "time": "2026-12-14T12:00:03Z",
                    "level": 3, "fields": fields,
                })
            })
            .collect();
        let body = serde_json::json!({
            "id": format!("b{record}"), "host": "qa", "sent": "2026-12-14T12:00:05Z",
            "sender": "s", "events": events,
        })
        .to_string()
        .into_bytes();
        let prepared = content::prepare(
            Endpoint::Events,
            &parse_object(&body).expect("object"),
            rules,
        );
        (body, prepared)
    }

    fn post_asr(w: &mut Writer, (body, prepared): (Vec<u8>, Prepared)) {
        let answer = w.post(
            "qa".to_owned(),
            Endpoint::Events,
            body,
            prepared,
            &Via::Token,
        );
        assert!(matches!(answer, Answer::Stored { .. }));
    }

    /// A window opened while the LSASS rule's threat was the rule alone
    /// neither holds back a block stored since nor counts it, and ends with
    /// its own summary.
    #[test]
    fn a_window_from_before_lsass_threats_named_programs_ends_on_its_own() {
        use crate::asr::tests::{BLOCK, PROGRAM};
        const RULE: &str = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
        let d = dir("ledger-lsass-upgrade");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let rules = crate::site::HostRules::default();
        // The first two as a kvakk before the change stored them.
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        for record in 0..2 {
            let (body, mut prepared) = asr_post(record, &[BLOCK.to_vec()], &rules);
            let Prepared::Accepted(a) = &mut prepared else {
                panic!("accepted expected");
            };
            a.events[0].as_mut().expect("conforms").threat = Some(RULE.to_owned());
            post_asr(&mut w, (body, prepared));
        }
        drop(w);
        clock.store(noon() + TICKS_PER_MINUTE, Ordering::Relaxed);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        for record in 2..4 {
            post_asr(&mut w, asr_post(record, &[BLOCK.to_vec()], &rules));
        }
        drop(w);
        let heard: Vec<usize> = frames(&d)
            .iter()
            .filter(|f| matches!(f.record, Record::Post(_)))
            .map(|f| crate::text::alerts(f).len())
            .collect();
        assert_eq!(heard, [1, 0, 1, 0]);

        clock.store(noon() + 2 * crate::time::TICKS_PER_HOUR, Ordering::Relaxed);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.settle();
        drop(w);
        let summaries: Vec<String> = frames(&d)
            .iter()
            .filter(|f| matches!(f.record, Record::Summaries(_)))
            .flat_map(crate::text::alerts)
            .map(|a| a.text)
            .collect();
        // One repeat each: the old window's names only the rule.
        assert_eq!(summaries.len(), 2, "{summaries:?}");
        assert!(
            summaries.iter().all(|s| s.starts_with("1 more")),
            "{summaries:?}"
        );
        assert!(
            summaries[0].contains("credential stealing") && !summaries[0].contains(PROGRAM),
            "{summaries:?}"
        );
        assert!(summaries[1].contains(PROGRAM), "{summaries:?}");
    }

    /// Two services in svchost.exe as one user each warn by themselves, beside
    /// a window from when their threat did not tell them apart, which ends on
    /// its own. Listed, each has a digest row.
    #[test]
    fn services_in_svchost_neither_share_a_window_nor_a_digest_row() {
        use crate::asr::tests::block_with;
        const HOST: &str = "C:\\Windows\\System32\\svchost.exe";
        let line = |service: &str| format!("{HOST} -k netsvcs -p -s {service}");
        let (one, two) = (line("SysMain"), line("Schedule"));
        let block = |line| {
            let mut fields = block_with("Path", HOST);
            fields.push(("Target Commandline", line));
            vec![fields]
        };
        let (mut w, d) = server_01_writer("ledger-lsass-services");
        w.start(|| Ok([1; 16])).expect("start");
        drop(w);
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let rules = crate::site::HostRules::default();
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        // The first as a kvakk before the change stored it.
        let (body, mut prepared) = asr_post(0, &block(&one), &rules);
        let Prepared::Accepted(a) = &mut prepared else {
            panic!("accepted expected");
        };
        let bare = crate::asr::threat(rules::Fields(&block_with("Path", HOST)));
        a.events[0].as_mut().expect("conforms").threat = Some(bare);
        post_asr(&mut w, (body, prepared));
        drop(w);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        for (record, line) in [(1, &one), (2, &two), (3, &one), (4, &two)] {
            post_asr(&mut w, asr_post(record, &block(line), &rules));
        }
        let entry = |line: &String| crate::asr::Listed {
            program: HOST.to_owned(),
            user: crate::asr::tests::USER.to_owned(),
            command_line: Some(line.clone()),
            after_boot_minutes: Some(5),
        };
        let known = crate::asr::known(&[entry(&one), entry(&two)]).expect("valid");
        let listed = crate::site::HostRules::default().with_lsass(known);
        for (record, line) in [(5, &one), (6, &two), (7, &two)] {
            let (body, _) = asr_post(record, &block(line), &listed);
            let mut object = parse_object(&body).expect("object");
            object.insert("boot".to_owned(), "2026-12-14T11:59:00Z".into());
            let body = serde_json::to_vec(&object).expect("JSON");
            let prepared = content::prepare(Endpoint::Events, &object, &listed);
            post_asr(&mut w, (body, prepared));
        }
        drop(w);
        let heard: Vec<Vec<String>> = frames(&d)
            .iter()
            .filter(|f| matches!(f.record, Record::Post(_)))
            .map(|f| crate::text::alerts(f).into_iter().map(|a| a.text).collect())
            .collect();
        let counts: Vec<usize> = heard.iter().map(Vec::len).collect();
        assert_eq!(counts, [1, 1, 1, 0, 0, 0, 0, 0], "{heard:?}");
        assert!(heard[1][0].contains("(service SysMain by"), "{heard:?}");
        assert!(heard[2][0].contains("(service Schedule by"), "{heard:?}");

        clock.store(noon() + TICKS_PER_DAY, Ordering::Relaxed);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.settle();
        drop(w);
        let f = frames(&d);
        let summaries: Vec<String> = f
            .iter()
            .filter(|f| matches!(f.record, Record::Summaries(_)))
            .flat_map(crate::text::alerts)
            .map(|a| a.text)
            .collect();
        // One repeat each; the older window counted nothing and lapsed.
        assert_eq!(summaries.len(), 2, "{summaries:?}");
        assert!(
            summaries.iter().all(|s| s.starts_with("1 more")),
            "{summaries:?}"
        );
        let rows: Vec<(String, u32)> = f
            .iter()
            .filter_map(|f| match &f.record {
                Record::Digest(d) => Some(d.hosts.iter().flat_map(|h| h.lsass.clone())),
                _ => None,
            })
            .flatten()
            .filter_map(|r| {
                let (_, _, service) = crate::asr::access_parts(&r.access)?;
                Some((service?.to_owned(), r.count))
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("service Schedule".to_owned(), 2),
                ("service SysMain".to_owned(), 1)
            ]
        );
    }

    /// kvakk#76: a program blocked twice within a minute sounds once. The
    /// count an hour later is silent and says how old it is, and the next
    /// block is heard as it comes, not an hour late.
    #[test]
    fn a_warnings_repeats_are_told_silently_and_the_next_one_sounds() {
        use crate::asr::tests::{BLOCK, PROGRAM};
        let d = dir("ledger-silent-summary");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let rules = crate::site::HostRules::default();
        let block = |minute, record| {
            clock.store(noon() + minute * TICKS_PER_MINUTE, Ordering::Relaxed);
            // Replay before each: it folds what the writer decided.
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            post_asr(&mut w, asr_post(record, &[BLOCK.to_vec()], &rules));
        };
        block(0, 0);
        block(1, 1);
        // The post at minute 90 has the window that ended settled first.
        block(90, 2);
        let told: Vec<(u8, String)> = frames(&d)
            .iter()
            .flat_map(|f| publish::render(f, &[0; 16], &str::to_owned))
            .map(|p| (p.presentation.ntfy().0, p.message))
            .collect();
        let priorities: Vec<u8> = told.iter().map(|(p, _)| *p).collect();
        assert_eq!(priorities, [4, 2, 4], "{told:?}");
        let last = crate::time::show(noon() + TICKS_PER_MINUTE);
        assert!(
            told[1].1.starts_with(&format!(
                "1 more in the window (60 minutes), last received {last}: "
            )) && told[1].1.contains(PROGRAM),
            "{told:?}"
        );
        assert_eq!(told[0].1, told[2].1);
    }

    #[test]
    fn one_post_counts_a_listed_lsass_block_and_notifies_an_unlisted_one() {
        use crate::asr::tests::{BLOCK, PROGRAM, USER, block_with, listing};
        let rules = crate::site::HostRules::default()
            .with_lsass(listing(&[(PROGRAM, USER)]).expect("valid"));
        let (mut w, d) = writer("ledger-lsass-mixed");
        let blocks = [
            BLOCK.to_vec(),
            block_with("Path", "C:\\Users\\Public\\d.exe"),
        ];
        post_asr(&mut w, asr_post(0, &blocks, &rules));
        drop(w);
        let stored = frames(&d);
        assert_eq!(stored.len(), 1);
        assert_eq!(
            new_kinds(&stored[0]),
            [Kind::KnownLsassAccess, Kind::AsrBlock]
        );
        let alerts = crate::text::alerts(&stored[0]);
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].event, Some(1));
        assert!(alerts[0].text.contains("d.exe"), "{alerts:?}");
    }

    #[test]
    fn a_reused_id_stores_each_distinct_body_once() {
        let (mut w, d) = writer("ledger-reuse");
        let (a, b) = (ev("x", &[1]), ev("x", &[2]));
        for body in [&a, &b, &a, &b] {
            assert!(matches!(
                send(&mut w, Endpoint::Events, body),
                Answer::Stored { .. }
            ));
        }
        drop(w);
        let reused: Vec<bool> = frames(&d)
            .iter()
            .map(|f| match &f.record {
                Record::Post(Post {
                    outcome: Outcome::Accepted { reused, .. },
                    ..
                }) => *reused,
                _ => panic!("post expected"),
            })
            .collect();
        assert_eq!(reused, vec![false, true]);
    }

    #[test]
    fn a_refused_envelope_is_stored_once_and_refused_again() {
        let (mut w, d) = writer("ledger-refused");
        let body = r#"{"host":"qa","id":"x","sender":"s"}"#;
        assert!(matches!(
            send(&mut w, Endpoint::Heartbeat, body),
            Answer::Refused(_)
        ));
        drop(w);
        let mut w = reopen(&d);
        assert!(matches!(
            send(&mut w, Endpoint::Heartbeat, body),
            Answer::Refused(_)
        ));
        drop(w);
        assert_eq!(frames(&d).len(), 1);
    }

    #[test]
    fn a_retry_gets_the_stored_answer_whatever_the_envelope_reads_now() {
        let (mut w, d) = writer("ledger-stable");
        let body = r#"{"host":"qa","id":"x","sender":"s"}"#;
        assert!(matches!(
            send(&mut w, Endpoint::Heartbeat, body),
            Answer::Refused(_)
        ));
        // As if a later parser accepted this envelope.
        let now_valid = Prepared::Accepted(Box::new(content::Accepted {
            id: "x".to_owned(),
            sent: 0,
            findings: Vec::new(),
            events: Vec::new(),
            unmatched: BTreeSet::new(),
            sample: None,
            read: Vec::new(),
        }));
        let again = w.post(
            "qa".to_owned(),
            Endpoint::Heartbeat,
            body.as_bytes().to_vec(),
            now_valid,
            &Via::Token,
        );
        assert!(matches!(again, Answer::Refused(_)));
        drop(w);
        assert_eq!(frames(&d).len(), 1);
    }

    /// The other way round: a body stored as accepted that a later kvakk would
    /// refuse keeps its 200, with the `id` and counts it had.
    #[test]
    fn a_retry_of_an_accepted_post_keeps_its_id_where_its_envelope_is_refused_now() {
        let (mut w, d) = writer("ledger-stable-accepted");
        let events = ev("a", &[1, 2, 1]);
        // An `id` written with an escape is stored as what it says.
        let beat = hb("x", "2026-12-10T20:15:00Z", 0).replace(r#""x""#, r#""\u0078""#);
        let posts = [
            (Endpoint::Events, &events, stored("a", Some((2, 1)))),
            (Endpoint::Heartbeat, &beat, stored("x", None)),
        ];
        for (endpoint, body, answer) in &posts {
            assert_eq!(send(&mut w, *endpoint, body), *answer);
        }
        for _ in 0..2 {
            for (endpoint, body, answer) in &posts {
                let again = w.post(
                    "qa".to_owned(),
                    *endpoint,
                    body.as_bytes().to_vec(),
                    Prepared::Refused(vec![content::Problem::Id]),
                    &Via::Token,
                );
                assert_eq!(again, *answer);
                assert_eq!(send(&mut w, *endpoint, body), *answer);
            }
            drop(w);
            w = reopen(&d);
        }
        // The same bytes on another path are another post.
        assert!(matches!(
            send(&mut w, Endpoint::Linux, &events),
            Answer::Stored { .. }
        ));
        drop(w);
        assert_eq!(frames(&d).len(), 3);
    }

    fn detail_of(f: &Frame) -> Option<&Detail> {
        let Record::Post(p) = &f.record else {
            return None;
        };
        p.outcome.detail()
    }

    fn fresh(f: &Frame) -> bool {
        match detail_of(f) {
            Some(Detail::Heartbeat { fresh, .. }) => *fresh,
            _ => panic!("heartbeat expected"),
        }
    }

    #[test]
    fn freshness_is_decided_at_commit() {
        let (mut w, d) = writer("ledger-fresh");
        let sent = |offset: Ticks| crate::time::rfc3339(noon() + offset);
        send(&mut w, Endpoint::Heartbeat, &hb("h1", &sent(0), 0));
        send(&mut w, Endpoint::Heartbeat, &hb("h1", &sent(0), 1));
        send(
            &mut w,
            Endpoint::Heartbeat,
            &hb("h2", &sent(-10 * TICKS_PER_MINUTE), 0),
        );
        send(
            &mut w,
            Endpoint::Heartbeat,
            &format!(
                r#"{{"id":"h3","host":"qa","sent":"{}","sender":"s"}}"#,
                sent(0)
            ),
        );
        drop(w);
        let f: Vec<bool> = frames(&d).iter().map(fresh).collect();
        assert_eq!(f, vec![true, false, false, false]);
    }

    fn state_findings(f: &Frame) -> Vec<StateFinding> {
        match detail_of(f) {
            Some(Detail::Heartbeat { findings, .. }) => findings.clone(),
            _ => panic!("heartbeat expected"),
        }
    }

    fn now_text(offset: Ticks) -> String {
        crate::time::rfc3339(noon() + offset)
    }

    fn drained(f: &Frame) -> Option<u64> {
        match detail_of(f) {
            Some(Detail::Heartbeat { drained, .. }) => *drained,
            _ => panic!("heartbeat expected"),
        }
    }

    #[test]
    fn a_queue_back_at_zero_is_a_drain_and_two_readings_with_posts_warn() {
        let d = dir("ledger-queue-drain");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pinned(&d, Class::Server, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        // Kvakk#25: 0, 1, 0 paged "grew from 0 to 1".
        for (id, queue) in [
            ("d1", 0),
            ("d2", 1),
            ("d3", 0),
            ("d4", 2),
            ("d5", 3),
            ("d6", 0),
            ("d7", 4),
            ("d8", 0),
            ("d9", 0),
        ] {
            send(&mut w, Endpoint::Heartbeat, &hb(id, &now_text(0), queue));
        }
        drop(w);
        // The heartbeats, after what starting the watch stored.
        let f: Vec<Frame> = frames(&d)
            .into_iter()
            .filter(|x| matches!(x.record, Record::Post(_)))
            .collect();
        assert_eq!(f.len(), 9);
        let queue_findings: Vec<Vec<StateFinding>> = f
            .iter()
            .map(|x| {
                let mut v = state_findings(x);
                v.retain(|s| *s != StateFinding::DefenderAbsent);
                v
            })
            .collect();
        let none = Vec::new;
        assert_eq!(
            queue_findings,
            vec![
                none(),
                none(),
                none(),
                none(),
                vec![StateFinding::QueueBacklog { from: 2, to: 3 }],
                none(),
                none(),
                none(),
                none(),
            ]
        );
        // A queue back at zero after one reading with posts is a drain; one
        // after a backlog is its clearing, never also a drain.
        assert_eq!(
            f.iter().map(drained).collect::<Vec<_>>(),
            vec![None, None, Some(1), None, None, None, None, Some(4), None]
        );
        let shown: Vec<Vec<String>> = f.iter().map(|x| lines(x, "queue")).collect();
        assert!(shown[..4].iter().all(Vec::is_empty), "{shown:?}");
        assert_eq!(
            shown[4],
            vec![
                "warning: the sender's queue held posts at two current heartbeats running: 2, then 3"
                    .to_owned()
            ]
        );
        assert_eq!(
            shown[5],
            vec![
                "info: cleared in current state: the sender's queue held posts at two current heartbeats running"
                    .to_owned()
            ]
        );
        assert!(shown[6..].iter().all(Vec::is_empty), "{shown:?}");
        // Replay folds the two stored drains into the digest, by the
        // arrival of the heartbeats that found the queue empty.
        let w = pinned(&d, Class::Server, &clock);
        let slot = noon() + TICKS_PER_DAY - 6 * crate::time::TICKS_PER_HOUR;
        let (digest, _) = w.digest(slot, 0, slot, false);
        assert_eq!(digest.hosts[0].drains, 2);
        // The window before, which holds none of these heartbeats.
        let (earlier, _) = w.digest(slot - TICKS_PER_DAY, 0, slot - TICKS_PER_DAY, false);
        assert_eq!(earlier.hosts[0].drains, 0);
    }

    #[test]
    fn a_client_queue_back_at_zero_after_a_lost_baseline_clears_its_opening_and_is_no_drain() {
        let d = dir("ledger-queue-client-owed");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pinned(&d, Class::Client, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        let beat = |id: &str, sent: Ticks, queue| hb(id, &crate::time::rfc3339(sent), queue);
        for (id, queue) in [("c1", 0), ("c2", 2), ("c3", 2)] {
            send(&mut w, Endpoint::Heartbeat, &beat(id, noon(), queue));
        }
        // A client's backlog is a quiet opening, not an episode.
        let backlog = What::State {
            rule: StateRule::QueueBacklog,
            live: true,
        };
        assert!(w.index.quiet["qa"].contains(&backlog));
        let back = noon() - 10 * TICKS_PER_MINUTE;
        clock.store(back, Ordering::Relaxed);
        send(&mut w, Endpoint::Heartbeat, &beat("c4", back, 1));
        send(&mut w, Endpoint::Heartbeat, &beat("c5", back, 0));
        assert!(
            !w.index
                .quiet
                .get("qa")
                .is_some_and(|q| q.contains(&backlog))
        );
        drop(w);
        let last = frames(&d).pop().expect("a heartbeat");
        assert_eq!(drained(&last), None);
    }

    #[test]
    fn a_queue_back_at_zero_that_clears_a_backlog_is_no_drain_after_a_lost_baseline() {
        let d = dir("ledger-queue-owed");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        let beat = |id: &str, sent: Ticks, queue| hb(id, &crate::time::rfc3339(sent), queue);
        for (id, queue) in [("o1", 0), ("o2", 2), ("o3", 2)] {
            send(&mut w, Endpoint::Heartbeat, &beat(id, noon(), queue));
        }
        // The clock set back ten minutes retires the current heartbeat: the
        // next one has no baseline and carries no finding, though the
        // backlog's episode is still open.
        let back = noon() - 10 * TICKS_PER_MINUTE;
        clock.store(back, Ordering::Relaxed);
        send(&mut w, Endpoint::Heartbeat, &beat("o4", back, 1));
        send(&mut w, Endpoint::Heartbeat, &beat("o5", back, 0));
        drop(w);
        let f = frames(&d);
        assert_eq!(
            state_findings(&f[2])
                .into_iter()
                .filter(|s| *s != StateFinding::DefenderAbsent)
                .collect::<Vec<_>>(),
            vec![StateFinding::QueueBacklog { from: 2, to: 2 }]
        );
        assert!(
            !state_findings(&f[3])
                .iter()
                .any(|s| matches!(s, StateFinding::QueueBacklog { .. }))
        );
        // The zero clears the owed warning and is not counted as a drain.
        assert_eq!(drained(&f[4]), None);
        assert_eq!(
            lines(&f[4], "queue"),
            vec![
                "info: cleared in current state: the sender's queue held posts at two current heartbeats running"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn queue_backlog_compares_current_heartbeats_across_restarts() {
        let (mut w, d) = writer("ledger-queue");
        let s = ticks_from_seconds(1);
        send(
            &mut w,
            Endpoint::Heartbeat,
            &hb("q1", &now_text(-TICKS_PER_MINUTE), 2),
        );
        // Not fresh: no baseline, no comparison.
        send(
            &mut w,
            Endpoint::Heartbeat,
            &hb("q2", &now_text(-900 * s), 50),
        );
        drop(w);
        let mut w = reopen(&d);
        send(
            &mut w,
            Endpoint::Heartbeat,
            &hb("q3", &now_text(-30 * s), 5),
        );
        // Fresh but older than current: never compared.
        send(
            &mut w,
            Endpoint::Heartbeat,
            &hb("q4", &now_text(-90 * s), 9),
        );
        send(&mut w, Endpoint::Heartbeat, &hb("q5", &now_text(0), 1));
        drop(w);
        // These heartbeats carry no defender object, which is its own finding.
        let all: Vec<Vec<StateFinding>> = frames(&d)
            .iter()
            .map(|f| {
                let mut v = state_findings(f);
                v.retain(|x| *x != StateFinding::DefenderAbsent);
                v
            })
            .collect();
        assert_eq!(
            all,
            vec![
                vec![],
                vec![],
                vec![StateFinding::QueueBacklog { from: 2, to: 5 }],
                vec![],
                // Shrinking, still a backlog.
                vec![StateFinding::QueueBacklog { from: 5, to: 1 }],
            ]
        );
    }

    #[test]
    fn the_tamper_expectation_is_fixed_at_commit() {
        let (mut w, d) = writer("ledger-tamper");
        let body = |id: &str, tamper: bool| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"defender":{{"realtime":true,"behavior":true,"tamper":{tamper},"signatures":"{}","threats":0}}}}"#,
                now_text(0),
                now_text(0)
            )
        };
        send(&mut w, Endpoint::Heartbeat, &body("t1", false));
        drop(w);
        let mut index = Index::default();
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let journal = Journal::open(&store, |f| index.apply(&f)).expect("open");
        let hosts = HashMap::from([(
            "qa".to_owned(),
            HostView {
                name: "QA".to_owned(),
                defender: Defender::Present { tamper: false },
                class: Class::Server,
                node: None,
            },
        )]);
        let mut w = at_noon(journal, index, hosts, Replayed::default());
        send(&mut w, Endpoint::Heartbeat, &body("t2", false));
        send(&mut w, Endpoint::Heartbeat, &body("t3", true));
        drop(w);
        let mut w = reopen(&d);
        send(&mut w, Endpoint::Heartbeat, &body("t4", false));
        drop(w);
        let f = frames(&d);
        let all: Vec<Vec<StateFinding>> = f.iter().map(state_findings).collect();
        assert_eq!(
            all,
            vec![
                vec![StateFinding::TamperOff],
                vec![],
                vec![],
                vec![StateFinding::TamperOff]
            ]
        );
        assert!(crate::text::alerts(&f[1]).is_empty());
        assert!(f[1].dedup.cleared.is_empty());
        assert_eq!(f[2].dedup.cleared.len(), 1);
        let recovery = crate::text::alerts(&f[2]);
        assert_eq!(recovery.len(), 1);
        assert_eq!(recovery[0].severity, rules::Severity::Info);
        assert!(recovery[0].text.contains("Tamper Protection"));
        assert_eq!(crate::text::alerts(&f[3]).len(), 1);
    }

    #[test]
    fn new_events_carry_their_kind() {
        let (mut w, d) = writer("ledger-kind");
        send(&mut w, Endpoint::Events, &ev("k", &[1]));
        drop(w);
        let f = frames(&d);
        let alerts = crate::text::alerts(&f[0]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, rules::Severity::Critical);
        assert!(
            alerts[0].text.contains("unrecognised event"),
            "{}",
            alerts[0].text
        );
    }

    #[test]
    fn counted_events_are_stored_but_make_no_alert_and_no_key() {
        use crate::contract::channels::{
            DEFENDER_CHANNEL, DEFENDER_PROVIDER, FIREWALL_CHANNEL, FIREWALL_PROVIDER,
        };
        use crate::rules::Kind;
        let hash = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\CoreService\\WdConfigHash";
        let event = |channel: &str, provider: &str, id: u32, record: u32, fields| {
            serde_json::json!({
                "channel": channel, "provider": provider, "id": id, "record": record,
                "time": "2026-12-10T20:14:03Z", "level": 4, "fields": fields,
            })
        };
        let body = serde_json::json!({
            "id": "q", "host": "qa", "sent": "2026-12-10T20:14:05Z", "sender": "s",
            "events": [
                event(FIREWALL_CHANNEL, FIREWALL_PROVIDER, 2099, 1, serde_json::json!([
                    ["RuleId", "{r}"],
                    ["RuleName", "IPBan_Block_0"],
                    ["ModifyingApplication", "C:\\Program Files\\IPBan\\Example.IPBan.exe"],
                ])),
                event(DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5007, 2, serde_json::json!([
                    ["Old Value", format!("{hash} = 0x1")],
                    ["New Value", format!("{hash} = 0x2")],
                ])),
            ],
        })
        .to_string();
        let (mut w, d) = writer("ledger-counted");
        send(&mut w, Endpoint::Events, &body);
        drop(w);
        let f = frames(&d);
        assert!(crate::text::alerts(&f[0]).is_empty());
        assert!(f[0].dedup.marks.is_empty());
        let kinds: Vec<Kind> = match &f[0].record {
            Record::Post(p) => match p.outcome.detail() {
                Some(Detail::Events(v)) => v
                    .iter()
                    .filter_map(|v| match v {
                        Verdict::New(e) => Some(e.kind),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        };
        assert_eq!(kinds, vec![Kind::IpBanBlockRule, Kind::DefenderBookkeeping]);
    }

    /// An events post of IPBan allow-list rule events, one per (record,
    /// address list): the list is a hashed property, so it decides the hash.
    fn ipban_post(id: &str, events: &[(u32, &str)]) -> String {
        use crate::contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER};
        let events: Vec<_> = events
            .iter()
            .map(|(record, list)| {
                serde_json::json!({
                    "channel": FIREWALL_CHANNEL, "provider": FIREWALL_PROVIDER,
                    "id": 2099, "record": record, "time": "2026-12-10T20:14:03Z",
                    "level": 4, "fields": [
                        ["RuleId", "{allow}"],
                        ["RuleName", "IPBan_GlobalWhitelist_0"],
                        ["RemoteAddresses", list],
                        ["ModifyingApplication", "C:\\Program Files\\IPBan\\Example.IPBan.exe"],
                    ],
                })
            })
            .collect();
        serde_json::json!({
            "id": id, "host": "qa", "sent": "2026-12-10T20:14:05Z", "sender": "s",
            "events": events,
        })
        .to_string()
    }

    fn new_kinds(f: &Frame) -> Vec<Kind> {
        let Record::Post(p) = &f.record else {
            return Vec::new();
        };
        let Some(Detail::Events(v)) = p.outcome.detail() else {
            return Vec::new();
        };
        v.iter()
            .filter_map(|v| match v {
                Verdict::New(e) => Some(e.kind),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn svchost_deleting_a_rule_only_teams_added_is_counted() {
        use crate::contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER};
        const TEAMS: &str = "C:\\Program Files\\WindowsApps\\MSTeams_25290.205.3863.3390_x64__8wekyb3d8bbwe\\ms-teams.exe";
        const OTHER: &str = "C:\\Program Files\\Other\\other.exe";
        const SVCHOST: &str = "C:\\Windows\\System32\\svchost.exe";
        let event = |id: u32, record: u32, rule: &str, path: Option<&str>, writer: &str| {
            let mut fields = vec![
                serde_json::json!(["RuleId", rule]),
                serde_json::json!(["RuleName", "Microsoft Teams"]),
                serde_json::json!(["ModifyingUser", "S-1-5-18"]),
                serde_json::json!(["ModifyingApplication", writer]),
            ];
            if let Some(p) = path {
                fields.push(serde_json::json!(["ApplicationPath", p]));
            }
            serde_json::json!({
                "channel": FIREWALL_CHANNEL, "provider": FIREWALL_PROVIDER,
                "id": id, "record": record, "time": "2026-12-18T07:11:50Z",
                "level": 4, "fields": fields,
            })
        };
        let post = |id: &str, events: Vec<serde_json::Value>| {
            serde_json::json!({
                "id": id, "host": "qa", "sent": "2026-12-18T07:11:55Z", "sender": "s",
                "events": events,
            })
            .to_string()
        };
        let add = |r, rule, path| event(2097, r, rule, Some(path), SVCHOST);
        let delete = |r, rule| event(2052, r, rule, None, SVCHOST);
        let (mut w, d) = writer("ledger-package-delete");
        send(
            &mut w,
            Endpoint::Events,
            &post("a", vec![add(1, "{T1}", TEAMS), add(2, "{X}", OTHER)]),
        );
        send(
            &mut w,
            Endpoint::Events,
            &post(
                "b",
                vec![
                    delete(3, "{T1}"),
                    delete(4, "{X}"),
                    delete(5, "{U}"),
                    event(2052, 6, "{T1}", None, "C:\\Windows\\System32\\netsh.exe"),
                    event(2006, 7, "{T1}", None, SVCHOST),
                ],
            ),
        );
        drop(w);
        // The evidence is rebuilt by replay.
        let mut w = reopen(&d);
        send(
            &mut w,
            Endpoint::Events,
            &post(
                "c",
                vec![
                    delete(8, "{T1}"),
                    // Added earlier in the same post: counted.
                    add(9, "{T2}", TEAMS),
                    delete(10, "{T2}"),
                    // Added only after the delete: warns.
                    delete(11, "{T3}"),
                    add(12, "{T3}", TEAMS),
                    // Changed anywhere in the post: warns.
                    add(13, "{T4}", TEAMS),
                    delete(14, "{T4}"),
                    event(2099, 15, "{T4}", Some(TEAMS), SVCHOST),
                ],
            ),
        );
        // Once changed, never the package's again. An add listed first but
        // logged after the delete does not vouch for it.
        send(
            &mut w,
            Endpoint::Events,
            &post(
                "d",
                vec![
                    add(16, "{T4}", TEAMS),
                    delete(17, "{T4}"),
                    add(19, "{T5}", TEAMS),
                    delete(18, "{T5}"),
                ],
            ),
        );
        drop(w);
        let f = frames(&d);
        let posts: Vec<Vec<Kind>> = f.iter().map(new_kinds).filter(|k| !k.is_empty()).collect();
        let fw = Kind::FirewallChanged;
        let gone = Kind::PackageRuleDeleted;
        let pkg = Kind::PackageRule;
        assert_eq!(
            posts,
            vec![
                vec![pkg, fw],
                vec![gone, fw, fw, fw, gone],
                vec![gone, pkg, gone, fw, pkg, pkg, fw, fw],
                vec![pkg, fw, pkg, fw],
            ]
        );
        assert_eq!(gone.disposition(), rules::Disposition::Count);
    }

    /// An event of a family judged by its own rule alone warns whatever the
    /// package history says, and makes no rule the package's, after a
    /// restart too.
    #[test]
    fn package_history_never_quiets_a_family_with_its_own_rule() {
        use crate::contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER};
        const TEAMS: &str = "C:\\Program Files\\WindowsApps\\MSTeams_25290.205.3863.3390_x64__8wekyb3d8bbwe\\ms-teams.exe";
        const PLAIN: (&str, &str) = ("RuleName", "Microsoft Teams");
        const THREATS: (&str, &str) = ("RuleName", "IPBan_EmergingThreats_0");
        const DEFENDER: (&str, &str) = ("ServiceName", "windefend");
        let event = |record: u32, rule: &str, add: bool, named: (&str, &str)| {
            let mut fields = vec![
                ("RuleId", rule),
                named,
                ("ModifyingUser", "S-1-5-18"),
                ("ModifyingApplication", "C:\\Windows\\System32\\svchost.exe"),
            ];
            if add {
                fields.push(("ApplicationPath", TEAMS));
            }
            serde_json::json!({
                "channel": FIREWALL_CHANNEL, "provider": FIREWALL_PROVIDER,
                "id": if add { 2097 } else { 2052 }, "record": record,
                "time": "2026-12-14T11:59:50Z", "level": 4, "fields": fields,
            })
        };
        let post = |id: &str, events: Vec<serde_json::Value>| {
            serde_json::json!({
                "id": id, "host": "qa", "sent": "2026-12-14T11:59:55Z", "sender": "s",
                "events": events,
            })
            .to_string()
        };
        let (mut w, d) = writer("ledger-package-family");
        let adds = vec![
            event(1, "{T}", true, PLAIN),
            event(2, "{E}", true, THREATS),
            event(3, "{D}", true, DEFENDER),
        ];
        send(&mut w, Endpoint::Events, &post("a", adds));
        // Each in a post of its own, after a restart.
        for (i, (rule, named)) in [
            ("{E}", PLAIN),
            ("{D}", PLAIN),
            ("{T}", THREATS),
            // Neither took the rule from the package.
            ("{T}", PLAIN),
            // IPBan's other names have no such rule: an ordinary event.
            ("{T}", ("RuleName", "IPBan_Block_0")),
        ]
        .into_iter()
        .enumerate()
        {
            drop(w);
            w = reopen(&d);
            let i = u32::try_from(i).expect("an index");
            let gone = event(4 + i, rule, false, named);
            send(
                &mut w,
                Endpoint::Events,
                &post(&format!("b{i}"), vec![gone]),
            );
        }
        // And within one post, wherever the add is.
        let one = vec![
            event(20, "{F}", true, THREATS),
            event(21, "{F}", false, PLAIN),
            event(22, "{G}", true, PLAIN),
            event(23, "{G}", false, THREATS),
        ];
        send(&mut w, Endpoint::Events, &post("c", one));
        drop(w);
        let kinds: Vec<Vec<Kind>> = frames(&d)
            .iter()
            .map(new_kinds)
            .filter(|k| !k.is_empty())
            .collect();
        let (fw, pkg) = (Kind::FirewallChanged, Kind::PackageRule);
        let gone = Kind::PackageRuleDeleted;
        assert_eq!(
            kinds,
            vec![
                vec![pkg, fw, fw],
                vec![fw],
                vec![fw],
                vec![fw],
                vec![gone],
                vec![gone],
                vec![fw, fw, pkg, fw],
            ]
        );
    }

    /// A program putting its rule back (kvakk#53) and a rule disabled
    /// (kvakk#63), with what is known of the rules rebuilt by replay.
    #[test]
    fn a_rule_put_back_or_closed_is_counted_across_posts_and_restarts() {
        use crate::contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER};
        let post = |id: &str, events: &[(u32, u32, &str, &str)]| {
            let events: Vec<_> = events
                .iter()
                .map(|&(number, record, rule, active)| {
                    let mut fields = vec![
                        ("RuleId", rule),
                        ("RuleName", "Tailscale-In"),
                        ("ModifyingUser", "S-1-5-18"),
                        ("ModifyingApplication", "C:\\Windows\\System32\\netsh.exe"),
                    ];
                    if number != 2006 {
                        fields.extend([("Direction", "1"), ("Action", "3")]);
                        fields.extend([("Active", active), ("Flags", active)]);
                    }
                    serde_json::json!({
                        "channel": FIREWALL_CHANNEL, "provider": FIREWALL_PROVIDER,
                        "id": number, "record": record, "time": "2026-12-14T11:59:50Z",
                        "level": 4, "fields": fields,
                    })
                })
                .collect();
            serde_json::json!({
                "id": id, "host": "qa", "sent": "2026-12-14T11:59:55Z", "sender": "s",
                "events": events,
            })
            .to_string()
        };
        let (mut w, d) = writer("ledger-firewall");
        send(
            &mut w,
            Endpoint::Events,
            &post("a", &[(2097, 1, "{A}", "1")]),
        );
        let mut w = {
            drop(w);
            reopen(&d)
        };
        send(
            &mut w,
            Endpoint::Events,
            &post("b", &[(2006, 2, "{A}", "")]),
        );
        let mut w = {
            drop(w);
            reopen(&d)
        };
        let back = post("c", &[(2097, 3, "{B}", "1"), (2099, 4, "{B}", "0")]);
        send(&mut w, Endpoint::Events, &back);
        send(
            &mut w,
            Endpoint::Events,
            &post("d", &[(2099, 5, "{B}", "1")]),
        );
        // Removed from the watch and back, the host has no rules known.
        w.index.purge("qa");
        send(
            &mut w,
            Endpoint::Events,
            &post("e", &[(2006, 6, "{B}", "")]),
        );
        drop(w);
        let kinds: Vec<Vec<Kind>> = frames(&d)
            .iter()
            .map(new_kinds)
            .filter(|k| !k.is_empty())
            .collect();
        let (warned, narrowed) = (Kind::FirewallChanged, Kind::FirewallNarrowed);
        assert_eq!(
            kinds,
            vec![
                vec![warned],
                vec![narrowed],
                vec![Kind::FirewallRestored, narrowed],
                vec![warned],
                vec![warned],
            ]
        );
        for kind in [narrowed, Kind::FirewallRestored] {
            assert_eq!(kind.disposition(), rules::Disposition::Count);
        }
    }

    const SERVICE: &str = "C:\\Program Files\\Agent\\service.exe";
    const MSIEXEC: &str = "C:\\Windows\\System32\\msiexec.exe";

    /// A firewall rule event a program writes as SYSTEM: a delete, or an add
    /// that leaves the rule with a direction, an action and ports.
    struct FwEvent {
        rule: String,
        name: String,
        by: &'static str,
        left: Option<(&'static str, &'static str, &'static str)>,
    }

    fn deleted(rule: &str, name: &str, by: &'static str) -> FwEvent {
        let (rule, name) = (rule.to_owned(), name.to_owned());
        FwEvent {
            rule,
            name,
            by,
            left: None,
        }
    }

    fn added(
        rule: &str,
        name: &str,
        by: &'static str,
        left: (&'static str, &'static str, &'static str),
    ) -> FwEvent {
        FwEvent {
            left: Some(left),
            ..deleted(rule, name, by)
        }
    }

    const INBOUND: (&str, &str, &str) = ("1", "3", "443");
    const OUTBOUND: (&str, &str, &str) = ("2", "3", "*");

    /// A post of such events, their records from `record` on, each so many
    /// seconds after 11:50.
    fn fw_post(record: usize, events: &[(i64, FwEvent)]) -> String {
        use crate::contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER};
        let start = crate::time::parse("2026-12-14T11:50:00Z").expect("time");
        let events: Vec<_> = events
            .iter()
            .enumerate()
            .map(|(i, (seconds, e))| {
                let mut fields = vec![
                    ("RuleId", e.rule.as_str()),
                    ("RuleName", e.name.as_str()),
                    ("ModifyingUser", "S-1-5-18"),
                    ("ModifyingApplication", e.by),
                ];
                if let Some((direction, action, ports)) = e.left {
                    fields.extend([("ApplicationPath", SERVICE), ("Active", "1")]);
                    fields.extend([("Flags", "1"), ("Direction", direction)]);
                    fields.extend([("Action", action), ("LocalPorts", ports)]);
                }
                serde_json::json!({
                    "channel": FIREWALL_CHANNEL, "provider": FIREWALL_PROVIDER,
                    "id": if e.left.is_some() { 2097 } else { 2052 },
                    "record": record + i, "level": 4, "fields": fields,
                    "time": crate::time::rfc3339(start + ticks_from_seconds(*seconds)),
                })
            })
            .collect();
        serde_json::json!({
            "id": format!("fw{record}"), "host": "qa", "sent": "2026-12-14T11:59:55Z",
            "sender": "s", "events": events,
        })
        .to_string()
    }

    /// The messages of a frame as the phone gets them.
    fn messages(f: &Frame) -> Vec<String> {
        publish::render(f, &[7; 16], &str::to_owned)
            .iter()
            .map(|p| p.message.clone())
            .collect()
    }

    /// What the digest would count of `qa`'s firewall events today: those that
    /// warned, those replaced, and the deletes undone.
    fn fw_counts(w: &Writer) -> [u32; 3] {
        let slot = crate::time::parse("2026-12-15T06:00:00Z").expect("time");
        let (digest, _) = w.digest(slot, 0, slot, false);
        let qa = digest.hosts.iter().find(|h| h.host == "qa").expect("qa");
        [
            Kind::FirewallChanged,
            Kind::FirewallReplaced,
            Kind::FirewallUndone,
        ]
        .map(|kind| {
            let row = qa.events.iter().find(|(k, _)| *k == kind);
            row.map_or(0, |&(_, n)| n)
        })
    }

    /// The posts of one update of a product (kvakk#75), whose rules had the
    /// IDs of `old` and get those of `new`: its service deletes its four, the
    /// installer replaces five, and the service adds its four, deletes them
    /// and adds them again, the last adds in a post of their own.
    fn update(record: usize, at: i64, old: &str, new: &str) -> Vec<String> {
        let id = |of: &str, i: usize| format!("{{{of}{i}}}");
        let left = |i: usize| if i == 0 { INBOUND } else { OUTBOUND };
        let service = |i: usize| format!("Agent service {i}");
        let port = |i: usize| format!("Agent port {i}");
        let gone = |of: &str, at: i64| -> Vec<_> {
            (0..4)
                .map(|i| (at, deleted(&id(of, i), &service(i), SERVICE)))
                .collect()
        };
        let back = |of: &str, at: i64| -> Vec<_> {
            (0..4)
                .map(|i| (at, added(&id(of, i), &service(i), SERVICE, left(i))))
                .collect()
        };
        let between = format!("{new}-");
        let mut middle: Vec<_> = (4..9)
            .flat_map(|i| {
                [
                    (at + 203, deleted(&id(old, i), &port(i), MSIEXEC)),
                    (at + 203, added(&id(new, i), &port(i), MSIEXEC, INBOUND)),
                ]
            })
            .collect();
        middle.extend(back(&between, at + 252));
        middle.extend(gone(&between, at + 255));
        vec![
            fw_post(record, &gone(old, at)),
            fw_post(record + 4, &middle),
            fw_post(record + 22, &back(new, at + 285)),
        ]
    }

    /// A product updating itself: the first time one warning for each rule
    /// that kvakk had no report of, the next time nothing.
    #[test]
    fn a_product_replacing_its_rules_warns_once_a_rule_and_then_never() {
        let d = dir("ledger-fw-update");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        watch_qa(&mut w);
        for body in update(1, 0, "A", "B") {
            send(&mut w, Endpoint::Events, &body);
            // Across a restart of kvakk each time.
            drop(w);
            w = timed(&d, crate::timing::DEFAULT, &clock);
        }
        let f = &frames(&d)[1..];
        let said: Vec<Vec<String>> = f.iter().map(messages).collect();
        assert_eq!(said[0], Vec::<String>::new());
        assert_eq!(said[1].iter().map(|m| m.lines().count()).sum::<usize>(), 9);
        assert_eq!(said[1].len(), 2);
        assert_eq!(
            said[1][0].lines().next(),
            Some(
                "firewall rule deleted and one of its name added, what the old one did is not \
                 known, Agent port 4, enabled, inbound, allow, \
                 program C:\\Program Files\\Agent\\service.exe, ports 443, \
                 by C:\\Windows\\System32\\msiexec.exe, as S-1-5-18"
            )
        );
        assert_eq!(said[2], Vec::<String>::new());
        assert_eq!(f[1].dedup.resolved.len(), 4);
        assert_eq!(f[2].dedup.resolved.len(), 3);
        assert_eq!(fw_counts(&w), [0, 9, 12]);
        // Nothing is left to page.
        clock.store(noon() + crate::time::TICKS_PER_HOUR, Ordering::Relaxed);
        w.settle();
        let settled = frames(&d).split_off(4);
        let about = |f: &[Frame]| f.iter().flat_map(messages).any(|m| m.contains("firewall"));
        assert!(!about(&settled));
        for body in update(101, 300, "B", "C") {
            send(&mut w, Endpoint::Events, &body);
        }
        clock.store(noon() + 90 * TICKS_PER_MINUTE, Ordering::Relaxed);
        w.settle();
        assert!(!about(&frames(&d)[4..]));
        assert_eq!(fw_counts(&w), [0, 9, 18]);
        assert!(!w.health.is_poisoned());
    }

    /// What must still warn, and when.
    #[test]
    fn a_rule_that_stays_deleted_or_opens_something_warns() {
        let start = |name: &str, events: &[(i64, FwEvent)]| {
            let d = dir(name);
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            watch_qa(&mut w);
            send(&mut w, Endpoint::Events, &fw_post(1, events));
            (d, clock, w)
        };
        let last = |d: &std::path::Path| messages(frames(d).last().expect("a frame"));
        let out = |rule: &str| added(rule, "Agent out", SERVICE, OUTBOUND);
        let gone = |rule: &str| deleted(rule, "Agent out", SERVICE);

        // An outbound rule that stays deleted: at the deadline, and not before.
        let (d, clock, mut w) = start("ledger-fw-stays", &[(0, out("{A}"))]);
        send(&mut w, Endpoint::Events, &fw_post(11, &[(60, gone("{A}"))]));
        assert_eq!(last(&d), Vec::<String>::new());
        clock.store(noon() + crate::dedup::FIREWALL_HOLD, Ordering::Relaxed);
        w.settle();
        assert_eq!(frames(&d).len(), 3);
        clock.store(noon() + crate::dedup::FIREWALL_HOLD + 1, Ordering::Relaxed);
        w.settle();
        assert_eq!(
            last(&d),
            [
                "firewall rule deleted, Agent out, by C:\\Program Files\\Agent\\service.exe, \
                 at 2026-12-14 11:51 UTC, not reported put back within 15 minutes"
            ]
        );
        assert_eq!(fw_counts(&w), [2, 0, 0]);
        // It comes back too late: the page stands.
        send(&mut w, Endpoint::Events, &fw_post(21, &[(90, out("{B}"))]));
        assert_eq!(fw_counts(&w), [2, 0, 0]);
        assert!(!w.health.is_poisoned());

        // A block rule at once, though a new one of its name follows, and a
        // new rule for a port beside a replacement.
        let block = |rule: &str| added(rule, "Agent block", SERVICE, ("1", "2", "*"));
        let (d, _, mut w) = start("ledger-fw-block", &[(0, block("{A}"))]);
        let events = [
            (60, deleted("{A}", "Agent block", SERVICE)),
            (61, block("{B}")),
            (62, added("{N}", "New port", SERVICE, INBOUND)),
        ];
        send(&mut w, Endpoint::Events, &fw_post(11, &events));
        let [said] = &last(&d)[..] else {
            panic!("one message")
        };
        let said: Vec<&str> = said.lines().collect();
        assert_eq!(said.len(), 2);
        assert!(said[0].starts_with("firewall rule deleted, Agent block"));
        assert!(said[1].starts_with("firewall rule added, New port, enabled, inbound, allow"));

        // A rule never reported, deleted by a program that says too little.
        let netsh = "C:\\Windows\\System32\\netsh.exe";
        let (d, _, w) = start("ledger-fw-netsh", &[(0, deleted("{A}", "X", netsh))]);
        assert_eq!(last(&d).len(), 1);
        assert_eq!(fw_counts(&w), [1, 0, 0]);
    }

    /// A hold is of one delete: the ID back as another rule, or deleted again,
    /// ends it, and only the answer to that delete resolves it, whatever the
    /// times.
    #[test]
    fn a_held_delete_ends_or_is_answered_by_itself_alone() {
        let out = |rule: &str| added(rule, "Agent out", SERVICE, OUTBOUND);
        let gone = |rule: &str| deleted(rule, "Agent out", SERVICE);
        let run = |name: &str, posts: &[&[(i64, FwEvent)]]| {
            let d = dir(name);
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            watch_qa(&mut w);
            for (i, events) in posts.iter().enumerate() {
                send(&mut w, Endpoint::Events, &fw_post(10 * i + 1, events));
                assert!(!w.health.is_poisoned(), "{name} {i}");
                drop(w);
                w = timed(&d, crate::timing::DEFAULT, &clock);
            }
            (w, frames(&d).split_off(1))
        };
        // Back under its own ID as another rule.
        let other = added("{A}", "Agent out", SERVICE, ("2", "3", "1"));
        let (w, f) = run(
            "ledger-fw-other",
            &[&[(0, out("{A}"))], &[(1, gone("{A}"))], &[(2, other)]],
        );
        assert_eq!((f[2].dedup.ended.len(), f[2].dedup.resolved.len()), (1, 0));
        let said = messages(&f[2]).join("\n");
        assert_eq!(said.lines().count(), 2);
        assert!(said.contains("11:50 UTC, and nothing shows that it was put back\n"));
        assert_eq!(fw_counts(&w), [3, 0, 0]);
        // Deleted once more, at the very same time, then answered: the first
        // delete has warned by then, and the second counted in its window.
        let (w, f) = run(
            "ledger-fw-twice",
            &[
                &[(0, out("{A}"))],
                &[(1, gone("{A}"))],
                &[(1, gone("{A}"))],
                &[(2, out("{B}"))],
            ],
        );
        assert_eq!(f[2].dedup.ended.len(), 1);
        assert_eq!(messages(&f[2]).len(), 1);
        assert!(f[3].dedup.resolved.is_empty());
        assert_eq!(fw_counts(&w), [3, 1, 0]);
        // Put back and deleted again in one post: the first is answered, and
        // the second waits in its turn.
        let (w, f) = run(
            "ledger-fw-again",
            &[
                &[(0, out("{A}"))],
                &[(1, gone("{A}"))],
                &[(2, out("{A}")), (3, gone("{A}"))],
                &[(4, out("{A}"))],
            ],
        );
        assert_eq!((f[2].dedup.resolved.len(), f[2].dedup.holds.len()), (1, 1));
        assert_eq!(f[3].dedup.resolved.len(), 1);
        assert!(f[1..].iter().all(|f| messages(f).is_empty()));
        assert_eq!(fw_counts(&w), [1, 0, 2]);
    }

    /// Put back, and then deleted by a user in the same post: the first delete
    /// is answered, and the second warns as what it is.
    #[test]
    fn a_users_delete_after_an_answer_warns_by_itself() {
        let out = |rule: &str| added(rule, "Agent out", SERVICE, OUTBOUND);
        let gone = |rule: &str| deleted(rule, "Agent out", SERVICE);
        let d = dir("ledger-fw-user");
        let mut w = reopen(&d);
        send(&mut w, Endpoint::Events, &fw_post(1, &[(0, out("{A}"))]));
        send(&mut w, Endpoint::Events, &fw_post(11, &[(1, gone("{A}"))]));
        let then = fw_post(21, &[(2, out("{A}")), (3, gone("{A}"))]);
        let mut then: serde_json::Value = serde_json::from_str(&then).expect("json");
        then["events"][1]["fields"][2][1] = "S-1-5-21-1-2-3-1001".into();
        send(&mut w, Endpoint::Events, &then.to_string());
        assert!(!w.health.is_poisoned());
        drop(w);
        let f = frames(&d);
        assert_eq!(new_kinds(&f[1]), vec![Kind::FirewallDeleteHeld]);
        assert_eq!((f[2].dedup.resolved.len(), f[2].dedup.ended.len()), (1, 0));
        assert_eq!(
            messages(&f[2]),
            [
                "firewall rule deleted, Agent out, by C:\\Program Files\\Agent\\service.exe, \
                 as S-1-5-21-1-2-3-1001"
            ]
        );
        assert!(reopen(&d).settle().is_some());
    }

    /// Whatever puts the history in doubt leaves a held delete to warn, and
    /// the store goes on.
    #[test]
    fn a_held_delete_outlives_a_hole_and_warns() {
        let gone = |rule: &str| deleted(rule, "Agent", MSIEXEC);
        let malformed = |body: String| {
            let mut post: serde_json::Value = serde_json::from_str(&body).expect("json");
            post["events"]
                .as_array_mut()
                .expect("events")
                .push(1.into());
            post.to_string()
        };
        let add = |rule: &str| added(rule, "Agent", MSIEXEC, INBOUND);
        for (name, then, ended) in [
            // No answer counts in the post with the hole, or after it.
            ("ledger-fw-hole", fw_post(11, &[(2, add("{B}"))]), 0),
            // The same rule deleted again: under the hold's key.
            ("ledger-fw-hole-key", fw_post(11, &[(2, gone("{A}"))]), 1),
        ] {
            let d = dir(name);
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            send(&mut w, Endpoint::Events, &fw_post(1, &[(1, gone("{A}"))]));
            assert_eq!(new_kinds(&frames(&d)[0]), vec![Kind::FirewallDeleteHeld]);
            send(&mut w, Endpoint::Events, &malformed(then));
            assert_eq!(frames(&d)[1].dedup.ended.len(), ended, "{name}");
            // Seen again after the hole, which is dated as the post was sent.
            let late = [(596, gone("{A}")), (597, add("{A}"))];
            send(&mut w, Endpoint::Events, &fw_post(21, &late));
            assert!(!w.health.is_poisoned(), "{name}");
            clock.store(noon() + crate::dedup::FIREWALL_HOLD + 1, Ordering::Relaxed);
            w.settle();
            let deletes = frames(&d)
                .iter()
                .flat_map(messages)
                .filter(|m| m.contains("firewall rule deleted, Agent, by"))
                .count();
            assert_eq!(deletes, 1, "{name}");
            drop(w);
            assert!(timed(&d, crate::timing::DEFAULT, &clock).settle().is_some());
        }
    }

    /// A client holds nothing, and one that was a server still ends or
    /// resolves what it held.
    #[test]
    fn a_client_holds_no_delete_but_settles_what_it_held() {
        let watch = |class| Record::Watch(vec![Watched::legacy("qa", class)]);
        let out = |rule: &str| added(rule, "Agent out", SERVICE, OUTBOUND);
        let gone = |rule: &str| deleted(rule, "Agent out", SERVICE);
        let start = |name: &str| {
            let d = dir(name);
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            watch_qa(&mut w);
            let both = [(0, out("{A}")), (1, gone("{A}")), (2, out("{B}"))];
            send(&mut w, Endpoint::Events, &fw_post(1, &both));
            (d, w)
        };
        let (d, mut w) = start("ledger-fw-client");
        assert!(w.commit(watch(Class::Client), noon(), &[]).is_ok());
        send(&mut w, Endpoint::Events, &fw_post(11, &[(3, gone("{B}"))]));
        let f = frames(&d);
        let f = f.last().expect("a frame");
        assert_eq!(new_kinds(f), vec![Kind::FirewallChanged]);
        assert!(f.dedup.holds.is_empty() && messages(f).is_empty());
        for (name, then, settled) in [
            ("ledger-fw-client-back", out("{C}"), (1, 0)),
            ("ledger-fw-client-again", gone("{B}"), (0, 1)),
        ] {
            let (d, mut w) = start(name);
            send(&mut w, Endpoint::Events, &fw_post(11, &[(3, gone("{B}"))]));
            assert!(w.commit(watch(Class::Client), noon(), &[]).is_ok());
            send(&mut w, Endpoint::Events, &fw_post(21, &[(4, then)]));
            assert!(!w.health.is_poisoned());
            let f = frames(&d);
            let dedup = &f.last().expect("a frame").dedup;
            assert_eq!((dedup.resolved.len(), dedup.ended.len()), settled, "{name}");
        }
    }

    /// No host has more deletes held than one post can end, and replay takes a
    /// resolution only with an add at its time for each.
    #[test]
    fn held_deletes_are_bounded_and_each_resolution_has_its_add() {
        const HELD: usize = crate::dedup::FIREWALL_HOLDS;
        let id = |i: usize| format!("{{{i:03}}}");
        let name = |i: usize| format!("Agent {i:03}");
        let all = |n: usize| -> Vec<(i64, FwEvent)> {
            (0..n)
                .map(|i| (1, deleted(&id(i), &name(i), SERVICE)))
                .collect()
        };
        let d = dir("ledger-fw-many");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        send(&mut w, Endpoint::Events, &fw_post(1, &all(HELD + 3)));
        w.settle();
        let f = frames(&d);
        let Record::GapPages(pages) = &f[1].record else {
            panic!("pages")
        };
        assert_eq!(pages.len(), 3);
        assert_eq!(w.index.windows.firewall_holds("qa").count(), HELD);
        // Every one is deleted again: they all end in that post's frame.
        send(&mut w, Endpoint::Events, &fw_post(101, &all(HELD)));
        assert!(!w.health.is_poisoned());
        assert_eq!(frames(&d)[2].dedup.ended.len(), HELD);
        assert_eq!(w.index.windows.firewall_holds("qa").count(), 0);
        drop(w);
        assert!(timed(&d, crate::timing::DEFAULT, &clock).settle().is_some());

        let d = dir("ledger-fw-forged");
        let mut w = reopen(&d);
        send(&mut w, Endpoint::Events, &fw_post(1, &all(2)));
        let back: Vec<_> = (0..2)
            .map(|i| (2, added(&id(i + 9), &name(i), SERVICE, OUTBOUND)))
            .collect();
        send(&mut w, Endpoint::Events, &fw_post(11, &back));
        drop(w);
        let mut f = frames(&d);
        let post = f.pop().expect("the post");
        assert_eq!(post.dedup.resolved.len(), 2);
        let mut index = Index::default();
        index.apply(&f[0]).expect("replays");
        let forge = |change: &dyn Fn(&mut Frame)| {
            let bytes = post.encode(usize::MAX).expect("encode");
            let mut forged = Frame::decode(&bytes).expect("decode");
            change(&mut forged);
            index.check(&forged).is_err()
        };
        assert!(!forge(&|_| ()));
        assert!(forge(&|f| f.dedup.resolved[0].after += 1));
        // One of the two is no add of its own any more.
        assert!(forge(&|f| {
            if let Record::Post(p) = &mut f.record
                && let Outcome::Accepted { detail, .. } = &mut p.outcome
                && let Detail::Events(v) = &mut **detail
            {
                v[1] = Verdict::Known;
                f.dedup.marks.pop();
            }
        }));
    }

    /// A host with nothing stored of it yet: its first events post is its own
    /// history, for its firewall rules as for its services.
    #[test]
    fn a_hosts_first_post_is_judged_by_what_it_holds() {
        use crate::contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER};
        let rule = [
            ("RuleId", "{A}"),
            ("Direction", "1"),
            ("Action", "3"),
            ("Active", "1"),
            ("Flags", "1"),
        ];
        let events: Vec<_> = [(2097, 1, &rule[..]), (2006, 2, &rule[..1])]
            .into_iter()
            .map(|(id, record, fields)| {
                serde_json::json!({
                    "channel": FIREWALL_CHANNEL, "provider": FIREWALL_PROVIDER,
                    "id": id, "record": record, "time": "2026-12-14T11:59:50Z",
                    "level": 4, "fields": fields,
                })
            })
            .collect();
        let body = serde_json::json!({
            "id": "a", "host": "qa", "sent": "2026-12-14T11:59:55Z", "sender": "s",
            "events": events,
        });
        let (mut w, d) = writer("ledger-first-post");
        send(&mut w, Endpoint::Events, &body.to_string());
        drop(w);
        assert_eq!(
            new_kinds(&frames(&d)[0]),
            vec![Kind::FirewallChanged, Kind::FirewallNarrowed]
        );
    }

    #[test]
    fn linked_tokens_notify_or_count_once_across_posts_and_restarts() {
        let event = |record: u32, user: &str, own: &str, linked: &str, time: &str| {
            serde_json::json!({
                "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
                "id": 4624, "record": record, "time": format!("2026-12-15T08:00:{time}Z"), "level": 4,
                "fields": [["LogonType", "10"], ["TargetDomainName", "TESTDOMAIN02"],
                           ["TargetUserName", user], ["TargetLogonId", own],
                           ["TargetLinkedLogonId", linked], ["IpAddress", "192.0.2.5"]]
            })
        };
        let post = |id: &str, events: Vec<serde_json::Value>| {
            serde_json::json!({
                "id": id, "host": "qa", "sent": "2026-12-10T20:14:05Z", "sender": "s",
                "events": events,
            })
            .to_string()
        };
        let (mut w, d) = writer("ledger-linked");
        let first = event(1, "a", "0xA", "0xb", "00.9999999");
        let second = event(2, "a", "0xB", "0x0a", "01");
        send(&mut w, Endpoint::Events, &post("a", vec![first.clone()]));
        drop(w);
        let mut w = reopen(&d);
        send(
            &mut w,
            Endpoint::Events,
            &post(
                "b",
                vec![
                    first,
                    second.clone(),
                    event(3, "userb", "0xb", "0xa", "01"),
                    event(4, "userb", "0xa", "0xb", "01"),
                ],
            ),
        );
        drop(w);
        let mut w = reopen(&d);
        send(
            &mut w,
            Endpoint::Events,
            &post(
                "c",
                vec![
                    second,
                    // The first pair is consumed. None of these can silence a notice.
                    event(5, "a", "0xb", "0xa", "01"),
                    event(6, "other", "0xa", "0xb", "01"),
                    event(7, "a", "0xa", "0xc", "01"),
                    event(8, "a", "0xa", "0xb", "03"),
                    event(9, "a", "0x0", "0xb", "01"),
                    event(10, "a", "0xb", "0x0", "01"),
                ],
            ),
        );
        drop(w);
        let f = frames(&d);
        assert_eq!(new_kinds(&f[0]), vec![Kind::Logon]);
        assert_eq!(
            new_kinds(&f[1]),
            vec![Kind::LinkedLogon, Kind::StaffLogon, Kind::LinkedLogon]
        );
        assert_eq!(new_kinds(&f[2]), vec![Kind::Logon; 6]);
        assert_eq!(Kind::LinkedLogon.disposition(), rules::Disposition::Store);
        assert_eq!(
            f.iter()
                .map(|x| crate::text::alerts(x).len())
                .collect::<Vec<_>>(),
            vec![1, 0, 6]
        );
    }

    /// A 4624 of `t` (7 or 10) by LAB\\adm from `ip`, or a 4778 for `t` 0,
    /// at `ms` milliseconds; `ids` its own and linked logon IDs.
    fn adm(record: u32, t: u32, ip: &str, ms: u32, ids: (&str, &str)) -> serde_json::Value {
        let t = t.to_string();
        let fields = if t == "0" {
            serde_json::json!([
                ["AccountName", "adm"],
                ["AccountDomain", "LAB"],
                ["ClientName", "pc"],
                ["ClientAddress", ip]
            ])
        } else {
            serde_json::json!([
                ["LogonType", t],
                ["TargetDomainName", "LAB"],
                ["TargetUserName", "adm"],
                ["IpAddress", ip],
                ["TargetLogonId", ids.0],
                ["TargetLinkedLogonId", ids.1]
            ])
        };
        serde_json::json!({
            "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
            "id": if t == "0" { 4778 } else { 4624 }, "record": record,
            "time": format!("2026-12-15T08:00:{:02}.{:03}Z", ms / 1000, ms % 1000),
            "level": 4, "fields": fields,
        })
    }

    /// Posts each step's events as `qa`, judged by its rules, the writer
    /// reopened after each.
    fn restarted_between(
        mut w: Writer,
        d: &std::path::Path,
        steps: Vec<(crate::site::HostRules, Vec<serde_json::Value>)>,
    ) {
        for (i, (rules, events)) in steps.into_iter().enumerate() {
            let body = serde_json::json!({
                "id": format!("p{i}"), "host": "qa", "sent": "2026-12-10T20:14:05Z",
                "sender": "s", "events": events,
            })
            .to_string();
            let p = content::prepare(
                Endpoint::Events,
                &parse_object(body.as_bytes()).expect("object"),
                &rules,
            );
            w.post(
                "qa".to_owned(),
                Endpoint::Events,
                body.into_bytes(),
                p,
                &Via::Token,
            );
            drop(w);
            w = reopen(d);
        }
    }

    /// The config may be edited while half a logon is still to come. How it
    /// spells the account does not matter; whether it lists it does.
    #[test]
    fn a_respelled_entry_splits_no_logon_and_a_changed_one_does() {
        use crate::logins::tests::known;
        const Y: &str = "192.0.2.5";
        let staff = |a: &str| known(&[a], &[]);
        let source = |a: &str| known(&[], &[(a, Y)]);
        let (counted, listed, linked) = (Kind::StaffLogon, Kind::KnownLogon, Kind::LinkedLogon);
        // The rules at each half, then the kinds and digest rows. The same
        // IDs come once more, after a restart: the pair is spent.
        for (name, first, second, kinds, rows) in [
            (
                "ledger-respelled-staff",
                staff("LAB\\adm"),
                staff("lab\\ADM"),
                [counted, linked, counted],
                vec![("LAB\\adm", 1), ("lab\\ADM", 1)],
            ),
            (
                "ledger-respelled-known",
                source("LAB\\adm"),
                source("lab\\ADM"),
                [listed, linked, listed],
                vec![
                    ("LAB\\adm from 192.0.2.5", 1),
                    ("lab\\ADM from 192.0.2.5", 1),
                ],
            ),
            (
                "ledger-staff-turned-known",
                staff("LAB\\adm"),
                source("LAB\\adm"),
                [counted, listed, listed],
                vec![("LAB\\adm", 1), ("LAB\\adm from 192.0.2.5", 2)],
            ),
            (
                "ledger-staff-turned-unlisted",
                staff("LAB\\adm"),
                staff("LAB\\other"),
                [counted, Kind::Logon, Kind::Logon],
                vec![("LAB\\adm", 1)],
            ),
        ] {
            let rules = |l: &crate::logins::Logins| {
                crate::site::HostRules::with(l.clone(), Vec::new(), None)
            };
            let (mut w, d) = server_01_writer(name);
            w.start(|| Ok([1; 16])).expect("start");
            restarted_between(
                w,
                &d,
                vec![
                    (rules(&first), vec![adm(1, 10, Y, 0, ("0xa", "0xb"))]),
                    (rules(&second), vec![adm(2, 10, Y, 100, ("0xb", "0xa"))]),
                    (rules(&second), vec![adm(3, 10, Y, 200, ("0xb", "0xa"))]),
                ],
            );
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon() + TICKS_PER_DAY));
            timed(&d, crate::timing::DEFAULT, &clock).settle();
            let f = frames(&d);
            let judged: Vec<Kind> = f.iter().flat_map(new_kinds).collect();
            assert_eq!(judged, kinds, "{name}");
            let mut counts: Vec<_> = f
                .iter()
                .filter_map(|f| match &f.record {
                    Record::Digest(d) => Some(&d.hosts),
                    _ => None,
                })
                .flatten()
                .flat_map(|h| h.staff.iter().chain(&h.known))
                .map(|r| (r.account.as_str(), r.logons))
                .collect();
            counts.sort_unstable();
            assert_eq!(counts, rows, "{name}");
        }
    }

    /// Two halves an older kvakk counted apart, for a respelled entry, are
    /// not paired by reading its store: each is still a candidate.
    #[test]
    fn replay_never_pairs_halves_stored_as_two_logons() {
        const Y: &str = "192.0.2.5";
        let rules = |a: &str| {
            let logins = crate::logins::tests::known(&[a], &[]);
            crate::site::HostRules::with(logins, Vec::new(), None)
        };
        let (w, d) = writer("ledger-historical-halves");
        restarted_between(
            w,
            &d,
            vec![
                (rules("LAB\\adm"), vec![adm(1, 10, Y, 0, ("0xa", "0xb"))]),
                (rules("lab\\ADM"), vec![adm(2, 10, Y, 100, ("0xb", "0xa"))]),
            ],
        );
        let mut index = Index::default();
        let mut halves = Vec::new();
        for mut f in frames(&d) {
            if let Record::Post(p) = &mut f.record
                && let Outcome::Accepted { detail, .. } = &mut p.outcome
                && let Detail::Events(verdicts) = &mut **detail
            {
                for v in verdicts.iter_mut() {
                    if let Verdict::New(e) = v {
                        e.kind = Kind::StaffLogon;
                    }
                }
                halves.extend(crate::logins::tokens(verdicts, &p.body));
            }
            index.apply(&f).expect("applies");
        }
        assert_eq!(halves.len(), 2);
        // A half pairs with the other one, so both are there.
        for (_, half) in halves {
            assert!(index.links["qa"].clone().pair(half));
        }
    }

    #[test]
    fn a_respelled_known_logon_backs_each_reconnect_once() {
        const Y: &str = "192.0.2.5";
        let none = ("0x1", "0x0");
        let rules = |a: &str| {
            crate::site::HostRules::with(
                crate::logins::tests::known(&[], &[(a, Y)]),
                Vec::new(),
                None,
            )
        };
        let (w, d) = writer("ledger-respelled-reconnects");
        restarted_between(
            w,
            &d,
            vec![
                // One unlock, counted on, and its late half.
                (
                    rules("LAB\\adm"),
                    vec![
                        adm(1, 7, Y, 0, ("0xa", "0xb")),
                        adm(2, 0, Y, 0, none),
                        adm(3, 7, Y, 20_000, none),
                    ],
                ),
                (
                    rules("lab\\adm"),
                    vec![
                        adm(4, 7, Y, 1_000, ("0xb", "0xa")),
                        adm(5, 0, Y, 3_000, none),
                        // An unlock stored under the old spelling.
                        adm(6, 0, Y, 20_500, none),
                    ],
                ),
                (rules("LAB\\ADM"), vec![adm(7, 0, Y, 20_500, none)]),
            ],
        );
        let kinds: Vec<_> = frames(&d).iter().map(new_kinds).collect();
        let (notice, known, unlock) = (Kind::Logon, Kind::KnownLogon, Kind::KnownUnlock);
        assert_eq!(
            kinds,
            [
                vec![unlock, known, unlock],
                vec![unlock, notice, known],
                vec![notice],
            ]
        );
    }

    /// The new kinds of each post, the writer reopened between posts, and
    /// the texts alerted.
    fn judged(name: &str, posts: Vec<Vec<serde_json::Value>>) -> (Vec<Vec<Kind>>, Vec<String>) {
        let (w, d) = writer(name);
        let posts = posts.into_iter().map(|events| (fixed_rules(), events));
        restarted_between(w, &d, posts.collect());
        let f = frames(&d);
        (
            f.iter().map(new_kinds).filter(|k| !k.is_empty()).collect(),
            f.iter()
                .flat_map(crate::text::alerts)
                .map(|a| a.text)
                .collect(),
        )
    }

    #[test]
    fn a_known_logon_and_its_reconnects_are_counted_across_posts_and_restarts() {
        const Y: &str = "192.0.2.5";
        let none = ("0x1", "0x0");
        let (kinds, alerts) = judged(
            "ledger-known",
            vec![
                // A split-token logon counts once.
                vec![
                    adm(1, 10, Y, 0, ("0xa", "0xb")),
                    adm(2, 10, Y, 0, ("0xb", "0xa")),
                ],
                // The unlock first, in an earlier post, and its duplicate.
                vec![adm(3, 7, Y, 10_000, none)],
                vec![adm(3, 7, Y, 10_000, none), adm(4, 0, Y, 10_500, none)],
                // Two reconnects with an unlock each, in any order in a post.
                vec![
                    adm(5, 0, Y, 20_000, none),
                    adm(6, 7, Y, 20_100, none),
                    adm(7, 7, Y, 20_200, none),
                    adm(8, 0, Y, 20_300, none),
                ],
            ],
        );
        let (known, unlock) = (Kind::KnownLogon, Kind::KnownUnlock);
        assert_eq!(
            kinds,
            vec![
                vec![known, Kind::LinkedLogon],
                vec![unlock],
                vec![known],
                vec![known, unlock, unlock, known],
            ]
        );
        assert!(alerts.is_empty(), "{alerts:?}");
    }

    #[test]
    fn a_reconnect_only_claiming_a_known_source_notifies() {
        const Y: &str = "192.0.2.5";
        const Z: &str = "192.0.2.66";
        let none = ("0x1", "0x0");
        let (kinds, alerts) = judged(
            "ledger-known-claims",
            vec![
                // No unlock at all, then one too far away.
                vec![
                    adm(1, 0, Y, 0, none),
                    adm(2, 7, Y, 5_000, none),
                    adm(3, 0, Y, 8_000, none),
                ],
                // Its own unlock tells: both reconnects near it notify.
                vec![
                    adm(4, 7, Y, 20_000, none),
                    adm(5, 7, Z, 20_100, none),
                    adm(6, 0, Y, 20_200, none),
                    adm(7, 0, Y, 20_300, none),
                ],
                // A real unlock, but the client names another address.
                vec![adm(8, 7, Y, 30_000, none), adm(9, 0, Z, 30_100, none)],
                // A split token's late half is not a second unlock.
                vec![
                    adm(10, 7, Y, 40_000, ("0xa", "0xb")),
                    adm(11, 0, Y, 40_100, none),
                ],
                vec![
                    adm(12, 7, Y, 40_000, ("0xb", "0xa")),
                    adm(13, 0, Y, 40_200, none),
                ],
            ],
        );
        let (notice, known, unlock) = (Kind::Logon, Kind::KnownLogon, Kind::KnownUnlock);
        assert_eq!(
            kinds,
            vec![
                vec![notice, unlock, notice],
                vec![unlock, notice, notice, notice],
                vec![unlock, notice],
                vec![unlock, known],
                vec![unlock, notice],
            ]
        );
        assert_eq!(alerts.len(), 7);
        assert!(
            alerts
                .iter()
                .any(|t| t.contains("unlock or reconnect (LogonType 7)") && t.contains(Z)),
            "{alerts:?}"
        );
    }

    #[test]
    fn staff_logons_are_stored_under_their_entry_and_never_notify() {
        let event = |id: u32, record: u32, fields: serde_json::Value| {
            serde_json::json!({
                "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
                "id": id, "record": record, "time": "2026-12-15T08:00:00Z", "level": 4,
                "fields": fields,
            })
        };
        let body = serde_json::json!({
            "id": "s", "host": "qa", "sent": "2026-12-10T20:14:05Z", "sender": "s",
            "events": [
                event(4624, 1, serde_json::json!([
                    ["LogonType", "10"], ["TargetDomainName", "testdomain02"],
                    ["TargetUserName", "USERB"],
                ])),
                event(4778, 2, serde_json::json!([
                    ["AccountDomain", "TESTDOMAIN02"], ["AccountName", "userb"],
                ])),
                // The same name in another domain notifies.
                event(4624, 3, serde_json::json!([
                    ["LogonType", "10"], ["TargetDomainName", "TESTDOMAIN1"],
                    ["TargetUserName", "userb"],
                ])),
            ],
        })
        .to_string();
        let (mut w, d) = writer("ledger-staff");
        send(&mut w, Endpoint::Events, &body);
        drop(w);
        let f = frames(&d);
        assert_eq!(
            new_kinds(&f[0]),
            vec![Kind::StaffLogon, Kind::StaffLogon, Kind::Logon]
        );
        let Record::Post(p) = &f[0].record else {
            panic!("post")
        };
        let Some(Detail::Events(v)) = p.outcome.detail() else {
            panic!("events")
        };
        let Verdict::New(first) = &v[0] else {
            panic!("new")
        };
        assert_eq!(first.threat.as_deref(), Some("TESTDOMAIN02\\userb"));
        let alerts = crate::text::alerts(&f[0]);
        assert_eq!(alerts.len(), 1);
        assert!(
            alerts[0].text.contains("TargetDomainName TESTDOMAIN1"),
            "{}",
            alerts[0].text
        );
    }

    #[test]
    fn a_session_reconnect_notifies_with_its_account_and_client() {
        let body = serde_json::json!({
            "id": "r", "host": "qa", "sent": "2026-12-10T20:14:05Z", "sender": "s",
            "events": [{
                "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
                "id": 4778, "record": 9, "time": "2026-12-15T11:34:30Z", "level": 4,
                "fields": [
                    ["AccountName", "Administrator"], ["AccountDomain", "WIN"],
                    ["LogonID", "0x1"], ["SessionName", "RDP-Tcp#3"],
                    ["ClientName", "laptop"], ["ClientAddress", "192.0.2.7"],
                ],
            }],
        })
        .to_string();
        let (mut w, d) = writer("ledger-reconnect");
        send(&mut w, Endpoint::Events, &body);
        drop(w);
        let alerts = crate::text::alerts(&frames(&d)[0]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, rules::Severity::Notice);
        let t = &alerts[0].text;
        for part in [
            "session reconnected",
            "AccountName Administrator,",
            "at 2026-12-15T11:34:30Z",
            "SessionName RDP-Tcp#3",
            "ClientName laptop",
            "ClientAddress 192.0.2.7",
        ] {
            assert!(t.contains(part), "{part}: {t}");
        }
        assert!(!t.contains("LogonType"), "{t}");
    }

    #[test]
    fn an_ipban_rule_hash_seen_before_is_stored_only_across_posts_and_restarts() {
        let (mut w, d) = writer("ledger-ipban");
        // H1 warns; H1 again in the same post is a rewrite.
        send(
            &mut w,
            Endpoint::Events,
            &ipban_post("a", &[(1, "h1"), (2, "h1")]),
        );
        // H1 in a later post is a rewrite; H2 warns.
        send(
            &mut w,
            Endpoint::Events,
            &ipban_post("b", &[(3, "h1"), (4, "h2")]),
        );
        drop(w);
        // After a restart the memory is rebuilt: a return to H1 is a rewrite.
        let mut w = reopen(&d);
        send(&mut w, Endpoint::Events, &ipban_post("c", &[(5, "h1")]));
        // A resend of an already stored event is a duplicate, not a rewrite.
        send(&mut w, Endpoint::Events, &ipban_post("d", &[(1, "h1")]));
        drop(w);
        let f = frames(&d);
        let (warn, quiet) = (Kind::IpBanRuleChanged, Kind::IpBanRewrite);
        let kinds: Vec<Vec<Kind>> = f.iter().map(new_kinds).collect();
        assert_eq!(
            kinds,
            vec![vec![warn, quiet], vec![quiet, warn], vec![quiet], vec![]]
        );
        let shown: Vec<usize> = f.iter().map(|x| crate::text::alerts(x).len()).collect();
        assert_eq!(shown, vec![1, 1, 0, 0]);
        // A rewrite never counts toward a window, so no summary follows.
        assert_eq!(f[2].dedup.marks.len(), 0);
    }

    /// An events post of Defender 5007s, one per (record, time, old, new).
    fn defender_post(id: &str, events: &[(u32, &str, &str, &str)]) -> String {
        use crate::contract::channels::{DEFENDER_CHANNEL, DEFENDER_PROVIDER};
        let events: Vec<_> = events
            .iter()
            .map(|(record, time, old, new)| {
                serde_json::json!({
                    "channel": DEFENDER_CHANNEL, "provider": DEFENDER_PROVIDER,
                    "id": 5007, "record": record, "time": time,
                    "level": 4, "fields": [["Old Value", old], ["New Value", new]],
                })
            })
            .collect();
        serde_json::json!({
            "id": id, "host": "qa", "sent": "2026-12-10T20:30:00Z", "sender": "s",
            "events": events,
        })
        .to_string()
    }

    #[test]
    fn a_network_sensor_flag_near_a_platform_update_is_counted() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender";
        let flag_old = "Default\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor = 0x0";
        let flag_new = format!("{WD}\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor = 0x1");
        let update = format!(
            "{WD}\\InstallLocation = C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2.3-0\\"
        );
        let (mut w, d) = writer("ledger-update-flag");
        // Alone, with no update stored: a warning.
        send(
            &mut w,
            Endpoint::Events,
            &defender_post("a", &[(1, "2026-12-10T10:00:00Z", flag_old, &flag_new)]),
        );
        // The flag before its update in the same post: counted, whatever
        // the order in the post.
        send(
            &mut w,
            Endpoint::Events,
            &defender_post(
                "b",
                &[
                    (2, "2026-12-10T20:00:36Z", flag_old, &flag_new),
                    (3, "2026-12-10T20:00:40Z", "", &update),
                ],
            ),
        );
        drop(w);
        // After a restart the stored update is evidence for a later post.
        let mut w = reopen(&d);
        send(
            &mut w,
            Endpoint::Events,
            &defender_post(
                "c",
                &[
                    (4, "2026-12-10T20:01:50Z", "", &flag_new),
                    // Too far from the update: a warning.
                    (5, "2026-12-10T20:03:00Z", flag_old, &flag_new),
                    // A clear is never the flag set.
                    (6, "2026-12-10T20:00:50Z", &flag_new, flag_old),
                ],
            ),
        );
        drop(w);
        let f = frames(&d);
        let (warn, flag, update, held) = (
            Kind::DefenderChanged,
            Kind::DefenderUpdateFlag,
            Kind::DefenderPlatformUpdate,
            Kind::DefenderUpdateFlagHeld,
        );
        // With no update to match, a set is held for one that may follow;
        // the later one joins the first's hold. A clear is never held.
        let kinds: Vec<Vec<Kind>> = f.iter().map(new_kinds).collect();
        assert_eq!(
            kinds,
            vec![vec![held], vec![flag, update], vec![flag, held, warn]]
        );
        assert_eq!(f[0].dedup.holds.len(), 1);
        assert!(f[2].dedup.holds.is_empty(), "the later set joins");
        assert_eq!(
            Kind::DefenderUpdateFlag.disposition(),
            rules::Disposition::Count
        );
    }

    #[test]
    fn a_held_network_sensor_flag_is_resolved_by_a_later_update_or_warns() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender";
        let flag_old = "Default\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor = 0x0";
        let flag_new = format!("{WD}\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor = 0x1");
        let update = format!(
            "{WD}\\InstallLocation = C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2.3-0\\"
        );
        let other = format!("{WD}\\NIS\\Other = 0x0");
        let d = dir("ledger-update-flag-hold");
        let timing = crate::timing::DEFAULT;
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, timing, &clock);
        let shown = |f: &Frame| crate::text::alerts(f).len();
        // As the incident ran: the flag in one post, the update 22 seconds
        // later in the next. Nothing pages; the update resolves the hold.
        send(
            &mut w,
            Endpoint::Events,
            &defender_post("a", &[(1, "2026-12-14T11:59:36Z", flag_old, &flag_new)]),
        );
        clock.store(
            noon() + crate::time::ticks_from_seconds(20),
            Ordering::Relaxed,
        );
        send(
            &mut w,
            Endpoint::Events,
            &defender_post("b", &[(2, "2026-12-14T11:59:58Z", "", &update)]),
        );
        let f = frames(&d);
        assert_eq!(f.iter().map(shown).sum::<usize>(), 0, "nothing pages");
        assert_eq!(new_kinds(&f[0]), vec![Kind::DefenderUpdateFlagHeld]);
        assert_eq!(
            f[0].dedup.holds[0].deadline,
            noon() + crate::dedup::FLAG_HOLD
        );
        assert_eq!(f[1].dedup.resolved.len(), 1);
        assert_eq!(
            f[1].dedup.resolved[0].after,
            crate::time::ticks_from_seconds(22)
        );
        // Two sets an update cannot both explain: held together, and the
        // one update in reach of only the first resolves nothing.
        send(
            &mut w,
            Endpoint::Events,
            &defender_post(
                "c",
                &[
                    (3, "2026-12-14T12:05:00Z", flag_old, &flag_new),
                    (4, "2026-12-14T12:08:00Z", flag_old, &flag_new),
                    // Another change to the same value shares the key, so
                    // it is held with them rather than marked beside them.
                    (6, "2026-12-14T12:06:00Z", &other, &flag_new),
                ],
            ),
        );
        send(
            &mut w,
            Endpoint::Events,
            &defender_post("d", &[(5, "2026-12-14T12:05:30Z", "", &update)]),
        );
        let f = frames(&d);
        assert!(f[3].dedup.resolved.is_empty());
        drop(w);
        // Past its deadline the hold warns once, after a restart too.
        let mut w = timed(&d, timing, &clock);
        clock.store(
            noon() + crate::time::ticks_from_seconds(20) + crate::dedup::FLAG_HOLD + 1,
            Ordering::Relaxed,
        );
        w.settle();
        let f = frames(&d);
        let page = f.last().expect("a page");
        assert!(matches!(page.record, Record::GapPages(_)));
        let lines: Vec<String> = crate::text::alerts(page)
            .iter()
            .map(crate::text::Alert::line)
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("warning: Defender setting changed:")
                && lines[0].contains("no Defender platform update explained it within 7 minutes")
                && lines[0].contains("first set 2026-12-14 12:05 UTC, 3 changes"),
            "{lines:?}"
        );
        drop(w);
        let mut w = timed(&d, timing, &clock);
        assert!(w.settle().is_some());
        assert_eq!(frames(&d).len(), f.len(), "replay pages nothing again");
    }

    /// The value Defender sets for itself while it swaps platforms.
    const FLAG: &str =
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor";

    /// A post of 5007s, each as (record, seconds after 11:50, what): `u` is
    /// Defender's own set of [`FLAG`], `n` another change to the same value,
    /// `2` one to another value, and `p` a platform update.
    fn flag_events(id: &str, events: &[(u32, i64, char)]) -> String {
        let start = crate::time::parse("2026-12-14T11:50:00Z").expect("time");
        let events: Vec<(u32, String, &str, String)> = events
            .iter()
            .map(|&(record, seconds, what)| {
                let time = crate::time::rfc3339(start + crate::time::ticks_from_seconds(seconds));
                let (old, new) = match what {
                    'u' => ("", format!("{FLAG} = 0x1")),
                    'n' => (
                        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\NIS\\Other = 0x0",
                        format!("{FLAG} = 0x1"),
                    ),
                    '2' => (
                        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\NIS\\Other = 0x0",
                        format!("{FLAG} = 0x2"),
                    ),
                    _ => (
                        "",
                        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\InstallLocation = C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2.3-0\\"
                            .to_owned(),
                    ),
                };
                (record, time, old, new)
            })
            .collect();
        let events: Vec<(u32, &str, &str, &str)> = events
            .iter()
            .map(|(record, time, old, new)| (*record, time.as_str(), *old, new.as_str()))
            .collect();
        defender_post(id, &events)
    }

    #[test]
    fn a_change_that_is_no_flag_set_joins_a_hold_and_opens_none() {
        let (warn, flag, update, held) = (
            Kind::DefenderChanged,
            Kind::DefenderUpdateFlag,
            Kind::DefenderPlatformUpdate,
            Kind::DefenderUpdateFlagHeld,
        );
        // Per case the posts sent, then each one's new kinds, holds opened,
        // holds resolved and alerts.
        type Post<'a> = &'a [(u32, i64, char)];
        type Outcome = (Vec<Kind>, usize, usize, usize);
        let cases: Vec<(&str, Class, Vec<Post<'_>>, Vec<Outcome>)> = vec![
            (
                "alone",
                Class::Server,
                vec![&[(1, 0, 'n')]],
                vec![(vec![warn], 0, 0, 1)],
            ),
            (
                "beside-an-update",
                Class::Server,
                vec![&[(1, 0, 'n'), (2, 5, 'p')]],
                vec![(vec![warn, update], 0, 0, 1)],
            ),
            (
                "before-a-set",
                Class::Server,
                vec![&[(1, 0, 'n'), (2, 5, 'u')]],
                vec![(vec![held, held], 1, 0, 0)],
            ),
            (
                "after-a-set",
                Class::Server,
                vec![&[(1, 0, 'u'), (2, 5, 'n')]],
                vec![(vec![held, held], 1, 0, 0)],
            ),
            (
                "beside-a-counted-set",
                Class::Server,
                vec![&[(1, 0, 'u'), (2, 5, 'p'), (3, 6, 'n')]],
                vec![(vec![flag, update, warn], 0, 0, 1)],
            ),
            // A duplicate set opens nothing.
            (
                "beside-a-known-set",
                Class::Server,
                vec![&[(1, 0, 'u'), (2, 5, 'p')], &[(1, 0, 'u'), (3, 6, 'n')]],
                vec![(vec![flag, update], 0, 0, 0), (vec![warn], 0, 0, 1)],
            ),
            (
                "in-a-later-post",
                Class::Server,
                vec![&[(1, 0, 'u')], &[(2, 5, 'n')]],
                vec![(vec![held], 1, 0, 0), (vec![held], 0, 0, 0)],
            ),
            // The hold it would have joined ends in its own post.
            (
                "beside-the-resolving-update",
                Class::Server,
                vec![&[(1, 0, 'u')], &[(2, 5, 'p'), (3, 6, 'n')]],
                vec![(vec![held], 1, 0, 0), (vec![update, warn], 0, 1, 1)],
            ),
            // There a set too far from that update opens the next hold.
            (
                "with-the-next-hold",
                Class::Server,
                vec![&[(1, 0, 'u')], &[(2, 5, 'p'), (3, 6, 'n'), (4, 300, 'u')]],
                vec![(vec![held], 1, 0, 0), (vec![update, held, held], 1, 1, 0)],
            ),
            // Another value is another key.
            (
                "another-value",
                Class::Server,
                vec![&[(1, 0, 'u'), (2, 5, '2')]],
                vec![(vec![held, warn], 1, 0, 1)],
            ),
            // On a client nothing is held, and a warning is only counted.
            (
                "client",
                Class::Client,
                vec![&[(1, 0, 'u'), (2, 5, 'n')]],
                vec![(vec![warn, warn], 0, 0, 0)],
            ),
        ];
        for (name, class, posts, expected) in cases {
            assert_eq!(flag_outcomes(name, class, &posts), expected, "{name}");
        }
    }

    /// What came of each of a host's posts of [`flag_events`], in a store of
    /// its own that replay takes: its new kinds, holds opened, holds
    /// resolved and alerts.
    fn flag_outcomes(
        name: &str,
        class: Class,
        posts: &[&[(u32, i64, char)]],
    ) -> Vec<(Vec<Kind>, usize, usize, usize)> {
        let (mut w, d) = writer(&format!("ledger-flag-{name}"));
        let watch = Record::Watch(vec![Watched::legacy("qa", class)]);
        assert!(w.commit(watch, noon(), &[]).is_ok());
        for (i, events) in posts.iter().enumerate() {
            let body = flag_events(&format!("p{i}"), events);
            let answer = send(&mut w, Endpoint::Events, &body);
            assert!(matches!(answer, Answer::Stored { .. }), "{name}");
        }
        drop(w);
        drop(reopen(&d));
        frames(&d)
            .iter()
            .filter(|f| matches!(f.record, Record::Post(_)))
            .map(|f| {
                (
                    new_kinds(f),
                    f.dedup.holds.len(),
                    f.dedup.resolved.len(),
                    crate::text::alerts(f).len(),
                )
            })
            .collect()
    }

    #[test]
    fn a_hold_an_older_kvakk_opened_for_no_flag_set_is_still_joined() {
        let (mut w, d) = writer("ledger-flag-old-hold");
        let body = flag_events("a", &[(1, 0, 'n')]);
        let p = prepared(Endpoint::Events, &body);
        let at = (noon(), Defender::Absent);
        let Decision {
            mut post, mut gaps, ..
        } = w.index.decide(
            "qa".to_owned(),
            Endpoint::Events,
            body.into_bytes(),
            p,
            at,
            None,
        );
        // As that kvakk decided it: held, though nothing here is a set.
        let Outcome::Accepted { detail, .. } = &mut post.outcome else {
            panic!("accepted")
        };
        let Detail::Events(verdicts) = &mut **detail else {
            panic!("events")
        };
        let Some(Verdict::New(f)) = verdicts.first_mut() else {
            panic!("new event")
        };
        f.kind = Kind::DefenderUpdateFlagHeld;
        gaps.held = held_reports("qa", verdicts, &post.body);
        assert!(
            w.commit_with(Record::Post(*post), noon(), &[], &gaps)
                .is_ok()
        );
        drop(w);
        let mut w = reopen(&d);
        send(&mut w, Endpoint::Events, &flag_events("b", &[(2, 5, 'n')]));
        let (_, hold) = w.index.windows.flag_holds("qa").next().expect("a hold");
        assert_eq!(hold.count, 2);
        assert_eq!(hold.deadline, noon() + crate::dedup::FLAG_HOLD);
        drop(w);
        let f = frames(&d);
        assert_eq!(new_kinds(&f[1]), vec![Kind::DefenderUpdateFlagHeld]);
        assert!(f[1].dedup.holds.is_empty() && f[1].dedup.marks.is_empty());
    }

    #[test]
    fn every_platform_update_of_ten_minutes_is_evidence() {
        let (mut w, d) = writer("ledger-update-many");
        // Only the first is near the flag, whatever follows it.
        let mut updates = vec![(1, 0, 'p')];
        updates.extend((2..=200).map(|r| (r, 300 + i64::from(r), 'p')));
        send(&mut w, Endpoint::Events, &flag_events("a", &updates));
        for i in 0..70 {
            let one = [(300 + i, 300 + i64::from(i), 'p')];
            send(
                &mut w,
                Endpoint::Events,
                &flag_events(&format!("b{i}"), &one),
            );
        }
        send(
            &mut w,
            Endpoint::Events,
            &flag_events("c", &[(1000, 120, 'u'), (1001, 121, 'u')]),
        );
        drop(w);
        // Two minutes to the second, and one more.
        assert_eq!(
            new_kinds(frames(&d).last().expect("a frame")),
            vec![Kind::DefenderUpdateFlag, Kind::DefenderUpdateFlagHeld]
        );
    }

    #[test]
    fn platform_update_evidence_ends_ten_minutes_from_kvakks_clock_either_way() {
        let minutes = |m: i64| m * crate::time::TICKS_PER_MINUTE;
        let (counted, held) = (Kind::DefenderUpdateFlag, Kind::DefenderUpdateFlagHeld);
        // The clock at the flag, from the update's arrival, and one at which
        // another host's record was stored between the two.
        for (i, (between, after, expected)) in [
            (None, minutes(10), counted),
            (None, minutes(10) + 1, held),
            (None, -minutes(10), counted),
            (None, -minutes(10) - 1, held),
            (None, -minutes(180), held),
            // Dropped for good, not until the clock is back.
            (Some(-minutes(180)), -minutes(5), held),
            (Some(minutes(180)), minutes(5), held),
            (Some(-minutes(10)), minutes(5), counted),
        ]
        .into_iter()
        .enumerate()
        {
            let d = dir(&format!("ledger-update-clock-{i}"));
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            send(&mut w, Endpoint::Events, &flag_events("a", &[(1, 0, 'p')]));
            if let Some(at) = between {
                let other = crate::record::Principal::Host("other".to_owned());
                let record = Record::PathRefused(other, None);
                assert!(w.commit(record, noon() + at, &[]).is_ok());
            }
            drop(w);
            clock.store(noon() + after, Ordering::Relaxed);
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            send(&mut w, Endpoint::Events, &flag_events("b", &[(2, 5, 'u')]));
            drop(w);
            assert_eq!(
                new_kinds(frames(&d).last().expect("a frame")),
                vec![expected],
                "{between:?} {after}"
            );
        }
    }

    #[test]
    fn a_platform_update_sent_again_explains_only_the_sets_beside_it() {
        let d = dir("ledger-update-again");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        send(&mut w, Endpoint::Events, &flag_events("a", &[(1, 0, 'p')]));
        // Its evidence is over: a set waits.
        clock.store(
            noon() + 11 * crate::time::TICKS_PER_MINUTE,
            Ordering::Relaxed,
        );
        let posts: [&[(u32, i64, char)]; 3] = [
            &[(2, 10, 'u')],
            // Carried, it explains the set beside it, but it is not new, so
            // it ends no hold and is no evidence afresh.
            &[(1, 0, 'p'), (3, 20, 'u')],
            &[(4, 30, 'u')],
        ];
        for (i, events) in posts.iter().enumerate() {
            send(
                &mut w,
                Endpoint::Events,
                &flag_events(&format!("b{i}"), events),
            );
        }
        drop(w);
        let f = frames(&d);
        let posts: Vec<&Frame> = f
            .iter()
            .filter(|f| matches!(f.record, Record::Post(_)))
            .collect();
        let held = Kind::DefenderUpdateFlagHeld;
        assert_eq!(
            posts[1..].iter().map(|f| new_kinds(f)).collect::<Vec<_>>(),
            vec![vec![held], vec![Kind::DefenderUpdateFlag], vec![held]]
        );
        assert!(posts.iter().all(|f| f.dedup.resolved.is_empty()));
    }

    /// A SQL Server the host's restart stops (kvakk#62), in posts that state
    /// a boot 13 seconds after the stop: 17147, the stop or the start, each
    /// so many seconds after 11:50.
    fn sql_post(id: &str, events: &[(u64, u32)]) -> String {
        let x: Vec<_> = events.iter().map(|&(n, s)| (n, s, "X", "X")).collect();
        sql_events(id, Some(23), &x)
    }

    /// The same with the boot given, or none, and with each event's instance
    /// and the name its service shows: (id, seconds, instance, name).
    fn sql_events(id: &str, boot: Option<u32>, events: &[(u64, u32, &str, &str)]) -> String {
        use crate::contract::channels::{APPLICATION, SCM_PROVIDER, SENDER, SYSTEM};
        let at = |seconds: u32| {
            let start = crate::time::parse("2026-12-14T11:50:00Z").expect("time");
            crate::time::rfc3339(start + crate::time::ticks_from_seconds(i64::from(seconds)))
        };
        let events: Vec<_> = events
            .iter()
            .map(|&(number, seconds, instance, name)| {
                let service = format!("MSSQL${instance}");
                let (channel, provider) = match number {
                    17147 => (APPLICATION, service.as_str()),
                    7036 => (SYSTEM, SCM_PROVIDER),
                    _ => (SENDER, SENDER),
                };
                serde_json::json!({
                    "channel": channel, "provider": provider, "id": number,
                    "record": seconds, "time": at(seconds), "level": 4,
                    "fields": [["param1", format!("SQL Server ({name})")], ["service", service]],
                })
            })
            .collect();
        let mut post = serde_json::json!({
            "id": id, "host": "qa", "sent": "2026-12-14T11:59:55Z", "sender": "s",
            "events": events,
        });
        if let Some(boot) = boot {
            post["boot"] = at(boot).into();
        }
        post.to_string()
    }

    /// Stores that `qa` is watched, which the digest's counts need.
    fn watch_qa(w: &mut Writer) {
        let watch = Record::Watch(vec![Watched::legacy("qa", Class::Server)]);
        assert!(w.commit(watch, noon(), &[]).is_ok());
    }

    /// What the digest would count of `qa`'s SQL Server stops today: those
    /// that warned, and those a restart explained.
    fn sql_counts(w: &Writer) -> (u32, u32) {
        let slot = crate::time::parse("2026-12-15T06:00:00Z").expect("time");
        let (digest, _) = w.digest(slot, 0, slot, false);
        let qa = digest.hosts.iter().find(|h| h.host == "qa").expect("qa");
        let of = |kind| {
            let row = qa.events.iter().find(|(k, _)| *k == kind);
            row.map_or(0, |&(_, n)| n)
        };
        (of(Kind::SqlServerStopped), of(Kind::SqlServerRestarted))
    }

    #[test]
    fn a_queued_stop_warns_if_the_start_after_boot_arrives_first() {
        let (mut w, d) = writer("ledger-sql-out-of-order");
        watch_qa(&mut w);
        let down = sql_events("a", Some(0), &[(17147, 9, "X", "X"), (7036, 10, "X", "X")])
            .replace("11:59:55", "11:50:11");
        send(&mut w, Endpoint::Events, &sql_post("b", &[(6, 155)]));
        send(&mut w, Endpoint::Events, &down);
        let f = &frames(&d)[1..];
        assert_eq!(new_kinds(&f[0]), vec![Kind::SqlServerRunning]);
        assert_eq!(
            new_kinds(&f[1]),
            vec![Kind::SqlServerShutdown, Kind::SqlServerStopped]
        );
        assert_eq!(lines(&f[1], "warning: SQL Server stopped").len(), 1);
        assert_eq!(sql_counts(&w), (1, 0));
    }

    #[test]
    fn a_stop_by_a_restart_is_held_and_counted_when_the_service_is_back() {
        let d = dir("ledger-sql-back");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        let down = sql_post("a", &[(17147, 9), (7036, 10)]);
        send(&mut w, Endpoint::Events, &down);
        drop(w);
        // Across a restart of kvakk.
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        send(&mut w, Endpoint::Events, &sql_post("b", &[(6, 155)]));
        clock.store(noon() + 2 * crate::dedup::SQL_HOLD, Ordering::Relaxed);
        w.settle();
        // Stopped again with no shutdown: a warning at once.
        send(&mut w, Endpoint::Events, &sql_post("c", &[(7036, 400)]));
        // And all of a restart in one post, under that warning's window.
        let all = sql_post("d", &[(17147, 409), (7036, 410), (6, 430)]);
        send(
            &mut w,
            Endpoint::Events,
            &all.replace("11:50:23", "11:57:00"),
        );
        let f = frames(&d);
        assert_eq!(
            f.iter().map(new_kinds).collect::<Vec<_>>(),
            vec![
                vec![Kind::SqlServerShutdown, Kind::SqlServerStopHeld],
                vec![Kind::SqlServerRunning],
                vec![Kind::SqlServerStopped],
                vec![
                    Kind::SqlServerShutdown,
                    Kind::SqlServerRestarted,
                    Kind::SqlServerRunning
                ],
            ]
        );
        assert_eq!(f[1].dedup.resolved.len(), 1);
        let shown: Vec<usize> = f.iter().map(|f| crate::text::alerts(f).len()).collect();
        assert_eq!(shown, vec![0, 0, 1, 0]);
    }

    /// Windows can log the start by the service's own name (kvakk#62): the
    /// hold is resolved all the same, and the frame replays.
    #[test]
    fn a_held_stop_is_resolved_by_a_start_under_another_name() {
        let d = dir("ledger-sql-renamed");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        watch_qa(&mut w);
        let down = sql_post("a", &[(17147, 9), (7036, 10)]);
        send(&mut w, Endpoint::Events, &down);
        let renamed = sql_post("b", &[(6, 34)]).replace("SQL Server (X)", "MSSQL$X");
        send(&mut w, Endpoint::Events, &renamed);
        assert!(!w.health.is_poisoned());
        assert_eq!(sql_counts(&w), (0, 1));
        drop(w);
        let w = timed(&d, crate::timing::DEFAULT, &clock);
        assert_eq!(sql_counts(&w), (0, 1));
        assert!(w.index.windows.stopped("qa").is_empty(), "nothing to page");
        let f = frames(&d);
        let last = f.last().expect("a frame");
        assert_eq!(new_kinds(last), vec![Kind::SqlServerRunning]);
        assert_eq!(last.dedup.resolved.len(), 1);
        assert!(f.iter().all(|f| crate::text::alerts(f).is_empty()));
    }

    #[test]
    fn a_held_stop_whose_service_does_not_come_back_warns() {
        let line = |f: &Frame| -> Vec<String> {
            crate::text::alerts(f)
                .iter()
                .map(crate::text::Alert::line)
                .collect()
        };
        let start = |name: &str| {
            let d = dir(name);
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            let down = sql_post("a", &[(17147, 9), (7036, 10)]);
            send(&mut w, Endpoint::Events, &down);
            (d, clock, w)
        };
        // Nothing more is heard: at the deadline.
        let (d, clock, mut w) = start("ledger-sql-gone");
        clock.store(noon() + crate::dedup::SQL_HOLD + 1, Ordering::Relaxed);
        w.settle();
        let f = frames(&d);
        assert_eq!(f.len(), 2);
        assert_eq!(
            line(&f[1]),
            [
                "warning: SQL Server stopped, \"SQL Server (X)\", by a shutdown of the host at \
              2026-12-14 11:50 UTC, not reported running again within 15 minutes"
            ]
        );
        // It stops once more: at once, and the new stop counts in the window.
        let (d, clock, mut w) = start("ledger-sql-again");
        send(&mut w, Endpoint::Events, &sql_post("b", &[(7036, 200)]));
        drop(w);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        assert!(w.settle().is_some());
        let f = frames(&d);
        assert_eq!(f.len(), 2);
        assert_eq!(f[1].dedup.ended.len(), 1);
        // The page alone, and one mark: opened by it, the stop counted.
        let [said] = &line(&f[1])[..] else {
            panic!("one line")
        };
        assert!(said.contains("at 2026-12-14 11:50 UTC, and nothing shows"));
        assert_eq!(new_kinds(&f[1]), vec![Kind::SqlServerStopped]);
        assert_eq!(f[1].dedup.marks.len(), 1);
        assert!(f[1].dedup.marks[0].opened.is_some());
        assert_eq!(f[1].dedup.marks[0].counted, 1);
        // Held where a warning of the same stop has a window: never.
        let (d, _, mut w) = start("ledger-sql-window");
        send(&mut w, Endpoint::Events, &sql_post("b", &[(7036, 200)]));
        let explained = sql_post("c", &[(17147, 299), (7036, 300)]);
        send(&mut w, Endpoint::Events, &explained);
        assert_eq!(
            new_kinds(&frames(&d)[2]),
            vec![Kind::SqlServerShutdown, Kind::SqlServerStopped]
        );
    }

    /// A post kvakk could not read whole pages what is held, and what a later
    /// post brings from before it explains nothing, after a restart too.
    #[test]
    fn a_stop_from_before_an_unreadable_post_is_not_explained_by_it() {
        let unread = |id: &str, events: serde_json::Value| {
            serde_json::json!({
                "id": id, "host": "qa", "sent": "2026-12-14T11:55:00Z", "sender": "s",
                "events": events,
            })
            .to_string()
        };
        for (name, events) in [
            ("ledger-sql-malformed", serde_json::json!([1])),
            ("ledger-sql-unlisted", serde_json::json!("x")),
        ] {
            for (held, again) in [(false, false), (false, true), (true, false), (true, true)] {
                let d = dir(&format!("{name}-{held}-{again}"));
                let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
                let mut w = timed(&d, crate::timing::DEFAULT, &clock);
                if held {
                    let down = [(17147, 9, "A", "A"), (7036, 10, "A", "A")];
                    send(&mut w, Endpoint::Events, &sql_events("a", None, &down));
                }
                send(&mut w, Endpoint::Events, &unread("l", events.clone()));
                let ended = frames(&d).last().expect("a frame").dedup.ended.len();
                assert_eq!(ended, usize::from(held), "{name}");
                if again {
                    drop(w);
                    w = timed(&d, crate::timing::DEFAULT, &clock);
                }
                // From before the post was built, then from after.
                for (id, at, instance, kind) in [
                    ("b", 290, "B", Kind::SqlServerStopped),
                    ("c", 301, "C", Kind::SqlServerStopHeld),
                ] {
                    let down = [
                        (17147, at, instance, instance),
                        (7036, at + 1, instance, instance),
                    ];
                    send(&mut w, Endpoint::Events, &sql_events(id, None, &down));
                    assert_eq!(
                        new_kinds(frames(&d).last().expect("a frame")),
                        vec![Kind::SqlServerShutdown, kind],
                        "{name} {id}"
                    );
                }
                assert!(!w.health.is_poisoned());
            }
        }
    }

    /// The page of a hold a post ends is stored with that post or not at
    /// all: refused for space, or cut short by a crash, nothing was decided,
    /// and the service coming back still resolves the hold.
    #[test]
    fn a_hold_is_ended_only_with_the_post_that_ends_it() {
        let path = |d: &std::path::Path| crate::data::in_dir(d, crate::data::DataFile::Store);
        let open = |d: &std::path::Path| {
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            timed(d, crate::timing::DEFAULT, &clock)
        };
        let down = sql_post("a", &[(17147, 9), (7036, 10)]);
        let again = sql_post("b", &[(7036, 200)]);
        let back = sql_post("c", &[(6, 155)]);
        let d = dir("ledger-sql-atomic");
        let mut w = open(&d);
        let identity = Record::Identity([7; 16]);
        assert!(w.commit(identity, noon(), &[]).is_ok());
        watch_qa(&mut w);
        send(&mut w, Endpoint::Events, &down);
        let held = std::fs::read(path(&d)).expect("read");
        let said = w.outbox.end();
        w.journal.refuse_next = Some(libc::ENOSPC);
        assert_eq!(send(&mut w, Endpoint::Events, &again), Answer::Unavailable);
        assert_eq!(std::fs::read(path(&d)).expect("read"), held);
        assert_eq!(
            w.outbox.end(),
            said,
            "nothing is said of what is not stored"
        );
        assert_eq!(sql_counts(&w), (0, 0));
        send(&mut w, Endpoint::Events, &back);
        assert_eq!(sql_counts(&w), (0, 1));
        drop(w);

        // Whole, the post holds the decision and its answer.
        std::fs::write(path(&d), &held).expect("write");
        let mut w = open(&d);
        let answer = send(&mut w, Endpoint::Events, &again);
        assert_eq!(answer, stored("b", Some((1, 0))));
        assert_eq!(w.outbox.end(), 1, "one message, of the page");
        drop(w);
        let whole = std::fs::read(path(&d)).expect("read");
        let mut w = open(&d);
        assert_eq!(send(&mut w, Endpoint::Events, &again), answer);
        assert_eq!(frames(&d).len(), 4);
        assert_eq!(sql_counts(&w), (2, 0));
        send(&mut w, Endpoint::Events, &back);
        assert_eq!(sql_counts(&w), (2, 0), "too late");
        drop(w);

        let cuts = (held.len() + 1..whole.len()).step_by(97);
        for cut in cuts.chain([whole.len() - 1]) {
            std::fs::write(path(&d), &whole[..cut]).expect("write");
            let mut w = open(&d);
            assert_eq!(sql_counts(&w), (0, 0), "cut at {cut}");
            send(&mut w, Endpoint::Events, &back);
            assert_eq!(sql_counts(&w), (0, 1), "cut at {cut}");
        }
    }

    /// Only a stop still held stands in a later one's way: not one that
    /// paged, warned at once under a window, or was counted on a client.
    #[test]
    fn a_stop_no_longer_held_does_not_warn_of_the_next_restart() {
        const MINUTE: i64 = crate::time::TICKS_PER_MINUTE;
        let sql = Endpoint::Events;
        let start = |d: &std::path::Path, clock: &Arc<std::sync::atomic::AtomicI64>| {
            timed(d, crate::timing::DEFAULT, clock)
        };
        // All of a restart in one post, 80 minutes on, by the same service
        // or by another one of its name.
        let restart = |instance: &'static str| {
            sql_events(
                "z",
                Some(4811),
                &[
                    (17147, 4799, instance, "X"),
                    (7036, 4800, instance, "X"),
                    (6, 4870, instance, "X"),
                ],
            )
        };
        for (case, instance, reopened) in [
            ("ledger-sql-stale", "X", false),
            ("ledger-sql-stale-reopened", "X", true),
            ("ledger-sql-stale-other", "Y", false),
            ("ledger-sql-stale-other-reopened", "Y", true),
        ] {
            let d = dir(case);
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = start(&d, &clock);
            // No boot is stated with it, and its start is never reported.
            let down = [(17147, 9, "X", "X"), (7036, 10, "X", "X")];
            send(&mut w, sql, &sql_events("a", None, &down));
            // A second, held where the first one's page has its window open.
            clock.store(noon() + 16 * MINUTE, Ordering::Relaxed);
            w.settle();
            let down = [(17147, 959, "X", "X"), (7036, 960, "X", "X")];
            send(&mut w, sql, &sql_events("b", None, &down));
            assert_eq!(
                new_kinds(frames(&d).last().expect("a frame")),
                vec![Kind::SqlServerShutdown, Kind::SqlServerStopped]
            );
            if reopened {
                drop(w);
                w = start(&d, &clock);
            }
            clock.store(noon() + 140 * MINUTE, Ordering::Relaxed);
            w.settle();
            send(&mut w, sql, &restart(instance));
            assert_eq!(
                new_kinds(frames(&d).last().expect("a frame")),
                vec![
                    Kind::SqlServerShutdown,
                    Kind::SqlServerRestarted,
                    Kind::SqlServerRunning
                ],
                "{case}"
            );
            assert!(!w.health.is_poisoned());
        }
    }

    /// On a client a stop never waits, and a hold the watch drops waits no
    /// longer.
    #[test]
    fn a_stop_a_client_counted_or_a_watch_dropped_does_not_wait() {
        let mut index = Index::default();
        let mut seq = 0;
        let mut fold = |index: &mut Index, record: Record| {
            seq += 1;
            let dedup = index.windows.decide(&[], &[], noon());
            let frame = Frame {
                seq,
                arrival: noon(),
                record,
                dedup,
            };
            index.apply(&frame).expect("a frame that replays");
        };
        let watch = |class| Record::Watch(vec![Watched::legacy("qa", class)]);
        let post = |index: &Index, body: &str| {
            let prepared = prepared(Endpoint::Events, body);
            let at = (noon(), Defender::Present { tamper: true });
            let body = body.as_bytes().to_vec();
            let d = index.decide("qa".to_owned(), Endpoint::Events, body, prepared, at, None);
            (*d.post, *d.gaps)
        };
        fold(&mut index, watch(Class::Client));
        let down = sql_post("a", &[(17147, 9), (7036, 10)]);
        let (counted, gaps) = post(&index, &down);
        assert!(gaps.held.is_empty() && gaps.ended.is_empty());
        fold(&mut index, Record::Post(counted));
        assert!(index.windows.stopped("qa").is_empty());
        // A server now: its next restart, told in one post, is counted.
        fold(&mut index, watch(Class::Server));
        let all = sql_post("b", &[(17147, 299), (7036, 300), (6, 400)]);
        let (next, gaps) = post(&index, &all.replace("11:50:23", "11:55:10"));
        assert!(gaps.ended.is_empty());
        let kinds = match next.outcome.detail() {
            Some(Detail::Events(v)) => v.clone(),
            _ => panic!("events"),
        };
        assert!(matches!(&kinds[1], Verdict::New(f) if f.kind == Kind::SqlServerRestarted));

        // Held, then dropped with its host, then watched again.
        let d = dir("ledger-sql-unwatched");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        send(&mut w, Endpoint::Events, &down);
        assert_eq!(w.index.windows.stopped("qa").len(), 1);
        for hosts in [Vec::new(), vec![Watched::legacy("qa", Class::Server)]] {
            assert!(w.commit(Record::Watch(hosts), noon(), &[]).is_ok());
            assert!(w.index.windows.stopped("qa").is_empty());
        }
        send(
            &mut w,
            Endpoint::Events,
            &all.replace("11:50:23", "11:55:10"),
        );
        let f = frames(&d);
        assert_eq!(
            new_kinds(f.last().expect("a frame"))[1],
            Kind::SqlServerRestarted
        );
    }

    /// Every stop one post can end pages in its frame, and no host has more
    /// held than that, however many it had when kvakk started.
    #[test]
    fn a_post_ends_every_held_stop_of_its_host_in_one_frame() {
        const HELD: usize = crate::dedup::SQL_HOLDS;
        let names: Vec<String> = (0..HELD + 3).map(|i| format!("I{i:03}")).collect();
        let down = |id: &str, names: &[String]| {
            let events: Vec<_> = names
                .iter()
                .flat_map(|n| {
                    [
                        (17147, 9, n.as_str(), n.as_str()),
                        (7036, 10, n.as_str(), n.as_str()),
                    ]
                })
                .collect();
            // One record number each: the times are the same.
            let mut post: serde_json::Value =
                serde_json::from_str(&sql_events(id, None, &events)).expect("json");
            for (i, e) in post["events"]
                .as_array_mut()
                .expect("events")
                .iter_mut()
                .enumerate()
            {
                e["record"] = (usize::from(id.as_bytes()[0]) * 1000 + i).into();
            }
            post.to_string()
        };
        let d = dir("ledger-sql-many");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        // The first is held a minute before the rest.
        send(&mut w, Endpoint::Events, &down("a", &names[..1]));
        clock.store(noon() + crate::time::TICKS_PER_MINUTE, Ordering::Relaxed);
        send(&mut w, Endpoint::Events, &down("b", &names[1..]));
        assert_eq!(w.index.windows.stopped("qa").len(), HELD + 3);
        // Once the first one's grace is over it pages, and takes no place
        // from another: two are beyond the rest, not three.
        let over = noon() + crate::dedup::SQL_HOLD + 1;
        let due = w.index.windows.pages_due(over, None);
        let due: Vec<_> = due.iter().map(|p| p.key.what().clone()).collect();
        let stop = |n: &String| What::sql_stop(format!("SQL Server ({n})")).expect("a stop");
        assert_eq!(
            due,
            [&names[0], &names[HELD + 1], &names[HELD + 2]].map(stop)
        );
        // A restart changes nothing about it: those beyond the first page
        // before anything else is decided.
        drop(w);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.settle();
        let f = frames(&d);
        let Record::GapPages(pages) = &f[2].record else {
            panic!("pages")
        };
        let paged: Vec<_> = pages.iter().map(|p| p.key.what().clone()).collect();
        let last: Vec<_> = names[HELD..].iter().map(stop).collect();
        assert_eq!(paged, last);
        assert_eq!(w.index.windows.stopped("qa").len(), HELD);
        w.settle();
        assert_eq!(frames(&d).len(), 3);
        // The history has a hole: all of them at once.
        let lost = serde_json::json!({
            "id": "c", "host": "qa", "sent": "2026-12-14T11:59:55Z", "sender": "s",
            "events": [{
                "channel": "kvakk-sender", "provider": "kvakk-sender", "id": 1, "record": 0,
                "time": "2026-12-14T11:58:00Z", "level": 1,
                "fields": [["channel", "System"]],
            }],
        });
        send(&mut w, Endpoint::Events, &lost.to_string());
        let f = frames(&d);
        assert_eq!(f.len(), 4);
        assert_eq!(f[3].dedup.ended.len(), HELD);
        assert!(w.index.windows.stopped("qa").is_empty());
        // The pages come before the post's own alert.
        let messages = publish::events(&f[3]);
        assert_eq!(messages.iter().map(Vec::len).sum::<usize>(), HELD + 1);
        assert_eq!(messages.last().expect("one"), &vec![Some(0)]);
        drop(w);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        assert!(w.settle().is_some());
        assert_eq!(frames(&d).len(), 4);
    }

    /// A store of before a post held its pages: the page in a frame of its
    /// own, ahead of its deadline, then the post. It replays, and nothing
    /// waits after it.
    #[test]
    fn a_page_stored_apart_from_its_post_still_replays() {
        let d = dir("ledger-sql-apart");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        watch_qa(&mut w);
        let down = sql_post("a", &[(17147, 9), (7036, 10)]);
        send(&mut w, Endpoint::Events, &down);
        let stop = What::sql_stop("SQL Server (X)".to_owned()).expect("a stop");
        let key = Key::new(Principal::Host("qa".to_owned()), stop);
        let pages = w.index.windows.pages_of(&[key]);
        assert!(w.commit(Record::GapPages(pages), noon(), &[]).is_ok());
        send(&mut w, Endpoint::Events, &sql_post("b", &[(7036, 200)]));
        drop(w);
        let w = timed(&d, crate::timing::DEFAULT, &clock);
        let f = frames(&d);
        assert_eq!(f.len(), 4);
        assert!(f[3].dedup.ended.is_empty());
        assert_eq!(sql_counts(&w), (2, 0));
        assert!(w.index.windows.stopped("qa").is_empty());
    }

    /// Replay takes an ended hold only as the writer stores one.
    #[test]
    fn replay_refuses_an_ended_hold_that_cannot_be() {
        let d = dir("ledger-sql-forged");
        let mut w = reopen(&d);
        let down = sql_post("a", &[(17147, 9), (7036, 10)]);
        send(&mut w, Endpoint::Events, &down);
        send(&mut w, Endpoint::Events, &sql_post("b", &[(7036, 200)]));
        drop(w);
        let mut f = frames(&d);
        let post = f.pop().expect("the post");
        let mut index = Index::default();
        for frame in &f {
            index.apply(frame).expect("replays");
        }
        assert!(index.check(&post).is_ok());
        let forge = |change: &dyn Fn(&mut Frame)| {
            let bytes = post.encode(usize::MAX).expect("encode");
            let mut forged = Frame::decode(&bytes).expect("decode");
            change(&mut forged);
            index.check(&forged).is_err()
        };
        assert!(!forge(&|_| ()));
        assert!(forge(&|f| f.dedup.ended[0].count += 1));
        assert!(forge(&|f| f.dedup.ended.push(f.dedup.ended[0].clone())));
        assert!(forge(&|f| f.dedup.marks[0].opened = None));
        assert!(forge(&|f| f.arrival += crate::dedup::SQL_HOLD + 1));
        assert!(forge(&|f| f.record = Record::Watch(Vec::new())));
        assert!(forge(&|f| {
            if let Record::Post(p) = &mut f.record {
                p.host = "other".to_owned();
            }
        }));
    }

    #[test]
    fn repeats_are_counted_across_posts_and_restarts() {
        let (mut w, d) = writer("ledger-dedup");
        send(&mut w, Endpoint::Events, &ev("a", &[1, 2]));
        send(&mut w, Endpoint::Events, &ev("b", &[3]));
        drop(w);
        let mut w = reopen(&d);
        send(&mut w, Endpoint::Events, &ev("c", &[4]));
        drop(w);
        let f = frames(&d);
        let shown: Vec<usize> = f.iter().map(|x| crate::text::alerts(x).len()).collect();
        assert_eq!(shown, vec![1, 0, 0]);
        assert_eq!(f[0].dedup.marks[0].counted, 1);
        assert_eq!(f[2].dedup.marks[0].counted, 1);
        assert_eq!(f[2].dedup.marks[0].opened, None);
    }

    #[test]
    fn a_current_heartbeat_closes_a_live_window() {
        let (mut w, d) = writer("ledger-dedup-clear");
        let body = |id: &str, rejected: u32| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":{rejected}}}"#,
                now_text(0)
            )
        };
        send(&mut w, Endpoint::Heartbeat, &body("r1", 2));
        send(&mut w, Endpoint::Heartbeat, &body("r2", 2));
        send(&mut w, Endpoint::Heartbeat, &body("r3", 0));
        send(&mut w, Endpoint::Heartbeat, &body("r4", 1));
        drop(w);
        let f = frames(&d);
        let rejected = |x: &Frame| {
            crate::text::alerts(x)
                .iter()
                .filter(|a| a.key.is_some() && a.text.contains("rejected folder"))
                .count()
        };
        let counts: Vec<usize> = f.iter().map(rejected).collect();
        assert_eq!(counts, vec![1, 0, 0, 1]);
        assert_eq!(f[2].dedup.cleared.len(), 1);
        // kvakk#28: the repeat was absorbed by the episode, not counted.
        assert_eq!(
            (f[1].dedup.marks[0].opened, f[1].dedup.marks[0].counted),
            (None, 0)
        );
        let report = crate::text::alerts(&f[2]);
        assert!(
            report.iter().all(|a| !a.text.contains("more observations")),
            "{report:?}"
        );
    }

    #[test]
    fn a_later_complete_read_ends_an_unreadable_channel_and_a_relapse_pages() {
        // No grace: every report pages at once, as before the grace.
        let d = dir("ledger-unreadable");
        let timing = crate::timing::Timing {
            gap_grace: 0,
            ..crate::timing::DEFAULT
        };
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, timing, &clock);
        let channel = crate::contract::channels::DEFENDER_CHANNEL;
        let gap = |id: &str, time: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","events":[{{"channel":"kvakk-sender","provider":"kvakk-sender","id":2,"record":0,"time":"{time}","level":1,"fields":[["channel","{channel}"],["error","denied"]]}}]}}"#,
                now_text(0)
            )
        };
        let beat = |id: &str, read: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0{read}}}"#,
                now_text(0)
            )
        };
        let read = |minute: u32| format!(r#","read":{{"{channel}":"2026-12-14T11:{minute}:00Z"}}"#);
        send(&mut w, Endpoint::Events, &gap("g1", "2026-12-14T11:50:00Z"));
        // A pass that finished before the failure, and no evidence at all.
        send(&mut w, Endpoint::Heartbeat, &beat("h1", &read(40)));
        send(&mut w, Endpoint::Heartbeat, &beat("h2", ""));
        // A pass after it.
        send(&mut w, Endpoint::Heartbeat, &beat("h3", &read(55)));
        send(&mut w, Endpoint::Heartbeat, &beat("h4", &read(55)));
        send(&mut w, Endpoint::Events, &gap("g2", "2026-12-14T11:58:00Z"));
        drop(w);
        // The failure time is rebuilt by replay.
        let mut w = timed(&d, timing, &clock);
        send(&mut w, Endpoint::Heartbeat, &beat("h5", &read(56)));
        send(&mut w, Endpoint::Heartbeat, &beat("h6", &read(59)));
        drop(w);
        let f = frames(&d);
        let cleared: Vec<usize> = f.iter().map(|x| x.dedup.cleared.len()).collect();
        assert_eq!(cleared, vec![0, 0, 0, 1, 0, 0, 0, 1]);
        let readable = |x: &Frame| {
            crate::text::alerts(x)
                .iter()
                .filter(|a| a.text.contains("readable again"))
                .count()
        };
        assert_eq!(readable(&f[3]), 1);
        let gaps = |x: &Frame| {
            crate::text::alerts(x)
                .iter()
                .filter(|a| a.key.is_some() && a.text.contains("could not be read"))
                .count()
        };
        // The relapse after the clearing pages at once.
        assert_eq!(gaps(&f[0]), 1);
        assert_eq!(gaps(&f[5]), 1);
    }

    /// A watch stored with a hold of a host it removes still pending, as an
    /// older kvakk stored it, drops the hold unpaged. This one settles the
    /// hold first ([`Writer::start`]).
    #[test]
    fn a_watch_stored_over_a_pending_hold_drops_it_live_and_on_replay() {
        let d = dir("ledger-gap-watch");
        let timing = crate::timing::DEFAULT;
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, timing, &clock);
        assert!(
            w.commit(
                Record::Watch(vec![Watched::legacy("qa", Class::Server)]),
                noon(),
                &[]
            )
            .is_ok()
        );
        let channel = crate::contract::channels::DEFENDER_CHANNEL;
        let body = format!(
            r#"{{"id":"g1","host":"qa","sent":"{0}","sender":"s","events":[{{"channel":"kvakk-sender","provider":"kvakk-sender","id":2,"record":0,"time":"{0}","level":1,"fields":[["channel","{channel}"]]}}]}}"#,
            now_text(0)
        );
        send(&mut w, Endpoint::Events, &body);
        let recorded = frames(&d);
        let hold = &recorded[1].dedup.holds[0];
        assert!(w.index.windows.pending(&hold.key).is_some());
        assert!(w.commit(Record::Watch(Vec::new()), noon() + 1, &[]).is_ok());
        assert!(w.index.windows.pending(&hold.key).is_none());
        clock.store(hold.deadline + 1, Ordering::Relaxed);
        assert!(w.settle().is_some());
        assert_eq!(frames(&d).len(), 3, "no page after removal");
        drop(w);
        let mut w = timed(&d, timing, &clock);
        assert!(w.index.windows.pending(&hold.key).is_none());
        assert!(w.settle().is_some());
        assert_eq!(frames(&d).len(), 3, "no page after replay");
    }

    #[test]
    fn an_unreadable_event_pages_at_once_with_its_record_whatever_the_grace() {
        let d = dir("ledger-unreadable-event");
        let timing = crate::timing::DEFAULT;
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, timing, &clock);
        let channel = crate::contract::channels::DEFENDER_CHANNEL;
        let body = format!(
            r#"{{"id":"u1","host":"qa","sent":"{0}","sender":"s","events":[{{"channel":"kvakk-sender","provider":"kvakk-sender","id":5,"record":0,"time":"{0}","level":1,"fields":[["channel","{channel}"],["record","4711"],["event","1116"],["error","unexpected end"]]}}]}}"#,
            now_text(0)
        );
        send(&mut w, Endpoint::Events, &body);
        drop(w);
        let f = frames(&d);
        assert!(f[0].dedup.holds.is_empty());
        let alerts = crate::text::alerts(&f[0]);
        assert_eq!(alerts.len(), 1);
        for part in [
            "an event could not be read",
            channel,
            "record \"4711\"",
            "event \"1116\"",
            "unexpected end",
        ] {
            assert!(alerts[0].text.contains(part), "{part}: {}", alerts[0].text);
        }
    }

    #[test]
    fn a_gap_read_again_in_its_grace_is_a_digest_line_and_one_that_lasts_pages() {
        let d = dir("ledger-gap-grace");
        let timing = crate::timing::DEFAULT;
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, timing, &clock);
        let channel = crate::contract::channels::DEFENDER_CHANNEL;
        let error = "x".repeat(crate::text::SHOWN + 1);
        let gap = |id: &str, time: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","events":[{{"channel":"kvakk-sender","provider":"kvakk-sender","id":2,"record":0,"time":"{time}","level":1,"fields":[["channel","{channel}"],["error","{error}"]]}}]}}"#,
                now_text(0)
            )
        };
        let beat = |id: &str, sent: Ticks, read: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"read":{{"{channel}":"{read}"}}}}"#,
                crate::time::rfc3339(sent)
            )
        };
        // Gap alerts only: the heartbeats here carry no Defender state.
        let alerted = |f: &Frame| {
            crate::text::alerts(f)
                .iter()
                .filter(|a| a.text.contains("collection gap") || a.text.contains("readable"))
                .count()
        };
        // A two-second blip: held, then read again in time.
        send(&mut w, Endpoint::Events, &gap("g1", "2026-12-14T11:59:00Z"));
        send(
            &mut w,
            Endpoint::Events,
            &gap("g1b", "2026-12-14T11:59:01Z"),
        );
        send(
            &mut w,
            Endpoint::Heartbeat,
            &beat("h1", noon(), "2026-12-14T11:59:02Z"),
        );
        let f = frames(&d);
        assert_eq!(f.iter().map(alerted).sum::<usize>(), 0, "nothing pages");
        assert_eq!(f[0].dedup.holds.len(), 1);
        assert!(f[1].dedup.holds.is_empty(), "the second report joins");
        assert_eq!(f[2].dedup.resolved.len(), 1);
        assert_eq!(
            f[2].dedup.resolved[0].after,
            crate::time::ticks_from_seconds(2)
        );
        // A gap that lasts: held, then paged once the grace has passed.
        send(&mut w, Endpoint::Events, &gap("g2", "2026-12-14T11:59:30Z"));
        drop(w);
        let mut w = timed(&d, timing, &clock);
        clock.store(noon() + timing.gap_grace, Ordering::Relaxed);
        w.settle();
        assert_eq!(frames(&d).len(), 4, "the deadline itself still holds");
        clock.store(noon() + timing.gap_grace + 1, Ordering::Relaxed);
        w.settle();
        let f = frames(&d);
        let page = f.last().expect("a page");
        assert!(matches!(page.record, Record::GapPages(_)));
        let lines: Vec<String> = crate::text::alerts(page)
            .iter()
            .map(crate::text::Alert::line)
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("critical: collection gap: a channel could not be read")
                && lines[0].contains("not read again within 10 minutes")
                && lines[0].contains("1 report")
                && lines[0].ends_with(&format!(
                    r#", error "{}"..."#,
                    "x".repeat(crate::text::SHOWN)
                )),
            "{lines:?}"
        );
        // Paged: a later report counts in its window, and a read ends it.
        send(&mut w, Endpoint::Events, &gap("g3", "2026-12-14T12:09:00Z"));
        let later = noon() + timing.gap_grace + 1;
        send(
            &mut w,
            Endpoint::Heartbeat,
            &beat("h2", later, "2026-12-14T12:10:00Z"),
        );
        drop(w);
        // Replay accepts every decision.
        let mut w = timed(&d, timing, &clock);
        assert!(w.settle().is_some());
        let f = frames(&d);
        assert_eq!(alerted(&f[5]), 0, "counted in the page's window");
        assert_eq!(f[6].dedup.cleared.len(), 1, "readable again");
    }

    /// The alert lines a frame shows that mention `about`.
    fn lines(f: &Frame, about: &str) -> Vec<String> {
        crate::text::alerts(f)
            .iter()
            .map(crate::text::Alert::line)
            .filter(|l| l.contains(about))
            .collect()
    }

    #[test]
    fn fill_pages_once_per_level_and_clears_below_warning() {
        let (mut w, d) = writer("ledger-fill");
        watch_qa(&mut w);
        let beat = |id: &str, used: u8| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"filesystems":[{{"mount":"/srv","used":{used}}}]}}"#,
                now_text(0)
            )
        };
        for (id, used) in [
            ("f1", 80),
            ("f2", 95),
            ("f3", 85),
            ("f4", 93),
            ("f5", 70),
            ("f6", 85),
        ] {
            send(&mut w, Endpoint::Heartbeat, &beat(id, used));
            if id == "f3" {
                let (digest, _) = w.digest(noon() + TICKS_PER_DAY, 0, noon(), false);
                let shown = crate::text::digest(&digest, noon(), &str::to_owned);
                assert!(
                    shown[0].2[0].contains(
                        "filesystem /srv is 85% full, critical level reached in this episode"
                    ),
                    "{shown:?}"
                );
            }
        }
        drop(w);
        let f = &frames(&d)[1..];
        let shown: Vec<Vec<String>> = f.iter().map(|x| lines(x, "/srv")).collect();
        assert_eq!(
            shown,
            vec![
                vec!["warning: filesystem /srv is 80% full, at or above the warning level".to_owned()],
                vec!["critical: filesystem /srv is 95% full, critical level reached in this episode".to_owned()],
                // Stepping down pages nothing; the episode stays critical.
                vec![],
                vec![],
                vec![
                    "info: cleared in current state: filesystem /srv is at or above the warning fill level".to_owned(),
                    "info: cleared in current state: filesystem /srv reached the critical fill level".to_owned(),
                ],
                vec!["warning: filesystem /srv is 85% full, at or above the warning level".to_owned()],
            ]
        );
        let raised = |x: &Frame| match detail_of(x) {
            Some(Detail::Heartbeat { findings, .. }) => findings.iter().any(|f| {
                *f == StateFinding::FilesystemFill {
                    mount: "/srv".to_owned(),
                    level: crate::storage::Level::Critical,
                    used: 85,
                }
            }),
            _ => false,
        };
        assert!(raised(&f[2]));
    }

    #[test]
    fn a_pool_missing_from_the_array_ends_nothing_and_online_clears_it() {
        let (mut w, d) = writer("ledger-pool");
        let beat = |id: &str, pools: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"pools":[{pools}]}}"#,
                now_text(0)
            )
        };
        let pool = |name: &str, health: &str| {
            format!(r#"{{"name":"{name}","guid":"77","health":"{health}","used":10}}"#)
        };
        send(
            &mut w,
            Endpoint::Heartbeat,
            &beat("p1", &pool("tank", "DEGRADED")),
        );
        send(&mut w, Endpoint::Heartbeat, &beat("p2", ""));
        send(
            &mut w,
            Endpoint::Heartbeat,
            &beat("p3", &pool("vault", "ONLINE")),
        );
        drop(w);
        let f = frames(&d);
        assert_eq!(
            lines(&f[0], "pool"),
            vec!["critical: pool tank is DEGRADED".to_owned()]
        );
        assert!(f[1].dedup.cleared.is_empty());
        // The clearing names the pool as the heartbeat that cleared it does.
        assert_eq!(
            lines(&f[2], "pool"),
            vec!["info: cleared in current state: pool vault is not ONLINE".to_owned()]
        );
    }

    /// The digest's words for "qa" as decided at `at`.
    fn digest_of_qa(w: &Writer, at: Ticks) -> Vec<String> {
        let slot = noon() + TICKS_PER_DAY - 6 * crate::time::TICKS_PER_HOUR;
        let (digest, _) = w.digest(slot, 0, at, false);
        crate::text::digest(&digest, at, &str::to_owned)
            .into_iter()
            .find(|(host, ..)| host.as_deref() == Some("qa"))
            .expect("qa")
            .2
    }

    /// What an alert at noon that current state does not show reads as.
    fn owed(what: &str) -> String {
        format!(
            "alerted {} and not cleared: {what}",
            crate::time::show(noon())
        )
    }

    #[test]
    fn the_digest_names_an_alert_that_the_current_heartbeat_leaves_out() {
        let d = dir("ledger-uncleared-storage");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pinned(&d, Class::Server, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        let mut n = 0;
        let mut beat = |w: &mut Writer, members: &str| {
            n += 1;
            let body = format!(
                r#"{{"id":"s{n}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0{members}}}"#,
                crate::time::rfc3339(noon())
            );
            assert!(matches!(
                send(w, Endpoint::Heartbeat, &body),
                Answer::Stored { .. }
            ));
        };
        let pool = |name: &str, health: &str| {
            format!(r#","pools":[{{"name":"{name}","guid":"77","health":"{health}","used":10}}]"#)
        };
        let fs = |fill: &str| format!(r#","filesystems":[{{"mount":"/srv",{fill}}}]"#);
        let gone = |w: &Writer| digest_of_qa(w, noon())[1..].to_vec();
        beat(&mut w, &(pool("tank", "DEGRADED") + &fs(r#""used":85"#)));
        beat(&mut w, &(pool("tank", "DEGRADED") + &fs(r#""used":95"#)));
        // Both are in current state, the reading at critical for the warning
        // too.
        let shown = digest_of_qa(&w, noon());
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert!(shown[0].contains("pool tank is DEGRADED; filesystem /srv is 95% full"));
        // Exported, and taken out of the config.
        beat(&mut w, "");
        let tank = owed("pool tank (guid 77) is not ONLINE");
        let warned = owed("filesystem /srv is at or above the warning fill level");
        let full = owed("filesystem /srv reached the critical fill level");
        let expected = [tank.clone(), full.clone(), warned.clone()];
        let shown = digest_of_qa(&w, noon());
        assert!(!shown[0].contains("all quiet"), "{shown:?}");
        assert!(
            shown[0].ends_with("\nno findings in the current heartbeat"),
            "{shown:?}"
        );
        assert_eq!(shown[1..], expected);
        // The same from the store alone.
        drop(w);
        clock.store(noon() + TICKS_PER_MINUTE, Ordering::Relaxed);
        let mut w = pinned(&d, Class::Server, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        assert_eq!(gone(&w), expected);
        // Bad again under a new name: absorbed, and since the first alert.
        beat(&mut w, &pool("vault", "FAULTED"));
        assert_eq!(gone(&w), [full.clone(), warned.clone()]);
        beat(&mut w, "");
        assert_eq!(gone(&w), expected);
        // A fill that cannot be read says nothing of the fill.
        beat(
            &mut w,
            &(pool("vault", "ONLINE") + &fs(r#""error":"not mounted""#)),
        );
        assert_eq!(gone(&w), [full, warned]);
        // Seen healthy, it is over.
        beat(&mut w, &fs(r#""used":10"#));
        let shown = digest_of_qa(&w, noon());
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert!(shown[0].starts_with("all quiet\n"), "{shown:?}");
    }

    #[test]
    fn the_digest_leaves_out_an_alert_whose_expectation_was_taken_back() {
        let d = dir("ledger-uncleared-defender");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let expecting = |defender| {
            let mut w = pinned(&d, Class::Server, &clock);
            if let Some(h) = w.hosts.get_mut("qa") {
                h.defender = defender;
            }
            w.start(|| Ok([1; 16])).expect("start");
            w
        };
        let required = Defender::Present { tamper: true };
        let mut w = expecting(required);
        send(&mut w, Endpoint::Heartbeat, &hb("a", &now_text(0), 0));
        let error = format!(
            r#"{{"id":"b","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"defender":{{"error":"x"}}}}"#,
            now_text(0)
        );
        send(&mut w, Endpoint::Heartbeat, &error);
        // One is in current state, the other is not.
        let none = owed("no Defender state, on a host configured with Defender");
        assert_eq!(digest_of_qa(&w, noon())[1..], *std::slice::from_ref(&none));
        drop(w);
        // The host has no Defender after all: no heartbeat of it can clear
        // that alert, and it is judged without it. What failed did fail.
        let mut w = expecting(Defender::Absent);
        send(&mut w, Endpoint::Heartbeat, &hb("c", &now_text(0), 0));
        let failed = owed("Defender's state could not be read");
        assert_eq!(
            digest_of_qa(&w, noon())[1..],
            *std::slice::from_ref(&failed)
        );
        // Neither alert has ended.
        drop(w);
        let mut w = expecting(required);
        assert_eq!(digest_of_qa(&w, noon())[1..], [none, failed]);
        // While startup settles the old watch, one whose name goes to another
        // host is judged as it was, not by what is expected of its successor.
        if let Some(h) = w.hosts.get_mut("qa") {
            h.defender = Defender::Absent;
        }
        assert_eq!(w.defender("qa"), Defender::Absent);
        w.settling_as = Some(HashMap::new());
        assert_eq!(w.defender("qa"), required);
    }

    #[test]
    fn the_digest_names_a_channel_not_read_again_since_its_first_report() {
        let d = dir("ledger-uncleared-gap");
        let timing = crate::timing::Timing {
            gap_grace: 0,
            ..crate::timing::DEFAULT
        };
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, timing, &clock);
        w.hosts = pinned(&dir("ledger-uncleared-gap-hosts"), Class::Server, &clock).hosts;
        w.start(|| Ok([1; 16])).expect("start");
        let gap = |id: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{0}","sender":"s","events":[{{"channel":"kvakk-sender","provider":"kvakk-sender","id":2,"record":0,"time":"{0}","level":1,"fields":[["channel","System"],["try","{id}"]]}}]}}"#,
                now_text(0)
            )
        };
        send(&mut w, Endpoint::Events, &gap("g1"));
        // Past its window: the same alert again, and still the first one's.
        let later = noon() + 2 * crate::time::TICKS_PER_HOUR;
        clock.store(later, Ordering::Relaxed);
        send(&mut w, Endpoint::Events, &gap("g2"));
        assert!(!lines(frames(&d).last().expect("a frame"), "System").is_empty());
        let shown = digest_of_qa(&w, later);
        assert_eq!(shown.len(), 2, "{shown:?}");
        assert!(shown[1].starts_with(&owed("")), "{shown:?}");
        assert!(shown[1].contains("System"), "{shown:?}");
    }

    #[test]
    fn a_reading_not_taken_pages_once_and_keeps_the_fill_it_hides() {
        let d = dir("ledger-storage-unread");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut frame = 0;
        // The heartbeat's storage members to what its frame alerts, each on
        // a writer that replayed the ones before.
        let mut beat = |members: &str| {
            frame += 1;
            let body = format!(
                r#"{{"id":"u{frame}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,{members}}}"#,
                now_text(0)
            );
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            send(&mut w, Endpoint::Heartbeat, &body);
            drop(w);
            let f = frames(&d);
            crate::text::alerts(f.last().expect("a frame"))
                .iter()
                .map(crate::text::Alert::line)
                // The fixture's host is one with Defender.
                .filter(|l| !l.contains("Defender"))
                .collect::<Vec<_>>()
        };
        let pool = |health: &str, fill: &str| {
            format!(r#""pools":[{{"name":"tank","guid":"77","health":"{health}",{fill}}}]"#)
        };
        let none = Vec::<String>::new();
        assert_eq!(
            beat(&pool("ONLINE", r#""used":95"#)),
            ["critical: pool tank is 95% full, critical level reached in this episode"]
        );
        // What zpool tells of a pool it cannot open.
        let faulted = pool("FAULTED", r#""error":"no capacity""#);
        assert_eq!(
            beat(&faulted),
            [
                "critical: pool tank is FAULTED",
                r#"critical: pool tank gives no fill reading: "no capacity""#
            ]
        );
        assert_eq!(beat(&faulted), none);
        assert_eq!(
            beat(r#""pools_error":"timed out""#),
            [r#"critical: not every ZFS pool could be read: "timed out""#]
        );
        // The health is back, and the fill not: only the health clears.
        assert_eq!(
            beat(&pool("ONLINE", r#""error":"no capacity""#)),
            [
                "info: cleared in current state: not every ZFS pool could be read",
                "info: cleared in current state: pool tank is not ONLINE",
            ]
        );
        // The critical fill outlived it all: neither 85 nor 95 pages again.
        assert_eq!(
            beat(&pool("ONLINE", r#""used":85"#)),
            ["info: cleared in current state: pool tank gives no fill reading"]
        );
        assert_eq!(beat(&pool("ONLINE", r#""used":95"#)), none);
        assert_eq!(
            beat(&pool("ONLINE", r#""used":10"#)),
            ["info: cleared in current state: pool tank reached the critical fill level"]
        );
        let gone = r#""filesystems":[{"mount":"/srv","error":"not mounted"}]"#;
        assert_eq!(
            beat(gone),
            [r#"critical: filesystem /srv could not be read: "not mounted""#]
        );
        assert_eq!(beat(gone), none);
        assert_eq!(
            beat(r#""filesystems":[{"mount":"/srv","used":1}]"#),
            ["info: cleared in current state: filesystem /srv could not be read"]
        );
    }

    #[test]
    fn a_client_is_paged_for_a_reading_not_taken_and_its_warning_counts_once() {
        let d = dir("ledger-storage-client");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pinned(&d, Class::Client, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        let fills = [r#""used":85"#, r#""error":"not mounted""#, r#""used":85"#];
        for (i, fill) in fills.into_iter().enumerate() {
            let body = format!(
                r#"{{"id":"c{i}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"filesystems":[{{"mount":"/srv",{fill}}}]}}"#,
                now_text(0)
            );
            send(&mut w, Endpoint::Heartbeat, &body);
        }
        drop(w);
        let shown: Vec<String> = frames(&d).iter().flat_map(|f| lines(f, "/srv")).collect();
        assert_eq!(
            shown,
            [
                r#"critical: filesystem /srv could not be read: "not mounted""#,
                "info: cleared in current state: filesystem /srv could not be read",
            ]
        );
        let opened: usize = frames(&d)
            .iter()
            .filter_map(|f| match &f.record {
                Record::Post(p) => p.client.as_ref().map(|q| q.opened.len()),
                _ => None,
            })
            .sum();
        assert_eq!(opened, 1);
    }

    #[test]
    fn a_malformed_storage_array_is_content_and_never_current() {
        let (mut w, d) = writer("ledger-storage-malformed");
        let body = format!(
            r#"{{"id":"m","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"filesystems":[{{"mount":"/","used":95}},{{"mount":"/","used":1}}]}}"#,
            now_text(0)
        );
        send(&mut w, Endpoint::Heartbeat, &body);
        drop(w);
        let f = frames(&d);
        assert!(!lines(&f[0], "filesystems is not an array").is_empty());
        assert!(lines(&f[0], "% full").is_empty());
        let Some(Detail::Heartbeat { fresh, .. }) = detail_of(&f[0]) else {
            panic!("a heartbeat post");
        };
        assert!(!fresh);
    }

    #[test]
    fn linux_events_get_the_events_answer_and_repeat_as_windows_events_do() {
        let (mut w, d) = writer("ledger-linux");
        let body = |id: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","events":[
                {{"source":"zed","time":"2026-12-14T11:59:00Z","class":"ereport.fs.zfs.checksum","eid":9,"pool":"tank","pool_guid":"77","vdev_path":"/dev/sdb"}},
                {{"source":"zed","time":"2026-12-14T11:59:01Z","class":"sysevent.fs.zfs.scrub_finish","eid":10,"pool":"tank","pool_guid":"77"}},
                {{"source":"smartd","time":"2026-12-14T11:59:02Z","device":"/dev/sdb","failtype":"Health","message":"FAILED SMART self-check"}}]}}"#,
                now_text(0)
            )
        };
        assert_eq!(
            send(&mut w, Endpoint::Linux, &body("l1")),
            stored("l1", Some((3, 0)))
        );
        // The same events under a new id are repeats.
        assert_eq!(
            send(&mut w, Endpoint::Linux, &body("l2")),
            stored("l2", Some((0, 3)))
        );
        drop(w);
        let f = frames(&d);
        let all: Vec<String> = crate::text::alerts(&f[0])
            .iter()
            .map(crate::text::Alert::line)
            .collect();
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all[0].contains("ZFS fault"), "{all:?}");
        assert!(all[0].contains("vdev /dev/sdb"), "{all:?}");
        assert!(all[1].contains("SMART failure"), "{all:?}");
        assert!(all[1].contains("FAILED SMART self-check"), "{all:?}");
        assert!(crate::text::alerts(&f[1]).is_empty());
    }

    #[test]
    fn a_mail_fault_alerts_by_kind_and_only_ok_clears_it() {
        let (mut w, d) = writer("ledger-mail-fault");
        let body = |id: &str, mail: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0{mail}}}"#,
                now_text(0)
            )
        };
        use crate::contract::Mail;
        let open = |a: Answer| match a {
            Answer::Stored { mail_open, .. } => mail_open,
            other => panic!("not stored: {other:?}"),
        };
        let both = vec![Mail::CheckFailed, Mail::SendFailed];
        let m1 = body("m1", r#","mail":"check-failed""#);
        assert_eq!(
            open(send(&mut w, Endpoint::Heartbeat, &m1)),
            vec![Mail::CheckFailed]
        );
        assert_eq!(
            open(send(
                &mut w,
                Endpoint::Heartbeat,
                &body("m2", r#","mail":"send-failed""#),
            )),
            both
        );
        assert_eq!(
            open(send(&mut w, Endpoint::Heartbeat, &body("m3", ""))),
            both
        );
        assert_eq!(
            open(send(
                &mut w,
                Endpoint::Heartbeat,
                &body("m4", r#","mail":"maybe""#),
            )),
            both
        );
        let m5 = open(send(
            &mut w,
            Endpoint::Heartbeat,
            &body("m5", r#","mail":"ok""#),
        ));
        assert_eq!(m5, Vec::<Mail>::new());
        // An exact retry is answered with the store as it stands now.
        assert_eq!(
            open(send(&mut w, Endpoint::Heartbeat, &m1)),
            Vec::<Mail>::new()
        );
        drop(w);
        let f = frames(&d);
        let all: Vec<Vec<StateFinding>> = f
            .iter()
            .map(|x| {
                let mut v = state_findings(x);
                v.retain(|x| *x != StateFinding::DefenderAbsent);
                v
            })
            .collect();
        assert_eq!(
            all,
            vec![
                vec![StateFinding::MailCheckFailed],
                vec![StateFinding::MailSendFailed],
                vec![],
                vec![],
                vec![],
            ]
        );
        let cleared: Vec<usize> = f.iter().map(|x| x.dedup.cleared.len()).collect();
        assert_eq!(cleared, vec![0, 0, 0, 0, 2]);
        let malformed = crate::text::alerts(&f[3]);
        assert!(
            malformed.iter().any(|a| a.text.contains("mail is not ok")),
            "{malformed:?}"
        );
    }

    #[test]
    fn only_a_current_ok_ends_the_send_alert_the_answer_reports() {
        use crate::contract::Mail;
        let (mut w, d) = writer("ledger-mail-open");
        let body = |id: &str, offset: Ticks, mail: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"mail":"{mail}"}}"#,
                now_text(offset)
            )
        };
        let open = |a: Answer| match a {
            Answer::Stored { mail_open, .. } => mail_open,
            other => panic!("not stored: {other:?}"),
        };
        let fail = body("o1", 0, "send-failed");
        assert_eq!(
            open(send(&mut w, Endpoint::Heartbeat, &fail)),
            [Mail::SendFailed]
        );
        // Stored, but stale, so not current: the alert stays open.
        let stale = body("o2", -3 * crate::time::TICKS_PER_MINUTE, "ok");
        assert_eq!(
            open(send(&mut w, Endpoint::Heartbeat, &stale)),
            [Mail::SendFailed]
        );
        let ok = body("o3", 0, "ok");
        assert_eq!(open(send(&mut w, Endpoint::Heartbeat, &ok)), []);
        drop(w);
        let cleared: Vec<usize> = frames(&d).iter().map(|x| x.dedup.cleared.len()).collect();
        assert_eq!(cleared, vec![0, 0, 1]);
    }

    #[test]
    fn a_reported_mail_failure_alerts_once_and_is_never_current_state() {
        let (mut w, d) = writer("ledger-mail-failed");
        let body = |id: &str, extra: &str| {
            format!(
                r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":0,"mail":"ok"{extra}}}"#,
                now_text(0)
            )
        };
        send(
            &mut w,
            Endpoint::Heartbeat,
            &body("f1", r#","mail_failed":["check-failed"]"#),
        );
        let digest_state = w.index.current.get("qa").map(|c| c.findings.clone());
        // The same report again (a lost answer): counted, not paged.
        send(
            &mut w,
            Endpoint::Heartbeat,
            &body("f2", r#","mail_failed":["check-failed"]"#),
        );
        send(&mut w, Endpoint::Heartbeat, &body("f3", ""));
        send(
            &mut w,
            Endpoint::Heartbeat,
            &body("f4", r#","mail_failed":["nonsense"]"#),
        );
        drop(w);
        let f = frames(&d);
        let reported = |x: &Frame| {
            crate::text::alerts(x)
                .iter()
                .filter(|a| a.text.contains("reported a failed mail login check"))
                .count()
        };
        let counts: Vec<usize> = f.iter().map(reported).collect();
        assert_eq!(counts, vec![1, 0, 0, 0]);
        assert!(
            state_findings(&f[1]).contains(&StateFinding::MailCheckReported),
            "stored with the heartbeat"
        );
        // No episode: nothing to clear when later heartbeats omit it.
        assert!(f.iter().all(|x| x.dedup.cleared.is_empty()));
        let malformed = crate::text::alerts(&f[3]);
        assert!(
            malformed.iter().any(|a| a.text.contains("mail_failed")),
            "{malformed:?}"
        );
        // Current, yet the digest sees no reported failure as state.
        assert!(digest_state.is_some_and(|v| v.iter().all(|x| !x.rule().historical())));
    }

    #[test]
    fn an_oversized_post_leaves_the_store_writable() {
        let (mut w, d) = writer("ledger-oversized");
        let body = ev("large", &[1]);
        // Exercise the writer's independent size guard without ingress's
        // request limit. JSON allows trailing whitespace.
        let oversized = format!("{body}{}", " ".repeat(8 << 20));
        assert_eq!(send(&mut w, Endpoint::Events, &oversized), Answer::TooLarge);
        assert!(!w.health.poisoned.load(Ordering::Relaxed));
        assert_eq!(w.journal.next_seq(), 1);
        assert_eq!(w.journal.end(), 0);
        assert_eq!(
            send(&mut w, Endpoint::Events, &body),
            stored("large", Some((1, 0)))
        );
        drop(w);
        let f = frames(&d);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].seq, 1);
    }

    #[test]
    fn a_poisoned_store_still_answers_retries() {
        let (mut w, _d) = writer("ledger-poison");
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1])),
            stored("a", Some((1, 0)))
        );
        w.health.poisoned.store(true, Ordering::Relaxed);
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1])),
            stored("a", Some((1, 0)))
        );
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("b", &[1])),
            Answer::Unavailable
        );
    }

    fn store_problem(w: &Writer) -> bool {
        w.health
            .problems()
            .contains(&crate::contract::health_problem::STORE)
    }

    #[test]
    fn a_post_refused_for_space_is_unstored_and_stored_when_sent_again() {
        let (mut w, d) = writer("ledger-full-post");
        w.journal.refuse_next = Some(libc::ENOSPC);
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1])),
            Answer::Unavailable
        );
        assert!(store_problem(&w));
        assert!(!w.health.is_poisoned());
        assert_eq!((w.journal.end(), w.journal.next_seq()), (0, 1));
        assert!(w.index.posts.is_empty());
        // Nothing was stored, so the resend is a new post, not a retry.
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1])),
            stored("a", Some((1, 0)))
        );
        assert!(!store_problem(&w));
        drop(w);
        assert_eq!(frames(&d).len(), 1);
    }

    #[test]
    fn a_silence_refused_for_space_holds_new_posts_but_not_retries() {
        let (mut w, d) = server_01_writer("ledger-full-silence");
        // Stored while nothing is watched, so no silence is due yet.
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1])),
            stored("a", Some((1, 0)))
        );
        let watched = noon() - 20 * TICKS_PER_MINUTE;
        assert!(
            w.commit(
                Record::Watch(vec![Watched::legacy("qa", Class::Server)]),
                watched,
                &[]
            )
            .is_ok()
        );
        let end = w.journal.end();
        w.journal.refuse_next = Some(libc::EDQUOT);
        assert_eq!(
            send(&mut w, Endpoint::Heartbeat, &hb("h1", &now_text(0), 0)),
            Answer::Unavailable
        );
        assert!(store_problem(&w));
        assert!(!w.index.roster.deadman.silent("qa"));
        assert_eq!(w.journal.end(), end);
        // An exact retry decides nothing: answered past the due silence,
        // with no append, so an armed refusal stays armed and the store
        // stays degraded.
        w.journal.refuse_next = Some(libc::ENOSPC);
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1])),
            stored("a", Some((1, 0)))
        );
        assert_eq!(w.journal.refuse_next, Some(libc::ENOSPC));
        assert!(store_problem(&w));
        w.journal.refuse_next = None;
        // Room again: the silence is stored first, then the heartbeat,
        // which is back.
        assert_eq!(
            send(&mut w, Endpoint::Heartbeat, &hb("h1", &now_text(0), 0)),
            stored("h1", None)
        );
        assert!(!store_problem(&w));
        drop(w);
        let f = frames(&d);
        assert!(matches!(f[2].record, Record::Silence(_)));
        assert!(matches!(f[3].record, Record::Post(_)));
    }

    #[test]
    fn a_digest_refused_for_space_stays_due_and_does_not_hold_posts() {
        let (mut w, d) = server_01_writer("ledger-full-digest");
        let then = noon() - 2 * TICKS_PER_DAY;
        assert!(w.commit(Record::Identity([1; 16]), then, &[]).is_ok());
        w.reported = (0, then);
        w.journal.refuse_next = Some(libc::ENOSPC);
        // The digest takes the refusal; the post in the same pass is stored.
        assert_eq!(
            send(&mut w, Endpoint::Events, &ev("a", &[1])),
            stored("a", Some((1, 0)))
        );
        assert_eq!(w.reported, (0, then));
        // A small append succeeding clears the flag, though it does not
        // prove the larger digest now fits.
        assert!(!store_problem(&w));
        w.settle();
        assert_eq!(w.reported, (0, noon()));
        drop(w);
        let kinds: Vec<bool> = frames(&d)
            .iter()
            .map(|f| matches!(f.record, Record::Digest(_)))
            .collect();
        assert_eq!(kinds, [false, false, true]);
    }

    fn server_01_writer(name: &str) -> (Writer, std::path::PathBuf) {
        let d = dir(name);
        let mut index = Index::default();
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let journal = Journal::open(&store, |f| index.apply(&f)).expect("open");
        let hosts = HashMap::from([(
            "qa".to_owned(),
            HostView {
                name: "QA".to_owned(),
                defender: Defender::Absent,
                class: Class::Server,
                node: None,
            },
        )]);
        (at_noon(journal, index, hosts, Replayed::default()), d)
    }

    #[test]
    fn a_late_fresh_heartbeat_finds_its_silence_committed_and_is_back() {
        let (mut w, d) = server_01_writer("ledger-deadman");
        let watched = noon() - 20 * TICKS_PER_MINUTE;
        assert!(
            w.commit(
                Record::Watch(vec![Watched::legacy("qa", Class::Server)]),
                watched,
                &[]
            )
            .is_ok()
        );
        send(&mut w, Endpoint::Heartbeat, &hb("b1", &now_text(0), 0));
        send(&mut w, Endpoint::Heartbeat, &hb("b2", &now_text(0), 0));
        drop(w);
        let f = frames(&d);
        assert!(matches!(f[1].record, Record::Silence(ref s) if !s.heard));
        let backs: Vec<bool> = f[2..]
            .iter()
            .map(|x| match detail_of(x) {
                Some(Detail::Heartbeat { back, .. }) => *back,
                _ => panic!("heartbeat expected"),
            })
            .collect();
        assert_eq!(backs, vec![true, false]);
        let back = crate::text::alerts(&f[2]);
        assert!(back.iter().any(|a| a.text.contains("back")), "{back:?}");
        // Replay: the silence is closed and nothing is due again.
        let mut w = reopen(&d);
        assert!(!w.index.roster.deadman.silent("qa"));
        w.settle();
        drop(w);
        assert_eq!(frames(&d).len(), 4);
    }

    #[test]
    fn a_silence_that_poisons_refuses_the_post_behind_it() {
        let (mut w, _d) = server_01_writer("ledger-deadman-poison");
        let watched = noon() - 20 * TICKS_PER_MINUTE;
        assert!(
            w.commit(
                Record::Watch(vec![Watched::legacy("qa", Class::Server)]),
                watched,
                &[]
            )
            .is_ok()
        );
        w.health.poisoned.store(true, Ordering::Relaxed);
        assert_eq!(
            send(&mut w, Endpoint::Heartbeat, &hb("p1", &now_text(0), 0)),
            Answer::Unavailable
        );
        assert!(!w.index.roster.deadman.silent("qa"));
    }

    /// Whoever asked may be gone, and the store can work again later.
    #[test]
    fn a_refusal_the_store_did_not_take_stays_in_health() {
        let (mut w, _d) = writer("ledger-refusal-lost");
        let refusal = || Record::PathRefused(Principal::Ntfy, None);
        assert!(w.refuse_record(refusal()));
        assert!(w.health.problems().is_empty());
        w.health.poisoned.store(true, Ordering::Relaxed);
        assert!(!w.refuse_record(refusal()));
        w.health.poisoned.store(false, Ordering::Relaxed);
        assert_eq!(
            w.health.problems(),
            vec![crate::contract::health_problem::REFUSAL]
        );
    }

    #[test]
    fn the_watch_is_stored_once_per_change() {
        let (mut w, d) = server_01_writer("ledger-watch");
        w.start(|| Ok([1; 16])).expect("start");
        w.start(|| panic!("existing store must reuse its identity"))
            .expect("start");
        drop(w);
        let f = frames(&d);
        assert_eq!(f.len(), 2);
        assert!(matches!(f[0].record, Record::Identity(id) if id == [1; 16]));
        assert!(matches!(f[1].record, Record::Watch(_)));
    }

    #[test]
    fn startup_logs_the_due_summary_but_skips_the_replayed_alert() {
        let (mut w, d) = writer("ledger-startup-log");
        w.start(|| Ok([1; 16])).expect("start");
        send(&mut w, Endpoint::Events, &ev("p", &[1, 2]));
        let old = w.outbox.poll(&publish::Since::All);
        assert_eq!(old.len(), 1);
        drop(w);

        let later = noon() + 2 * crate::time::TICKS_PER_HOUR;
        let mut kept = publish::Replay::at(
            later,
            tokio::time::Instant::now(),
            publish::Retention::default(),
        );
        let mut index = Index::default();
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let journal = Journal::open(&store, |f| {
            index.apply(&f)?;
            kept.frame(&f, &str::to_owned);
            Ok(())
        })
        .expect("open");
        // Adding a host makes startup settle the previous watch.
        let hosts = HashMap::from([(
            "qa".to_owned(),
            HostView {
                name: "qa".to_owned(),
                defender: Defender::Absent,
                class: Class::Server,
                node: None,
            },
        )]);
        let mut w = Writer::with_clock(
            journal,
            index,
            links(),
            hosts,
            kept.finish(),
            Box::new(move || later),
        );
        let pos = w
            .start(|| panic!("identity already stored"))
            .expect("restart");
        let retained = w.outbox.poll(&publish::Since::All);
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0].p.id, old[0].p.id);
        let (logged, next, skipped) = w.outbox.read(pos, 64);
        assert_eq!(skipped, 0);
        assert_eq!(next, w.outbox.end());
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].p.id, retained[1].p.id);
        assert!(logged[0].p.message.contains("1 more"));
    }

    #[test]
    fn alerts_are_published_and_replay_publishes_them_again() {
        let (mut w, d) = server_01_writer("ledger-publish");
        w.start(|| Ok([1; 16])).expect("start");
        send(&mut w, Endpoint::Events, &ev("p", &[1]));
        let first = w.outbox.poll(&publish::Since::All);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].p.title, "QA: critical");
        assert_eq!(first[0].p.presentation.ntfy().0, 5);
        drop(w);
        let mut index = Index::default();
        // Judged at the writer's fixed clock; the anchor is the clock the
        // writer's outbox reads, real time on this thread.
        let mut kept = publish::Replay::at(
            noon(),
            tokio::time::Instant::now(),
            publish::Retention::default(),
        );
        let name = |k: &str| {
            if k == "qa" {
                "QA".to_owned()
            } else {
                k.to_owned()
            }
        };
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let journal = Journal::open(&store, |f| {
            index.apply(&f)?;
            kept.frame(&f, &name);
            Ok(())
        })
        .expect("open");
        let hosts = HashMap::from([(
            "qa".to_owned(),
            HostView {
                name: "QA".to_owned(),
                defender: Defender::Absent,
                class: Class::Server,
                node: None,
            },
        )]);
        let mut w = at_noon(journal, index, hosts, kept.finish());
        w.start(|| panic!("reopened store must reuse its identity"))
            .expect("start");
        let again = w.outbox.poll(&publish::Since::All);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].p, first[0].p);
        assert_eq!(again[0].line, first[0].line);
    }

    fn ops() -> crate::config::Machine {
        crate::config::Machine {
            name: "Ops".to_owned(),
            key: "ops".to_owned(),
            node: "nAg1".to_owned(),
            claims: false,
        }
    }

    fn note_body(id: &str, message: &str) -> String {
        format!(
            r#"{{"id":"{id}","sent":"2026-12-14T12:00:00Z","sender":"ops 1","message":"{message}","priority":5}}"#
        )
    }

    fn send_note(w: &mut Writer, body: &str) -> Answer {
        let note =
            crate::note::read(&parse_object(body.as_bytes()).expect("object")).expect("note");
        w.note(&ops(), body.as_bytes().to_vec(), note)
    }

    /// The owner's rule for the claims: they change nothing about an alert.
    /// The same posts make the same store, byte for byte, and the same
    /// messages, with a machine claiming and resolving between them; and
    /// what the machine sees as open is what the phone got, good news aside.
    #[test]
    fn claims_change_no_alert_and_list_what_the_phone_got() {
        let (store, mut phone, _) = run_with_claims("ledger-unclaimed", false);
        let (claimed_store, claimed_phone, mut listed) = run_with_claims("ledger-claimed", true);
        assert!(store == claimed_store, "claims changed the alert store");
        assert_eq!(phone, claimed_phone);
        assert!(phone.len() >= 7, "{phone:?}");
        let again = phone.iter().filter(|l| l.contains("once: critical"));
        assert_eq!(again.filter(|l| l.contains("\"priority\":5")).count(), 1);
        phone.sort();
        listed.sort();
        assert_eq!(listed, phone);
    }

    /// The store, the phone's lines and what a machine saw open, of one run.
    fn run_with_claims(name: &str, claiming: bool) -> (Vec<u8>, Vec<String>, Vec<String>) {
        let d = dir(name);
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let mut index = Index::default();
        let journal = Journal::open(&store, |f| index.apply(&f)).expect("open");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let read = Arc::clone(&clock);
        let hosts = HashMap::from([(
            "qa".to_owned(),
            HostView {
                name: "QA".to_owned(),
                defender: Defender::Absent,
                class: Class::Server,
                node: None,
            },
        )]);
        let mut w = Writer::with_clock(
            journal,
            index,
            links(),
            hosts,
            Replayed::default(),
            Box::new(move || read.load(Ordering::Relaxed)),
        );
        let from = w.journal.next_seq();
        w.start(|| Ok([1; 16])).expect("start");
        let claims = claiming.then(|| {
            crate::claims::spawn(crate::claims::Setup {
                journal: crate::data::in_dir(&d, crate::data::DataFile::Claims),
                store: store.clone(),
                synced: w.journal.synced(),
                from,
                names: HashMap::from([("qa".to_owned(), "QA".to_owned())]),
            })
            .expect("claims")
        });
        let mut listed = Vec::new();
        // Minutes from noon. At 61 nothing is posted and only the machine
        // acts: a frame in the store then would drop the dedup window that
        // has counted nothing since noon, and the clock set back to 30
        // would find it gone and alert again. At 200 silences and summaries are
        // due.
        for (n, minute) in (1u8..).zip([0, 1, 61, 30, 31, 200, 201]) {
            clock.store(noon() + minute * TICKS_PER_MINUTE, Ordering::Relaxed);
            if minute != 61 {
                alert_a_little(&mut w, n, minute);
            }
            // What minute 1 leaves open is what is resolved at 61.
            if let Some(claims) = &claims
                && minute != 1
            {
                let resolved = resolve_all(claims, n);
                assert!(minute != 61 || !resolved.is_empty(), "nothing at 61");
                listed.extend(resolved);
            }
        }
        let phone: Vec<String> = w
            .outbox
            .poll(&publish::Since::All)
            .iter()
            .filter(|e| e.p.presentation.ntfy().1 != "white_check_mark")
            .map(|e| e.p.line())
            .collect();
        assert!(w.health.problems().is_empty());
        (std::fs::read(store).expect("store"), phone, listed)
    }

    /// Events that fold, a heartbeat whose queue warns and clears, and one
    /// and the same refusal; and one that comes at noon and again at 30.
    fn alert_a_little(w: &mut Writer, n: u8, minute: i64) {
        send(w, Endpoint::Events, &ev(&format!("e{n}"), &[u32::from(n)]));
        let sent = crate::time::rfc3339((w.clock)());
        let queue = u32::from(n % 3) * 2;
        send(w, Endpoint::Heartbeat, &hb(&format!("h{n}"), &sent, queue));
        let at = w.settle().expect("settle");
        let refused = Record::PathRefused(Principal::Host("qa".to_owned()), None);
        let Ok(frame) = w.commit(refused, at, &[]) else {
            panic!("not stored");
        };
        w.publish(&frame);
        if minute == 0 || minute == 30 {
            let refused = Record::PathRefused(Principal::Host("once".to_owned()), None);
            let Ok(frame) = w.commit(refused, at, &[]) else {
                panic!("not stored");
            };
            w.publish(&frame);
        }
    }

    /// Claims and resolves every open kvakk; returns their messages.
    fn resolve_all(claims: &crate::claims::Handle, n: u8) -> Vec<String> {
        use crate::claims::{Actor, Answer, ClaimId, Kvakks, Listing, Message, Request, Verdict};
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        let Some(Listing::Page(p)) = rt.block_on(claims.list(None, until)) else {
            panic!("no page");
        };
        let Some(kvakks) = Kvakks::new(p.rows.iter().map(|r| r.kvakk).collect()) else {
            return Vec::new();
        };
        let who = || Actor::new("nAg1", "Ops").expect("machine");
        let claim = ClaimId::parse(&format!("{n:032x}")).expect("id");
        let request = Request::Claim {
            claim,
            by: None,
            kvakks: kvakks.clone(),
        };
        let answer = rt.block_on(claims.ask(who(), request, until));
        assert!(matches!(answer, Some(Answer::Holds(_))), "{answer:?}");
        let request = Request::Resolve {
            claim,
            kvakks,
            verdict: Verdict::Harmless,
            message: Message::new("a test").expect("message"),
        };
        assert_eq!(
            rt.block_on(claims.ask(who(), request, until)),
            Some(Answer::Done)
        );
        p.rows.iter().map(|r| r.publication.line()).collect()
    }

    /// What an older kvakk stored of a machine that posts notes, a note and
    /// two path refusals within one R5 window, and the ids it published them
    /// under: bytes, since the encoder that would make them again is what
    /// must not change.
    #[test]
    fn a_machines_notes_and_refusals_are_stored_as_ever() {
        use base64::Engine as _;
        let d = dir("ledger-machine-frozen");
        let mut w = reopen(&d);
        w.start(|| Ok([1; 16])).expect("start");
        let body = note_body("n1", "On it!");
        assert_eq!(send_note(&mut w, &body), stored("n1", None));
        for _ in 0..2 {
            let refused = Record::PathRefused(
                Principal::Machine("ops".to_owned()),
                Some("/v1/heartbeat".to_owned()),
            );
            let at = w.settle().expect("settle");
            let Ok(frame) = w.commit(refused, at, &[]) else {
                panic!("not stored");
            };
            w.publish(&frame);
        }
        let path = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let bytes = std::fs::read(&path).expect("store");
        let shown = base64::engine::general_purpose::STANDARD.encode(&bytes);
        assert_eq!(shown, MACHINE_STORED);
        let published = w.outbox.poll(&publish::Since::All);
        let shown: Vec<_> = published
            .iter()
            .map(|e| (e.p.id.as_str(), e.p.title.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                ("a9KMWfF2orkj", "note from Ops"),
                ("3ozjHEaZbL1f", "machine ops: critical")
            ]
        );
        let line = "{\"event\":\"message\",\"id\":\"a9KMWfF2orkj\",\"message\":\"On it!\",\
                    \"priority\":5,\"tags\":[\"robot\"],\"time\":1797249600,\
                    \"title\":\"note from Ops\",\"topic\":\"alerts\"}\n";
        assert_eq!(published[0].line, line);
        drop(w);
        // And a kvakk that reads them knows a note sent again.
        let mut w = reopen(&d);
        assert_eq!(send_note(&mut w, &body), stored("n1", None));
        assert_eq!(std::fs::read(&path).expect("store"), bytes);
    }

    const MACHINE_STORED: &str = "\
MgAAADbvZnviiez5CwEAAAAAAAAAAKDOz+PZPwAHAQEBAQEBAQEBAQEBAQEBAQAAAAAAAAAAAAAAAAAAAADAAAAAGjEJV4v0\
lOsLAgAAAAAAAAAAoM7P49k/ABoDAAAAb3BzAwAAAE9wc8C4hQ0aIfWccvQ/FDPXcdl2ntDoyCa/gFhPk8BBw3I8AgAAAG4x\
AAYAAABPbiBpdCEFWgAAAHsiaWQiOiJuMSIsInNlbnQiOiIyMDI2LTEyLTE0VDEyOjAwOjAwWiIsInNlbmRlciI6Im9wcyAx\
IiwibWVzc2FnZSI6Ik9uIGl0ISIsInByaW9yaXR5Ijo1fQAAAAAAAAAAAAAAAAAAAABRAAAA27f1Uj5aOFgLAwAAAAAAAAAA\
oM7P49k/AAoGAwAAAG9wcw0AAAAvdjEvaGVhcnRiZWF0AQAAAAYDAAAAb3BzBAEACJMx7Nk/AAAAAAAAAAAAAAAAAAAAAABJ\
AAAAq8hYxxiBwiwLBAAAAAAAAAAAoM7P49k/AAoGAwAAAG9wcw0AAAAvdjEvaGVhcnRiZWF0AQAAAAYDAAAAb3BzBAABAAAA\
AAAAAAAAAAAAAAAA";

    #[test]
    fn a_note_is_stored_once_published_alone_and_a_reused_id_conflicts() {
        let (mut w, d) = writer("ledger-note");
        w.start(|| Ok([1; 16])).expect("start");
        let first = note_body("n1", "On it!");
        assert_eq!(send_note(&mut w, &first), stored("n1", None));
        assert_eq!(send_note(&mut w, &first), stored("n1", None));
        assert_eq!(
            send_note(&mut w, &note_body("n1", "something else")),
            Answer::Conflict
        );
        let published = w.outbox.poll(&publish::Since::All);
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].p.title, "note from Ops");
        assert_eq!(published[0].p.message, "On it!");
        assert_eq!(published[0].p.presentation.ntfy(), (5, "robot"));
        drop(w);
        let notes: Vec<_> = frames(&d)
            .into_iter()
            .filter_map(|f| match f.record {
                Record::Note(n) => Some(n),
                _ => None,
            })
            .collect();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].body, first.as_bytes());
        assert_eq!(notes[0].name, "Ops");
        // Replay rebuilds the retry index.
        let mut w = reopen(&d);
        assert_eq!(send_note(&mut w, &first), stored("n1", None));
        assert_eq!(
            send_note(&mut w, &note_body("n1", "something else")),
            Answer::Conflict
        );
    }

    #[test]
    fn a_machine_budget_counts_its_latest_notes_across_restarts() {
        let d = dir("ledger-note-budget");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        for i in 0..crate::note::BUDGET {
            let id = format!("n{i}");
            assert_eq!(send_note(&mut w, &note_body(&id, "m")), stored(&id, None));
        }
        assert_eq!(send_note(&mut w, &note_body("over", "m")), Answer::Busy);
        // An exact retry costs nothing.
        assert_eq!(send_note(&mut w, &note_body("n0", "m")), stored("n0", None));
        drop(w);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        assert_eq!(send_note(&mut w, &note_body("over", "m")), Answer::Busy);
        // A clock set back still counts them.
        clock.store(noon() - TICKS_PER_DAY, Ordering::Relaxed);
        assert_eq!(send_note(&mut w, &note_body("over", "m")), Answer::Busy);
        clock.store(noon() + TICKS_PER_DAY - 1, Ordering::Relaxed);
        assert_eq!(send_note(&mut w, &note_body("over", "m")), Answer::Busy);
        clock.store(noon() + TICKS_PER_DAY, Ordering::Relaxed);
        assert_eq!(
            send_note(&mut w, &note_body("over", "m")),
            stored("over", None)
        );
        // The 100th latest is now one of the first day's, aged out too.
        assert_eq!(
            send_note(&mut w, &note_body("next", "m")),
            stored("next", None)
        );
    }

    #[test]
    fn replay_refuses_a_note_id_stored_twice() {
        let d = dir("ledger-note-twice");
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let mut journal = Journal::open(&store, |_| Ok(())).expect("open");
        for message in ["one", "two"] {
            let body = note_body("n1", message).into_bytes();
            let frame = Frame {
                seq: journal.next_seq(),
                arrival: noon(),
                record: Record::Note(crate::record::Note {
                    machine: "ops".to_owned(),
                    name: "Ops".to_owned(),
                    digest: content::digest(&body),
                    note: crate::note::read(&parse_object(&body).expect("object")).expect("note"),
                    body,
                }),
                dedup: Dedup::default(),
            };
            journal.append(&frame).expect("append");
        }
        drop(journal);
        let mut index = Index::default();
        let Err(error) = Journal::open(&store, |f| index.apply(&f)) else {
            panic!("replay accepted a note id stored twice");
        };
        assert!(error.contains("note id stored twice"), "{error}");
    }

    #[test]
    fn a_machine_node_bound_to_a_host_must_be_forgotten_first() {
        let d = dir("ledger-machine-host");
        let mut w = tailnet_writer(&d, None);
        assert!(matches!(
            w.admit(&node("nAg1", "box", saw(Some(Class::Server)))),
            Admitted::Provisional { .. }
        ));
        assert!(matches!(
            post_as(&mut w, "box", "e1", &Via::Provisional("nAg1".to_owned())),
            Answer::Stored { .. }
        ));
        drop(w);
        let machines = || HashSet::from(["nAg1".to_owned()]);
        let mut w = reopen(&d).with_machines(machines());
        let e = w.start(|| Ok([1; 16])).expect_err("bound");
        assert_eq!(
            e,
            "node nAg1, pinned as a machine, is bound to host box; list it in [tailnet] forget or remove the pin"
        );
        drop(w);
        let mut w = reopen(&d).with_machines(machines()).forgetting(machines());
        w.start(|| Ok([1; 16])).expect("forgotten");
    }

    /// kvakk#54: a service checking a password notifies once per account,
    /// program and caller, and the halves of a split token stay one logon.
    #[test]
    fn a_programs_logons_notify_once_and_pair_across_a_restart() {
        use crate::logins::tests::{PROGRAM, program_with};
        let event = |r: u32, own: &str, linked: &str, fields: &[(&str, &str)]| {
            let mut fields = fields.to_vec();
            fields.extend([("TargetLogonId", own), ("TargetLinkedLogonId", linked)]);
            serde_json::json!({
                "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
                "id": 4624, "record": r, "time": "2026-12-10T20:14:03Z", "level": 0,
                "fields": fields,
            })
        };
        let post = |id: &str, events: &[serde_json::Value]| {
            serde_json::json!({
                "id": id, "host": "qa", "sent": "2026-12-10T20:14:05Z", "sender": "s",
                "events": events,
            })
            .to_string()
        };
        let (mut w, d) = server_01_writer("ledger-program-logons");
        w.start(|| Ok([1; 16])).expect("start");
        let other = program_with("ProcessName", "C:\\other.exe");
        // One logon's first half, a second logon, and another program's.
        let first = [
            event(1, "0x1", "0x2", &PROGRAM),
            event(2, "0x5", "0x0", &PROGRAM),
            event(3, "0x6", "0x0", &other),
        ];
        send(&mut w, Endpoint::Events, &post("a", &first));
        let out = w.outbox.poll(&publish::Since::All);
        assert_eq!(out.len(), 2, "{out:?}");
        for (o, program) in out.iter().zip(["svc.exe", "other.exe"]) {
            assert_eq!(o.p.title, "QA: logon");
            assert_eq!(o.p.presentation.ntfy().0, 3);
            assert!(o.p.message.contains(program), "{}", o.p.message);
            assert!(!o.p.message.contains("console"), "{}", o.p.message);
        }
        drop(w);
        // The other half, after a restart, is the same logon: stored only,
        // without the key, so replay pairs it as it was paired live.
        let mut w = reopen(&d);
        let half = [event(4, "0x2", "0x1", &PROGRAM)];
        send(&mut w, Endpoint::Events, &post("b", &half));
        drop(w);
        // Spent on replay too: the same IDs again are no pair.
        let mut w = reopen(&d);
        // A half stored as an ordinary logon, as before the rule, pairs with
        // a program's: they are one logon by the same evidence.
        let unnamed = program_with("ProcessName", "-");
        let cached = program_with("LogonType", "11");
        let again = [
            event(5, "0x2", "0x1", &PROGRAM),
            event(6, "0x7", "0x8", &unnamed),
            event(7, "0x8", "0x7", &PROGRAM),
            // By cached credentials (kvakk#66): one more repeat.
            event(8, "0x9", "0x0", &cached),
        ];
        send(&mut w, Endpoint::Events, &post("c", &again));
        drop(w);
        // Past the window, the repeats alone are summarised, by name.
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(
            noon() + 2 * crate::time::TICKS_PER_HOUR,
        ));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.settle();
        drop(w);
        let summaries: Vec<_> = frames(&d)
            .iter()
            .filter(|f| matches!(f.record, Record::Summaries(_)))
            .flat_map(crate::text::alerts)
            .collect();
        assert_eq!(summaries.len(), 1, "{summaries:?}");
        assert_eq!(summaries[0].severity, rules::Severity::Notice);
        assert_eq!(
            summaries[0].text,
            "3 more in the window (60 minutes), last received 2026-12-14 12:00 UTC: \
             interactive logon requested by a program: \
             SRV\\Administrator by C:\\Program Files\\Agent\\svc.exe as WORKGROUP\\SRV$"
        );
        let kinds: Vec<_> = frames(&d)
            .iter()
            .filter_map(|f| match &f.record {
                Record::Post(p) => match p.outcome.detail() {
                    Some(Detail::Events(v)) => Some(v.clone()),
                    _ => None,
                },
                _ => None,
            })
            .flatten()
            .map(|v| match v {
                Verdict::New(f) => (f.kind, f.threat.is_some()),
                v => panic!("{v:?}"),
            })
            .collect();
        let program = (Kind::ProgramLogon, true);
        assert_eq!(
            kinds,
            [
                program,
                program,
                program,
                (Kind::LinkedLogon, false),
                program,
                (Kind::Logon, false),
                (Kind::LinkedLogon, false),
                program,
            ]
        );
    }

    /// kvakk#55: a listed program's logons are counted, a split token once,
    /// and a half no entry accepts keeps its own decision in either order,
    /// across restarts. A window open when the entry is added ends with its
    /// earlier repeats alone.
    #[test]
    fn a_known_programs_logons_are_counted_and_quiet_no_other_half() {
        use crate::logins::tests::{ACCEPTED, PROGRAM, program_with, programs};
        let listing = |entries: &[[&str; 3]]| {
            crate::site::HostRules::with(
                programs(&[], &[], entries).expect("valid"),
                Vec::new(),
                None,
            )
        };
        let [account, program, _] = ACCEPTED;
        let respelled = [account, program, "workgroup\\srv$"];
        let (mut w, d) = server_01_writer("ledger-known-programs");
        w.start(|| Ok([1; 16])).expect("start");
        let other = program_with("ProcessName", "C:\\other.exe");
        let unnamed = program_with("ProcessName", "-");
        let cached = program_with("LogonType", "11");
        let known = Kind::KnownLogon;
        let steps = [
            // Not listed yet: the first notifies, the second is a repeat.
            ("0x8", "0x0", PROGRAM.as_slice(), Kind::ProgramLogon),
            ("0x9", "0x0", &PROGRAM, Kind::ProgramLogon),
            // One split-token logon, then a logon of its own.
            ("0x1", "0x2", &PROGRAM, known),
            ("0x2", "0x1", &PROGRAM, Kind::LinkedLogon),
            ("0x3", "0x0", &PROGRAM, known),
            // An accepted half first, then second.
            ("0x4", "0x5", &PROGRAM, known),
            ("0x5", "0x4", &other, Kind::ProgramLogon),
            ("0x6", "0x7", &unnamed, Kind::Logon),
            ("0x7", "0x6", &PROGRAM, known),
            // Replay spent the first pair: the same IDs open a new one.
            ("0x2", "0x1", &PROGRAM, known),
            // By cached credentials (kvakk#66): counted in the same row, and
            // no half of a type 2.
            ("0xa", "0x0", &cached, known),
            ("0xb", "0xc", &PROGRAM, known),
            ("0xc", "0xb", &cached, known),
            // One logon, the entry respelled between its halves.
            ("0xd", "0xe", &PROGRAM, known),
            ("0xe", "0xd", &PROGRAM, Kind::LinkedLogon),
        ];
        let posts = (1..).zip(steps).map(|(r, (own, linked, fields, _))| {
            // The entry is added after the first two logons, and respelled
            // for the last.
            let rules = match r {
                1 | 2 => listing(&[]),
                15 => listing(&[respelled]),
                _ => listing(&[ACCEPTED]),
            };
            let mut fields = fields.to_vec();
            fields.extend([("TargetLogonId", own), ("TargetLinkedLogonId", linked)]);
            let event = serde_json::json!({
                "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
                "id": 4624, "record": r, "time": "2026-12-10T20:14:03Z", "level": 0,
                "fields": fields,
            });
            (rules, vec![event])
        });
        restarted_between(w, &d, posts.collect());
        // Past every window and the next digest's slot.
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon() + TICKS_PER_DAY));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.settle();
        drop(w);
        let f = frames(&d);
        let kinds: Vec<Kind> = f.iter().flat_map(new_kinds).collect();
        assert_eq!(kinds, steps.map(|s| s.3));
        // Of the logons, only the one before the entry and the two it does
        // not accept are heard, then the open window's one repeat.
        let alerts: Vec<String> = f
            .iter()
            .flat_map(crate::text::alerts)
            .map(|a| a.text)
            .filter(|t| t.contains("logon"))
            .collect();
        assert_eq!(alerts.len(), 4, "{alerts:?}");
        for (alert, says) in alerts.iter().zip([
            "ProcessName C:\\Program Files\\Agent\\svc.exe",
            "ProcessName C:\\other.exe",
            "ProcessName -",
            "1 more in the window (60 minutes), last received ",
        ]) {
            assert!(alert.contains(says), "{alerts:?}");
        }
        // The rest are in the digest, by the entry.
        let rows: Vec<_> = f
            .iter()
            .filter_map(|f| match &f.record {
                Record::Digest(d) => Some(d.hosts.iter().flat_map(|h| h.known.clone())),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(
            rows,
            [crate::record::StaffRow {
                account: "SRV\\Administrator by \"C:\\Program Files\\Agent\\svc.exe\" \
                          as WORKGROUP\\SRV$"
                    .to_owned(),
                logons: 9,
                reconnects: 0,
            }]
        );
    }

    #[test]
    fn each_logon_is_its_own_message_and_exclusions_are_silent() {
        let (mut w, _d) = server_01_writer("ledger-logons");
        w.start(|| Ok([1; 16])).expect("start");
        let logon = |r: u32, t: &str, user: &str, sid: &str| {
            format!(
                r#"{{"channel":"Security","provider":"Microsoft-Windows-Security-Auditing","id":4624,"record":{r},"time":"2026-12-10T20:14:03Z","level":0,"fields":[["TargetUserName","{user}"],["TargetUserSid","{sid}"],["LogonType","{t}"]]}}"#
            )
        };
        let folk = "S-1-5-21-1-2-3-1001";
        let events = [
            logon(1, "10", "folk", folk),
            logon(2, "2", "folk", folk),
            logon(3, "2", "DWM-1", "S-1-5-90-0-1"),
            logon(4, "3", "folk", folk),
            logon(5, "3", "folk", folk),
        ];
        let body = format!(
            r#"{{"id":"l","host":"qa","sent":"2026-12-10T20:14:05Z","sender":"s","events":[{}]}}"#,
            events.join(",")
        );
        send(&mut w, Endpoint::Events, &body);
        let out = w.outbox.poll(&publish::Since::All);
        let titles: Vec<&str> = out.iter().map(|o| o.p.title.as_str()).collect();
        assert_eq!(
            titles,
            ["QA: logon", "QA: logon", "QA: critical"],
            "{out:?}"
        );
        assert!(out[0].p.message.contains("RDP"), "{:?}", out[0].p);
        assert_eq!(out[0].p.presentation.ntfy().0, 3);
        assert_ne!(out[0].p.id, out[1].p.id);
        // The two type 3 logons share one R5 bucket: one line.
        assert_eq!(out[2].p.message.lines().count(), 1, "{:?}", out[2].p);
        assert!(out[2].p.message.contains("(LogonType 3)"), "{:?}", out[2].p);
    }

    /// A writer at `d` for "qa" pinned as `class`, reading `clock`.
    fn pinned(
        d: &std::path::Path,
        class: Class,
        clock: &Arc<std::sync::atomic::AtomicI64>,
    ) -> Writer {
        let mut w = timed(d, crate::timing::DEFAULT, clock);
        w.hosts = HashMap::from([(
            "qa".to_owned(),
            HostView {
                name: "QA".to_owned(),
                defender: Defender::Absent,
                class,
                node: None,
            },
        )]);
        w
    }

    fn client_hb(id: &str, sent: Ticks, rejected: u32) -> String {
        format!(
            r#"{{"id":"{id}","host":"qa","sent":"{}","sender":"s","queue":0,"rejected":{rejected}}}"#,
            crate::time::rfc3339(sent)
        )
    }

    /// A writer at `d` for the servers "qa" and "qb", reading `clock`.
    fn pair(d: &std::path::Path, clock: &Arc<std::sync::atomic::AtomicI64>) -> Writer {
        let mut w = timed(d, crate::timing::DEFAULT, clock);
        w.hosts = ["qa", "qb"]
            .into_iter()
            .map(|k| {
                (
                    k.to_owned(),
                    HostView {
                        name: k.to_ascii_uppercase(),
                        defender: Defender::Absent,
                        class: Class::Server,
                        node: None,
                    },
                )
            })
            .collect();
        w
    }

    /// Stores a heartbeat of `host`; `version` is its member, comma first,
    /// or nothing.
    fn beat_of(w: &mut Writer, host: &str, id: &str, sent: Ticks, queue: u32, version: &str) {
        let body = format!(
            r#"{{"id":"{id}","host":"{host}","sent":"{}","sender":"s","queue":{queue},"rejected":0{version}}}"#,
            crate::time::rfc3339(sent)
        );
        let p = prepared(Endpoint::Heartbeat, &body);
        let answer = w.post(
            host.to_owned(),
            Endpoint::Heartbeat,
            body.into_bytes(),
            p,
            &Via::Token,
        );
        assert!(matches!(answer, Answer::Stored { .. }), "{answer:?}");
    }

    /// A stored record that is no post and moves no host's state.
    fn no_post(w: &mut Writer, arrival: Ticks) {
        let refused = Record::PathRefused(Principal::Host("qb".to_owned()), None);
        assert!(w.commit(refused, arrival, &[]).is_ok());
    }

    /// Host "qa"'s stored heartbeats, in store order.
    fn beats_of_qa(d: &std::path::Path) -> Vec<Frame> {
        frames(d)
            .into_iter()
            .filter(|f| matches!(&f.record, Record::Post(p) if p.host == "qa"))
            .collect()
    }

    fn is_current(f: &Frame) -> bool {
        match detail_of(f) {
            Some(Detail::Heartbeat { current, .. }) => *current,
            _ => panic!("heartbeat expected"),
        }
    }

    /// The digest row of "qa", as a digest decided at `arrival` has it.
    fn row_of_qa(w: &Writer, arrival: Ticks) -> crate::record::HostDigest {
        let slot = noon() + TICKS_PER_DAY - 6 * crate::time::TICKS_PER_HOUR;
        let (digest, _) = w.digest(slot, 0, arrival, false);
        digest
            .hosts
            .into_iter()
            .find(|h| h.host == "qa")
            .expect("host")
    }

    #[test]
    fn a_heartbeat_retired_by_a_clock_set_back_never_becomes_current_again() {
        #[derive(Debug, Clone, Copy)]
        enum Stored {
            LateHeartbeat,
            OtherHost,
            NoPost,
        }

        let version = |v: &str| {
            format!(r#","version":{{"reporter":{{"name":"kvakk-linux","version":"{v}"}}}}"#)
        };
        let back = noon() - 5 * TICKS_PER_MINUTE;
        let near = noon() - TICKS_PER_MINUTE;
        for stored in [Stored::LateHeartbeat, Stored::OtherHost, Stored::NoPost] {
            for reopened in [false, true] {
                // The queue of the new heartbeat and of the one after it.
                for (queue, next) in [(0, 1), (2, 3)] {
                    let case = format!("{stored:?}-{reopened}-{queue}");
                    let d = dir(&format!("ledger-retired-{case}"));
                    let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
                    let mut w = pair(&d, &clock);
                    w.start(|| Ok([1; 16])).expect("start");
                    beat_of(&mut w, "qa", "a1", noon(), 3, &version("1.0"));
                    // Any stored arrival this far back retires it.
                    clock.store(back, Ordering::Relaxed);
                    match stored {
                        Stored::LateHeartbeat => {
                            let late = back - 10 * TICKS_PER_MINUTE;
                            beat_of(&mut w, "qa", "a0", late, 9, "");
                        }
                        Stored::OtherHost => beat_of(&mut w, "qb", "b0", back, 0, ""),
                        Stored::NoPost => no_post(&mut w, back),
                    }
                    // Within two minutes of its `sent` again.
                    clock.store(near, Ordering::Relaxed);
                    if reopened {
                        drop(w);
                        w = pair(&d, &clock);
                    }
                    // Neither its state nor its version is shown.
                    beat_of(&mut w, "qb", "b1", near, 0, &version("2.0"));
                    let row = row_of_qa(&w, near);
                    assert_eq!(row.state, None, "{case}");
                    assert!(row.lag.is_empty(), "{case}: {:?}", row.lag);
                    assert_eq!(row.last_fresh, Some(noon()), "{case}");
                    beat_of(&mut w, "qa", "a2", near, queue, &version("1.5"));
                    let row = row_of_qa(&w, near);
                    assert_eq!(row.state, Some(Vec::new()), "{case}");
                    let behind = crate::lag::Behind {
                        own: "1.5".to_owned(),
                        newest: "2.0".to_owned(),
                    };
                    assert_eq!(
                        row.lag.reporter,
                        Some(("kvakk-linux".to_owned(), behind)),
                        "{case}"
                    );
                    // The next one is compared with the new one's queue.
                    clock.store(noon(), Ordering::Relaxed);
                    beat_of(&mut w, "qa", "a3", noon(), next, &version("1.5"));
                    drop(w);
                    let f = beats_of_qa(&d);
                    let [.., new, after] = &f[..] else {
                        panic!("two heartbeats expected");
                    };
                    assert!(is_current(new) && is_current(after), "{case}");
                    assert_eq!(state_findings(new), Vec::new(), "{case}");
                    let backlog = StateFinding::QueueBacklog { from: 2, to: 3 };
                    let expected = if queue == 2 {
                        vec![backlog]
                    } else {
                        Vec::new()
                    };
                    assert_eq!(state_findings(after), expected, "{case}");
                    assert_eq!((drained(new), drained(after)), (None, None), "{case}");
                }
            }
        }
    }

    #[test]
    fn a_heartbeat_is_retired_past_two_minutes_ahead_and_not_at_them() {
        let d = dir("ledger-retired-boundary");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pair(&d, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        beat_of(&mut w, "qa", "a", noon(), 0, "");
        beat_of(&mut w, "qb", "b", noon() + 1, 0, "");
        no_post(&mut w, noon() - FRESH);
        let kept = |w: &Writer| ["qa", "qb"].map(|h| w.index.current_at(h, noon()).is_some());
        assert_eq!(kept(&w), [true, false]);
        drop(w);
        assert_eq!(kept(&pair(&d, &clock)), [true, false]);
    }

    #[test]
    fn the_heartbeat_that_retires_another_is_the_next_ones_baseline() {
        let d = dir("ledger-retired-replaced");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pair(&d, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        beat_of(&mut w, "qa", "a1", noon(), 5, "");
        let back = noon() - 5 * TICKS_PER_MINUTE;
        clock.store(back, Ordering::Relaxed);
        beat_of(&mut w, "qa", "a2", back, 2, "");
        drop(w);
        let mut w = pair(&d, &clock);
        clock.store(back + TICKS_PER_MINUTE, Ordering::Relaxed);
        beat_of(&mut w, "qa", "a3", back + TICKS_PER_MINUTE, 3, "");
        drop(w);
        let f = beats_of_qa(&d);
        assert_eq!(state_findings(&f[1]), Vec::new());
        assert_eq!(
            state_findings(&f[2]),
            vec![StateFinding::QueueBacklog { from: 2, to: 3 }]
        );
    }

    /// Another host's post under a clock briefly wrong retires a heartbeat
    /// too, so one sent before it and delayed can end an open episode. The
    /// store cannot tell this from a clock set right, and the contract
    /// accepts it.
    #[test]
    fn a_heartbeat_sent_before_a_retired_one_ends_the_queue_warning_and_is_no_drain() {
        let d = dir("ledger-retired-episode");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pair(&d, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        beat_of(&mut w, "qa", "a1", noon(), 1, "");
        beat_of(&mut w, "qa", "a2", noon(), 2, "");
        let back = noon() - 5 * TICKS_PER_MINUTE;
        clock.store(back, Ordering::Relaxed);
        beat_of(&mut w, "qb", "b", back, 0, "");
        clock.store(noon(), Ordering::Relaxed);
        beat_of(
            &mut w,
            "qa",
            "a0",
            noon() - 90 * ticks_from_seconds(1),
            0,
            "",
        );
        drop(w);
        let f = beats_of_qa(&d);
        assert_eq!(
            state_findings(&f[1]),
            vec![StateFinding::QueueBacklog { from: 1, to: 2 }]
        );
        assert!(is_current(&f[2]));
        assert_eq!(drained(&f[2]), None);
        assert_eq!(
            lines(&f[2], "queue"),
            vec![
                "info: cleared in current state: the sender's queue held posts at two current heartbeats running"
                    .to_owned()
            ]
        );
    }

    /// A store written while a retired heartbeat could become current again:
    /// what it decided from one stays as stored.
    #[test]
    fn decisions_stored_from_a_heartbeat_since_retired_replay_as_stored() {
        let d = dir("ledger-retired-old-store");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pair(&d, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        beat_of(&mut w, "qa", "a1", noon(), 3, "");
        let old = w.index.current["qa"].clone();
        clock.store(noon() - 5 * TICKS_PER_MINUTE, Ordering::Relaxed);
        beat_of(&mut w, "qb", "b", noon() - 5 * TICKS_PER_MINUTE, 0, "");
        // As the older kvakk went on: the old heartbeat was still there.
        w.index.current.insert("qa".to_owned(), old.clone());
        let near = noon() - TICKS_PER_MINUTE;
        clock.store(near, Ordering::Relaxed);
        beat_of(&mut w, "qa", "a2", near, 0, "");
        drop(w);
        // Stored as not current, so nothing is until the next.
        let mut w = pair(&d, &clock);
        assert!(!w.index.current.contains_key("qa"));
        w.index.current.insert("qa".to_owned(), old);
        clock.store(noon(), Ordering::Relaxed);
        beat_of(&mut w, "qa", "a3", noon(), 0, "");
        drop(w);
        // A drain counted from the old one stays, and its heartbeat is the
        // baseline from then on.
        let mut w = pair(&d, &clock);
        let slot = noon() + TICKS_PER_DAY - 6 * crate::time::TICKS_PER_HOUR;
        assert_eq!(row_of_qa(&w, slot).drains, 1);
        assert_eq!(w.index.current["qa"].queue, 0);
        clock.store(noon() + TICKS_PER_MINUTE, Ordering::Relaxed);
        beat_of(&mut w, "qa", "a4", noon() + TICKS_PER_MINUTE, 4, "");
        drop(w);
        let f = beats_of_qa(&d);
        assert_eq!(
            f.iter().map(is_current).collect::<Vec<_>>(),
            [true, false, true, true]
        );
        assert_eq!(
            f.iter().map(drained).collect::<Vec<_>>(),
            [None, None, Some(3), None]
        );
        assert_eq!(state_findings(&f[3]), Vec::new());
    }

    #[test]
    fn the_digest_lists_versions_behind_the_fleet_from_current_heartbeats() {
        let d = dir("ledger-version-lag");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pair(&d, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        let beat = |w: &mut Writer, host: &str, id: &str, sent: Ticks, version: &str| {
            beat_of(w, host, id, sent, 0, version);
        };
        let both = |r: &str, t: &str| {
            format!(
                r#","version":{{"reporter":{{"name":"kvakk-linux","version":"{r}"}},"tailscale":"{t}"}}"#
            )
        };
        let now = noon();
        beat(&mut w, "qa", "a1", now, &both("1.0.0", "1.78.0"));
        beat(&mut w, "qb", "b1", now, &both("1.1", "1.76.1"));
        // A fresh heartbeat sent earlier does not become current and
        // changes nothing; one that does without a tailscale version
        // withdraws only that.
        beat(
            &mut w,
            "qb",
            "b0",
            now - TICKS_PER_MINUTE,
            &both("0.1", "0.1"),
        );
        beat(
            &mut w,
            "qa",
            "a2",
            now + 1,
            r#","version":{"reporter":{"name":"kvakk-linux","version":"1.0"}}"#,
        );
        let slot = noon() + TICKS_PER_DAY - 6 * crate::time::TICKS_PER_HOUR;
        let check = |w: &Writer| {
            let (digest, _) = w.digest(slot, 0, now + 2, false);
            let lag = |k: &str| {
                digest
                    .hosts
                    .iter()
                    .find(|h| h.host == k)
                    .expect("host")
                    .lag
                    .clone()
            };
            let behind = |own: &str, newest: &str| crate::lag::Behind {
                own: own.to_owned(),
                newest: newest.to_owned(),
            };
            assert_eq!(
                lag("qa"),
                crate::lag::Lag {
                    reporter: Some(("kvakk-linux".to_owned(), behind("1.0", "1.1"))),
                    tailscale: None,
                }
            );
            assert!(lag("qb").is_empty());
            let (retry, _) = w.due_digest(slot, 0, now + 2, true);
            assert_eq!(retry.hosts.len(), digest.hosts.len());
            assert!(retry.hosts.iter().all(|h| h.lag.is_empty()));
        };
        check(&w);
        drop(w);
        // Replay rebuilds the same comparison from the stored bodies.
        check(&pair(&d, &clock));
    }

    #[test]
    fn a_client_counts_its_warnings_and_notices_and_alerts_critical() {
        let d = dir("ledger-client-filter");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pinned(&d, Class::Client, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        let asr = format!(
            r#"{{"id":"a","host":"qa","sent":"2026-12-10T20:14:05Z","sender":"s","events":[{{"channel":"{}","provider":"{}","id":1121,"record":7,"time":"2026-12-10T20:14:03Z","level":3,"fields":[]}}]}}"#,
            crate::contract::channels::DEFENDER_CHANNEL,
            crate::contract::channels::DEFENDER_PROVIDER
        );
        assert!(matches!(
            send(&mut w, Endpoint::Events, &asr),
            Answer::Stored { .. }
        ));
        assert!(matches!(
            send(&mut w, Endpoint::Events, &ev("c", &[1])),
            Answer::Stored { .. }
        ));
        // rejected 1 twice: one opening; 0 ends it; 1 again opens again.
        for (i, rejected) in [1, 1, 0, 1].into_iter().enumerate() {
            let now = noon() + Ticks::try_from(i).expect("i") * TICKS_PER_MINUTE;
            clock.store(now, Ordering::Relaxed);
            let body = client_hb(&format!("h{i}"), now, rejected);
            assert!(matches!(
                send(&mut w, Endpoint::Heartbeat, &body),
                Answer::Stored { .. }
            ));
        }
        drop(w);
        let f = frames(&d);
        let alerts: Vec<(rules::Severity, String)> = f
            .iter()
            .flat_map(crate::text::alerts)
            .map(|a| (a.severity, a.text))
            .collect();
        // Only the critical event alerts: the ASR block and `rejected` are
        // counted.
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].0, rules::Severity::Critical);
        let opened: Vec<usize> = f
            .iter()
            .filter_map(|fr| match &fr.record {
                Record::Post(p) => p.client.as_ref().map(|q| q.opened.len()),
                _ => None,
            })
            .collect();
        assert_eq!(opened, vec![0, 0, 1, 0, 0, 1]);
        // Replay rebuilds the same episodes and the digest's counts.
        let w = pinned(&d, Class::Client, &clock);
        assert_eq!(w.index.quiet["qa"].len(), 1);
        let slot = noon() + TICKS_PER_DAY - 6 * crate::time::TICKS_PER_HOUR;
        let (digest, _) = w.digest(slot, 0, slot, false);
        let h = &digest.hosts[0];
        assert_eq!(h.class, Class::Client);
        assert_eq!(h.quieted, vec![(Kind::AsrBlock, 1)]);
        assert_eq!(h.openings, vec![(rules::StateRule::Rejected, 2)]);
        // `ev` writes a provider kvakk does not know: critical either way.
        assert_eq!(h.events, vec![(Kind::Unrecognised, 1)]);
    }

    /// A log's end lost to an unclean stop (kvakk#71) warns on a server and
    /// is counted on a client. The same report without what shows of the
    /// stop, or with a doubt about it, is critical on both, also within the
    /// hour of one that is not.
    #[test]
    fn a_lost_tail_warns_on_a_server_and_is_counted_on_a_client() {
        use crate::rules::tail::tests::LOST;
        use rules::Severity::{Critical, Warning};
        let body = |id: &str, fields: &[(&str, &str)]| {
            let sent = crate::time::rfc3339(noon());
            let event = serde_json::json!({
                "channel": "kvakk-sender", "provider": "kvakk-sender", "id": 1, "record": 0,
                "time": sent, "level": 1, "fields": fields,
            });
            serde_json::json!({"id": id, "host": "qa", "sent": sent, "sender": "s", "events": [event]})
                .to_string()
        };
        let mut doubt = LOST;
        doubt[8].1 = "2026-12-10T12:10:00Z";
        assert_eq!(doubt[8].0, "read");
        for (name, class, first) in [
            ("ledger-tail-server", Class::Server, vec![Warning]),
            ("ledger-tail-client", Class::Client, vec![]),
        ] {
            let d = dir(name);
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = pinned(&d, class, &clock);
            w.start(|| Ok([1; 16])).expect("start");
            for (id, fields, kind) in [
                ("lost", &LOST[..], Kind::LogTailLost),
                ("plain", &LOST[..5], Kind::CollectionGap),
                ("doubt", &doubt[..], Kind::CollectionGap),
            ] {
                let answer = send(&mut w, Endpoint::Events, &body(id, fields));
                assert!(matches!(answer, Answer::Stored { .. }), "{answer:?}");
                assert_eq!(new_kinds(frames(&d).last().expect("frame")), vec![kind]);
            }
            let slot = noon() + TICKS_PER_DAY - 6 * crate::time::TICKS_PER_HOUR;
            let (digest, _) = w.digest(slot, 0, slot, false);
            let counted = &digest.hosts[0].quieted;
            drop(w);
            let alerts: Vec<_> = frames(&d).iter().flat_map(crate::text::alerts).collect();
            let severities: Vec<_> = alerts.iter().map(|a| a.severity).collect();
            // The second critical one is folded into the first's window.
            assert_eq!(severities, [first, vec![Critical]].concat(), "{name}");
            if class == Class::Client {
                assert_eq!(*counted, vec![(Kind::LogTailLost, 1)]);
            } else {
                assert!(counted.is_empty());
                assert_eq!(
                    alerts[0].text,
                    "a power loss or crash likely took a log's last records, channel \"Security\", \
                     survived record \"90\", survived time \"2026-12-10T12:01:00Z\", \
                     anchor record \"100\", anchor time \"2026-12-10T12:02:59.5Z\", \
                     read \"2026-12-10T12:03:00Z\", resumed \"2026-12-10T12:10:05Z\", \
                     unclean stop \"2026-12-10T12:10:20Z\""
                );
            }
        }
    }

    #[test]
    fn a_client_goes_absent_and_a_promotion_escalates_with_one_back() {
        let d = dir("ledger-client-absence");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = pinned(&d, Class::Client, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        // Hours of quiet are nothing for a client.
        clock.store(noon() + 3 * crate::time::TICKS_PER_HOUR, Ordering::Relaxed);
        assert!(w.settle().is_some());
        let later = noon() + 15 * TICKS_PER_DAY;
        clock.store(later, Ordering::Relaxed);
        assert!(w.settle().is_some());
        drop(w);
        // Promoted at the next start: the absence escalates to a silence.
        let mut w = pinned(&d, Class::Server, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        let body = client_hb("back", later, 0);
        assert!(matches!(
            send(&mut w, Endpoint::Heartbeat, &body),
            Answer::Stored { .. }
        ));
        drop(w);
        let f = frames(&d);
        let silences: Vec<Class> = f
            .iter()
            .filter_map(|fr| match &fr.record {
                Record::Silence(s) => Some(s.class),
                _ => None,
            })
            .collect();
        assert_eq!(silences, vec![Class::Client, Class::Server]);
        let alerts: Vec<rules::Severity> = f
            .iter()
            .flat_map(crate::text::alerts)
            .map(|a| a.severity)
            .collect();
        assert_eq!(
            alerts,
            vec![
                rules::Severity::Warning,
                rules::Severity::Critical,
                rules::Severity::Info
            ]
        );
        assert!(matches!(
            &f.last().expect("frame").record,
            Record::Post(p) if p.client.is_none()
        ));
    }

    #[test]
    fn startup_settles_the_old_watch_before_storing_its_replacement() {
        let (mut w, d) = server_01_writer("ledger-digest");
        let now = crate::time::parse("2026-12-14T07:00:00Z").expect("time");
        w.started = now;
        w.clock = Box::new(move || now);
        let then = now - 2 * TICKS_PER_DAY;
        assert!(w.commit(Record::Identity([1; 16]), then, &[]).is_ok());
        assert!(
            w.commit(
                Record::Watch(vec![Watched::legacy("old", Class::Server)]),
                then,
                &[]
            )
            .is_ok()
        );
        w.start(|| Ok([1; 16])).expect("start");
        w.settle();
        // The digest is stored, never pushed (kvakk#34): the silence
        // reaches the outbox, the digest does not.
        let pushed = w.outbox.poll(&publish::Since::All);
        assert!(!pushed.is_empty());
        assert!(
            pushed
                .iter()
                .all(|e| e.p.presentation != publish::Presentation::Digest),
            "{pushed:?}"
        );
        drop(w);
        let f = frames(&d);
        assert_eq!(f.len(), 5);
        assert!(matches!(&f[2].record, Record::Silence(s) if s.host == "old"));
        let Record::Digest(dg) = &f[3].record else {
            panic!("digest expected");
        };
        assert_eq!(dg.hosts.len(), 1);
        assert_eq!(dg.hosts[0].host, "old");
        assert!(dg.hosts[0].silent);
        let name = |k: &str| k.to_owned();
        assert!(publish::render(&f[3], &[0; 16], &name).is_empty());
        // Nor does startup replay put it back in the outbox.
        let mut kept = publish::Replay::at(
            now,
            tokio::time::Instant::now(),
            publish::Retention::default(),
        );
        kept.frame(&f[3], &name);
        assert_eq!(kept.finish().into_iter().count(), 0);
        // kvakk --history still renders it.
        let pubs: Vec<_> = publish::drafts(&f[3], &name)
            .into_iter()
            .map(|d| d.finish(&[0; 16]))
            .collect();
        assert_eq!(pubs.len(), 2);
        assert!(pubs[0].title.ends_with(": old"), "{}", pubs[0].title);
        assert_eq!(pubs[0].presentation, publish::Presentation::Digest);
        assert!(
            matches!(&f[4].record, Record::Watch(keys) if keys.len() == 1 && keys[0].key == "qa")
        );
        let w = reopen(&d);
        let (digest, _) = w.digest(dg.slot, 0, now, false);
        assert_eq!(digest.hosts.len(), 1);
        assert_eq!(digest.hosts[0].host, "qa");
    }

    #[test]
    fn a_failed_watch_commit_does_not_change_digest_membership() {
        let (mut w, _d) = server_01_writer("ledger-watch-poison");
        let now = w.started;
        assert!(w.commit(Record::Identity([1; 16]), now, &[]).is_ok());
        assert!(
            w.commit(
                Record::Watch(vec![Watched::legacy("old", Class::Server)]),
                now,
                &[]
            )
            .is_ok()
        );
        w.health.poisoned.store(true, Ordering::Relaxed);
        assert_eq!(
            w.start(|| Ok([1; 16])),
            Err("cannot store the watched set".to_owned())
        );
        let (digest, _) = w.digest(now, 0, now, false);
        assert_eq!(digest.hosts.len(), 1);
        assert_eq!(digest.hosts[0].host, "old");
    }

    #[test]
    fn a_digest_not_stored_keeps_the_401_baseline() {
        let (mut w, _d) = server_01_writer("ledger-digest-poison");
        let then = noon() - 2 * TICKS_PER_DAY;
        assert!(w.commit(Record::Identity([1; 16]), then, &[]).is_ok());
        w.reported = (0, then);
        let before = w.reported;
        w.health.poisoned.store(true, Ordering::Relaxed);
        w.settle();
        assert_eq!(w.reported, before);
        w.health.poisoned.store(false, Ordering::Relaxed);
        w.settle();
        assert_eq!(w.reported, (0, noon()));
    }

    #[test]
    fn an_oversized_digest_skips_its_slot_and_preserves_the_401_baseline() {
        use std::sync::atomic::AtomicI64;

        let (mut w, d) = server_01_writer("ledger-digest-oversized");
        let first = crate::time::parse("2026-12-14T06:00:00Z").expect("time");
        let day = TICKS_PER_DAY;
        let refused = first + day;
        let next = refused + day;
        let clock = Arc::new(AtomicI64::new(first));
        let read = Arc::clone(&clock);
        w.clock = Box::new(move || read.load(Ordering::Relaxed));
        w.started = first - day;
        w.reported = (0, w.started);
        assert!(w.commit(Record::Identity([1; 16]), w.started, &[]).is_ok());

        w.unauthorized
            .note(&http::Method::GET, "/", &http::HeaderMap::new());
        w.settle();
        assert_eq!(w.reported, (1, first));

        // A synthetic watch that fits one frame but leaves less space
        // than the digest's fixed fields need. A large set of valid host
        // keys can hit the same append guard at much higher fixture cost.
        let key = "x".repeat(crate::journal::MAX_PAYLOAD as usize - 64);
        assert!(
            w.commit(
                Record::Watch(vec![Watched::legacy(&key, Class::Server)]),
                refused - 1,
                &[]
            )
            .is_ok()
        );
        clock.store(refused, Ordering::Relaxed);
        w.unauthorized
            .note(&http::Method::GET, "/", &http::HeaderMap::new());
        let end = w.journal.end();
        assert_eq!(w.settle(), Some(refused));
        assert_eq!(w.journal.end(), end);
        assert!(w.oversized_digest_slots.contains(&refused));
        assert_eq!(
            w.health.problems(),
            ["the daily digest was too large to store"]
        );
        assert_eq!(w.reported, (1, first));

        // Make the digest fit even at the refused slot. A new settlement
        // must still skip it and leave both the baseline and health alone.
        assert!(w.commit(Record::Watch(Vec::new()), refused, &[]).is_ok());
        let end = w.journal.end();
        assert_eq!(w.settle(), Some(refused));
        assert_eq!(w.journal.end(), end);
        assert_eq!(w.reported, (1, first));
        assert_eq!(
            w.health.problems(),
            ["the daily digest was too large to store"]
        );

        clock.store(next, Ordering::Relaxed);
        w.unauthorized
            .note(&http::Method::GET, "/", &http::HeaderMap::new());
        w.settle();
        assert!(w.health.problems().is_empty());
        assert_eq!(w.reported, (3, next));

        // A clock set back into the refused slot still does not retry it.
        clock.store(refused + 1, Ordering::Relaxed);
        let end = w.journal.end();
        w.settle();
        assert_eq!(w.journal.end(), end);
        assert_eq!(w.reported, (3, next));
        drop(w);

        let stored = frames(&d);
        let digests: Vec<_> = stored
            .iter()
            .filter_map(|f| match &f.record {
                Record::Digest(digest) => Some(digest),
                _ => None,
            })
            .collect();
        assert_eq!(digests.len(), 2);
        assert_eq!(digests[0].slot, first);
        assert_eq!(digests[1].slot, next);
        assert_eq!(digests[1].skipped, 1);
        assert_eq!(digests[1].unauthorized_since, first);
        assert_eq!(digests[1].unauthorized, 2);
    }

    fn refuse(w: &Writer, times: usize) {
        for _ in 0..times {
            w.unauthorized
                .note(&http::Method::GET, "/", &http::HeaderMap::new());
        }
    }

    /// Each stored digest's slot, missed slots, 401 count and its start.
    fn counted(d: &std::path::Path) -> Vec<(Ticks, u32, u64, Ticks)> {
        frames(d)
            .into_iter()
            .filter_map(|f| match f.record {
                Record::Digest(g) => {
                    Some((g.slot, g.skipped, g.unauthorized, g.unauthorized_since))
                }
                _ => None,
            })
            .collect()
    }

    /// The contract (`reference/protocol.md`, "The answers"): the count is
    /// the process's own, and the digest says from when.
    #[test]
    fn a_restart_between_slots_starts_the_401_count_again() {
        use std::sync::atomic::AtomicI64;

        let d = dir("ledger-401-restart");
        let first = crate::time::parse("2026-12-14T06:00:00Z").expect("time");
        let started = first - TICKS_PER_DAY / 2;
        let clock = Arc::new(AtomicI64::new(started));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        refuse(&w, 1);
        clock.store(first, Ordering::Relaxed);
        w.settle();
        refuse(&w, 2);
        drop(w);

        let restarted = first + TICKS_PER_DAY / 2;
        clock.store(restarted, Ordering::Relaxed);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.start(|| Ok([2; 16])).expect("start");
        refuse(&w, 3);
        let second = first + TICKS_PER_DAY;
        clock.store(second, Ordering::Relaxed);
        w.settle();
        refuse(&w, 4);
        drop(w);

        // Down over a slot: the first settlement, in kvakk the ticker's,
        // stores its digest, which has counted none.
        let late = second + TICKS_PER_DAY + TICKS_PER_MINUTE;
        clock.store(late, Ordering::Relaxed);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.start(|| Ok([3; 16])).expect("start");
        w.settle();
        drop(w);
        assert_eq!(
            counted(&d),
            [
                (first, 0, 1, started),
                (second, 0, 3, restarted),
                (second + TICKS_PER_DAY, 0, 0, late),
            ]
        );
        let shown = frames(&d).into_iter().find_map(|f| match f.record {
            Record::Digest(g) if g.slot == second => {
                crate::text::digest(&g, f.arrival, &str::to_owned).pop()
            }
            _ => None,
        });
        assert_eq!(
            shown.expect("digest").2[1],
            "3 requests without a known token on the public listener since \
             2026-12-14 18:00 UTC (a restart of kvakk starts this count again)"
        );
    }

    /// The slot missed slots are counted from is durable; the 401 count and
    /// the skip of the refused slot are the run's own. The writer alone, with
    /// a synthetic watch, for the case that the digest fits after the
    /// restart: how a fleet comes to fit is not shown here.
    #[test]
    fn a_restart_after_an_oversized_digest_retries_its_slot_or_counts_it_missed() {
        use std::sync::atomic::AtomicI64;

        let first = crate::time::parse("2026-12-14T06:00:00Z").expect("time");
        let refused = first + TICKS_PER_DAY;
        let next = refused + TICKS_PER_DAY;
        for (name, restarted, due, expected) in [
            ("same", refused + TICKS_PER_MINUTE, refused, 0),
            ("next", next + TICKS_PER_MINUTE, next, 1),
        ] {
            let d = dir(&format!("ledger-401-oversized-{name}"));
            let clock = Arc::new(AtomicI64::new(first - TICKS_PER_DAY / 2));
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            w.start(|| Ok([1; 16])).expect("start");
            clock.store(first, Ordering::Relaxed);
            w.settle();
            // Leaves less space in a frame than the digest's fixed fields
            // need.
            let key = "x".repeat(crate::journal::MAX_PAYLOAD as usize - 64);
            let watch = |hosts| Record::Watch(hosts);
            let wide = vec![Watched::legacy(&key, Class::Server)];
            assert!(w.commit(watch(wide), refused - 1, &[]).is_ok());
            refuse(&w, 2);
            clock.store(refused, Ordering::Relaxed);
            w.settle();
            assert!(w.oversized_digest_slots.contains(&refused));
            assert!(w.commit(watch(Vec::new()), refused, &[]).is_ok());
            drop(w);

            clock.store(restarted, Ordering::Relaxed);
            let mut w = timed(&d, crate::timing::DEFAULT, &clock);
            w.start(|| Ok([2; 16])).expect("start");
            assert!(w.health.problems().is_empty());
            refuse(&w, 3);
            w.settle();
            drop(w);
            let stored = counted(&d);
            assert_eq!(stored.len(), 2, "{name}");
            assert_eq!(stored[1], (due, expected, 3, restarted), "{name}");
        }
    }

    #[test]
    fn a_clock_stepped_forward_and_back_does_not_freeze_the_timeline() {
        use std::sync::atomic::AtomicI64;

        let d = dir("ledger-clock-step");
        let t0 = crate::time::parse("2026-12-14T07:00:00Z").expect("time");
        let clock = Arc::new(AtomicI64::new(t0));
        let mut index = Index::default();
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let journal = Journal::open(&store, |f| index.apply(&f)).expect("open");
        let hosts = HashMap::from([(
            "qa".to_owned(),
            HostView {
                name: "QA".to_owned(),
                defender: Defender::Absent,
                class: Class::Server,
                node: None,
            },
        )]);
        let read = Arc::clone(&clock);
        let mut w = Writer::with_clock(
            journal,
            index,
            links(),
            hosts,
            Replayed::default(),
            Box::new(move || read.load(Ordering::Relaxed)),
        );
        let at = |t: Ticks| crate::time::rfc3339(t);
        w.start(|| Ok([1; 16])).expect("start");
        send(&mut w, Endpoint::Heartbeat, &hb("a", &at(t0), 0));
        // A year ahead: the host goes silent, a digest is written.
        let ahead = t0 + 365 * TICKS_PER_DAY;
        clock.store(ahead, Ordering::Relaxed);
        w.settle();
        assert!(w.index.roster.deadman.silent("qa"));
        // Set back to the truth: a correctly dated heartbeat is fresh and
        // back, and becomes current.
        let t1 = t0 + TICKS_PER_MINUTE;
        clock.store(t1, Ordering::Relaxed);
        send(&mut w, Endpoint::Heartbeat, &hb("b", &at(t1), 0));
        assert!(!w.index.roster.deadman.silent("qa"));
        assert_eq!(w.index.current["qa"].sent, t1);
        // The dead-man runs again on the real clock.
        clock.store(t1 + 16 * TICKS_PER_MINUTE, Ordering::Relaxed);
        w.settle();
        assert!(w.index.roster.deadman.silent("qa"));
        // The digest written a year ahead does not hold back today's next.
        clock.store(t0 + TICKS_PER_DAY, Ordering::Relaxed);
        w.settle();
        drop(w);
        let f = frames(&d);
        let slots: Vec<Ticks> = f
            .iter()
            .filter_map(|x| match &x.record {
                Record::Digest(dg) => Some(dg.slot),
                _ => None,
            })
            .collect();
        assert_eq!(slots.len(), 3, "{slots:?}");
        assert!(slots[1] < slots[0] && slots[2] > slots[1], "{slots:?}");
        // Replay accepts arrivals that went back.
        let w = reopen(&d);
        assert!(w.index.roster.deadman.silent("qa"));
    }

    #[tokio::test]
    async fn the_thread_releases_both_permits_before_replying() {
        let (w, _d) = writer("ledger-thread");
        let (tx, rx) = mpsc::channel(4);
        let thread = std::thread::spawn(move || {
            let mut w = w;
            w.run(rx);
        });
        let sem = Arc::new(Semaphore::new(1));
        let host = Arc::new(Semaphore::new(1));
        let permits = (
            Arc::clone(&host).try_acquire_owned().expect("host"),
            Arc::clone(&sem).try_acquire_owned().expect("global"),
        );
        let body = ev("a", &[1]);
        let (reply, answer) = oneshot::channel();
        tx.send(Command::Post {
            host: "qa".to_owned(),
            endpoint: Endpoint::Events,
            prepared: prepared(Endpoint::Events, &body),
            body: body.into_bytes(),
            via: Via::Token,
            permits,
            reply,
        })
        .await
        .expect("send");
        assert_eq!(answer.await.expect("answer"), stored("a", Some((1, 0))));
        assert_eq!(sem.available_permits(), 1);
        assert_eq!(host.available_permits(), 1);
        drop(tx);
        thread.join().expect("join");
    }

    fn saw(resolved: Option<Class>) -> Seen {
        Seen {
            server: resolved == Some(Class::Server),
            client: resolved == Some(Class::Client),
            resolved,
        }
    }

    fn node(id: &str, name: &str, seen: Seen) -> Admission {
        Admission {
            node: id.to_owned(),
            name: Some(format!("{name}.tail-net.ts.net")),
            pin: None,
            seen,
            os: Some("windows".to_owned()),
        }
    }

    /// A writer at `d` with host `qa` configured, `nas` pinned to node
    /// `nNas1` as a server if `pinned`, started.
    fn tailnet_writer(d: &std::path::Path, pinned: Option<&str>) -> Writer {
        let mut w = reopen(d);
        let view = |name: &str, node: Option<&str>| HostView {
            name: name.to_owned(),
            defender: Defender::Absent,
            class: Class::Server,
            node: node.map(str::to_owned),
        };
        w.hosts = HashMap::from([("qa".to_owned(), view("qa", None))]);
        if let Some(id) = pinned {
            w.hosts.insert("nas".to_owned(), view("nas", Some(id)));
        }
        w.start(|| Ok([1; 16])).expect("start");
        w
    }

    fn post_as(w: &mut Writer, host: &str, id: &str, via: &Via) -> Answer {
        let body = format!(
            r#"{{"id":"{id}","host":"{host}","sent":"{}","sender":"s","queue":0,"rejected":0}}"#,
            crate::time::rfc3339(noon())
        );
        let p = prepared(Endpoint::Heartbeat, &body);
        w.post(
            host.to_owned(),
            Endpoint::Heartbeat,
            body.into_bytes(),
            p,
            via,
        )
    }

    #[test]
    fn a_node_enrolls_once_with_its_first_post_and_stays_watched() {
        let d = dir("ledger-enroll");
        let mut w = tailnet_writer(&d, None);
        let lap = node("nLap1", "Lap", saw(Some(Class::Client)));
        assert_eq!(
            w.admit(&lap),
            Admitted::Provisional {
                key: "lap".to_owned()
            }
        );
        let via = Via::Provisional("nLap1".to_owned());
        assert_eq!(post_as(&mut w, "lap", "a", &via), stored("a", None));
        let f = frames(&d);
        let Record::Post(p) = &f[f.len() - 1].record else {
            panic!("post expected");
        };
        let e = p.enrolled.as_ref().expect("enrolled");
        assert_eq!((e.class, e.again), (Class::Client, false));
        assert_eq!(e.defender, Defender::Present { tamper: true });
        assert_eq!(p.class(), Class::Client);
        let alerts = crate::text::alerts(&f[f.len() - 1]);
        assert!(alerts.iter().any(|a| {
            a.severity == rules::Severity::Warning && a.text.starts_with("new host on the tailnet")
        }));
        // Known from now on, as its host; a second post enrolls nothing.
        assert_eq!(
            w.admit(&lap),
            Admitted::Host {
                key: "lap".to_owned(),
                names: vec!["lap".to_owned()]
            }
        );
        let via = Via::Node("nLap1".to_owned());
        assert_eq!(post_as(&mut w, "lap", "b", &via), stored("b", None));
        let enrolled = frames(&d)
            .iter()
            .filter(|f| matches!(&f.record, Record::Post(p) if p.enrolled.is_some()))
            .count();
        assert_eq!(enrolled, 1);
        // Replayed and started again, it is in the stored watch.
        let w = tailnet_writer(&d, None);
        assert_eq!(w.index.roster.deadman.class("lap"), Some(Class::Client));
        let watch = w.index.roster.nodes.watch();
        assert!(
            watch
                .iter()
                .any(|h| h.key == "lap" && h.node.as_deref() == Some("nLap1"))
        );
        // Another node may not take a name with a past.
        let mut w = w;
        let other = node("nOther2", "lap", saw(Some(Class::Server)));
        assert_eq!(w.admit(&other), Admitted::Refused(true));
        let qa = node("nOther2", "qa", saw(Some(Class::Server)));
        assert_eq!(w.admit(&qa), Admitted::Refused(true));
        let f = frames(&d);
        assert!(matches!(
            f[f.len() - 1].record,
            Record::PeerRefused {
                why: PeerRefusal::NameTaken,
                ..
            }
        ));
    }

    #[test]
    fn a_client_pinned_before_its_first_post_has_no_enrollment_alert() {
        let d = dir("ledger-client-pin");
        let mut w = reopen(&d);
        w.hosts.insert(
            "lap".to_owned(),
            HostView {
                name: "lap".to_owned(),
                defender: Defender::Absent,
                class: Class::Client,
                node: Some("nLap1".to_owned()),
            },
        );
        w.start(|| Ok([1; 16])).expect("start");
        let lap = Admission {
            pin: Some(("lap".to_owned(), Class::Client)),
            ..node("nLap1", "Lap", saw(Some(Class::Client)))
        };
        let before = frames(&d).len();
        assert_eq!(
            w.admit(&lap),
            Admitted::Host {
                key: "lap".to_owned(),
                names: vec!["lap".to_owned()]
            }
        );
        let via = Via::Node("nLap1".to_owned());
        assert_eq!(post_as(&mut w, "lap", "a", &via), stored("a", None));
        let f = frames(&d);
        let Record::Post(p) = &f.last().expect("stored heartbeat").record else {
            panic!("post expected");
        };
        assert_eq!(p.class(), Class::Client);
        assert!(p.enrolled.is_none());
        assert!(
            f[before..]
                .iter()
                .flat_map(crate::text::alerts)
                .all(|a| !a.text.starts_with("new host on the tailnet"))
        );
    }

    #[test]
    fn a_drop_alerts_once_keeps_the_class_and_a_rise_takes_effect() {
        let d = dir("ledger-class-changes");
        let mut w = tailnet_writer(&d, None);
        let at = |seen| node("nBox1", "box", seen);
        assert!(matches!(
            w.admit(&at(saw(Some(Class::Server)))),
            Admitted::Provisional { .. }
        ));
        let via = Via::Provisional("nBox1".to_owned());
        assert_eq!(post_as(&mut w, "box", "a", &via), stored("a", None));
        let count = |d: &std::path::Path| frames(d).len();
        // Dropped to client: one alert, still a server.
        let before = count(&d);
        assert!(matches!(
            w.admit(&at(saw(Some(Class::Client)))),
            Admitted::Host { .. }
        ));
        assert!(matches!(
            w.admit(&at(saw(Some(Class::Client)))),
            Admitted::Host { .. }
        ));
        let f = frames(&d);
        assert_eq!(f.len(), before + 1);
        assert!(matches!(
            &f[before].record,
            Record::Observed(o) if o.effect == Effect::Drop
        ));
        assert_eq!(w.index.roster.deadman.class("box"), Some(Class::Server));
        // To no class: refused, alerted under the node's lost-class key,
        // and refused again under it.
        assert_eq!(w.admit(&at(saw(None))), Admitted::Refused(true));
        assert_eq!(w.admit(&at(saw(None))), Admitted::Refused(true));
        let f = frames(&d);
        assert!(matches!(
            &f[f.len() - 2].record,
            Record::Observed(o) if o.effect == Effect::DropNone
        ));
        assert!(matches!(
            f[f.len() - 1].record,
            Record::PeerRefused {
                why: PeerRefusal::Unclassed,
                ..
            }
        ));
        let unclassed = Key::new(Principal::Node("nBox1".to_owned()), What::Unclassed);
        assert!(w.index.windows.episode_open(&unclassed));
        // Its last heartbeat is still current, but the host is not quiet.
        let owed = w.uncleared("box", noon());
        assert_eq!(owed.len(), 1);
        assert_eq!(owed[0].what, What::Unclassed);
        assert!(w.uncleared("qa", noon()).is_empty());
        // A post admitted before the drop is refused at commit.
        let via = Via::Node("nBox1".to_owned());
        assert_eq!(post_as(&mut w, "box", "b", &via), Answer::Forbidden(true));
        // A class again ends the episode.
        assert!(matches!(
            w.admit(&at(saw(Some(Class::Client)))),
            Admitted::Host { .. }
        ));
        assert!(!w.index.windows.episode_open(&unclassed));
        // Lost again, then pinned with no class from tags: the pin is a
        // class, so the episode ends too.
        assert_eq!(w.admit(&at(saw(None))), Admitted::Refused(true));
        assert!(w.index.windows.episode_open(&unclassed));
        let pinned = Admission {
            pin: Some(("box".to_owned(), Class::Server)),
            ..at(saw(None))
        };
        assert!(matches!(w.admit(&pinned), Admitted::Host { .. }));
        assert!(!w.index.windows.episode_open(&unclassed));

        // A client that rises is a server at once, and the digest says so.
        let d = dir("ledger-class-rise");
        let mut w = tailnet_writer(&d, None);
        let at = |seen| node("nLap1", "lap", seen);
        assert!(matches!(
            w.admit(&at(saw(Some(Class::Client)))),
            Admitted::Provisional { .. }
        ));
        let via = Via::Provisional("nLap1".to_owned());
        assert_eq!(post_as(&mut w, "lap", "a", &via), stored("a", None));
        assert!(matches!(
            w.admit(&at(saw(Some(Class::Server)))),
            Admitted::Host { .. }
        ));
        assert_eq!(w.index.roster.deadman.class("lap"), Some(Class::Server));
        let later = noon() + TICKS_PER_DAY;
        let (slot, skipped) = w.index.recent.due(later).expect("a digest due");
        let (digest, _) = w.digest(slot, skipped, later, false);
        let lap = digest.hosts.iter().find(|h| h.host == "lap").expect("lap");
        assert_eq!((lap.rises, lap.class), (1, Class::Server));
    }

    #[test]
    fn a_pinned_node_alerts_when_a_tag_disagrees_and_a_new_pin_starts_afresh() {
        let d = dir("ledger-pin-disagrees");
        let mut w = tailnet_writer(&d, Some("nNas1"));
        let both = Seen {
            server: true,
            client: true,
            resolved: Some(Class::Server),
        };
        let pinned = Admission {
            pin: Some(("nas".to_owned(), Class::Server)),
            ..node("nNas1", "whatever", both)
        };
        let before = frames(&d).len();
        assert_eq!(
            w.admit(&pinned),
            Admitted::Host {
                key: "nas".to_owned(),
                names: vec!["nas".to_owned()]
            }
        );
        assert!(matches!(w.admit(&pinned), Admitted::Host { .. }));
        let f = frames(&d);
        assert_eq!(f.len(), before + 1);
        assert!(matches!(
            &f[before].record,
            Record::Observed(o) if o.effect == Effect::Disagree
        ));
        // A pinned node is eligible whatever its tags.
        let via = Via::Node("nNas1".to_owned());
        assert_eq!(post_as(&mut w, "nas", "a", &via), stored("a", None));
        assert!(
            w.index
                .retry(
                    "nas",
                    Endpoint::Heartbeat,
                    &frames_body(&d),
                    &Prepared::Refused(Vec::new())
                )
                .is_some()
        );
        // Another node pinned to the name: the host starts afresh.
        let w = tailnet_writer(&d, Some("nNas2"));
        assert!(
            w.index
                .retry(
                    "nas",
                    Endpoint::Heartbeat,
                    &frames_body(&d),
                    &Prepared::Refused(Vec::new())
                )
                .is_none()
        );
        assert_eq!(w.index.roster.nodes.owner("nas"), Some("nNas2"));
    }

    /// A writer at `d` on `clock`, started with host `qa` and each of
    /// `pins`: a name, its class and its node.
    fn with_pins(
        d: &std::path::Path,
        clock: &Arc<std::sync::atomic::AtomicI64>,
        pins: &[(&str, Class, Option<&str>)],
    ) -> Writer {
        let mut w = timed(d, crate::timing::DEFAULT, clock);
        w.hosts = [("qa", Class::Client, None)]
            .iter()
            .chain(pins)
            .map(|&(name, class, node)| {
                let view = HostView {
                    name: name.to_owned(),
                    defender: Defender::Absent,
                    class,
                    node: node.map(str::to_owned),
                };
                (name.to_owned(), view)
            })
            .collect();
        w.start(|| Ok([1; 16])).expect("start");
        w
    }

    /// Enrolls node `nBox1` as `box` at `class` in a new store.
    fn enrolled_box(
        name: &str,
        class: Class,
    ) -> (std::path::PathBuf, Arc<std::sync::atomic::AtomicI64>) {
        let d = dir(name);
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = with_pins(&d, &clock, &[]);
        assert!(matches!(
            w.admit(&node("nBox1", "box", saw(Some(class)))),
            Admitted::Provisional { .. }
        ));
        let via = Via::Provisional("nBox1".to_owned());
        assert_eq!(post_as(&mut w, "box", "a", &via), stored("a", None));
        (d, clock)
    }

    /// The effects of every class observation stored.
    fn effects(d: &std::path::Path) -> Vec<Effect> {
        frames(d)
            .into_iter()
            .filter_map(|f| match f.record {
                Record::Observed(o) => Some(o.effect),
                _ => None,
            })
            .collect()
    }

    /// A pin that came and went while its node was away leaves the class it
    /// set, and the node's next request, though it shows what was seen
    /// before the pin, is judged against that class.
    #[test]
    fn a_node_back_after_a_passing_pin_is_judged_against_the_class_it_left() {
        let (server, client) = (Class::Server, Class::Client);
        for (name, tag, pin, effect) in [
            ("ledger-pin-passed-client", server, client, Effect::Rise),
            ("ledger-pin-passed-server", client, server, Effect::Drop),
        ] {
            let (d, clock) = enrolled_box(name, tag);
            let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
            let listed = |w: &Writer| {
                let (_, rows) = crate::hosts::read(&store).expect("read");
                assert_eq!(rows, w.index.roster.rows());
                rows.iter().find(|r| r.host == "box").and_then(|r| r.class)
            };
            drop(with_pins(&d, &clock, &[("box", pin, Some("nBox1"))]));
            let mut w = with_pins(&d, &clock, &[]);
            assert_eq!(listed(&w), Some(pin), "{name}");
            assert_eq!(effects(&d), [], "{name}");
            // Back 14 minutes after its last heartbeat, so a server not yet
            // silent.
            let back = noon() + 14 * crate::time::TICKS_PER_MINUTE;
            clock.store(back, Ordering::Relaxed);
            let seen = node("nBox1", "box", saw(Some(tag)));
            assert!(matches!(w.admit(&seen), Admitted::Host { .. }));
            assert_eq!(effects(&d), [effect], "{name}");
            // Up from the client's class, and never down from the server's.
            assert_eq!(listed(&w), Some(server), "{name}");
            let alerts = crate::text::alerts(frames(&d).last().expect("frame")).len();
            assert_eq!(alerts, usize::from(effect == Effect::Drop), "{name}");
            // Once: not on the next request, nor after a restart.
            assert!(matches!(w.admit(&seen), Admitted::Host { .. }));
            drop(w);
            let mut w = with_pins(&d, &clock, &[]);
            assert!(matches!(w.admit(&seen), Admitted::Host { .. }));
            assert_eq!(effects(&d), [effect], "{name}");
            assert_eq!(listed(&w), Some(server), "{name}");
            // The server's deadline runs from its last heartbeat.
            clock.store(
                noon() + 16 * crate::time::TICKS_PER_MINUTE,
                Ordering::Relaxed,
            );
            assert!(w.settle().is_some());
            assert!(w.index.roster.deadman.silent("box"), "{name}");
            let later = noon() + TICKS_PER_DAY;
            let (slot, skipped) = w.index.recent.due(later).expect("a digest due");
            let (digest, _) = w.digest(slot, skipped, later, false);
            let row = digest.hosts.iter().find(|h| h.host == "box").expect("box");
            assert_eq!(
                (row.rises, row.class),
                (u32::from(effect == Effect::Rise), server),
                "{name}"
            );
        }
    }

    /// Only a change of the node's own class has its observation judged
    /// again: a drop already told stays told whatever else the watch does.
    #[test]
    fn a_watch_that_keeps_a_nodes_class_repeats_no_drop() {
        let (server, client) = (Class::Server, Class::Client);
        let (d, clock) = enrolled_box("ledger-drop-once", client);
        let dropped = node("nBox1", "box", saw(Some(client)));
        // Risen since the last watch, which has it as a client: what the next
        // one is compared with is the class it is judged by now.
        let mut w = with_pins(&d, &clock, &[]);
        let risen = node("nBox1", "box", saw(Some(server)));
        assert!(matches!(w.admit(&risen), Admitted::Host { .. }));
        assert!(matches!(w.admit(&dropped), Admitted::Host { .. }));
        assert_eq!(effects(&d), [Effect::Rise, Effect::Drop]);
        drop(w);
        // Another host comes and goes; then a pin at the class it has, that
        // renames it too, comes and goes.
        for pins in [
            &[("other", server, None)][..],
            &[],
            &[("vault", server, Some("nBox1"))],
            &[],
        ] {
            let watch = frames(&d).len();
            drop(with_pins(&d, &clock, pins));
            if pins.is_empty() {
                continue;
            }
            assert!(frames(&d).len() > watch);
        }
        let mut w = with_pins(&d, &clock, &[]);
        assert_eq!(
            w.admit(&dropped),
            Admitted::Host {
                key: "vault".to_owned(),
                names: vec!["vault".to_owned(), "box".to_owned()]
            }
        );
        assert_eq!(effects(&d), [Effect::Rise, Effect::Drop]);
    }

    /// A post stored before a pin renamed its host is the same post after:
    /// answered as a retry, its `id` in use. What its events taught stays
    /// with the old name, so an event read again in another post is new.
    #[test]
    fn a_post_stored_before_a_rename_is_a_retry_after_it() {
        let d = dir("ledger-rename-retry");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let as_named = |name: &str| with_pins(&d, &clock, &[(name, Class::Server, Some("nNas1"))]);
        let post = |w: &mut Writer, key: &str, node: &str, body: &str| {
            let p = prepared(Endpoint::Events, body);
            let via = Via::Node(node.to_owned());
            let body = body.as_bytes().to_vec();
            w.post(key.to_owned(), Endpoint::Events, body, p, &via)
        };
        // What the sender queued while the host was "nas".
        let queued = |id: &str, records: &[u32]| ev(id, records).replace("\"qa\"", "\"nas\"");
        let (first, unsent) = (queued("a", &[1, 2]), queued("b", &[3]));

        let mut w = as_named("nas");
        let answer = post(&mut w, "nas", "nNas1", &first);
        assert_eq!(answer, stored("a", Some((2, 0))));
        drop(w);
        let mut w = as_named("vault");
        let before = frames(&d).len();
        assert_eq!(post(&mut w, "vault", "nNas1", &first), answer);
        assert_eq!(frames(&d).len(), before);
        // One not stored yet is, under the name the host has now.
        assert_eq!(
            post(&mut w, "vault", "nNas1", &unsent),
            stored("b", Some((1, 0)))
        );
        // Another body under a stored id is a reused id.
        assert_eq!(
            post(&mut w, "vault", "nNas1", &queued("a", &[4])),
            stored("a", Some((1, 0)))
        );
        let last = frames(&d).pop().expect("frame");
        assert!(matches!(
            &last.record,
            Record::Post(p) if p.host == "vault"
                && matches!(p.outcome, Outcome::Accepted { reused: true, .. })
        ));
        // An event read again under the new name is judged there.
        assert_eq!(
            post(&mut w, "vault", "nNas1", &queued("c", &[1, 3])),
            stored("c", Some((1, 1)))
        );
        drop(w);

        // Renamed again, and back: every stored body stays a retry.
        for name in ["store", "nas"] {
            let mut w = as_named(name);
            let before = frames(&d).len();
            assert_eq!(post(&mut w, name, "nNas1", &first), answer);
            assert_eq!(
                post(&mut w, name, "nNas1", &unsent),
                stored("b", Some((1, 0)))
            );
            assert_eq!(frames(&d).len(), before, "{name}");
        }

        // A name given to another node goes with what was stored under it:
        // neither node is answered from it.
        let (server, nas1, nas2) = (Class::Server, Some("nNas1"), Some("nNas2"));
        let pins = [("vault", server, nas1), ("nas", server, nas2)];
        let mut w = with_pins(&d, &clock, &pins);
        let retry = |w: &Writer, key: &str, body: &str| {
            w.index
                .retry(
                    key,
                    Endpoint::Events,
                    body.as_bytes(),
                    &Prepared::Refused(Vec::new()),
                )
                .is_some()
        };
        assert!(retry(&w, "vault", &unsent));
        assert!(!retry(&w, "vault", &first));
        assert!(!retry(&w, "nas", &unsent) && !retry(&w, "nas", &first));
        assert_eq!(post(&mut w, "nas", "nNas2", &first), answer);
        assert!(!retry(&w, "vault", &first));
        // The first node may go on naming it, and is filed under its own
        // name; what it stored under the other is new there, but for the
        // one event vault's own history has met.
        let pinned = Admission {
            pin: Some(("vault".to_owned(), server)),
            ..node("nNas1", "vault", saw(Some(server)))
        };
        let Admitted::Host { key, names } = w.admit(&pinned) else {
            panic!("a host");
        };
        assert_eq!(key, "vault");
        assert!(names.contains(&"nas".to_owned()));
        assert_eq!(
            post(&mut w, &key, "nNas1", &first),
            stored("a", Some((1, 1)))
        );
        let last = frames(&d).pop().expect("frame");
        assert!(matches!(&last.record, Record::Post(p) if p.host == "vault"));
    }

    /// A `kvakk-sender` 2 for the Defender channel, sent by `host` at noon.
    fn gap_of(host: &str, id: &str) -> String {
        let channel = crate::contract::channels::DEFENDER_CHANNEL;
        format!(
            r#"{{"id":"{id}","host":"{host}","sent":"{0}","sender":"s","events":[{{"channel":"kvakk-sender","provider":"kvakk-sender","id":2,"record":0,"time":"{0}","level":1,"fields":[["channel","{channel}"]]}}]}}"#,
            crate::time::rfc3339(noon())
        )
    }

    /// Posts an events `body` as `host`; the kinds of its new events and how
    /// many alerts its frame makes.
    fn events_as(
        w: &mut Writer,
        d: &std::path::Path,
        host: &str,
        via: &Via,
        body: &str,
    ) -> (Vec<Kind>, usize) {
        let p = prepared(Endpoint::Events, body);
        let answer = w.post(
            host.to_owned(),
            Endpoint::Events,
            body.as_bytes().to_vec(),
            p,
            via,
        );
        assert!(matches!(answer, Answer::Stored { .. }), "{answer:?}");
        let f = frames(d).pop().expect("a frame");
        (new_kinds(&f), crate::text::alerts(&f).len())
    }

    /// The alert lines of every page frame stored, with its position.
    fn page_lines(d: &std::path::Path) -> Vec<(usize, Vec<String>)> {
        frames(d)
            .iter()
            .enumerate()
            .filter(|(_, f)| matches!(f.record, Record::GapPages(_)))
            .map(|(i, f)| {
                let lines = crate::text::alerts(f);
                (i, lines.iter().map(crate::text::Alert::line).collect())
            })
            .collect()
    }

    /// The hosts the page frame at `at` is about.
    fn paged_hosts(d: &std::path::Path, at: usize) -> Vec<Principal> {
        match &frames(d)[at].record {
            Record::GapPages(pages) => pages.iter().map(|p| p.key.subject().clone()).collect(),
            _ => panic!("pages"),
        }
    }

    /// What is held under a name pages before the watch that takes the name
    /// from its host, by a pin or in the config, renamed or removed alike,
    /// and only that: a host the watch retains goes on waiting.
    #[test]
    fn a_host_that_leaves_the_watch_pages_what_it_held() {
        let server = Class::Server;
        let id = Some("nBox1");
        let kept = ("kept", server, None);
        for (name, node, after) in [
            ("ledger-leave-pin", id, vec![("vault", server, id), kept]),
            (
                "ledger-leave-token",
                None,
                vec![("vault", server, None), kept],
            ),
            ("ledger-leave-removed", None, vec![kept]),
        ] {
            let d = dir(name);
            let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
            let mut w = with_pins(&d, &clock, &[("box", server, node), kept]);
            let via = node.map_or(Via::Token, |id| Via::Node(id.to_owned()));
            for (host, via) in [("box", &via), ("kept", &Via::Token)] {
                let got = events_as(&mut w, &d, host, via, &gap_of(host, "g"));
                assert_eq!(got, (vec![Kind::CollectionGapHeld], 0), "{name}");
            }
            drop(w);
            // A restart that changes nothing pages nothing.
            drop(with_pins(&d, &clock, &[("box", server, node), kept]));
            assert_eq!(page_lines(&d), [], "{name}");

            let w = with_pins(&d, &clock, &after);
            let pushed = w.outbox.poll(&publish::Since::All);
            assert_eq!(pushed.len(), 1, "{name}: {pushed:?}");
            drop(w);
            let pages = page_lines(&d);
            let [(at, lines)] = &pages[..] else {
                panic!("{name}: {pages:?}");
            };
            assert_eq!(lines.len(), 1, "{name}: {lines:?}");
            assert!(
                lines[0].starts_with("critical: collection gap")
                    && lines[0].contains(
                        "not reported read again when kvakk was about to stop watching this host under this name"
                    ),
                "{name}: {lines:?}"
            );
            assert_eq!(paged_hosts(&d, *at), [Principal::Host("box".to_owned())]);
            let f = frames(&d);
            assert_eq!(f.len(), at + 2, "{name}");
            assert!(matches!(f[at + 1].record, Record::Watch(_)), "{name}");

            // Replayed, it pages no more, and the host that stayed still
            // waits for its own grace.
            let mut w = with_pins(&d, &clock, &after);
            assert_eq!(frames(&d).len(), f.len(), "{name}");
            clock.store(
                noon() + crate::timing::DEFAULT.gap_grace + 1,
                Ordering::Relaxed,
            );
            assert!(w.settle().is_some());
            let pages = page_lines(&d);
            assert_eq!(pages.len(), 2, "{name}: {pages:?}");
            let kept = Principal::Host("kept".to_owned());
            assert_eq!(paged_hosts(&d, pages[1].0), [kept]);
            assert!(
                pages[1].1[0].contains("not read again within 10 minutes"),
                "{name}: {pages:?}"
            );
        }
    }

    /// Two nodes that swap names each page what they held, and neither
    /// inherits the page's window or episode with the name: its own first
    /// gap is held afresh.
    #[test]
    fn a_name_given_to_another_node_pages_its_holds_and_leaves_none() {
        let server = Class::Server;
        let (a, b) = (Some("nBox1"), Some("nBox2"));
        let d = dir("ledger-leave-swap");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = with_pins(&d, &clock, &[("one", server, a), ("two", server, b)]);
        for (host, id) in [("one", "nBox1"), ("two", "nBox2")] {
            let via = Via::Node(id.to_owned());
            let got = events_as(&mut w, &d, host, &via, &gap_of(host, "g"));
            assert_eq!(got, (vec![Kind::CollectionGapHeld], 0));
        }
        drop(w);
        let later = noon() + crate::time::TICKS_PER_MINUTE;
        clock.store(later, Ordering::Relaxed);
        let swapped = [("one", server, b), ("two", server, a)];
        drop(with_pins(&d, &clock, &swapped));
        let pages = page_lines(&d);
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].1.len(), 2, "{pages:?}");
        let mut w = with_pins(&d, &clock, &swapped);
        for (host, id) in [("one", "nBox2"), ("two", "nBox1")] {
            let via = Via::Node(id.to_owned());
            let got = events_as(&mut w, &d, host, &via, &gap_of(host, "g2"));
            assert_eq!(got, (vec![Kind::CollectionGapHeld], 0), "{host}");
            // A hold of its own, not one joined.
            let opened = frames(&d).pop().expect("a frame").dedup.holds;
            assert_eq!(opened.len(), 1, "{host}");
            let hold = w.index.windows.pending(&opened[0].key).expect("a hold");
            assert_eq!((hold.start, hold.count), (later, 1), "{host}");
        }
    }

    /// The three warnings that wait page the same way, each in its own words.
    #[test]
    fn a_removed_host_warns_of_a_held_flag_stop_and_delete() {
        let d = dir("ledger-leave-warnings");
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(noon()));
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        watch_qa(&mut w);
        let set = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor = 0x1";
        let unset = "Default\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor = 0x0";
        let flag = defender_post("f", &[(1, "2026-12-14T11:59:36Z", unset, set)]);
        send(&mut w, Endpoint::Events, &flag);
        let stop = sql_post("s", &[(17147, 9), (7036, 10)]);
        send(&mut w, Endpoint::Events, &stop);
        let delete = fw_post(1, &[(1, deleted("{A}", "Agent", MSIEXEC))]);
        send(&mut w, Endpoint::Events, &delete);
        drop(w);
        drop(with_pins(&d, &clock, &[]));
        // `with_pins` keeps qa, as a client: it is retained, and waits.
        assert_eq!(page_lines(&d), []);
        let mut w = timed(&d, crate::timing::DEFAULT, &clock);
        w.start(|| Ok([1; 16])).expect("start");
        let pages = page_lines(&d);
        assert_eq!(pages.len(), 1, "{pages:?}");
        let lines = &pages[0].1;
        assert_eq!(lines.len(), 3, "{lines:?}");
        for part in [
            "no Defender platform update had explained it when kvakk was about to stop watching this host under this name",
            "firewall rule deleted, Agent, by",
            "and nothing shows that it came back with the host",
        ] {
            assert!(lines.iter().any(|l| l.contains(part)), "{part}: {lines:?}");
        }
        assert!(
            lines.iter().all(|l| l.starts_with("warning: ")),
            "{lines:?}"
        );
    }

    /// The body of the last stored post.
    fn frames_body(d: &std::path::Path) -> Vec<u8> {
        frames(d)
            .into_iter()
            .rev()
            .find_map(|f| match f.record {
                Record::Post(p) => Some(p.body.to_vec()),
                _ => None,
            })
            .expect("a post")
    }

    #[test]
    fn the_hosts_listing_reads_the_roster_the_writer_holds() {
        use crate::roster::State;
        let d = dir("ledger-hosts");
        let store = crate::data::in_dir(&d, crate::data::DataFile::Store);
        let mut w = tailnet_writer(&d, Some("nNas1"));
        let lap = node("nLap1", "lap", saw(Some(Class::Client)));
        assert!(matches!(w.admit(&lap), Admitted::Provisional { .. }));
        let via = Via::Provisional("nLap1".to_owned());
        assert_eq!(post_as(&mut w, "lap", "a", &via), stored("a", None));
        let (_, rows) = crate::hosts::read(&store).expect("read");
        assert_eq!(rows, w.index.roster.rows());
        let row = rows.iter().find(|r| r.host == "lap").expect("lap");
        assert_eq!(
            (row.state, row.class, row.node.as_deref(), row.last_fresh),
            (
                State::Watched,
                Some(Class::Client),
                Some("nLap1"),
                Some(noon())
            )
        );
        // At the next start lap is forgotten and nas pinned to another node.
        let view = |name: &str, node: Option<&str>| HostView {
            name: name.to_owned(),
            defender: Defender::Absent,
            class: Class::Server,
            node: node.map(str::to_owned),
        };
        let mut w = reopen(&d).forgetting(HashSet::from(["nLap1".to_owned()]));
        w.hosts = HashMap::from([
            ("qa".to_owned(), view("qa", None)),
            ("nas".to_owned(), view("nas", Some("nNas2"))),
        ]);
        w.start(|| Ok([1; 16])).expect("start");
        let (seq, rows) = crate::hosts::read(&store).expect("read");
        assert_eq!(rows, w.index.roster.rows());
        assert_eq!(seq, frames(&d).last().map(|f| f.seq));
        let states: Vec<(&str, Option<&str>, State)> = rows
            .iter()
            .map(|r| (r.host.as_str(), r.node.as_deref(), r.state))
            .collect();
        assert_eq!(
            states,
            vec![
                ("lap", Some("nLap1"), State::Forgotten),
                ("nas", Some("nNas1"), State::Displaced),
                ("nas", Some("nNas2"), State::Watched),
                ("qa", None, State::Watched),
            ]
        );
    }

    #[test]
    fn a_forgotten_node_is_unwatched_and_its_name_kept() {
        let d = dir("ledger-forget");
        let mut w = tailnet_writer(&d, None);
        let lap = node("nLap1", "lap", saw(Some(Class::Client)));
        assert!(matches!(w.admit(&lap), Admitted::Provisional { .. }));
        let via = Via::Provisional("nLap1".to_owned());
        assert_eq!(post_as(&mut w, "lap", "a", &via), stored("a", None));
        // Forgotten at the next start: not watched, the name still its own.
        let mut w = reopen(&d).forgetting(HashSet::from(["nLap1".to_owned()]));
        w.hosts = HashMap::from([(
            "qa".to_owned(),
            HostView {
                name: "qa".to_owned(),
                defender: Defender::Absent,
                class: Class::Server,
                node: None,
            },
        )]);
        w.start(|| Ok([1; 16])).expect("start");
        assert_eq!(w.index.roster.deadman.class("lap"), None);
        assert_eq!(w.index.roster.nodes.owner("lap"), Some("nLap1"));
        // Listed no longer: an exact retry stays a retry and enrolls
        // nothing; its next new post enrolls it again.
        let mut w = tailnet_writer(&d, None);
        assert!(matches!(w.admit(&lap), Admitted::Provisional { .. }));
        let via = Via::Provisional("nLap1".to_owned());
        assert_eq!(post_as(&mut w, "lap", "a", &via), stored("a", None));
        assert_eq!(w.index.roster.deadman.class("lap"), None);
        assert_eq!(post_as(&mut w, "lap", "b", &via), stored("b", None));
        let f = frames(&d);
        let Record::Post(p) = &f[f.len() - 1].record else {
            panic!("post expected");
        };
        assert!(p.enrolled.as_ref().is_some_and(|e| e.again));
    }
}
