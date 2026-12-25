//! What the commands keep of the claims made here (`reference/protocol.md`,
//! "The claim commands"): one file in a folder of the
//! account that runs them, `claims.json`.
//!
//! The claim id is in it before the claim is sent, so a claim whose answer
//! is lost can still be used, and so are the words of a resolution, so that
//! the very same one can be sent again and nobody has to write them twice.
//! The rest is what the receiver last
//! said, to show and to fill in what a person leaves out: nothing is
//! granted or refused by it, the receiver decides. The lock is held for a
//! change of the file alone and never while anything is asked, so answers
//! come in any order, and [`Kept::hear`] alone says what each changes.
//!
//! Beside it, and as long as it lasts, whoever sends a claim or a resolution
//! of it holds a lock on that ([`Shelf::sending`]): so one that waits for an
//! answer with nobody sending it is known to have lost it, and no answer is
//! ever about another sending than the one it is noted for.
//!
//! The file is replaced whole, by a rename, so a reader needs no lock and
//! sees the old one or the new. Whoever can read it can act for its claims.
//!
//! No decision rests on the wall clock, which can be set: answers are ordered
//! by a count, and how long a claim has left is by the time since boot.

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Write as _},
    os::{
        fd::AsRawFd as _,
        unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    },
    path::PathBuf,
    time::Instant,
};

use serde::{Deserialize, Serialize};

use super::{CANNOT, Stop, TERM, show};
use crate::{
    claims::{ClaimId, Kvakk, Verdict},
    time::{SECONDS_PER_DAY, Ticks, ticks_from_seconds, unix_seconds},
};

const FILE: &str = "claims.json";
const NEW: &str = "claims.json.new";
const LOCK: &str = "claims.lock";
/// One byte of it for each claim and resolution being sent.
const SENDING: &str = "sending.lock";

const FORMAT: u32 = 1;

/// How long a claim is kept after something was last noted of it, and the
/// words of a resolution that nothing waits for: well past
/// the day after which the receiver lets a claim do nothing.
const KEEP: i64 = 7 * SECONDS_PER_DAY;
/// This many of the last made are kept however old the clock makes them.
const LAST: usize = 50;

/// Characters of a [`Kept::handle`] and of a [`Resolution::name`]: one more, so
/// that the name of either is never the other's.
const HANDLE: usize = 6;
const RESOLUTION: usize = HANDLE + 1;
/// What they are made of: no vowel, so no word, and nothing that looks like
/// another.
const LETTERS: &[u8; 27] = b"bcdfghjkmnpqrstvwxz23456789";

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Book {
    format: u32,
    /// Oldest first, as the resolutions.
    pub(super) claims: Vec<Kept>,
    pub(super) resolutions: Vec<Resolution>,
}

/// One claim made here.
///
/// What answers told of it are four facts that change apart: what is done,
/// what is missing, the time it has, and that its day is over. Each is kept
/// with its stamp, how many requests had been counted ([`Self::asks`]) when
/// it was noted. A request with a higher number than that began after it
/// was known.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Kept {
    /// What a person calls it. Random, so that no other claim is ever
    /// called the same: a count would begin again with a lost file.
    pub(super) handle: String,
    pub(super) to: String,
    pub(super) id: Secret,
    pub(super) by: Option<String>,
    /// Unix seconds, by this machine's clock, to be shown.
    pub(super) made: i64,
    /// When something was last noted of it.
    pub(super) noted: i64,
    pub(super) alerts: Vec<Named>,
    pub(super) state: State,
    /// Its renewals, by the answer that told of its time.
    pub(super) renewals: u32,
    /// When others can take it, by the same answer.
    lapses: Option<Until>,
    /// The names a command here has resolved or released for certain.
    done: Noted,
    /// The names an answer says this claim does not hold, done here or not.
    /// A restored store can bring one back, so it is only ever shown.
    missing: Noted,
    /// How many requests about it a command has set out to send.
    asks: u64,
    /// Which of those the claim itself was last; 0 before it is.
    claimed: u64,
    /// The stamp of [`Self::renewals`] and [`Self::lapses`].
    heard: u64,
    /// The stamp of an answer that said that its day is over.
    #[serde(deserialize_with = "ended")]
    ended: Option<u64>,
}

/// Names, each with its stamp.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Names")]
struct Noted(BTreeMap<String, u64>);

/// How a file spells [`Noted`]: an earlier kvakk kept no stamps. What it
/// noted was known before any request to come.
#[derive(Deserialize)]
#[serde(untagged)]
enum Names {
    Stamped(BTreeMap<String, u64>),
    Bare(Vec<String>),
}

impl From<Names> for Noted {
    fn from(names: Names) -> Self {
        Self(match names {
            Names::Stamped(names) => names,
            Names::Bare(names) => names.into_iter().map(|n| (n, 0)).collect(),
        })
    }
}

impl Noted {
    fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Drops `name` if it was noted before the `ask`th request began.
    fn undo(&mut self, name: &str, ask: u64) {
        if self.0.get(name).is_some_and(|&at| at < ask) {
            self.0.remove(name);
        }
    }
}

/// [`Kept::ended`], which an earlier kvakk kept as a yes or no.
fn ended<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Ended {
        Stamped(Option<u64>),
        Bare(bool),
    }
    Ok(match Ended::deserialize(d)? {
        Ended::Stamped(at) => at,
        Ended::Bare(is) => is.then_some(0),
    })
}

/// An alert as the claim names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Named {
    pub(super) kvakk: String,
    /// Its title when it was claimed, if it was on the list.
    pub(super) title: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum State {
    /// Sent, or about to be; no answer has settled it.
    Asked,
    Granted,
    /// Not granted: every sending of it was answered.
    Refused,
    /// Not known to the receiver when it last answered, which a refusal of
    /// its alerts says too, as the id is looked up first. But a sending before
    /// that may have got no answer. One that was still on its way then can
    /// have been granted since, which nothing here can rule out.
    Absent,
}

/// A moment of one boot of this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Moment {
    boot: String,
    up: Ticks,
}

/// The end of a claim's time, as an answer told it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Until {
    boot: String,
    /// When the request it answers was sent. An earlier kvakk kept none.
    #[serde(default)]
    seen: Option<Ticks>,
    up: Ticks,
}

/// What is known of the time a claim keeps others off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Remains {
    /// Its day is over: it can only be released.
    Ended,
    /// This many seconds, and lapsed at none or fewer.
    For(i64),
    Unknown,
}

impl Moment {
    /// Now, if this machine can tell.
    pub(super) fn now() -> Option<Self> {
        let (boot, up) = crate::claims::uptime()?;
        let boot = boot.iter().map(|b| format!("{b:02x}")).collect();
        Some(Self { boot, up })
    }

    /// `seconds` later, as an answer has them that was asked for at this
    /// moment: rounded up there, so one less is what is sure.
    pub(super) fn after(&self, seconds: i64) -> Until {
        Until {
            boot: self.boot.clone(),
            seen: Some(self.up),
            up: self
                .up
                .saturating_add(ticks_from_seconds(seconds.saturating_sub(1).max(0))),
        }
    }
}

impl Until {
    /// Whole seconds until it from `now`, negative once it is past; none
    /// if this machine has booted between, or cannot tell. Nor can it if its
    /// time since boot is less than when this was told: it went back, as when
    /// a virtual machine is resumed from a snapshot. Once that time has
    /// passed the same moment again, nothing here shows that it did.
    pub(super) fn left(&self, now: Option<&Moment>) -> Option<i64> {
        let now = now.filter(|n| n.boot == self.boot)?;
        self.seen
            .is_some_and(|seen| seen <= now.up)
            .then(|| unix_seconds(self.up.saturating_sub(now.up)))
    }

    /// Whether it is sooner than `other` of the same boot, or as soon and told
    /// later; any is than one of another boot, which is over.
    fn sooner(&self, other: &Self) -> bool {
        self.boot != other.boot
            || self.up < other.up
            || (self.up == other.up && self.seen > other.seen)
    }

    fn sound(&self) -> bool {
        let term = 0..=ticks_from_seconds(TERM);
        self.seen
            .is_none_or(|seen| term.contains(&self.up.saturating_sub(seen)))
    }
}

/// How someone resolved alerts of a claim, by the name it goes by from before
/// it is sent. It never changes but in its state, so whoever sends it
/// again by that name, or uses its words again, knows what they send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resolution {
    pub(super) name: String,
    /// The claim's handle.
    pub(super) claim: String,
    pub(super) kvakks: Vec<String>,
    pub(super) verdict: String,
    pub(super) message: String,
    /// The resolution whose words these are, if they were used again.
    pub(super) from: Option<String>,
    /// Unix seconds, by this machine's clock, to be shown.
    pub(super) at: i64,
    /// When its state was last noted.
    pub(super) noted: i64,
    pub(super) state: Said,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Said {
    /// Sent, or about to be; no answer has settled it. At most one of a claim.
    Waiting,
    /// Not stored as far as is known, or given up: its words are there to be
    /// used, and it is never sent again.
    Unused,
    /// The same, and another resolution with its words was stored.
    Used,
    Stored,
}

/// A claim id, which `Debug` never shows.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Secret(pub(super) String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}

/// What an answer says a claim holds.
#[derive(Debug, Clone)]
pub(super) struct Standing {
    pub(super) kvakks: Vec<String>,
    pub(super) renewals: u32,
    /// Until when, if this machine can tell.
    pub(super) lapses: Option<Until>,
    pub(super) lapses_in: i64,
    /// When what it answers was sent.
    pub(super) began: Instant,
}

impl Standing {
    /// Seconds surely left now.
    pub(super) fn left(&self) -> i64 {
        let left = self.lapses.as_ref();
        left.and_then(|l| l.left(Moment::now().as_ref()))
            .unwrap_or_else(|| {
                // This process's own time then, which is worth less only
                // where the machine sleeps.
                let gone = self.began.elapsed().as_secs();
                let gone = i64::try_from(gone).unwrap_or(i64::MAX);
                self.lapses_in.saturating_sub(gone).saturating_sub(2)
            })
    }
}

/// What an answer tells of a claim.
#[derive(Debug, Clone)]
pub(super) enum News<'a> {
    Stands(&'a Standing),
    /// These are resolved or released.
    Finished(Vec<String>),
    /// These are not the claim's any more; none for all of them.
    Lost(Option<Vec<String>>),
    /// Its day is over.
    Ended,
    /// With this many renewals, which the request gave, it had lapsed.
    Lapsed {
        renewals: u32,
        sent: Option<Moment>,
    },
    /// It has fewer renewals than this many, which the request gave.
    Behind {
        renewals: u32,
    },
    /// The receiver knows no such claim. `alone` is whether nobody was
    /// sending the claim after the request was counted and before it was
    /// sent.
    Absent {
        alone: bool,
    },
    /// The claim itself was turned down; `earlier` is whether a sending
    /// before got no answer.
    Refused {
        earlier: bool,
    },
}

impl Kept {
    /// One that is yet to be sent.
    pub(super) fn new(to: String, id: Secret, by: Option<String>, alerts: Vec<Named>) -> Self {
        Self {
            handle: String::new(),
            to,
            id,
            by,
            made: super::now(),
            noted: super::now(),
            alerts,
            state: State::Asked,
            renewals: 0,
            lapses: None,
            done: Noted::default(),
            missing: Noted::default(),
            asks: 0,
            claimed: 0,
            heard: 0,
            ended: None,
        }
    }

    /// Counts a request about it and gives its number.
    pub(super) fn count(&mut self) -> u64 {
        self.asks += 1;
        self.asks
    }

    /// Notes that the claim itself is about to be sent, by who has the right
    /// to ([`Sending::Claim`]), and gives the request's number and whether a
    /// sending before may have got no answer. None, and nothing noted, if it
    /// is known to be granted: a renewal can have found that out just now.
    pub(super) fn set_out(&mut self) -> Option<(u64, bool)> {
        let earlier = match self.state {
            State::Granted => return None,
            State::Asked => self.claimed > 0,
            State::Absent => true,
            State::Refused => false,
        };
        self.state = State::Asked;
        self.claimed = self.count();
        Some((self.claimed, earlier))
    }

    pub(super) fn names(&self) -> Vec<String> {
        self.alerts.iter().map(|a| a.kvakk.clone()).collect()
    }

    /// All it was made with but what is done.
    pub(super) fn left(&self) -> Vec<String> {
        let mut names = self.names();
        names.retain(|n| !self.done.has(n));
        names
    }

    /// What it holds as last known.
    pub(super) fn held(&self) -> Vec<String> {
        let mut names = self.left();
        names.retain(|n| !self.missing.has(n));
        names
    }

    /// What to call one of its alerts: the short name, unless another of them
    /// has the same.
    pub(super) fn call<'a>(&self, kvakk: &'a str) -> &'a str {
        let short = show::short(kvakk);
        let alike = |a: &&Named| show::short(&a.kvakk) == short;
        if self.alerts.iter().filter(alike).count() > 1 {
            kvakk
        } else {
            short
        }
    }

    pub(super) fn title(&self, kvakk: &str) -> Option<&str> {
        let found = self.alerts.iter().find(|a| a.kvakk == kvakk);
        found.and_then(|a| a.title.as_deref())
    }

    /// Takes in what the answer to its `ask`th request tells: all that an
    /// answer changes, in one place.
    ///
    /// Two requests under way at once are decided in an order that nothing
    /// here shows, whichever was counted or answered first. So an answer
    /// undoes a fact only if the request began after that was noted, by its
    /// stamp. Else the two are merged by what the receiver's ledger does in one
    /// direction only: a claim gets back nothing it let go of or lost, its
    /// renewals grow, and its day ends once. On one ledger that is right in
    /// any order. Only a claims journal or an alert store restored between
    /// two such decisions goes the other way: then a fact can stay that is
    /// none any more, until a request sent after it tells of the same.
    ///
    /// An `ask` of 0 is a request that could not be counted: it undoes nothing.
    pub(super) fn hear(&mut self, ask: u64, news: News<'_>) {
        match news {
            News::Absent { alone } => {
                // Whoever sends the claim counts that while they alone may. So
                // each sending counted before this request was over, and
                // none has begun since. What is still on its way from one
                // that is over nobody can tell.
                let settles = alone && ask > self.claimed;
                if settles && self.state == State::Asked {
                    self.state = State::Absent;
                }
                return;
            }
            News::Refused { earlier } => {
                // A renewal can have found it granted meanwhile.
                if self.state == State::Asked {
                    self.state = if earlier {
                        State::Absent
                    } else {
                        State::Refused
                    };
                }
                return;
            }
            News::Stands(s) => {
                for n in self.names() {
                    if s.kvakks.contains(&n) {
                        self.done.undo(&n, ask);
                        self.missing.undo(&n, ask);
                    } else {
                        // It says nothing of whether that was done here.
                        self.missing.0.insert(n, self.asks);
                    }
                }
                self.within_its_day(ask);
                self.clock(ask, s.renewals, s.lapses.clone());
            }
            News::Finished(names) => {
                let at = self.asks;
                self.done.0.extend(names.into_iter().map(|n| (n, at)));
            }
            News::Lost(names) => {
                let (at, names) = (self.asks, names.unwrap_or_else(|| self.names()));
                self.missing.0.extend(names.into_iter().map(|n| (n, at)));
            }
            News::Ended => self.ended = Some(self.asks),
            News::Lapsed { renewals, sent } => {
                self.within_its_day(ask);
                self.clock(ask, renewals, sent.map(|m| m.after(0)));
            }
            News::Behind { renewals } => {
                if ask > self.heard && self.renewals >= renewals {
                    (self.renewals, self.lapses, self.heard) = (0, None, self.asks);
                }
            }
        }
        self.state = State::Granted;
    }

    /// Notes that its day was not over for the `ask`th request.
    fn within_its_day(&mut self, ask: u64) {
        self.ended = self.ended.filter(|&at| at >= ask);
    }

    /// Notes until when it keeps others off, by the `ask`th request. Of what
    /// cannot be told apart by that, the more renewals tell, and with as many
    /// the sooner end. What tells nothing new leaves the stamp as it is.
    fn clock(&mut self, ask: u64, renewals: u32, lapses: Option<Until>) {
        let sooner = match (&self.lapses, &lapses) {
            (Some(was), Some(is)) => is.sooner(was),
            (was, _) => was.is_none(),
        };
        if ask > self.heard || renewals > self.renewals || (renewals == self.renewals && sooner) {
            (self.renewals, self.lapses, self.heard) = (renewals, lapses, self.asks);
        }
    }

    /// How long it keeps others off yet, as far as is known.
    pub(super) fn remains(&self, now: Option<&Moment>) -> Remains {
        if self.ended.is_some() {
            return Remains::Ended;
        }
        let left = self.lapses.as_ref().and_then(|l| l.left(now));
        left.map_or(Remains::Unknown, Remains::For)
    }

    /// Whether it is as this module writes one. How long a name or a message
    /// may be is not asked: that was for what they were sent to.
    fn sound(&self) -> bool {
        let names = self.names();
        let known = |list: &Noted| {
            let mut list = list.0.iter();
            list.all(|(n, at)| names.contains(n) && *at <= self.asks)
        };
        let once: HashSet<&String> = names.iter().collect();
        let spelled = |b: &str| {
            !b.is_empty()
                && b.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        is_handle(&self.handle)
            && ClaimId::parse(&self.id.0).is_some()
            && crate::client::bare(&self.to, "to").as_deref() == Ok(&self.to)
            && self.by.as_deref().is_none_or(spelled)
            && [self.made, self.noted].into_iter().all(dated)
            && self.heard <= self.asks
            && self.claimed <= self.asks
            && self.asks < ASKS
            && self.ended.is_none_or(|at| at <= self.asks)
            && self.lapses.as_ref().is_none_or(Until::sound)
            && once.len() == names.len()
            && !self.alerts.is_empty()
            && self.alerts.iter().all(|a| Kvakk::parse(&a.kvakk).is_some())
            && known(&self.done)
            && known(&self.missing)
    }
}

/// More requests than any claim can have: past it a count is no count.
const ASKS: u64 = 1 << 32;

/// Whether a date can be made of `seconds`.
fn dated(seconds: i64) -> bool {
    seconds.unsigned_abs() < 1 << 38
}

impl Book {
    pub(super) fn claim(&self, handle: &str) -> Result<&Kept, Stop> {
        let found = self.claims.iter().find(|c| c.handle == handle);
        found.ok_or_else(|| none(handle))
    }

    pub(super) fn resolution(&self, name: &str) -> Result<&Resolution, Stop> {
        let found = self.resolutions.iter().find(|r| r.name == name);
        found.ok_or_else(|| {
            Stop::new(
                super::USAGE,
                &format!(
                    "no resolution {} is kept here, by this account on this machine; kvakk claims shows those that are",
                    crate::text::shown(name)
                ),
            )
        })
    }

    /// The resolution of `claim` that waits for its answer.
    pub(super) fn waiting(&self, claim: &str) -> Option<&Resolution> {
        let waits = |r: &&Resolution| r.claim == claim && r.state == Said::Waiting;
        self.resolutions.iter().find(waits)
    }

    /// Whether it is as this module writes one: no two called the same, and
    /// every resolution one of a claim there.
    fn sound(&self) -> bool {
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        let mut waits = HashSet::new();
        self.format == FORMAT
            && self
                .claims
                .iter()
                .all(|c| c.sound() && names.insert(c.handle.as_str()) && ids.insert(&c.id.0))
            && self.resolutions.iter().all(|r| {
                let of = self.claims.iter().find(|c| c.handle == r.claim);
                let known = |c: &Kept| {
                    let all = c.names();
                    r.kvakks.iter().all(|k| all.contains(k))
                };
                r.name.len() == RESOLUTION
                    && r.name.bytes().all(|b| LETTERS.contains(&b))
                    && names.insert(r.name.as_str())
                    && of.is_some_and(known)
                    && !r.kvakks.is_empty()
                    && r.kvakks.iter().collect::<HashSet<_>>().len() == r.kvakks.len()
                    && Verdict::parse(&r.verdict).is_some()
                    && !r.message.is_empty()
                    && dated(r.at)
                    && dated(r.noted)
                    && (r.state != Said::Waiting || waits.insert(r.claim.as_str()))
            })
    }

    /// Drops what is a week old, but nothing that waits for an answer, none of
    /// the last [`LAST`], and no claim that has time left or a resolution
    /// kept: a clock set ahead, or a holiday, costs nobody what they were at.
    fn prune(&mut self) {
        let (now, up) = (super::now(), Moment::now());
        let old = |at: i64| now.saturating_sub(at) >= KEEP;
        let mut newer = self.resolutions.len();
        self.resolutions.retain(|r| {
            newer -= 1;
            newer < LAST || r.state == Said::Waiting || !old(r.noted)
        });
        let kept = &self.resolutions;
        let mut newer = self.claims.len();
        self.claims.retain(|c| {
            newer -= 1;
            newer < LAST
                || !old(c.noted)
                || c.state == State::Asked
                || matches!(c.remains(up.as_ref()), Remains::For(1..))
                || kept.iter().any(|r| r.claim == c.handle)
        });
    }

    /// Notes what became of the resolution `name`, which waited. Stored, it
    /// has used the words it has from another; what became of that one is
    /// another matter, and stays.
    fn settle(&mut self, name: &str, state: Said) {
        let mut of = |name: &str, was: Said, state: Said| {
            let mut all = self.resolutions.iter_mut();
            let r = all.find(|r| r.name == name && r.state == was)?;
            r.state = state;
            r.noted = super::now();
            r.from.clone()
        };
        let from = of(name, Said::Waiting, state);
        if let Some(from) = from.filter(|_| state == Said::Stored) {
            of(&from, Said::Unused, Said::Used);
        }
    }

    fn claim_mut(&mut self, handle: &str) -> Result<&mut Kept, Stop> {
        let claim = self.claims.iter_mut().find(|c| c.handle == handle);
        claim.ok_or_else(|| none(handle))
    }

    /// Whether `new` is all but one character of a name kept here, of the same
    /// length: one wrong character is never another claim or resolution.
    fn near(&self, new: &str) -> bool {
        let claims = self.claims.iter().map(|c| &c.handle);
        let mut all = claims.chain(self.resolutions.iter().map(|r| &r.name));
        all.any(|n| near(n, new))
    }

    fn name<const N: usize>(&self) -> Result<String, Stop> {
        // Each try fails only if a kept one is near, of hundreds of millions.
        for _ in 0..100 {
            let bytes = crate::entropy::bytes().map_err(|e| cannot(&e))?;
            let mut n = u128::from_le_bytes(bytes);
            let mut new = String::with_capacity(N);
            for _ in 0..N {
                // 27 fits the low byte.
                new.push(char::from(LETTERS[usize::from((n % 27).to_le_bytes()[0])]));
                n /= 27;
            }
            if !self.near(&new) {
                return Ok(new);
            }
        }
        Err(cannot("no free name for a new claim or resolution"))
    }
}

/// Whether `s` is spelled as a claim's handle is.
pub(super) fn is_handle(s: &str) -> bool {
    s.len() == HANDLE && s.bytes().all(|b| LETTERS.contains(&b))
}

/// Whether `s` is spelled as a resolution's name is.
pub(super) fn is_resolution(s: &str) -> bool {
    s.len() == RESOLUTION && s.bytes().all(|b| LETTERS.contains(&b))
}

/// Whether `a` and `b` are the same but for one character at the most.
fn near(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).filter(|(a, b)| a != b).count() < 2
}

/// What of a claim is being sent.
#[derive(Clone, Copy)]
pub(super) enum Sending {
    /// The claim itself.
    Claim,
    /// A resolution of it.
    Resolution,
}

/// The folder and its files.
pub(super) struct Shelf(PathBuf);

impl Shelf {
    pub(super) const fn at(dir: PathBuf) -> Self {
        Self(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join(FILE)
    }

    /// Everything kept.
    pub(super) fn book(&self) -> Result<Book, Stop> {
        let path = self.file();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Book {
                    format: FORMAT,
                    ..Book::default()
                });
            }
            Err(e) => return Err(cannot(&format!("cannot read {}: {e}", path.display()))),
        };
        let book = serde_json::from_slice::<Book>(&bytes)
            .ok()
            .filter(Book::sound);
        book.ok_or_else(|| {
            cannot(&format!(
                "{} is damaged, or a later kvakk's. Move it away to go on, and keep it: the words of resolutions that are not known to be stored are in it. The claims in it cannot be used then, and lapse by themselves within 15 minutes",
                path.display()
            ))
        })
    }

    pub(super) fn find(&self, handle: &str) -> Result<Kept, Stop> {
        self.book()?.claim(handle).cloned()
    }

    /// Keeps a new claim, giving it its handle, and drops what is long past.
    pub(super) fn add(&self, mut claim: Kept) -> Result<Kept, Stop> {
        self.write(|book| {
            book.prune();
            claim.handle = book.name::<HANDLE>()?;
            book.claims.push(claim.clone());
            Ok(())
        })?;
        Ok(claim)
    }

    /// Keeps a resolution, giving it its name: to be sent, if of the claim's
    /// alerts none but what was in `then`, the claim as it was read, is
    /// resolved or released by now. If one is, the
    /// resolution is not what was meant any more, and only its words are kept.
    pub(super) fn say(&self, mut new: Resolution, then: &Kept) -> Result<Resolution, Stop> {
        self.write(|book| {
            if let Some(r) = book.waiting(&new.claim) {
                // Whoever sent that one is gone: its lock is held here.
                return Err(super::waiting(r));
            }
            let now = &book.claim(&new.claim)?.done;
            if new.kvakks.iter().any(|k| now.has(k) && !then.done.has(k)) {
                new.state = Said::Unused;
            }
            new.name = book.name::<RESOLUTION>()?;
            book.resolutions.push(new.clone());
            Ok(())
        })?;
        Ok(new)
    }

    /// Changes the claim `handle` and gives it as it then is.
    pub(super) fn change(
        &self,
        handle: &str,
        f: impl FnOnce(&mut Kept) -> Result<(), Stop>,
    ) -> Result<Kept, Stop> {
        let mut changed = None;
        self.write(|book| {
            let claim = book.claim_mut(handle)?;
            f(claim)?;
            claim.noted = super::now();
            changed = Some(claim.clone());
            Ok(())
        })?;
        changed.ok_or_else(|| none(handle))
    }

    /// Notes that the resolution `name`, which waited, is given up or used.
    pub(super) fn settle(&self, name: &str, state: Said) -> Result<(), Stop> {
        self.write(|book| {
            book.settle(name, state);
            Ok(())
        })
    }

    /// Notes all that one answer tells, at once or not at all: `news` of the
    /// claim `handle`, from the answer to its `ask`th request, and what
    /// became of the resolution that request was. A kill between the two
    /// would leave a resolution stored and its alerts held.
    ///
    /// Gives the claim as it then is, also where it could not be written,
    /// as that is still the best that is known; none if what is kept could
    /// not be read.
    pub(super) fn hear(
        &self,
        handle: &str,
        ask: u64,
        news: Option<News<'_>>,
        settled: Option<(&str, Said)>,
    ) -> (Option<Kept>, Result<(), Stop>) {
        let mut heard = None;
        let written = self.write(|book| {
            if let Some((name, state)) = settled {
                book.settle(name, state);
            }
            let claim = book.claim_mut(handle)?;
            if let Some(news) = news {
                claim.hear(ask, news);
            }
            claim.noted = super::now();
            heard = Some(claim.clone());
            Ok(())
        });
        (heard, written)
    }

    fn write(&self, f: impl FnOnce(&mut Book) -> Result<(), Stop>) -> Result<(), Stop> {
        // Dropped, and so released, at the end.
        let _lock = self.lock().map_err(|e| self.failed(&e))?;
        let mut book = self.book()?;
        f(&mut book)?;
        // What could not be read again would cost every claim in the file.
        if !book.sound() {
            return Err(cannot(
                "this would damage what is kept, so it was not noted",
            ));
        }
        let bytes = serde_json::to_vec(&book).map_err(|e| cannot(&e.to_string()))?;
        self.replace(&bytes).map_err(|e| self.failed(&e))
    }

    fn failed(&self, e: &io::Error) -> Stop {
        cannot(&format!("cannot write in {}: {e}", self.0.display()))
    }

    fn folder(&self) -> io::Result<()> {
        if let Some(parent) = self.0.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match DirBuilder::new().mode(0o700).create(&self.0) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
            _ => Ok(()),
        }
    }

    fn lock(&self) -> io::Result<File> {
        self.folder()?;
        let file = private().truncate(false).open(self.0.join(LOCK))?;
        file.lock()?;
        Ok(file)
    }

    /// Takes the right to send `what` of the claim `handle`, until the file is
    /// dropped or its process dies; refused at once while another command
    /// has it.
    pub(super) fn sending(&self, handle: &str, what: Sending) -> Result<File, Stop> {
        self.folder().map_err(|e| self.failed(&e))?;
        // Each time under a description of its own, or two in one process
        // would not keep each other out.
        let file = private()
            .truncate(false)
            .open(self.0.join(SENDING))
            .map_err(|e| self.failed(&e))?;
        let region = region(handle, what);
        // SAFETY: the descriptor is open for as long as `file` is borrowed,
        // and `region` is a valid flock for the call to read.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &raw const region) } == 0 {
            return Ok(file);
        }
        let e = io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EACCES)) {
            return Err(self.failed(&e));
        }
        let what = match what {
            Sending::Claim => "is still sending",
            Sending::Resolution => "is just resolving alerts of",
        };
        Err(Stop::new(
            super::LATER,
            &format!(
                "another command {what} claim {handle}. Nothing was sent: wait until that one is done"
            ),
        ))
    }

    /// Whether nobody is sending `what` of the claim `handle`, asked without
    /// taking the right to; false if that cannot be told.
    pub(super) fn idle(&self, handle: &str, what: Sending) -> bool {
        let Ok(file) = private().truncate(false).open(self.0.join(SENDING)) else {
            return false;
        };
        let mut region = region(handle, what);
        // SAFETY: the descriptor is open for as long as `file` is borrowed,
        // and `region` is a valid flock for the call to read and write.
        let asked =
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_GETLK, &raw mut region) } == 0;
        asked && i32::from(region.l_type) == libc::F_UNLCK
    }

    fn replace(&self, bytes: &[u8]) -> io::Result<()> {
        let new = self.0.join(NEW);
        // One left by a kill; made anew, it has this module's mode.
        match std::fs::remove_file(&new) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = private().create_new(true).open(&new)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&new, self.file())?;
        File::open(&self.0)?.sync_all()
    }
}

fn region(handle: &str, what: Sending) -> libc::flock {
    // SAFETY: a flock is plain numbers, for which zero is a value.
    let mut region: libc::flock = unsafe { std::mem::zeroed() };
    // Both constants fit: they are 1 and 0.
    region.l_type = libc::c_short::try_from(libc::F_WRLCK).unwrap_or_default();
    region.l_whence = libc::c_short::try_from(libc::SEEK_SET).unwrap_or_default();
    region.l_start = place(handle, what);
    region.l_len = 1;
    region
}

/// The byte of [`SENDING`] for `what` of the claim `handle`: by its spelling,
/// so nobody else's and always the same.
fn place(handle: &str, what: Sending) -> i64 {
    let digit = |b: u8| LETTERS.iter().position(|&l| l == b).unwrap_or(0);
    let n = handle
        .bytes()
        .fold(0i64, |n, b| n * 27 + i64::try_from(digit(b)).unwrap_or(0));
    2 * n
        + match what {
            Sending::Claim => 0,
            Sending::Resolution => 1,
        }
}

fn private() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.create(true).write(true).mode(0o600);
    o
}

fn cannot(why: &str) -> Stop {
    Stop::new(CANNOT, why)
}

fn none(handle: &str) -> Stop {
    Stop::new(
        super::USAGE,
        &format!(
            "no claim {} was made here, by this account on this machine; kvakk claims shows those that were",
            crate::text::shown(handle)
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::fs::PermissionsExt as _,
        path::Path,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::*;

    static IDS: AtomicU64 = AtomicU64::new(0);

    fn kvakk(n: usize) -> String {
        format!("cDW7KRTryIis-{n:016x}")
    }

    /// One that is being sent.
    fn claim(of: &[usize]) -> Kept {
        let named = |&n: &usize| Named {
            kvakk: kvakk(n),
            title: None,
        };
        let mut c = Kept::new(
            "http://h:1".to_owned(),
            Secret(format!("0f0f{:028x}", IDS.fetch_add(1, Ordering::Relaxed))),
            None,
            of.iter().map(named).collect(),
        );
        assert_eq!(c.set_out(), Some((1, false)));
        c
    }

    fn at(up: i64) -> Moment {
        Moment {
            boot: "b1".to_owned(),
            up: ticks_from_seconds(up),
        }
    }

    fn standing(of: &[usize], renewals: u32, sent: i64, lapses_in: i64) -> Standing {
        Standing {
            kvakks: of.iter().map(|&n| kvakk(n)).collect(),
            renewals,
            lapses_in,
            lapses: Some(at(sent).after(lapses_in)),
            began: Instant::now(),
        }
    }

    fn said(shelf: &Shelf, claim: &Kept, state: Said) -> Resolution {
        shelf
            .say(
                Resolution {
                    name: String::new(),
                    claim: claim.handle.clone(),
                    kvakks: claim.names(),
                    verdict: "fixed".to_owned(),
                    message: "m".to_owned(),
                    from: None,
                    at: super::super::now(),
                    noted: super::super::now(),
                    state,
                },
                claim,
            )
            .expect("say")
    }

    #[test]
    fn what_is_kept_is_private_and_comes_back() {
        let dir = crate::journal::tests::dir("kept-private")
            .join("a")
            .join("kvakk");
        let shelf = Shelf::at(dir.clone());
        assert!(shelf.book().expect("none").claims.is_empty());
        assert!(!dir.exists(), "reading made a folder");
        let one = shelf.add(claim(&[1, 2])).expect("add");
        let two = shelf.add(claim(&[3])).expect("add");
        assert!(is_handle(&one.handle) && one.handle != two.handle);
        let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(FILE)), 0o600);
        assert_eq!(mode(&dir.join(LOCK)), 0o600);
        // A file someone opened up is closed again as it is replaced.
        std::fs::set_permissions(dir.join(FILE), std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        let done = shelf.change(&one.handle, |c| {
            c.hear(1, News::Finished(vec![kvakk(1)]));
            Ok(())
        });
        assert_eq!(done.expect("change").left(), [kvakk(2)]);
        assert_eq!(mode(&dir.join(FILE)), 0o600);
        assert_eq!(shelf.find(&one.handle).expect("one").left(), [kvakk(2)]);
        assert!(!format!("{one:?}").contains("0f0f"), "{one:?}");
        assert_eq!(
            shelf.find("zzzzzz").expect_err("none").code,
            super::super::USAGE
        );
    }

    /// What a clock set ahead, or a real week, may take is what is over and
    /// not lately made; never what still waits, has time left or was written
    /// and not stored.
    #[test]
    fn only_what_is_over_is_dropped() {
        let shelf = Shelf::at(crate::journal::tests::dir("kept-week"));
        let old = |change: &dyn Fn(&mut Kept)| {
            let mut c = claim(&[1]);
            c.made -= 2 * KEEP;
            c.noted -= 2 * KEEP;
            change(&mut c);
            shelf.add(c).expect("add").handle
        };
        let over = old(&|c| c.state = State::Granted);
        let asked = old(&|_| {});
        let live = old(&|c| {
            c.state = State::Granted;
            c.lapses = Moment::now().map(|n| n.after(900));
        });
        let past = old(&|c| {
            c.state = State::Granted;
            c.lapses = Moment::now().map(|n| n.after(0));
        });
        let waits = old(&|c| c.state = State::Granted);
        let used = old(&|c| c.state = State::Granted);
        shelf.change(&used, |_| Ok(())).expect("use");
        let r = said(&shelf, &shelf.find(&waits).expect("find"), Said::Waiting);
        shelf
            .write(|b| {
                b.resolutions[0].noted -= 2 * KEEP;
                Ok(())
            })
            .expect("age");
        // Five were made after the first: with these it is the fiftieth.
        for _ in 5..LAST {
            shelf.add(claim(&[2])).expect("add");
        }
        assert!(shelf.find(&over).is_ok());
        for _ in 0..4 {
            shelf.add(claim(&[2])).expect("add");
        }
        for gone in [&over, &past] {
            assert!(shelf.find(gone).is_err());
        }
        for kept in [&asked, &live, &waits, &used] {
            assert!(shelf.find(kept).is_ok());
        }
        let book = shelf.book().expect("book");
        assert_eq!(book.resolution(&r.name).expect("kept").message, "m");
        // As many resolutions made since change nothing while it waits; given
        // up, its week begins then.
        let other = shelf.find(&used).expect("find");
        for _ in 0..LAST {
            let r = said(&shelf, &other, Said::Waiting);
            shelf.settle(&r.name, Said::Unused).expect("settle");
        }
        shelf.add(claim(&[2])).expect("add");
        shelf.settle(&r.name, Said::Unused).expect("settle");
        shelf.add(claim(&[2])).expect("add");
        let book = shelf.book().expect("book");
        assert_eq!(book.resolution(&r.name).expect("kept").message, "m");
    }

    /// Two that would send the same keep each other out, in one process or
    /// in two, and not whoever sends something else.
    #[test]
    fn one_sends_at_a_time() {
        let shelf = Shelf::at(crate::journal::tests::dir("kept-sending"));
        let (one, two) = ("k7m2qx", "k7m2qz");
        let held = shelf.sending(one, Sending::Resolution).expect("first");
        let e = shelf
            .sending(one, Sending::Resolution)
            .expect_err("a second");
        assert_eq!(e.code, super::super::LATER);
        assert!(!e.text.contains("forget"), "{}", e.text);
        drop(shelf.sending(one, Sending::Claim).expect("the claim"));
        drop(shelf.sending(two, Sending::Resolution).expect("another"));
        // Asked, it keeps nobody out.
        assert!(!shelf.idle(one, Sending::Resolution));
        assert!(shelf.idle(one, Sending::Claim) && shelf.idle(two, Sending::Resolution));
        drop(held);
        assert!(shelf.idle(one, Sending::Resolution));
        drop(shelf.sending(one, Sending::Resolution).expect("again"));
    }

    #[test]
    fn a_damaged_file_is_never_written_over() {
        let dir = crate::journal::tests::dir("kept-damaged");
        let shelf = Shelf::at(dir.clone());
        let kept = shelf.add(claim(&[1])).expect("add");
        let good = std::fs::read_to_string(dir.join(FILE)).expect("read");
        let end = good.find("}],\"resolutions\"").expect("list") + 1;
        let one = &good[good.find("[{").expect("list") + 1..end];
        for bad in [
            format!("{},{one}{}", &good[..end], &good[end..]),
            // Two that one id would act for.
            format!(
                "{},{}{}",
                &good[..end],
                one.replace(&kept.handle, "zzzzzz"),
                &good[end..]
            ),
            // Of a claim that is not there.
            good.replace(
                "\"resolutions\":[]",
                &format!(
                    "\"resolutions\":[{{\"name\":\"k7m2qxw\",\"claim\":\"k7m2qx\",\"kvakks\":[\"{}\"],\"verdict\":\"fixed\",\"message\":\"m\",\"from\":null,\"at\":1,\"noted\":1,\"state\":\"waiting\"}}]",
                    kvakk(1)
                ),
            ),
            String::new(),
            good[..good.len() / 2].to_owned(),
            good.replace("\"format\":1", "\"format\":2"),
            good.replace("0f0f", "0F0F"),
            good.replace("http://", "https://"),
            good.replace("\"done\":{}", "\"done\":{\"x\":0}"),
            good.replace("\"by\"", "\"later\":1,\"by\""),
            // Dates and counts that nothing could be made of.
            good.replace("\"made\":", "\"made\":99999999999"),
            good.replace("\"asks\":1", "\"asks\":18446744073709551615"),
            good.replace("\"heard\":0", "\"heard\":2"),
            good.replace("\"ended\":null", "\"ended\":2"),
            good.replace(
                "\"missing\":{}",
                &format!("\"missing\":{{\"{}\":2}}", kvakk(1)),
            ),
            good.replace(
                "\"lapses\":null",
                "\"lapses\":{\"boot\":\"b\",\"seen\":0,\"up\":99999999999999}",
            ),
        ] {
            assert_ne!(bad, good);
            std::fs::write(dir.join(FILE), &bad).expect("write");
            let e = shelf.add(claim(&[2])).expect_err("damaged");
            assert_eq!(e.code, CANNOT);
            assert!(e.text.contains("Move it away"), "{}", e.text);
            assert!(e.text.contains("the words of resolutions"), "{}", e.text);
            assert!(!e.text.contains("0f0f"));
            assert_eq!(std::fs::read_to_string(dir.join(FILE)).expect("read"), bad);
        }
    }

    #[test]
    fn a_disk_that_takes_nothing_keeps_what_was() {
        let dir = crate::journal::tests::dir("kept-full");
        let shelf = Shelf::at(dir.clone());
        let one = shelf.add(claim(&[1])).expect("add");
        // Nothing can be made under the new file's name.
        std::fs::create_dir(dir.join(NEW)).expect("in the way");
        assert_eq!(shelf.add(claim(&[2])).expect_err("full").code, CANNOT);
        assert_eq!(shelf.book().expect("book").claims.len(), 1);
        assert_eq!(shelf.find(&one.handle).expect("one").names(), [kvakk(1)]);
        // What an answer told is given all the same, to go on with.
        let (heard, written) =
            shelf.hear(&one.handle, 1, Some(News::Finished(vec![kvakk(1)])), None);
        assert!(heard.expect("heard").held().is_empty() && written.is_err());
        assert_eq!(shelf.find(&one.handle).expect("one").left(), [kvakk(1)]);
        std::fs::write(dir.join(FILE), "{").expect("damage");
        let (heard, written) = shelf.hear(&one.handle, 1, Some(News::Ended), None);
        assert!(heard.is_none() && written.is_err());
    }

    /// A resolution, the words it used and its claim are noted together, or
    /// nothing of it is and it goes on waiting.
    #[test]
    fn what_one_answer_tells_is_noted_at_once() {
        let dir = crate::journal::tests::dir("kept-one-answer");
        let shelf = Shelf::at(dir.clone());
        let one = shelf.add(claim(&[1, 2])).expect("add");
        let words = said(&shelf, &one, Said::Waiting);
        shelf.settle(&words.name, Said::Unused).expect("give up");
        let r = Resolution {
            kvakks: vec![kvakk(1)],
            from: Some(words.name.clone()),
            state: Said::Waiting,
            ..words.clone()
        };
        let r = shelf.say(r, &one).expect("say");
        let answered = || {
            let news = News::Finished(r.kvakks.clone());
            let (_, written) = shelf.hear(
                &one.handle,
                1,
                Some(news),
                Some((r.name.as_str(), Said::Stored)),
            );
            written
        };
        let kept = || {
            let book = shelf.book().expect("book");
            let state = |name: &str| book.resolution(name).expect("kept").state;
            let left = book.claim(&one.handle).expect("claim").left();
            (state(&r.name), state(&words.name), left)
        };
        std::fs::create_dir(dir.join(NEW)).expect("in the way");
        assert!(answered().is_err());
        let all = vec![kvakk(1), kvakk(2)];
        assert_eq!(kept(), (Said::Waiting, Said::Unused, all));
        std::fs::remove_dir(dir.join(NEW)).expect("out of the way");
        answered().expect("noted");
        assert_eq!(kept(), (Said::Stored, Said::Used, vec![kvakk(2)]));
    }

    /// What an earlier kvakk wrote: no stamp of anything, and no moment that
    /// the time left could be held against.
    #[test]
    fn a_file_without_stamps_is_read() {
        let dir = crate::journal::tests::dir("kept-earlier");
        let shelf = Shelf::at(dir.clone());
        let one = shelf.add(claim(&[1, 2, 3])).expect("add");
        let new = std::fs::read_to_string(dir.join(FILE)).expect("read");
        let old = new
            .replace("\"done\":{}", &format!("\"done\":[\"{}\"]", kvakk(1)))
            .replace("\"missing\":{}", &format!("\"missing\":[\"{}\"]", kvakk(2)))
            .replace(
                "\"lapses\":null",
                "\"lapses\":{\"boot\":\"b1\",\"up\":10000000000}",
            )
            .replace("\"ended\":null", "\"ended\":false")
            .replace("\"heard\":0", "\"heard\":1")
            .replace("\"asked\"", "\"granted\"");
        std::fs::write(dir.join(FILE), &old).expect("write");
        let kept = shelf.find(&one.handle).expect("read");
        assert_eq!(
            (kept.left(), kept.held()),
            (vec![kvakk(2), kvakk(3)], vec![kvakk(3)])
        );
        assert_eq!(kept.remains(Some(&at(500))), Remains::Unknown);
        std::fs::write(
            dir.join(FILE),
            old.replace("\"ended\":false", "\"ended\":true"),
        )
        .expect("write");
        let ended = shelf.change(&one.handle, |c| {
            assert_eq!(c.remains(None), Remains::Ended);
            // Whatever is asked from now on began after all of that.
            let ask = c.count();
            c.hear(ask, News::Stands(&standing(&[1, 2, 3], 0, 500, 900)));
            Ok(())
        });
        ended.expect("written anew");
        let kept = shelf.find(&one.handle).expect("read again");
        assert_eq!(kept.held(), kept.names());
        assert_eq!(kept.remains(Some(&at(500))), Remains::For(899));
    }

    /// Commands at once each keep theirs.
    #[test]
    fn changes_at_once_are_all_kept() {
        let dir = crate::journal::tests::dir("kept-at-once");
        std::thread::scope(|s| {
            for n in 0..8 {
                let shelf = Shelf::at(dir.clone());
                s.spawn(move || shelf.add(claim(&[n])).expect("add"));
            }
        });
        let claims = Shelf::at(dir).book().expect("book").claims;
        let mut names: Vec<String> = claims.iter().flat_map(Kept::names).collect();
        names.sort_unstable();
        assert_eq!(names, (0..8).map(kvakk).collect::<Vec<_>>());
    }

    #[test]
    fn no_handle_is_one_slip_from_another() {
        assert!(near("k7m2qx", "k7m2qx") && near("k7m2qx", "k7m2qz"));
        assert!(!near("k7m2qx", "k7m2xq"));
        assert!(!near("k7m2qx", "k7m2qxz"), "of another length");
        let near_all: Vec<Kept> = LETTERS
            .iter()
            .map(|&l| {
                let mut c = claim(&[1]);
                c.handle = char::from(l).to_string().repeat(HANDLE);
                c
            })
            .collect();
        let book = Book {
            format: FORMAT,
            claims: near_all,
            resolutions: Vec::new(),
        };
        let new = book.name::<HANDLE>().expect("one is left");
        assert!(is_handle(&new) && !is_resolution(&new) && !book.near(&new));
        let new = book.name::<RESOLUTION>().expect("one is left");
        assert!(is_resolution(&new) && !is_handle(&new));
    }

    #[test]
    fn two_that_share_a_short_name_are_called_whole() {
        let mut c = claim(&[1, 2]);
        // They differ in the last digit alone.
        assert_eq!(c.call(&c.alerts[0].kvakk.clone()), kvakk(1));
        c.alerts.pop();
        assert_eq!(c.call(&kvakk(1)), "000000000000");
    }

    /// A ledger as it decides, of one claim on the alerts 1 and 2.
    struct Ledger {
        held: Vec<usize>,
        renewals: u32,
        ended: bool,
    }

    /// What happens beside the requests, on the ledger alone.
    #[derive(Clone, Copy, PartialEq)]
    enum Beside {
        /// Another claim takes the second alert.
        Taken,
        /// The claim's day ends.
        Ends,
    }

    enum Told {
        Stands(Standing),
        Released,
        Over,
        Ended,
    }

    /// Runs a release of the first alert and two renewals, each of which is
    /// counted, decided and read, in that order, and what happens beside
    /// them, in the one of all orders that `order` gives: at each step whose
    /// turn it is.
    fn run(order: &[usize], beside: Beside) {
        let mut kept = claim(&[1, 2]);
        kept.hear(1, News::Stands(&standing(&[1, 2], 0, 0, 900)));
        let mut ledger = Ledger {
            held: vec![1, 2],
            renewals: 0,
            ended: false,
        };
        let mut steps = [0; 4];
        let mut asks = [(0, 0); 3];
        let mut told: [Option<Told>; 3] = [const { None }; 3];
        // Whether a renewal was decided after what happened beside.
        let (mut happened, mut seen, mut stood) = (false, false, false);
        for (&who, now) in order.iter().zip(1..) {
            let step = steps[who];
            steps[who] += 1;
            match (who, step) {
                (3, _) => {
                    happened = true;
                    match beside {
                        Beside::Taken => ledger.held.retain(|&k| k != 2),
                        Beside::Ends => ledger.ended = true,
                    }
                }
                (_, 0) => asks[who] = (kept.count(), kept.renewals),
                (0, 1) => {
                    ledger.held.retain(|&k| k != 1);
                    told[0] = Some(Told::Released);
                }
                (_, 1) => {
                    seen |= happened;
                    told[who] = Some(if ledger.held.is_empty() {
                        Told::Over
                    } else if ledger.ended {
                        Told::Ended
                    } else {
                        stood = true;
                        ledger.renewals += u32::from(asks[who].1 == ledger.renewals);
                        Told::Stands(standing(&ledger.held, ledger.renewals, now, 900))
                    });
                }
                _ => kept.hear(
                    asks[who].0,
                    match told[who].as_ref().expect("decided") {
                        Told::Stands(s) => News::Stands(s),
                        Told::Released => News::Finished(vec![kvakk(1)]),
                        Told::Over => News::Lost(None),
                        Told::Ended => News::Ended,
                    },
                ),
            }
        }
        assert_eq!(kept.left(), [kvakk(2)], "{order:?}");
        let gone = beside == Beside::Taken && seen;
        let held = if gone { vec![] } else { vec![kvakk(2)] };
        assert_eq!(kept.held(), held, "{order:?}");
        let ended = beside == Beside::Ends && seen;
        let remains = kept.remains(Some(&at(100)));
        assert_eq!(remains == Remains::Ended, ended, "{order:?}");
        if stood {
            assert_eq!(kept.renewals, ledger.renewals, "{order:?}");
        }
    }

    fn orders(left: [usize; 4], order: &mut Vec<usize>, all: &mut Vec<Vec<usize>>) {
        if left == [0; 4] {
            all.push(order.clone());
        }
        for who in 0..4 {
            if left[who] > 0 {
                let mut left = left;
                left[who] -= 1;
                order.push(who);
                orders(left, order, all);
                order.pop();
            }
        }
    }

    /// Whichever of several requests under way at once was counted, decided
    /// or read first, what is known in the end is what the ledger came to.
    #[test]
    fn no_order_of_requests_answers_and_readings_misleads() {
        let mut all = Vec::new();
        orders([3, 3, 3, 1], &mut Vec::new(), &mut all);
        assert_eq!(all.len(), 16_800);
        for order in &all {
            run(order, Beside::Taken);
            run(order, Beside::Ends);
        }
    }

    /// A restored ledger holds again what was let go of or lost, with fewer
    /// renewals and its day not over. A request that began after all that was
    /// known brings each back, and nothing noted since it began.
    #[test]
    fn a_restored_ledger_is_believed_by_what_is_asked_after() {
        let before = || {
            let mut kept = claim(&[1, 2, 3]);
            kept.hear(1, News::Stands(&standing(&[1, 2, 3], 5, 1000, 900)));
            kept.hear(1, News::Finished(vec![kvakk(1)]));
            kept.hear(1, News::Lost(Some(vec![kvakk(3)])));
            kept.hear(1, News::Ended);
            assert_eq!((kept.held(), kept.renewals), (vec![kvakk(2)], 5));
            kept
        };
        let stands = standing(&[1, 2, 3], 2, 1100, 300);
        for release_first in [true, false] {
            let mut kept = before();
            let (renew, release) = (kept.count(), kept.count());
            let released = News::Finished(vec![kvakk(2)]);
            if release_first {
                kept.hear(release, released.clone());
            }
            kept.hear(renew, News::Stands(&stands));
            if !release_first {
                kept.hear(release, released);
            }
            assert_eq!(kept.held(), [kvakk(1), kvakk(3)]);
            assert_eq!(kept.renewals, 2);
            assert_eq!(kept.remains(Some(&at(1100))), Remains::For(299));
        }
        // That it has fewer renewals than were known, told before or after.
        for behind_first in [true, false] {
            let mut kept = before();
            let (one, two) = (kept.count(), kept.count());
            let behind = News::Behind { renewals: 5 };
            if behind_first {
                kept.hear(one, behind.clone());
                assert_eq!(kept.renewals, 0);
            }
            kept.hear(two, News::Stands(&stands));
            if !behind_first {
                kept.hear(one, behind);
            }
            assert_eq!(kept.renewals, 2);
        }
        // One that could not be counted undoes nothing.
        let mut kept = before();
        kept.hear(0, News::Behind { renewals: 5 });
        kept.hear(0, News::Stands(&stands));
        assert_eq!((kept.held(), kept.renewals), (vec![kvakk(2)], 5));
        assert_eq!(kept.remains(None), Remains::Ended);
    }

    /// A claim that got no answer is known not to be granted only by what was
    /// asked once nobody was sending it, and that it may have been on its way
    /// is not forgotten.
    #[test]
    fn a_claim_under_way_is_not_taken_for_none() {
        let mut kept = claim(&[1]);
        let ask = kept.count();
        kept.hear(ask, News::Absent { alone: false });
        assert_eq!(kept.state, State::Asked, "someone was sending it");
        kept.hear(0, News::Absent { alone: true });
        assert_eq!(kept.state, State::Asked, "not counted");
        let late = kept.count();
        assert_eq!(kept.set_out(), Some((4, true)));
        kept.hear(late, News::Absent { alone: true });
        assert_eq!(kept.state, State::Asked, "sent again since");
        let ask = kept.count();
        kept.hear(ask, News::Absent { alone: true });
        assert_eq!(kept.state, State::Absent);
        // Refused by the ledger after that, the first can still arrive.
        let (ask, earlier) = kept.set_out().expect("not granted");
        assert!(earlier);
        kept.hear(ask, News::Refused { earlier });
        assert_eq!(kept.state, State::Absent);
        // Found granted while it was sent again, it stays so, and is not sent
        // once more.
        kept.set_out();
        let ask = kept.count();
        kept.hear(ask, News::Stands(&standing(&[1], 0, 1000, 900)));
        kept.hear(ask, News::Refused { earlier: true });
        kept.hear(ask, News::Absent { alone: true });
        assert_eq!((kept.state, kept.set_out()), (State::Granted, None));
        // Answered at once, there is nothing to be unsure of.
        let mut kept = claim(&[1]);
        kept.hear(1, News::Refused { earlier: false });
        assert_eq!(kept.state, State::Refused);
        assert_eq!(kept.set_out(), Some((2, false)));
    }

    #[test]
    fn time_left_is_told_only_where_it_is_known() {
        let mut kept = claim(&[1]);
        assert_eq!(kept.remains(Some(&at(1000))), Remains::Unknown);
        kept.hear(1, News::Stands(&standing(&[1], 0, 1000, 300)));
        // The second it may have been rounded up by is not counted on.
        assert_eq!(kept.remains(Some(&at(1000))), Remains::For(299));
        assert_eq!(kept.remains(Some(&at(1300))), Remains::For(-1));
        // In another boot, or where this one's time went back, however little,
        // nothing is known until an answer tells.
        let other = Moment {
            boot: "b2".to_owned(),
            ..at(1000)
        };
        for now in [None, Some(&other), Some(&at(999)), Some(&at(800))] {
            assert_eq!(kept.remains(now), Remains::Unknown);
        }
        let ask = kept.count();
        kept.hear(ask, News::Stands(&standing(&[1], 0, 800, 200)));
        assert_eq!(kept.remains(Some(&at(800))), Remains::For(199));
        // Its day is over, and by an answer to what was asked after it is not:
        // the receiver's clock was set right across two boots of it.
        kept.hear(ask, News::Ended);
        kept.hear(ask, News::Stands(&standing(&[1], 0, 800, 200)));
        assert_eq!(kept.remains(Some(&at(800))), Remains::Ended);
        let ask = kept.count();
        kept.hear(ask, News::Stands(&standing(&[1], 1, 810, 900)));
        assert_eq!(kept.remains(Some(&at(810))), Remains::For(899));
        // Said to have lapsed, by a request that knew of fewer renewals and
        // by one that did not.
        let lapsed = |renewals| News::Lapsed {
            renewals,
            sent: Some(at(820)),
        };
        kept.hear(ask, lapsed(0));
        assert_eq!(kept.remains(Some(&at(820))), Remains::For(889));
        kept.hear(ask, lapsed(1));
        assert_eq!(kept.remains(Some(&at(820))), Remains::For(0));
        // Where the machine cannot tell its time, the process does.
        let mut late = standing(&[1], 0, 0, 3);
        late.lapses = None;
        assert_eq!(late.left(), 1);
        late.began -= std::time::Duration::from_secs(2);
        assert!(late.left() <= 0);
    }
}
