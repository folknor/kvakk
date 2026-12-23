//! What the commands keep of the claims made here (`reference/protocol.md`,
//! "The claim commands"): one file in a folder of the
//! account that runs them, `claims.json`.
//!
//! The claim id is in it before the claim is sent, so a claim whose answer
//! is lost can still be used, and so are the words of a resolution, so that
//! the very same one can be sent again and nobody has to write them twice.
//! The rest is what the receiver last
//! said, to show and to fill in what a person leaves out: nothing is
//! granted or refused by it, the receiver decides. So answers can be taken
//! in whatever order they come, and the lock is held for a change of the
//! file alone and never while anything is asked.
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
    collections::HashSet,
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

use super::{CANNOT, Stop, show};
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
    /// The most renewals an answer has told of.
    pub(super) renewals: u32,
    /// When others can take it, going by the answer that told of them.
    pub(super) lapses: Option<Until>,
    /// The names a command here has resolved or released for certain.
    pub(super) done: Vec<String>,
    /// The names the last answer about them says this claim does not hold.
    /// A restored store can bring one back, so it is only ever shown.
    pub(super) missing: Vec<String>,
    /// How many requests about it a command has set out to send.
    pub(super) asks: u64,
    /// Which of those the claim itself was last.
    pub(super) claimed: u64,
    /// Which of those the answer behind [`Self::missing`] and
    /// [`Self::done`] was to.
    pub(super) heard: u64,
    /// Whether an answer said that its day is over.
    pub(super) ended: bool,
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
    /// Not granted, when the receiver was last asked.
    Refused,
}

/// A moment of one boot of this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Until {
    boot: String,
    up: Ticks,
}

impl Until {
    /// Now, if this machine can tell.
    pub(super) fn now() -> Option<Self> {
        let (boot, up) = crate::claims::uptime()?;
        let boot = boot.iter().map(|b| format!("{b:02x}")).collect();
        Some(Self { boot, up })
    }

    /// `seconds` later, as an answer has them that was asked for at this
    /// moment: rounded up there, so one less is what is sure.
    pub(super) fn after(&self, seconds: i64) -> Self {
        Self {
            boot: self.boot.clone(),
            up: self
                .up
                .saturating_add(ticks_from_seconds(seconds.saturating_sub(1).max(0))),
        }
    }

    /// Whole seconds until it from `now`, negative once it is past; none
    /// if this machine has booted between, or cannot tell.
    pub(super) fn left(&self, now: Option<&Self>) -> Option<i64> {
        let now = now.filter(|n| n.boot == self.boot)?;
        let left = unix_seconds(self.up.saturating_sub(now.up));
        // More than a term is none: this machine's time since boot went back,
        // as when a virtual machine is resumed from a snapshot.
        (left <= super::TERM).then_some(left)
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
        left.and_then(|l| l.left(Until::now().as_ref()))
            .unwrap_or_else(|| {
                // This process's own time then, which is worth less only
                // where the machine sleeps.
                let gone = self.began.elapsed().as_secs();
                let gone = i64::try_from(gone).unwrap_or(i64::MAX);
                self.lapses_in.saturating_sub(gone).saturating_sub(2)
            })
    }
}

impl Kept {
    pub(super) fn names(&self) -> Vec<String> {
        self.alerts.iter().map(|a| a.kvakk.clone()).collect()
    }

    /// All it was made with but what is done.
    pub(super) fn left(&self) -> Vec<String> {
        let mut names = self.names();
        names.retain(|n| !self.done.contains(n));
        names
    }

    /// What it holds as last known.
    pub(super) fn held(&self) -> Vec<String> {
        let mut names = self.left();
        names.retain(|n| !self.missing.contains(n));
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

    /// Takes in how it stands, as answered to its `ask`th request. The more
    /// renewals an answer knows of, the later its end counts; with as many,
    /// the earlier end holds. What it holds is by the answer to what was sent
    /// last. Of two under way at once that can be the older by a moment, and
    /// the next one tells.
    pub(super) fn stands(&mut self, s: &Standing, ask: u64) {
        self.state = State::Granted;
        if ask >= self.heard {
            self.heard = ask;
            // A ledger restored from a backup holds again what was let go.
            self.done.retain(|n| !s.kvakks.contains(n));
            self.missing = self.left();
            self.missing.retain(|n| !s.kvakks.contains(n));
        }
        if s.renewals < self.renewals {
            return;
        }
        let earlier = match (&self.lapses, &s.lapses) {
            (Some(was), Some(is)) => {
                s.renewals == self.renewals && was.boot == is.boot && was.up < is.up
            }
            _ => false,
        };
        if !earlier {
            self.lapses.clone_from(&s.lapses);
        }
        self.renewals = s.renewals;
    }

    /// Notes that, by the answer to its `ask`th request, `names` are resolved
    /// or released.
    pub(super) fn finish(&mut self, names: &[String], ask: u64) {
        self.state = State::Granted;
        self.heard = self.heard.max(ask);
        for n in names {
            if !self.done.contains(n) {
                self.done.push(n.clone());
            }
        }
    }

    /// Notes that, by the answer to its `ask`th request, `names` are not
    /// this claim's any more; none for all of them.
    pub(super) fn lost(&mut self, names: Option<&[String]>, ask: u64) {
        self.state = State::Granted;
        if ask < self.heard {
            return;
        }
        self.heard = ask;
        for n in self.left() {
            if names.is_none_or(|l| l.contains(&n)) && !self.missing.contains(&n) {
                self.missing.push(n);
            }
        }
    }

    /// Whether it is as this module writes one. How long a name or a message
    /// may be is not asked: that was for what they were sent to.
    fn sound(&self) -> bool {
        let names = self.names();
        let known = |list: &[String]| list.iter().all(|n| names.contains(n));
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
        let (now, up) = (super::now(), Until::now());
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
            let left = c.lapses.as_ref().and_then(|l| l.left(up.as_ref()));
            newer < LAST
                || !old(c.noted)
                || c.state == State::Asked
                || left.is_some_and(|l| l > 0)
                || kept.iter().any(|r| r.claim == c.handle)
        });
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
    /// alerts none but `done` is resolved or released by now. If one is, the
    /// resolution is not what was meant any more, and only its words are kept.
    pub(super) fn say(&self, mut new: Resolution, done: &[String]) -> Result<Resolution, Stop> {
        self.write(|book| {
            if let Some(r) = book.waiting(&new.claim) {
                // Whoever sent that one is gone: its lock is held here.
                return Err(super::waiting(r));
            }
            let now = &book.claim(&new.claim)?.done;
            if now
                .iter()
                .any(|k| new.kvakks.contains(k) && !done.contains(k))
            {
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
            let claim = book.claims.iter_mut().find(|c| c.handle == handle);
            let claim = claim.ok_or_else(|| none(handle))?;
            f(claim)?;
            claim.noted = super::now();
            changed = Some(claim.clone());
            Ok(())
        })?;
        changed.ok_or_else(|| none(handle))
    }

    /// Notes what became of the resolution `name`, which waited. Stored, it
    /// has used the words it has from another; what became of that one is
    /// another matter, and stays.
    pub(super) fn settle(&self, name: &str, state: Said) -> Result<(), Stop> {
        self.write(|book| {
            let of = |book: &mut Book, name: &str, was: Said, state: Said| {
                let mut all = book.resolutions.iter_mut();
                let r = all.find(|r| r.name == name && r.state == was)?;
                r.state = state;
                r.noted = super::now();
                r.from.clone()
            };
            let from = of(book, name, Said::Waiting, state);
            if let Some(from) = from.filter(|_| state == Said::Stored) {
                of(book, &from, Said::Unused, Said::Used);
            }
            Ok(())
        })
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
        // SAFETY: a flock is plain numbers, for which zero is a value.
        let mut region: libc::flock = unsafe { std::mem::zeroed() };
        // Both constants fit: they are 1 and 0.
        region.l_type = libc::c_short::try_from(libc::F_WRLCK).unwrap_or_default();
        region.l_whence = libc::c_short::try_from(libc::SEEK_SET).unwrap_or_default();
        region.l_start = place(handle, what);
        region.l_len = 1;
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

    fn claim(of: &[usize]) -> Kept {
        Kept {
            handle: String::new(),
            to: "http://h:1".to_owned(),
            id: Secret(format!("0f0f{:028x}", IDS.fetch_add(1, Ordering::Relaxed))),
            by: None,
            made: super::super::now(),
            noted: super::super::now(),
            alerts: of
                .iter()
                .map(|&n| Named {
                    kvakk: kvakk(n),
                    title: None,
                })
                .collect(),
            state: State::Asked,
            renewals: 0,
            lapses: None,
            done: Vec::new(),
            missing: Vec::new(),
            asks: 1,
            claimed: 1,
            heard: 0,
            ended: false,
        }
    }

    fn at(up: i64) -> Until {
        Until {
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
                &[],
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
            c.finish(&[kvakk(1)], 1);
            Ok(())
        });
        assert_eq!(done.expect("change").left(), [kvakk(2)]);
        assert_eq!(mode(&dir.join(FILE)), 0o600);
        assert_eq!(shelf.find(&one.handle).expect("one").done, [kvakk(1)]);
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
            c.lapses = Until::now().map(|n| n.after(900));
        });
        let past = old(&|c| {
            c.state = State::Granted;
            c.lapses = Until::now().map(|n| n.after(0));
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
        drop(held);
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
            good.replace("\"done\":[]", "\"done\":[\"x\"]"),
            good.replace("\"by\"", "\"later\":1,\"by\""),
            // Dates and counts that nothing could be made of.
            good.replace("\"made\":", "\"made\":99999999999"),
            good.replace("\"asks\":1", "\"asks\":18446744073709551615"),
            good.replace("\"heard\":0", "\"heard\":2"),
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

    /// Two answers taken in either order leave the same behind, whatever the
    /// wall clock did between.
    #[test]
    fn an_older_answer_never_replaces_a_newer() {
        let left = |k: &Kept| k.lapses.as_ref().and_then(|l| l.left(Some(&at(1400))));
        let old = standing(&[1, 2], 0, 1000, 700);
        let new = standing(&[1], 1, 1400, 900);
        let mut kept = claim(&[1, 2]);
        kept.stands(&new, 2);
        kept.stands(&old, 1);
        // The second it may have been rounded up by is not counted on.
        assert_eq!((kept.renewals, left(&kept)), (1, Some(899)));
        assert_eq!(
            (kept.held(), kept.missing.clone()),
            (vec![kvakk(1)], vec![kvakk(2)])
        );
        // As many renewals: the earlier end, never a term begun again.
        kept.stands(&standing(&[1], 1, 2000, 301), 3);
        assert_eq!(left(&kept), Some(899));
        kept.stands(&standing(&[1], 1, 1400, 899), 4);
        assert_eq!(left(&kept), Some(898));
        // In another boot nothing is known until an answer tells.
        let other = Until {
            boot: "b2".to_owned(),
            up: 0,
        };
        assert_eq!(
            kept.lapses.as_ref().and_then(|l| l.left(Some(&other))),
            None
        );
        // Nor in the same, if its time went back.
        assert_eq!(
            kept.lapses.as_ref().and_then(|l| l.left(Some(&at(9)))),
            None
        );
        // One taken by another in between does not come back with the answer
        // to an earlier request, however late that is read.
        kept.stands(&standing(&[1, 2], 1, 1999, 300), 3);
        assert_eq!(kept.held(), [kvakk(1)]);
        // A store restored later on can show again what one before lacked.
        kept.stands(&standing(&[1, 2], 1, 2000, 299), 5);
        assert_eq!(kept.held(), [kvakk(1), kvakk(2)]);
        // What is done here stays done, whatever was asked before says.
        kept.finish(&[kvakk(2)], 7);
        kept.stands(&standing(&[1, 2], 2, 2100, 900), 6);
        assert_eq!((kept.held(), kept.left()), (vec![kvakk(1)], vec![kvakk(1)]));
        kept.lost(Some(&[kvakk(1), kvakk(2), kvakk(9)]), 8);
        assert_eq!((kept.held(), kept.left()), (vec![], vec![kvakk(1)]));
        // Not what is asked after: a restored ledger holds it again.
        kept.stands(&standing(&[1, 2], 3, 2200, 900), 9);
        assert_eq!(kept.held(), [kvakk(1), kvakk(2)]);
        // Where the machine cannot tell its time, the process does.
        let mut late = standing(&[1], 0, 0, 3);
        late.lapses = None;
        assert_eq!(late.left(), 1);
        late.began -= std::time::Duration::from_secs(2);
        assert!(late.left() <= 0);
        // Nor does an answer to something sent before bring back what a
        // refusal said was lost.
        let mut kept = claim(&[1]);
        kept.lost(None, 3);
        kept.stands(&standing(&[1], 0, 2990, 0), 2);
        assert!(kept.held().is_empty());
        kept.lost(None, 1);
        kept.stands(&standing(&[1], 0, 3010, 0), 4);
        assert_eq!(kept.held(), [kvakk(1)]);
    }
}
