//! Claims (`reference/protocol.md`, "Claims"): who is on which
//! kvakk, an alert message as the phone gets it, and what became of it.
//! What kvakk knows of who that is, is the pinned machine and a claim id;
//! person or program is nothing to it.
//!
//! The dependency runs one way. Claims read the store's synced frames and
//! are decided from them; nothing on the alert path reads a claim, waits
//! for one or changes with one. So claims have a journal of their own
//! (`data/claims`, framed and recovered as the store is), a thread of their
//! own ([`service`]) that is its only writer, and take one value from the
//! store's writer: where its synced frames end
//! ([`crate::journal::Framed::synced`]). A claims journal that is damaged,
//! full or refused ends or pauses the claims and nothing else, and a kvakk
//! without claims reads the store as before.
//!
//! One thread deciding one request at a time, each synced before it is
//! answered and before the next is looked at, is what makes exactly one of
//! two competing claims win. That thread's state is [`board::Board`], a
//! pure fold of the claims journal ([`entry`]) and of which publications
//! the store's frames make ([`crate::publish::claimable`]). What is asked
//! and answered over the tailnet is [`http`], and what a machine reads there of
//! what has been, [`past`].

mod board;
mod entry;
mod host;
pub(crate) mod http;
pub(crate) mod past;
mod service;
pub(crate) mod verdicts;

use std::fmt;

use crate::record::stored_codes;

#[cfg(test)]
pub(crate) use service::Command;
pub(crate) use service::{Handle, Setup, spawn};

/// This host's boot, by its id, and the ticks since then: for what has to be
/// told apart whatever becomes of the wall clock. None if it cannot be read.
pub(crate) fn uptime() -> Option<([u8; 16], crate::time::Ticks)> {
    Some((host::boot().ok()?, host::read().ok()?.up))
}

/// The most kvakks one claim names.
pub(crate) const PER_CLAIM: usize = 100;

/// A kvakk as claims name it: its publication's id, which the phone shows
/// nothing of but holds, and a tag of the exact stored frame and place in
/// it that the publication came from. The id alone would not do: it is made
/// of a sequence number, a subject and a chunk, so a store restored from a
/// backup gives another alert the same one, and a verdict on the
/// first would then close the second.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Kvakk {
    id: [u8; crate::publish::ID_LEN],
    tag: [u8; TAG],
}

/// Bytes of a [`Kvakk`]'s tag.
const TAG: usize = 8;

impl Kvakk {
    /// `id-tag`, the tag in lowercase hexadecimal; any other spelling is
    /// none.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let (id, tag) = s.split_once('-')?;
        if !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        Some(Self {
            id: id.as_bytes().try_into().ok()?,
            tag: hex(tag)?,
        })
    }

    /// Its publication's id.
    fn id(&self) -> &str {
        // Every way to make one checks its bytes.
        std::str::from_utf8(&self.id).unwrap_or_default()
    }
}

impl fmt::Display for Kvakk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-", self.id())?;
        self.tag.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Kvakk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A claim's id, 16 random bytes the claimer draws: with the machine's node,
/// what renewing, releasing and resolving take. Never shown by `Debug`,
/// logged, or told to anyone but who sent it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ClaimId([u8; 16]);

impl ClaimId {
    /// 32 lowercase hexadecimal digits; any other spelling is none.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        hex(s).map(Self)
    }
}

impl fmt::Debug for ClaimId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaimId")
    }
}

/// `N` bytes from exactly `2 * N` lowercase hexadecimal digits.
fn hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let mut out = [0; N];
    for (to, [high, low]) in out.iter_mut().zip(b.as_chunks().0) {
        *to = digit(*high)? << 4 | digit(*low)?;
    }
    Some(out)
}

/// The kvakks a request names: 1 to [`PER_CLAIM`], each once, kept in one
/// order so that a request says the same however it lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kvakks(Vec<Kvakk>);

impl Kvakks {
    pub(crate) fn new(list: Vec<Kvakk>) -> Option<Self> {
        Self::of(list).filter(|k| k.0.len() <= PER_CLAIM)
    }

    /// However many: what a claim holds or a journal names can be of a time
    /// with another [`PER_CLAIM`].
    fn of(mut list: Vec<Kvakk>) -> Option<Self> {
        list.sort_unstable();
        let once = list.windows(2).all(|w| w[0] != w[1]);
        (once && !list.is_empty()).then_some(Self(list))
    }

    fn iter(&self) -> impl Iterator<Item = &Kvakk> {
        self.0.iter()
    }
}

/// What a claimer calls itself, in the envelope `id`'s grammar: shown to
/// everyone who may claim, so it can hold no prose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Label(String);

impl Label {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        crate::content::valid_id(s).then(|| Self(s.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// What is said of a kvakk as it is resolved, by the note's own rule for a
/// message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Message(String);

impl Message {
    pub(crate) fn new(s: &str) -> Option<Self> {
        crate::note::message_ok(s).then(|| Self(s.to_owned()))
    }
}

stored_codes! {
/// What became of a resolved kvakk.
enum Verdict: u8, inventory VERDICTS, cfg(all()) {
    /// Nothing was wrong: expected, or a false alarm.
    Harmless = 1,
    /// Something was wrong and has been dealt with.
    Fixed = 2,
    /// Passed on to someone who has been told of it already: resolving tells
    /// nobody.
    Escalated = 3,
}
}

impl Verdict {
    pub(crate) const fn wire(self) -> &'static str {
        match self {
            Self::Harmless => "harmless",
            Self::Fixed => "fixed",
            Self::Escalated => "escalated",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        VERDICTS.iter().copied().find(|v| v.wire() == s)
    }
}

/// Who asks: a pinned machine that may use the claims. Its node is its
/// authority, its name what is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Actor {
    node: String,
    name: String,
}

impl Actor {
    /// The machine `name` on the node `node`, each spelled as the config
    /// takes it; none otherwise.
    pub(crate) fn new(node: &str, name: &str) -> Option<Self> {
        let ok = crate::tailnet::is_stable_id(node) && crate::contract::is_host_name(name);
        ok.then(|| Self {
            node: node.to_owned(),
            name: name.to_owned(),
        })
    }
}

/// What is asked to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request {
    Claim {
        claim: ClaimId,
        by: Option<Label>,
        kvakks: Kvakks,
    },
    /// `renewals` is the count last answered, so a copy of a renewal
    /// already made extends nothing.
    Renew { claim: ClaimId, renewals: u32 },
    /// Everything the claim holds without `kvakks`.
    Release {
        claim: ClaimId,
        kvakks: Option<Kvakks>,
    },
    Resolve {
        claim: ClaimId,
        kvakks: Kvakks,
        verdict: Verdict,
        message: Message,
    },
}

/// What a request is answered: always how things stand now, so one sent
/// again after a lost answer gets what the first got, unless something else
/// has happened since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// A claim or a renewal: the claim holds these.
    Holds(Standing),
    /// A release or a resolution is done, now or before.
    Done,
    /// The claim holds nothing any more.
    Over,
    /// The claim's [`board::LIFE`] is past: it can only release.
    Ended,
    /// No claim of this machine has this id.
    NoClaim,
    /// The claim's id was used before for another request.
    Conflict,
    /// The renewal names a count the claim has not reached.
    Ahead,
    /// Nothing was done, because of each of these kvakks.
    Refused(Vec<(Kvakk, Why)>),
    /// The machine has spent what it may claim for now.
    Busy(Limit),
    /// Not known to be stored: the claims cannot be served now.
    Unavailable,
}

/// A claim as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Standing {
    /// What it still holds, which can be less than it was granted.
    pub(crate) kvakks: Vec<Kvakk>,
    pub(crate) renewals: u32,
    /// Seconds until others may take what it holds; 0 once they may.
    pub(crate) lapses_in: u64,
}

/// What stands in a request's way at one kvakk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Why {
    /// No alert message on the ledger.
    Unknown,
    /// Another claim holds it.
    Held(Holder),
    /// Nobody holds it, so this claim cannot act on it.
    Free,
    Resolved {
        machine: String,
        verdict: Verdict,
        /// When, by kvakk's clock.
        at: crate::time::Ticks,
    },
}

/// Who holds a kvakk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    pub(crate) machine: String,
    pub(crate) by: Option<Label>,
    /// When it was claimed, by kvakk's clock.
    pub(crate) at: crate::time::Ticks,
    /// As [`Standing::lapses_in`].
    pub(crate) lapses_in: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Limit {
    /// [`board::BUDGET`] kvakks in [`board::LIFE`].
    Budget,
    /// [`board::LIVE`] claims at once.
    Live,
}

/// Whether an open kvakk can be claimed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum State {
    Free,
    Claimed(Holder),
    /// Free to claim, though its last holder can still act on it until
    /// someone does.
    Lapsed(Holder),
}

/// One page of the open kvakks, newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    /// How many are open in all.
    pub(crate) open: usize,
    pub(crate) rows: Vec<Row>,
    /// Whether older ones follow the last row.
    pub(crate) more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) kvakk: Kvakk,
    pub(crate) state: State,
    /// The message as the phone got it, in today's words and names. Its
    /// text can hold what an attacker wrote.
    pub(crate) publication: crate::publish::Publication,
}

/// What a listing is answered: with a page, or with the [`past::Plan`] of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Listing<T = Page> {
    Page(T),
    /// The page was asked to start after a kvakk not on the ledger, or by a
    /// cursor of nothing that is there.
    NoCursor,
    Unavailable,
}
