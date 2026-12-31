//! What has been: `GET history`, every message the store makes, and `GET
//! verdicts`, every resolution (`reference/protocol.md`, "The paths"), each a
//! feed read forward in the order it was stored.
//!
//! The work is in two halves, so that nobody's claim waits for someone who
//! reads years of messages. The claims' thread only plans a page ([`pick`]),
//! from marks it has in memory: where in which file each row is. A thread of
//! the runtime's then reads and words it ([`Plan::render`]), one at a time for
//! each machine ([`super::http`]). It needs nobody's leave for that: both files
//! are only appended to, what a plan names was synced and in place as it was
//! made, and it reads by the very files the claims' thread has open.
//!
//! A place in a feed is a [`Cursor`]. It holds a fingerprint of everything
//! stored up to there, so one from before a store was restored, or a ledger
//! begun anew, holds no longer than the two have the same past.
//!
//! The messages from before the ledger are marked by a thread of their own,
//! once at each start, and so are the resolutions of the journal as it was
//! opened ([`Made`]): that reads all of an old store, which no claim should
//! wait for, and what fails in it costs these two alone.

use std::{
    collections::HashMap,
    fmt,
    ops::Range,
    sync::mpsc::{self, TryRecvError},
};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{
    ClaimId, Kvakk, Kvakks, Label,
    board::{Board, Place},
    entry::{Entry, Event},
    service::{ROWS, decode, names},
};
use crate::{
    journal::{Prefix, Raw, Stored as _},
    publish::{self, Publication},
    record::Frame,
    time::{Ticks, rfc3339, unix_seconds},
};

/// Bytes of a [`Cursor`]'s tag.
const TAG: usize = 8;

/// What a page takes beside its rows, at most.
const FRAME: usize = 128;

/// The most entries the claims' thread takes into the verdicts at a request,
/// which itself stores two at the most: a backlog shrinks with each.
const CATCH_UP: usize = 64;

/// Which feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Feed {
    History,
    Verdicts,
}

/// A row's place in its feed: the sequence number of the record or entry it
/// comes from, its place among the rows of that, from 0, and the first bytes
/// of the [`Trail`] up to and with that record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cursor {
    seq: u64,
    place: usize,
    tag: [u8; TAG],
}

impl Cursor {
    /// `SEQ.PLACE-TAG`, the tag in lowercase hexadecimal; any other spelling
    /// is none.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let (at, tag) = s.split_once('-')?;
        let (seq, place) = at.split_once('.')?;
        let cursor = Self {
            seq: seq.parse().ok()?,
            place: place.parse().ok()?,
            tag: super::hex(tag)?,
        };
        (cursor.to_string() == s).then_some(cursor)
    }

    /// The order of its feed.
    pub(crate) const fn at(&self) -> Place {
        (self.seq, self.place)
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}-", self.seq, self.place)?;
        self.tag.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// What of a feed is asked for: all three hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    /// Unix seconds: rows of a record that arrived, or a resolution made, then
    /// or later, wherever a clock set back has put them.
    pub(crate) since: i64,
    /// Rows after this one.
    pub(crate) after: Option<Cursor>,
    /// Rows up to this one and with it.
    pub(crate) through: Option<Cursor>,
}

impl Span {
    pub(crate) const ALL: Self = Self {
        since: i64::MIN,
        after: None,
        through: None,
    };
}

/// A running fingerprint of a journal: SHA-256 over the headers of its
/// frames, each of which holds its payload's length and CRC. It tells two
/// pasts apart that came about by accident, not by forgery.
#[derive(Clone, Default)]
pub(super) struct Trail(Sha256);

impl Trail {
    pub(super) fn pass(&mut self, header: &[u8]) {
        self.0.update(header);
    }

    pub(super) fn all(&self) -> [u8; 32] {
        self.0.clone().finalize().into()
    }

    fn tag(&self) -> [u8; TAG] {
        let mut tag = [0; TAG];
        tag.copy_from_slice(&self.all()[..TAG]);
        tag
    }
}

/// A record or entry that has rows.
#[derive(Debug, Clone, Copy)]
pub(super) struct Mark {
    seq: u64,
    offset: u64,
    /// When it arrived or was made.
    at: Ticks,
    tag: [u8; TAG],
    /// How many rows; never none.
    count: usize,
}

impl Mark {
    fn cursor(&self, place: usize) -> Cursor {
        Cursor {
            seq: self.seq,
            place,
            tag: self.tag,
        }
    }
}

/// The rows of a page, before any is read.
#[derive(Debug, Default)]
struct Picked {
    /// Where the feed ends for whoever asks: given, or the last there is.
    through: Option<Cursor>,
    /// Which mark, and which of its rows.
    rows: Vec<(usize, Range<usize>)>,
    /// Whether more rows follow these.
    rest: bool,
}

/// The first [`ROWS`] rows of `span`; none for a cursor that is of no row
/// here. It looks at every mark in the span if few fit `since`.
fn pick(marks: &[Mark], span: &Span) -> Option<Picked> {
    let find = |c: &Cursor| {
        let i = marks.binary_search_by_key(&c.seq, |m| m.seq).ok()?;
        (marks[i].tag == c.tag && c.place < marks[i].count).then_some(i)
    };
    let from = match &span.after {
        Some(c) => Some((find(c)?, c.place + 1)),
        None => None,
    };
    let through = match &span.through {
        Some(c) => Some((find(c)?, *c)),
        None => marks
            .last()
            .map(|m| (marks.len() - 1, m.cursor(m.count - 1))),
    };
    let Some((end, through)) = through else {
        return Some(Picked::default());
    };
    let mut picked = Picked {
        through: Some(through),
        ..Picked::default()
    };
    let (first, mut place) = from.unwrap_or_default();
    let mut room = ROWS;
    for (i, mark) in marks.iter().enumerate().take(end + 1).skip(first) {
        let start = std::mem::take(&mut place);
        let stop = if i == end {
            through.place + 1
        } else {
            mark.count
        };
        if start >= stop || unix_seconds(mark.at) < span.since {
            continue;
        }
        let taken = room.min(stop - start);
        if taken > 0 {
            picked.rows.push((i, start..start + taken));
            room -= taken;
        }
        if taken < stop - start {
            picked.rest = true;
            break;
        }
    }
    Some(picked)
}

/// What a thread of its own makes at each start, since no claim should wait for
/// all that has to be read for it. If it cannot, that is logged, and what is
/// asked of it is not served until the next start.
enum Made<T> {
    Coming(mpsc::Receiver<T>),
    Here(T),
    Gone,
}

impl<T: Send + 'static> Made<T> {
    /// `make` is given what `from` could get, `what` it makes named in a log.
    fn begin<S: Send + 'static>(
        what: &'static str,
        from: Result<S, String>,
        make: impl FnOnce(S) -> Result<T, String> + Send + 'static,
    ) -> Self {
        let failed = move |why: &str| {
            crate::log::error!(
                "claims",
                "{what} cannot be read: {why}; machines cannot read them until restart, claims go on"
            );
        };
        let (tx, rx) = mpsc::channel();
        let begun = from.and_then(|from| {
            std::thread::Builder::new()
                .name("claims-past".to_owned())
                .spawn(move || match make(from) {
                    Ok(made) => drop(tx.send(made)),
                    Err(e) => failed(&e),
                })
                .map_err(|e| format!("cannot start a thread: {e}"))
        });
        match begun {
            Ok(_) => Self::Coming(rx),
            Err(e) => {
                failed(&e);
                Self::Gone
            }
        }
    }

    fn here(&mut self) -> Option<&mut T> {
        if let Self::Coming(rx) = self {
            match rx.try_recv() {
                Ok(made) => *self = Self::Here(made),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => *self = Self::Gone,
            }
        }
        match self {
            Self::Here(made) => Some(made),
            Self::Coming(_) | Self::Gone => None,
        }
    }
}

/// The records of the store that make messages.
pub(super) struct History {
    /// Those from before the ledger, and once they are there all.
    old: Made<Vec<Mark>>,
    /// Those since that are not with them yet.
    new: Vec<Mark>,
    trail: Trail,
}

impl History {
    /// The history of `store`, whose frames before `from` left `trail` and
    /// end below `end`.
    pub(super) fn new(store: &Prefix, from: u64, trail: Trail, end: u64) -> Self {
        Self {
            old: Made::begin("earlier messages", store.again(), move |store| {
                before(store, from, end)
            }),
            new: Vec::new(),
            trail,
        }
    }

    /// Marks the store's next frame.
    pub(super) fn take(&mut self, raw: &Raw, frame: &Frame) {
        self.trail.pass(&raw.header);
        self.new.extend(mark(raw, frame, &self.trail));
    }

    /// Every mark, once those from before the ledger are there.
    fn marks(&mut self) -> Option<&[Mark]> {
        let all = self.old.here()?;
        all.append(&mut self.new);
        Some(all)
    }

    /// The rows of a page and whence they are read; the outer none while the
    /// marks are not all there, the inner for a cursor of no row.
    pub(super) fn plan(&mut self, from: u64, span: &Span) -> Option<Option<(Rows, Ends)>> {
        let marks = self.marks()?;
        Some(pick(marks, span).map(|picked| {
            let rows = picked
                .rows
                .into_iter()
                .map(|(i, places)| (marks[i], places))
                .collect();
            let ends = Ends {
                through: picked.through,
                rest: picked.rest,
            };
            (Rows::History { from, rows }, ends)
        }))
    }
}

/// The marks of the frames before `from`.
fn before(mut store: Prefix, from: u64, end: u64) -> Result<Vec<Mark>, String> {
    let (mut trail, mut marks) = (Trail::default(), Vec::new());
    while store.next_seq() < from {
        let Some(raw) = store.next(end)? else {
            break;
        };
        trail.pass(&raw.header);
        marks.extend(mark(&raw, &decode(&raw)?, &trail));
    }
    Ok(marks)
}

fn mark(raw: &Raw, frame: &Frame, trail: &Trail) -> Option<Mark> {
    let count = publish::count(frame);
    (count > 0).then(|| Mark {
        seq: frame.seq,
        offset: raw.offset,
        at: frame.arrival,
        tag: trail.tag(),
        count,
    })
}

/// A resolution beside its mark, which has a row for each of its kvakks.
struct Settled {
    /// The machine by its name when it claimed.
    machine: String,
    by: Option<Label>,
    kvakks: Kvakks,
}

/// The entries of the claims' journal that resolve something: read once by a
/// thread of their own as the journal is opened, then followed entry by entry.
pub(super) struct Verdicts(Made<Resolutions>);

struct Resolutions {
    journal: Prefix,
    trail: Trail,
    /// Whose each claim is, which stands only where it was granted.
    grants: HashMap<ClaimId, (String, Option<Label>)>,
    marks: Vec<Mark>,
    /// One for each mark.
    settled: Vec<Settled>,
}

impl Verdicts {
    /// Those of `journal`, which ends at `end` for now.
    pub(super) fn new(journal: Result<Prefix, String>, end: u64) -> Self {
        Self(Made::begin("verdicts", journal, move |journal| {
            let mut all = Resolutions::new(journal);
            all.follow(end, usize::MAX).map(|()| all)
        }))
    }

    /// Takes in what was stored up to `end`, once those before are there, but
    /// no more than [`CATCH_UP`] entries: whoever claims waits meanwhile.
    pub(super) fn follow(&mut self, end: u64) -> Result<(), String> {
        self.0
            .here()
            .map_or(Ok(()), |all| all.follow(end, CATCH_UP))
    }

    /// As [`History::plan`], with where `board` has each alert. None as well
    /// until all is taken in up to `end`: a page without what was stored before
    /// it was asked for would say that this is not there.
    pub(super) fn plan(
        &mut self,
        board: &Board,
        end: u64,
        span: &Span,
    ) -> Result<Option<Option<(Rows, Ends)>>, String> {
        let all = self.0.here().filter(|all| all.journal.at() == end);
        all.map(|all| all.plan(board, span)).transpose()
    }
}

impl Resolutions {
    fn new(journal: Prefix) -> Self {
        Self {
            journal,
            trail: Trail::default(),
            grants: HashMap::new(),
            marks: Vec::new(),
            settled: Vec::new(),
        }
    }

    /// Takes in what was stored up to `end`. An entry that fails is met again.
    fn follow(&mut self, end: u64, most: usize) -> Result<(), String> {
        for _ in 0..most {
            let Some(raw) = self.journal.peek(end)? else {
                break;
            };
            let entry = entry(&raw)?;
            let resolved = match entry.event {
                Event::Granted(g) => {
                    self.grants.insert(g.claim, (g.actor.name, g.by));
                    None
                }
                Event::Resolved { claim, kvakks, .. } => {
                    let (machine, by) = self.grants.get(&claim).cloned().ok_or_else(|| {
                        format!("entry {} resolves under a claim never granted", entry.seq)
                    })?;
                    Some(Settled {
                        machine,
                        by,
                        kvakks,
                    })
                }
                _ => None,
            };
            self.trail.pass(&raw.header);
            if let Some(settled) = resolved {
                self.marks.push(Mark {
                    seq: entry.seq,
                    offset: raw.offset,
                    at: entry.at,
                    tag: self.trail.tag(),
                    count: settled.kvakks.0.len(),
                });
                self.settled.push(settled);
            }
            self.journal.pass(&raw);
        }
        Ok(())
    }

    fn plan(&self, board: &Board, span: &Span) -> Result<Option<(Rows, Ends)>, String> {
        let Some(picked) = pick(&self.marks, span) else {
            return Ok(None);
        };
        let rows = picked
            .rows
            .into_iter()
            .map(|(i, places)| {
                let s = &self.settled[i];
                Resolved {
                    mark: self.marks[i],
                    machine: s.machine.clone(),
                    by: s.by.clone(),
                    alerts: places
                        .map(|at| (at, s.kvakks.0[at], board.found(&s.kvakks.0[at])))
                        .collect(),
                }
            })
            .collect();
        let ends = Ends {
            through: picked.through,
            rest: picked.rest,
        };
        let journal = self.journal.again()?;
        Ok(Some((Rows::Verdicts { journal, rows }, ends)))
    }
}

fn entry(raw: &Raw) -> Result<Entry, String> {
    Entry::decode(&raw.payload)
        .ok_or_else(|| format!("unreadable claims entry at offset {}", raw.offset))
}

/// How a page's feed goes on.
pub(super) struct Ends {
    through: Option<Cursor>,
    rest: bool,
}

pub(super) enum Rows {
    History {
        /// From which record on alerts are on the ledger.
        from: u64,
        rows: Vec<(Mark, Range<usize>)>,
    },
    Verdicts {
        journal: Prefix,
        rows: Vec<Resolved>,
    },
}

type Alert = (usize, Kvakk, Option<(Place, u64)>);

/// A resolution's rows of one page.
pub(super) struct Resolved {
    mark: Mark,
    machine: String,
    by: Option<Label>,
    /// Its place among those resolved with it, and where its message is; none
    /// for one the store lacks.
    alerts: Vec<Alert>,
}

/// A page to be read.
pub(crate) struct Plan {
    pub(super) rows: Rows,
    pub(super) ends: Ends,
    pub(super) words: Words,
    /// The most bytes of rows, and of what is read for them, their last aside.
    pub(super) page_bytes: usize,
    pub(super) page_read: usize,
}

/// A page as it is answered.
#[derive(Debug)]
pub(crate) struct Sheet {
    pub(crate) through: Option<Cursor>,
    pub(crate) more: bool,
    pub(crate) rows: Vec<Value>,
}

impl Plan {
    /// Reads and words the page. It blocks on the disk.
    pub(crate) fn render(self) -> Result<Sheet, String> {
        let Self {
            rows,
            ends,
            mut words,
            page_bytes,
            page_read,
        } = self;
        let mut page = Vec::new();
        let mut bytes = FRAME;
        let whole = match rows {
            Rows::History { from, rows } => {
                let mut rows = rows
                    .into_iter()
                    .flat_map(|(mark, places)| places.map(move |at| (mark, at)));
                rows.try_for_each(|(mark, at)| {
                    let row = if words.read > page_read && !page.is_empty() {
                        None
                    } else {
                        Some(words.told(from, &mark, at)?)
                    };
                    put(&mut page, &mut bytes, page_bytes, row)
                })
            }
            Rows::Verdicts { journal, rows } => rows.into_iter().try_for_each(|r| {
                let mut said = None;
                r.alerts.iter().try_for_each(|alert| {
                    let row = if words.read > page_read && !page.is_empty() {
                        None
                    } else {
                        Some(words.resolved(&journal, &r, alert, &mut said)?)
                    };
                    put(&mut page, &mut bytes, page_bytes, row)
                })
            }),
        };
        let cut = match whole {
            Ok(()) => false,
            Err(Stop::Full) => true,
            Err(Stop::Failed(why)) => return Err(why),
        };
        Ok(Sheet {
            through: ends.through,
            more: cut || ends.rest,
            rows: page,
        })
    }
}

/// Why a page ends before its plan does.
enum Stop {
    Full,
    Failed(String),
}

impl From<String> for Stop {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

/// Puts `row` on the page, or ends that: for none, or one that takes it past
/// `most` bytes and is not its first.
fn put(
    page: &mut Vec<Value>,
    bytes: &mut usize,
    most: usize,
    row: Option<Value>,
) -> Result<(), Stop> {
    let row = row.ok_or(Stop::Full)?;
    let size = row.to_string().len() + 1;
    if !page.is_empty() && *bytes + size > most {
        return Err(Stop::Full);
    }
    *bytes += size;
    page.push(row);
    Ok(())
}

/// Reads the store's messages by their frames' offsets.
pub(super) struct Words {
    store: Prefix,
    /// Below which everything planned is.
    end: u64,
    identity: [u8; 16],
    /// The configured spelling of each host key.
    names: HashMap<String, String>,
    read: usize,
    /// The frame read last: rows of one often follow each other.
    last: Option<(u64, Worded)>,
}

/// A frame's messages, and by their places the names of those that can be
/// claimed.
struct Worded {
    all: Vec<Publication>,
    kvakks: HashMap<usize, Kvakk>,
}

impl Words {
    pub(super) const fn new(
        store: Prefix,
        end: u64,
        identity: [u8; 16],
        names: HashMap<String, String>,
    ) -> Self {
        Self {
            store,
            end,
            identity,
            names,
            read: 0,
            last: None,
        }
    }

    fn frame(&mut self, offset: u64) -> Result<&Worded, String> {
        if self.last.as_ref().is_none_or(|(at, _)| *at != offset) {
            let raw = self.store.read_at(offset, self.end)?;
            self.read += raw.payload.len();
            let frame = decode(&raw)?;
            let shown = |key: &str| self.names.get(key).map_or(key, String::as_str).to_owned();
            let worded = Worded {
                all: publish::drafts(&frame, &shown)
                    .into_iter()
                    .map(|d| d.finish(&self.identity))
                    .collect(),
                kvakks: names(&raw.payload, &frame, &self.identity)
                    .into_iter()
                    .filter_map(|(at, kvakk)| Some((at, kvakk?)))
                    .collect(),
            };
            self.last = Some((offset, worded));
        }
        self.last
            .as_ref()
            .map(|(_, worded)| worded)
            .ok_or_else(|| "nothing was read".to_owned())
    }

    /// A row of the history.
    fn told(&mut self, from: u64, mark: &Mark, at: usize) -> Result<Value, String> {
        let worded = self.frame(mark.offset)?;
        let p = worded
            .all
            .get(at)
            .ok_or_else(|| format!("store frame {} makes no message {at}", mark.seq))?;
        let mut row = json!({
            "cursor": mark.cursor(at).to_string(),
            "type": p.presentation.sort(),
            "about": p.about.value(),
            "message": p.value(),
        });
        if let Some(kvakk) = worded.kvakks.get(&at).filter(|_| mark.seq >= from) {
            row["kvakk"] = json!(kvakk.to_string());
        }
        Ok(row)
    }

    /// A row of the verdicts. `said` keeps the entry's words from one of its
    /// rows to the next.
    fn resolved(
        &mut self,
        journal: &Prefix,
        r: &Resolved,
        (at, kvakk, found): &Alert,
        said: &mut Option<(&'static str, String)>,
    ) -> Result<Value, String> {
        let (verdict, words) = match said {
            Some(said) => said,
            None => {
                let raw = journal.read_at(r.mark.offset, u64::MAX)?;
                self.read += raw.payload.len();
                let Event::Resolved {
                    kvakks,
                    verdict,
                    message,
                    ..
                } = entry(&raw)?.event
                else {
                    return Err(format!("claims entry {} is no resolution", r.mark.seq));
                };
                if kvakks.0.get(*at) != Some(kvakk) {
                    return Err(format!("claims entry {} is not the one read", r.mark.seq));
                }
                said.insert((verdict.wire(), message.0))
            }
        };
        let alert = match found {
            None => None,
            Some(((seq, at), offset)) => {
                let worded = self.frame(*offset)?;
                let p = worded.all.get(*at);
                let same = worded.kvakks.get(at) == Some(kvakk);
                Some(
                    p.filter(|_| same)
                        .ok_or_else(|| format!("store frame {seq} has another message"))?,
                )
            }
        };
        Ok(json!({
            "cursor": r.mark.cursor(*at).to_string(),
            "resolution": r.mark.seq,
            "at": rfc3339(r.mark.at),
            "verdict": verdict,
            "machine": r.machine,
            "by": r.by.as_ref().map(Label::as_str),
            "said": words,
            "kvakk": kvakk.to_string(),
            "about": alert.map(|p| p.about.value()),
            "message": alert.map(Publication::value),
        }))
    }
}

#[cfg(test)]
mod tests;
