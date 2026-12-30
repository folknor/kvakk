//! Capture (contract "What the sender owes"): per configured channel, read
//! every record after the anchor, unfiltered, in slices taken in turns, choose afterwards
//! what to send, queue it durably, then move the anchor. Runs under
//! capture.lock, never across network I/O.
//!
//! Continuity: before a slice, the anchor's record must still be in the
//! channel with the anchor's time; after the slice it must be there still.
//! Anything else means the channel was cleared, wrapped past the anchor or
//! renumbered: a gap (sender event 1) unless the oldest record is exactly the
//! anchor's plus one, then the channel is read again from its oldest record,
//! or the oldest one left if it wraps on ([`Capture::recover`]). Where an
//! earlier anchor is still there, the log only lost its end, as an unclean stop
//! does to it: it is then read again from that one, and the gap says what shows
//! of the stop (contract "Lost tails", kvakk#71). A gap is queued before the
//! anchor changes, so a crash cannot turn it into a quiet start.
//!
//! With the anchor in place, numbers the slice skips are missing from the log
//! itself (contract "Missing numbers"). The first time they are a failed read
//! (sender event 2), since a record might only show late; a later run that
//! still misses them reports them (sender event 5) and reads on. Numbers that
//! run backwards are a failed read every time.
//!
//! No turn of a channel ends in silence: it commits records, or finds nothing
//! after the last one, or reports a gap or a failed read. Only after one of
//! those in the same run does it leave a log that moved to the next run.
//!
//! No read that never returns goes untold either (contract "Stopped reads"):
//! each turn is noted in the state before it begins ([`Capture::begin`]), and a
//! note found there is of a turn whose end nobody saved. That, a state that
//! cannot be read or saved, and a lock that cannot be opened are reported
//! before anything is read.
//!
//! With no anchor (contract "No anchor", kvakk#50) a channel is read from
//! where the sender's duty for it began: from its oldest record if it was
//! recorded empty, else from its first recent one ([`Capture::walk`]).
//!
//! No one record stops its channel (contract "Records that cannot be read",
//! kvakk#64). One that cannot be parsed, rendered or fetched is reported
//! (sender event 5) and the anchor moves on, onto it if it is the last. Its
//! time may then be unknown, and is kept as "". Only a channel that gives no
//! other record either, or a read that runs out of time or goes stale, is a
//! failed read.

use std::{
    collections::{HashSet, VecDeque},
    path::PathBuf,
    time::Duration,
};

use crate::{
    error::{Error, Result},
    event::{self, Parsed, WireEvent, pair},
    eventlog::{self, Record},
    files,
    log::log,
    posts,
    run::Run,
    select::{self, SqlChange},
    state::{Anchor, Marks, Reading, State},
    sysmon, tail, time,
    wire::channels::{APPLICATION, SYSMON_CHANNEL, SYSTEM},
};

/// How long a periodic run waits for capture.lock before leaving the
/// capture to the run that holds it.
pub(crate) const PERIODIC_WAIT: Duration = Duration::from_secs(30);
/// The same for an event run, which exists to capture.
pub(crate) const EVENTS_WAIT: Duration = Duration::from_secs(120);
/// Records per read slice, one a turn; the anchor is saved after each.
const SLICE: usize = 2000;

/// A configured channel and the event IDs read from it.
type Channel = (String, Vec<u32>);

/// How far back the first read of a channel goes: a periodic run comes every
/// 5 minutes, so this covers what was written between the sender being set up
/// and its first run, with as much again for a late start.
const LOOKBACK: i64 = time::minutes(10);

/// Characters of an error an unreadable record's report carries.
const ERROR_MAX: usize = 300;

/// A record's `System/TimeCreated/@SystemTime`, freshly rendered; "" when it
/// cannot be known.
pub(crate) fn record_time(r: &Record) -> String {
    r.xml()
        .ok()
        .and_then(|xml| event::time_of(&xml).map(str::to_owned))
        .unwrap_or_default()
}

/// A record's own number: Windows' value, or else the one in its XML.
pub(crate) fn number(r: &Record) -> Option<u64> {
    r.record_id
        .or_else(|| Parsed::new(&r.xml().ok()?).ok()?.number())
}

/// Whether a record that has the time `now` can be the one kept under its
/// number with the time `kept`. One kept without a time goes by its number; a
/// time that was known and is not any more shows nothing.
fn time_holds(now: &str, kept: &str) -> bool {
    kept.is_empty() || now == kept
}

/// One record number, asked for by itself.
enum Fetched {
    Here(Record),
    Absent,
    /// In the channel, which gives other records, but not this one.
    Unreadable(Error),
}

/// Fetches the record numbered `record`. An error is the channel's, not
/// this record's.
fn fetch(channel: &str, record: u64) -> Result<Fetched> {
    let found = |r: Option<Record>| r.map_or(Fetched::Absent, Fetched::Here);
    let first = match eventlog::mark(channel, record) {
        Ok(r) => return Ok(found(r)),
        Err(e) if e.is_channels() => return Err(e),
        Err(e) => e,
    };
    if !answers(channel, record)? {
        return Err(first);
    }
    // Asked again now that the channel is known to answer, so a failure of
    // the channel that has just passed is not taken for the record's.
    let again = match eventlog::mark(channel, record) {
        Ok(r) => return Ok(found(r)),
        Err(e) if e.is_channels() => return Err(e),
        Err(e) => e,
    };
    let extent = match extent(channel) {
        Err(e) if e.is_channels() => return Err(e),
        Err(_) => return Err(again),
        Ok(extent) => extent,
    };
    Ok(match extent {
        Some((oldest, newest)) if (oldest..=newest).contains(&record) => Fetched::Unreadable(again),
        _ => Fetched::Absent,
    })
}

/// The channel's oldest and newest record numbers, `None` when it is empty.
/// Each is its record's own, or where that cannot be had, the other's and the
/// log's count of its records: where numbers are missing, that is too near.
/// An error where neither can be had, or the count cannot.
pub(crate) fn extent(channel: &str) -> Result<Option<(u64, u64)>> {
    let own = |record: Result<Option<Record>>| match record {
        Err(e) if e.is_channels() => Err(e),
        Err(_) => Ok(None),
        Ok(record) => Ok(record.and_then(|r| number(&r))),
    };
    let ends = (
        own(eventlog::oldest(channel))?,
        own(eventlog::newest(channel))?,
    );
    let count = eventlog::count(channel)?;
    let Some(span) = count.checked_sub(1) else {
        return Ok(None);
    };
    match ends {
        (Some(oldest), Some(newest)) => Ok(Some((oldest, newest))),
        (Some(oldest), None) => Ok(Some((oldest, oldest.saturating_add(span)))),
        (None, Some(newest)) => Ok(Some((newest.saturating_sub(span), newest))),
        (None, None) => Err(Error::new("neither end of the log gives its number")),
    }
}

/// Does the channel answer apart from the record numbered `record`: the
/// next number, with a record or with nothing, or else its oldest or newest
/// record?
fn answers(channel: &str, record: u64) -> Result<bool> {
    let next = eventlog::range(channel, record.saturating_add(1), 1);
    if passed(next.map(|r| r.broken.is_none()))? {
        return Ok(true);
    }
    Ok(passed(eventlog::oldest(channel).map(|r| r.is_some()))?
        || passed(eventlog::newest(channel).map(|r| r.is_some()))?)
}

/// An error is no answer, but one that ran out of time or went stale ends the
/// asking.
fn passed(answer: Result<bool>) -> Result<bool> {
    match answer {
        Err(e) if e.is_channels() => Err(e),
        other => Ok(other.unwrap_or(false)),
    }
}

/// Is the record numbered `record` still in the channel with this time?
/// One that could be read when it was anchored and cannot be now does not
/// hold: nothing shows it is the same record. One already unreadable then
/// (an unknown time) holds by its number.
pub(crate) fn mark_holds(channel: &str, record: u64, time: &str) -> Result<bool> {
    Ok(match fetch(channel, record)? {
        Fetched::Here(r) => time_holds(&record_time(&r), time),
        Fetched::Absent => false,
        Fetched::Unreadable(_) => time.is_empty(),
    })
}

/// The number and time of the channel's newest or oldest record, `None`
/// when it is empty. Where the record itself does not give its number,
/// [`extent`] does.
fn end_record(channel: &str, newest: bool) -> Result<Option<(u64, String)>> {
    let found = if newest {
        eventlog::newest(channel)
    } else {
        eventlog::oldest(channel)
    };
    let failed = match found {
        Ok(None) => return Ok(None),
        Ok(Some(r)) => match number(&r) {
            Some(n) => return Ok(Some((n, record_time(&r)))),
            None => Error::new("a record without a readable number"),
        },
        // Nor does the count stand in for a stale answer.
        Err(e) if e.is_channels() => return Err(e),
        Err(e) => e,
    };
    match extent(channel) {
        Ok(Some((first, last))) => {
            let number = if newest { last } else { first };
            Ok(Some((number, String::new())))
        }
        Err(e) if e.is_channels() => Err(e),
        _ => Err(failed),
    }
}

/// A record of a slice, or why there is none under that number.
enum Item {
    Read(u64, Record),
    /// The log has it, but does not give it.
    Unreadable(u64, Error),
    /// The first and last of a run of numbers the log goes on after without
    /// (contract "Missing numbers"). A slice never ends with it.
    Missing(u64, u64),
}

impl Item {
    /// Its number, a run's first.
    const fn number(&self) -> u64 {
        match self {
            Self::Read(n, _) | Self::Unreadable(n, _) | Self::Missing(n, _) => *n,
        }
    }

    /// The last number it stands for.
    const fn last(&self) -> u64 {
        match self {
            Self::Read(n, _) | Self::Unreadable(n, _) | Self::Missing(_, n) => *n,
        }
    }

    const fn missing(&self) -> Option<(u64, u64)> {
        match self {
            Self::Missing(first, last) => Some((*first, *last)),
            Self::Read(..) | Self::Unreadable(..) => None,
        }
    }

    fn time(&self) -> String {
        match self {
            Self::Read(_, r) => record_time(r),
            Self::Unreadable(..) | Self::Missing(..) => String::new(),
        }
    }
}

/// Numbers `first` to `last` missing in a log that has the record after them.
fn missing(first: u64, last: u64) -> Error {
    let next = last.saturating_add(1);
    Error::new(if first == last {
        format!("record {first} is not in the log, which goes on at record {next}")
    } else {
        format!("records {first} to {last} are not in the log, which goes on at record {next}")
    })
}

struct Slice {
    items: Vec<Item>,
    /// Whether the channel ended here. A full slice, or one cut short, has
    /// more after it.
    end: bool,
}

/// What a read from a record number on gave.
enum Step {
    Slice(Slice),
    /// The log wrapped past that record: its oldest one now.
    Wrapped((u64, String)),
    /// The log moved: it was cleared, or is not the one it was.
    Moved,
    /// Nothing that can be kept, and why: a failed read, unless the log turns
    /// out to have moved.
    Refused(Error),
}

/// Records numbered `from` and above, oldest first, with the numbers missing
/// among them.
fn read_from(channel: &str, from: u64) -> Result<Step> {
    let read = match eventlog::range(channel, from, SLICE) {
        Err(e) if e.is_stale() => return Ok(Step::Refused(e)),
        read => read?,
    };
    let broken = match read.broken {
        Some(e) if read.records.is_empty() => e,
        _ => return follow(channel, from, read),
    };
    // Broken at its first record: that one by itself.
    let item = match fetch(channel, from)? {
        Fetched::Here(r) => Item::Read(from, r),
        Fetched::Unreadable(e) => Item::Unreadable(from, e),
        Fetched::Absent => {
            // Overwritten since, or missing.
            if let Some(oldest) = end_record(channel, false)?
                && oldest.0 > from
            {
                return Ok(Step::Wrapped(oldest));
            }
            return match eventlog::range(channel, from.saturating_add(1), SLICE) {
                Err(e) if e.is_stale() => Ok(Step::Refused(e)),
                // With the anchor the newest record, the one after it is just
                // not written yet.
                Ok(beyond) if beyond.records.is_empty() => Err(broken),
                beyond => follow(channel, from, beyond?),
            };
        }
    };
    Ok(Step::Slice(Slice {
        items: vec![item],
        end: false,
    }))
}

/// The records read as a slice that begins at `from`. One that gives no number
/// of its own has the one it follows to.
fn follow(channel: &str, from: u64, read: eventlog::Read) -> Result<Step> {
    let mut end = read.broken.is_none() && read.records.len() < SLICE;
    let mut items = Vec::with_capacity(read.records.len());
    let mut next = from;
    for r in read.records {
        let n = number(&r).unwrap_or(next);
        if n < next {
            return Ok(Step::Refused(Error::new(format!(
                "the record numbers run backwards: {n} where {next} or a later one was due"
            ))));
        }
        if n > next {
            // Asked for by itself now that a later one is seen, since it may
            // only just have been written.
            if let Fetched::Here(r) = fetch(channel, next)? {
                items.push(Item::Read(next, r));
                end = false;
                break;
            }
            items.push(Item::Missing(next, n - 1));
        }
        items.push(Item::Read(n, r));
        next = n.saturating_add(1);
    }
    Ok(Step::Slice(Slice { items, end }))
}

/// The records after the anchor's. Where there are none, the anchor's must be
/// the newest, or numbers that run backwards would hide what came after it.
fn read_after(channel: &str, record: u64, time: &str) -> Result<Step> {
    let next = record.saturating_add(1);
    let nothing = |step: &Step| matches!(step, Step::Slice(s) if s.items.is_empty());
    let step = read_from(channel, next)?;
    if !nothing(&step) {
        return Ok(step);
    }
    let is_anchor = match eventlog::newest(channel) {
        Ok(Some(r)) => number(&r).map_or_else(
            || time_holds(&record_time(&r), time),
            |newest| newest == record,
        ),
        Ok(None) => false,
        Err(e) if e.is_channels() => return Err(e),
        // Cannot be had, as the anchor's could not.
        Err(_) => time.is_empty(),
    };
    if is_anchor {
        return Ok(step);
    }
    // One may just have been written.
    let step = read_from(channel, next)?;
    Ok(if nothing(&step) {
        Step::Refused(Error::new(format!(
            "nothing follows record {record}, which is not the newest"
        )))
    } else {
        step
    })
}

/// Reads a slice from the record `from`, which was in the log a moment ago.
/// It must be the first one read, with its time, and `newest`, sampled before
/// it, must still be there afterwards: so the log was not cleared meanwhile
/// and all that was read is of one log, though it may have wrapped past
/// `from` by then. Where the time of `newest` is not known, its number alone
/// shows too little, and `from` itself must still be there. A `placed` one
/// without a time was not sampled but is where a first read goes back to, and
/// may be a missing number.
fn step(ch: &str, from: &(u64, String), newest: &(u64, String), placed: bool) -> Result<Step> {
    let wrapped = || Ok::<_, Error>(end_record(ch, false)?.filter(|oldest| oldest.0 > from.0));
    let read = read_from(ch, from.0)?;
    let first = match &read {
        // Not asked for again: it may be all that shows a gap.
        Step::Wrapped(_) => return Ok(read),
        Step::Slice(slice) => slice.items.first(),
        Step::Moved | Step::Refused(_) => None,
    };
    let begins = first.is_some_and(|f| f.missing().is_none() && time_holds(&f.time(), &from.1));
    let may_miss = placed && from.1.is_empty() && first.is_some();
    if !begins && let Some(oldest) = wrapped()? {
        return Ok(Step::Wrapped(oldest));
    }
    let timed = !newest.1.is_empty();
    let (record, time) = if timed { newest } else { from };
    if !mark_holds(ch, *record, time)? {
        // Wrapped past it: what is left begins at the oldest.
        let oldest = if timed { None } else { wrapped()? };
        return Ok(oldest.map_or(Step::Moved, Step::Wrapped));
    }
    Ok(match read {
        Step::Slice(_) if !begins && !may_miss => Step::Refused(Error::new(format!(
            "record {} was in the log and cannot be read from",
            from.0
        ))),
        read => read,
    })
}

/// Where a log that lost its end was cut, by the times of its records.
struct Survived {
    /// The last record from before the cut.
    record: u64,
    time: String,
    /// The time of the one after it, "" where the log ends at the cut.
    resumed: String,
}

/// Where the log was cut: after the last record numbered below the anchor's
/// and no later than it, within a slice from `mark`. Only told of, never read
/// by, since a clock set wrong at a boot can misplace it. None where it does
/// not show.
fn survived(
    ch: &str,
    mark: &(u64, String),
    (ar, at): (u64, &str),
    newest: u64,
) -> Result<Option<Survived>> {
    let Some(at) = sysmon::millis(at) else {
        return Ok(None);
    };
    let Step::Slice(slice) = read_from(ch, mark.0)? else {
        return Ok(None);
    };
    // What came after the sample is left for the read itself.
    let end = slice.items.partition_point(|i| i.last() <= newest);
    let items = slice.items.get(..end).unwrap_or_default();
    let last = items.iter().enumerate().rev().find_map(|(i, item)| {
        let time = item.time();
        let before = item.number() < ar && sysmon::millis(&time).is_some_and(|t| t <= at);
        before.then_some((i, item.number(), time))
    });
    let Some((i, record, time)) = last else {
        return Ok(None);
    };
    // A number a record does not give itself may hide a missing one.
    let own = |item: &Item| matches!(item, Item::Read(n, r) if number(r) == Some(*n));
    if !items.iter().skip(i).take(2).all(own) {
        return Ok(None);
    }
    let resumed = match items.get(i + 1) {
        Some(next) => Some(next.time()).filter(|t| time::is_wire_time(t)),
        None => (record == newest).then(String::new),
    };
    Ok(resumed.map(|resumed| Survived {
        record,
        time,
        resumed,
    }))
}

/// What a chunk of a first read's walk back shows.
enum Chunk {
    /// Its first recent record, as number and time.
    Recent(u64, String),
    /// No recent record; the number that those of an unknown time just before
    /// what follows it begin at, if any.
    Old(Option<u64>),
    /// The run budget was spent before the chunk was gone through.
    Unfinished,
}

/// A read that kept nothing, since the log moved, and reported nothing.
fn moved(during: &str) -> Error {
    Error::new(format!("the log moved during {during}"))
}

/// What came of a capture.
#[derive(Default)]
pub(crate) struct Captured {
    /// The queue files that tell what stands in the way of the reading, to be
    /// sent before any other and before anything more is read.
    pub(crate) urgent: Vec<PathBuf>,
    /// Reports the queue did not take, to be posted as they are.
    pub(crate) unqueued: Vec<WireEvent>,
    /// The first thing that went wrong beyond a channel's own read.
    pub(crate) failed: Option<Error>,
    /// It ended for its reports to be sent, and is to be made again.
    pub(crate) again: bool,
}

impl Captured {
    fn fail(&mut self, e: Error) {
        self.failed.get_or_insert(e);
    }

    /// Queues reports of the sender about itself, or keeps them to be posted
    /// without the queue. Whether they were queued.
    fn report(&mut self, run: &Run, reports: Vec<WireEvent>) -> bool {
        self.report_to(run, reports, &mut Vec::new())
    }

    /// The same, and adds the files queued to `paths`.
    fn report_to(&mut self, run: &Run, reports: Vec<WireEvent>, paths: &mut Vec<PathBuf>) -> bool {
        match posts::queue_events(&run.root, &run.host, reports.clone(), paths) {
            Ok(()) => true,
            Err(e) => {
                log!("report not queued: {e}");
                self.fail(e);
                self.unqueued.extend(reports);
                false
            }
        }
    }

    /// The same for what stands in the way of the reading.
    fn report_urgent(&mut self, run: &Run, reports: Vec<WireEvent>) -> bool {
        let mut urgent = std::mem::take(&mut self.urgent);
        let queued = self.report_to(run, reports, &mut urgent);
        self.urgent = urgent;
        queued
    }

    /// Reports every channel unread, for something that keeps them all from
    /// being read or their reading from being kept.
    fn stopped(&mut self, run: &Run, why: Error) {
        log!("capture stopped: {why}");
        let reports = run.config.channels.iter();
        let reports = reports.map(|(ch, _)| unread(ch, &why)).collect();
        self.report_urgent(run, reports);
        self.fail(why);
    }

    /// Ends the capture for its reports to be sent before a read: [`PASSES`]
    /// times a run at most, and then the reading is left to the next run.
    fn interrupt(&mut self, told: &mut Told) {
        told.passes += 1;
        self.again = told.passes < PASSES;
        if !self.again {
            self.fail(Error::new("captures kept being stopped"));
        }
    }
}

/// How many captures of a run may end for a report. More than one takes other
/// runs that die meanwhile.
const PASSES: usize = 3;

/// What a run's captures have reported, so that none is reported again.
#[derive(Default)]
pub(crate) struct Told {
    passes: usize,
    /// The stopped turn last found.
    stopped: Option<Reading>,
    /// That the state cannot be saved before a turn. Reading then goes on, as
    /// what it finds is still sent.
    unsaved: bool,
}

/// A channel that could not be read (sender event 2).
fn unread(ch: &str, why: &Error) -> WireEvent {
    WireEvent::sender(
        2,
        time::format_utc(time::now()),
        vec![pair("channel", ch), pair("error", why.to_string())],
    )
}

struct Capture<'a> {
    run: &'a Run,
    state: State,
    /// Whether state.json as last saved or read notes a turn under way.
    noted: bool,
    done: Captured,
    /// The channels that committed a slice in this run.
    progressed: HashSet<String>,
    /// System's newest record before any channel was read.
    system: Option<Anchor>,
}

/// What a channel's turn came to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// Read through to its end, or verified empty: its read time moves.
    Through,
    /// A slice committed, with more after it.
    More,
    /// Nothing more of it in this run: the log moved after a slice was
    /// committed or a gap reported. Not a read error.
    Stopped,
}

/// The order a run gives the channels their first turns in: the config's,
/// with Application moved to just before System, so that a SQL Server's word
/// that a shutdown ends it is as a rule queued ahead of the stop it explains
/// (contract "Sysmon and services"), and begun after `turn`, where the run
/// before was cut.
fn order<'a>(channels: &'a [Channel], turn: Option<&str>) -> VecDeque<&'a Channel> {
    let mut order: VecDeque<_> = channels.iter().collect();
    let place = |order: &VecDeque<&Channel>, name: &str| order.iter().position(|c| c.0 == name);
    if place(&order, SYSTEM).is_some()
        && let Some(application) = place(&order, APPLICATION).and_then(|at| order.remove(at))
        && let Some(system) = place(&order, SYSTEM)
    {
        order.insert(system, application);
    }
    if let Some(at) = turn.and_then(|t| place(&order, t)) {
        order.rotate_left(at + 1);
    }
    order
}

/// Captures the configured channels in turns of one slice (contract
/// "Turns"): one that has more goes behind the others, so none that is always
/// behind keeps them from being read.
pub(crate) fn capture(run: &Run, wait: Duration, told: &mut Told) -> Captured {
    let lock = files::lock(&run.root.capture_lock(), wait);
    run.start_budget();
    let mut done = Captured::default();
    let _lock = match lock {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            log!("capture.lock held by another run; it captures");
            return done;
        }
        Err(e) => {
            done.stopped(run, Error::new(format!("capture.lock: {e}")));
            return done;
        }
    };
    let state = match files::patiently(|| State::load(&run.root.state())) {
        Ok(state) => state,
        Err(e) => {
            done.stopped(run, e);
            return done;
        }
    };
    let mut c = Capture {
        run,
        noted: state.reading.is_some(),
        state,
        done,
        progressed: HashSet::new(),
        system: None,
    };
    c.state.settle_activity(&run.config.activity);
    if !c.report_stopped(told) {
        c.note_starts();
        c.turns(told);
    }
    c.done
}

impl Capture<'_> {
    fn save(&mut self) -> Result<()> {
        self.state.save(&self.run.root.state())?;
        self.noted = self.state.reading.is_some();
        Ok(())
    }

    /// Gives the channels their turns, until none has more to read or the
    /// budget's part for it is spent. The first turn is given whatever is left:
    /// a run that never came to one would leave every channel unread in
    /// silence, where a turn too many is found by the next run.
    fn turns(&mut self, told: &mut Told) {
        let run = self.run;
        let mut waiting = order(&run.config.channels, self.state.turn.as_deref());
        // The first turns come before every second one.
        let mut firsts = waiting.len();
        let mut any = false;
        while let Some(channel) = waiting.pop_front() {
            let (ch, ids) = channel;
            if any && run.capture_over() {
                log!("run budget spent; capture continues next run");
                break;
            }
            let begun = any;
            any = true;
            if firsts > 0 {
                firsts -= 1;
                self.state.turn = (firsts > 0).then(|| ch.clone());
            }
            if !self.begin(ch, told) {
                return;
            }
            if !begun {
                // Before any channel is read, but with a turn noted, so that
                // one that never returns is told of too.
                self.system = tail::sample().unwrap_or_else(|e| {
                    log!("no System record to know a later stop by: {e}");
                    None
                });
            }
            let reading = self.state.reading.clone();
            match self.turn(ch, ids) {
                Ok(Turn::Through) => self.read_through(ch),
                Ok(Turn::More) => waiting.push_back(channel),
                Ok(Turn::Stopped) => {}
                Err(e) => {
                    // Every failed pass sends id 2, not only the first; the
                    // channel's read time stays as it was.
                    log!("read {ch} failed: {e}");
                    // The detector's reset is saved before the report is
                    // queued, with the turn still noted, so that a crash
                    // between the two leaves both the reset and the word.
                    self.state.reading = reading;
                    self.state.reset_activity();
                    if let Err(e) = self.save() {
                        log!("state not saved: {e}");
                        self.done.fail(e);
                    }
                    self.done.report(run, vec![unread(ch, &e)]);
                }
            }
            self.state.reading = None;
        }
        self.end_reading();
    }

    /// Reports the turn state.json notes, whose end no run could save: the one
    /// it was in was killed or crashed, as a read that never returns ends. The
    /// note goes only once the report is queued. Whether the capture ends here
    /// for the report to be sent. What was kept of the turn is whole, so the
    /// detector goes on.
    fn report_stopped(&mut self, told: &mut Told) -> bool {
        let Some(reading) = self.state.reading.take() else {
            return false;
        };
        let ch = &reading.channel;
        // One reported before in this run stays until the next turn is noted.
        if told.stopped.as_ref() == Some(&reading) {
            return false;
        }
        // No later read of it would ever show it readable again.
        if !self.run.config.channels.iter().any(|(c, _)| c == ch) {
            log!("{ch} : a read of it was stopped, but it is no longer configured");
            return false;
        }
        let why = Error::new(format!(
            "the read begun at {} was never recorded as done",
            reading.time
        ));
        log!("{ch} : {why}");
        if self.done.report_urgent(self.run, vec![unread(ch, &why)]) {
            self.end_reading();
        }
        told.stopped = Some(reading);
        self.done.interrupt(told);
        true
    }

    /// Notes and saves, before a channel's turn, that it is under way, with
    /// `turn`, the last channel to have had its first one, or `None` where that
    /// completes the round. So a run cut by its budget or killed in the read is
    /// carried on with the next channel, and a read that never returns is
    /// reported. Whether to go on: where the save fails, every channel is
    /// reported first, once a run.
    fn begin(&mut self, ch: &str, told: &mut Told) -> bool {
        self.state.reading = Some(Reading {
            channel: ch.to_owned(),
            time: time::format_utc(time::now()),
        });
        let path = self.run.root.state();
        let saved = if told.unsaved {
            self.save()
        } else {
            files::patiently(|| self.state.save(&path))
        };
        let Err(e) = saved else {
            self.noted = true;
            return true;
        };
        let e = Error::new(format!("state.json could not be saved before a read: {e}"));
        if told.unsaved {
            log!("{e}");
            self.done.fail(e);
            return true;
        }
        told.unsaved = true;
        self.done.stopped(self.run, e);
        self.done.interrupt(told);
        false
    }

    /// Takes the note of a turn that is over out of state.json, where no save
    /// has yet. One that stays is reported by the next run.
    fn end_reading(&mut self) {
        self.state.reading = None;
        if self.noted
            && let Err(e) = self.save()
        {
            log!("end of the reading not saved: {e}");
        }
    }

    /// Notes, before any channel is read, where the first read of each one
    /// never read goes back to, so that a read which fails, waits for the next
    /// run or finds the log moving loses nothing by it.
    fn note_starts(&mut self) {
        let start = time::now() - LOOKBACK;
        let mut noted = false;
        for (ch, _) in &self.run.config.channels {
            noted |= self.state.note_start(ch, start);
        }
        if noted && let Err(e) = self.save() {
            log!("starts not saved: {e}");
        }
    }

    fn queue(&mut self, events: Vec<WireEvent>) -> Result<()> {
        let run = self.run;
        posts::queue_events(&run.root, &run.host, events, &mut Vec::new())
    }

    /// The channel was read through to its end without a read error: the
    /// time kvakk compares with its latest id 2 to call it readable again.
    /// Taken after the capture, so later than any id 2 an earlier pass
    /// sent, and kept in memory only once it is on disk, so a failed save
    /// cannot publish it. The channel was read fine, so a failed save of
    /// this time alone is logged, not a read failure. The System record sampled
    /// before the capture is kept with it and never without it, since a sample
    /// later than the read could hide a boot between the two.
    fn read_through(&mut self, ch: &str) {
        self.state.reading = None;
        let before = self
            .state
            .read
            .insert(ch.to_owned(), time::format_utc(time::now()));
        let marks = self.state.system_marks.get(ch).cloned();
        if let Some(sample) = &self.system {
            let marks = self.state.system_marks.entry(ch.to_owned()).or_default();
            marks.keep(sample);
        }
        if let Err(e) = self.save() {
            match marks {
                Some(m) => self.state.system_marks.insert(ch.to_owned(), m),
                None => self.state.system_marks.remove(ch),
            };
            match before {
                Some(t) => self.state.read.insert(ch.to_owned(), t),
                None => self.state.read.remove(ch),
            };
            log!("{ch} : read time not saved: {e}");
        }
    }

    /// One turn of a channel: one slice, or a first read or a recovery, which
    /// end with one.
    fn turn(&mut self, ch: &str, ids: &[u32]) -> Result<Turn> {
        let Some(Anchor { record, time }) = self.state.anchors.get(ch).cloned() else {
            return self.first_read(ch, ids);
        };
        if mark_holds(ch, record, &time)? {
            let read = read_after(ch, record, &time)?;
            if mark_holds(ch, record, &time)? {
                match read {
                    Step::Slice(slice) => {
                        if !slice.items.is_empty() {
                            let marks = self.state.marks.entry(ch.to_owned()).or_default();
                            marks.keep(&Anchor { record, time });
                        }
                        return self.commit(ch, ids, slice);
                    }
                    // The log is the one it was, so no gap explains this.
                    Step::Refused(e) => return Err(e),
                    Step::Wrapped(_) | Step::Moved => {}
                }
            }
        }
        if self.progressed.contains(ch) {
            // Continuity broke after progress: recover from the new anchor
            // next run.
            return Ok(Turn::Stopped);
        }
        self.recover(ch, ids, record, &time)
    }

    /// Commits a verified slice up to the first run of missing numbers that may
    /// not be passed yet. One the slice begins with is a failed read, noted
    /// for a later run; the caller saves the note and queues the report.
    fn commit(&mut self, ch: &str, ids: &[u32], mut slice: Slice) -> Result<Turn> {
        let now = time::now();
        let runs = || slice.items.iter().filter_map(Item::missing);
        if let Some(run) = runs().find(|run| !self.state.passable(ch, *run, now)) {
            let at = slice.items.iter().position(|i| i.missing() == Some(run));
            if at == Some(0) {
                self.state.note_look(ch, runs().collect(), now);
                return Err(missing(run.0, run.1));
            }
            slice.items.truncate(at.unwrap_or_default());
            slice.end = false;
        }
        self.complete(ch, ids, &slice.items)?;
        self.progressed.insert(ch.to_owned());
        Ok(if slice.end { Turn::Through } else { Turn::More })
    }

    /// No anchor: from the oldest record if the log was recorded empty, since
    /// all of it is new, else from the first recent one. Not a gap.
    fn first_read(&mut self, ch: &str, ids: &[u32]) -> Result<Turn> {
        let Some(newest) = end_record(ch, true)? else {
            return Ok(Turn::Through);
        };
        let mut placed = !self.state.emptied(ch);
        let mut next = if placed {
            Some(self.walk(ch, newest.0, &newest.1)?)
        } else {
            end_record(ch, false)?
        };
        while let Some(from) = next.filter(|(n, _)| *n <= newest.0) {
            next = match step(ch, &from, &newest, placed)? {
                Step::Slice(slice) => return self.commit(ch, ids, slice),
                Step::Wrapped(oldest) if !self.run.capture_over() => Some(oldest),
                Step::Wrapped(_) | Step::Moved => None,
                Step::Refused(e) => return Err(e),
            };
            placed = false;
        }
        Err(moved("its first read"))
    }

    /// Where the first read of a channel never read begins: the first recent
    /// record, by its own time at or after the start noted for the channel or
    /// at most [`LOOKBACK`] ago, or the newest one if none is. Times need not
    /// follow the numbers (a clock may be set), so the records are gone through
    /// and not searched: the newest slice, and each slice before one that has a
    /// recent record.
    fn walk(&self, ch: &str, newest: u64, t: &str) -> Result<(u64, String)> {
        let limit = time::now() - LOOKBACK;
        let since = self.state.start(ch).map_or(limit, |s| s.min(limit));
        // Compared to the millisecond, as the PowerShell sender does.
        let since = sysmon::millis(&time::format_utc(since)).unwrap_or(i64::MIN);
        let Some((oldest, _)) = end_record(ch, false)? else {
            return Err(moved("its first read"));
        };
        let mut found = (newest, t.to_owned());
        let mut high = newest;
        loop {
            let low = oldest.max((high + 1).saturating_sub(SLICE as u64));
            match self.chunk(ch, (low, high), newest, since)? {
                Chunk::Recent(n, t) => found = (n, t),
                Chunk::Old(unknown) => {
                    if let Some(n) = unknown
                        && (high == newest || found.0 == high + 1)
                    {
                        found = (n, String::new());
                    }
                    return Ok(found);
                }
                Chunk::Unfinished => {
                    log!("{ch} : run budget spent; its first read starts at record {low}");
                    return Ok((low, String::new()));
                }
            }
            if low <= oldest {
                return Ok(found);
            }
            if self.run.capture_over() {
                let n = found.0;
                log!("{ch} : run budget spent; its first read starts at record {n}");
                return Ok(found);
            }
            high = low - 1;
        }
    }

    /// Goes through the records `low` to `high` for the first recent one. A
    /// record whose time is unknown goes with the one after it, and so does a
    /// missing number, since a record that only shows late may be recent.
    fn chunk(&self, ch: &str, (low, high): (u64, u64), newest: u64, since: i64) -> Result<Chunk> {
        let mut at = low;
        let mut unknown = None;
        while at <= high {
            if at > low && self.run.capture_over() {
                return Ok(Chunk::Unfinished);
            }
            let slice = match read_from(ch, at)? {
                Step::Slice(slice) if !slice.items.is_empty() => slice,
                other => {
                    // Wrapped past it, or else the log is changing.
                    let (oldest, why) = match other {
                        Step::Wrapped(oldest) => (Some(oldest), None),
                        Step::Refused(e) => (end_record(ch, false)?, Some(e)),
                        _ => (end_record(ch, false)?, None),
                    };
                    match oldest {
                        Some((oldest, _)) if oldest > at => at = oldest,
                        _ => return Err(why.unwrap_or_else(|| moved("its first read"))),
                    }
                    unknown = None;
                    continue;
                }
            };
            for item in slice.items.iter().take_while(|i| i.number() <= high) {
                at = item.last().saturating_add(1);
                let time = item.time();
                match sysmon::millis(&time) {
                    None => {
                        unknown.get_or_insert(item.number());
                    }
                    Some(t) if t >= since => {
                        let (n, t) = unknown.map_or((item.number(), time), |n| (n, String::new()));
                        return Ok(Chunk::Recent(n, t));
                    }
                    // The newest is read whatever its time, so those before it
                    // go with it.
                    Some(_) if item.number() == newest => {}
                    Some(_) => unknown = None,
                }
            }
        }
        Ok(Chunk::Old(unknown))
    }

    /// The log was found empty where an anchor was: the anchor goes and the
    /// read time comes in one save, so the next read knows that all it finds is
    /// new. Neither stays in memory if the save fails, so that no other
    /// channel's save carries it.
    fn empty(&mut self, ch: &str) -> Result<()> {
        let anchor = self.state.anchors.remove(ch);
        self.state.marks.remove(ch);
        let now = time::format_utc(time::now());
        let read = self.state.read.insert(ch.to_owned(), now);
        let saved = self.save();
        if saved.is_err() {
            if let Some(a) = anchor {
                self.state.anchors.insert(ch.to_owned(), a);
            }
            match read {
                Some(t) => self.state.read.insert(ch.to_owned(), t),
                None => self.state.read.remove(ch),
            };
        }
        saved
    }

    /// Continuity failed: cleared, wrapped past the anchor, renumbered, or the
    /// log lost its end. The channel is read again from the latest earlier
    /// anchor still there, since all up to that one was queued, or else from
    /// its oldest record, or from the oldest one left when it wraps on
    /// meanwhile. A gap, unless the oldest is the one after the anchor's.
    fn recover(&mut self, ch: &str, ids: &[u32], ar: u64, at: &str) -> Result<Turn> {
        // A look at missing numbers was at the log as it was.
        self.state.looks.remove(ch);
        // The newest first: a log cleared after that no longer has it.
        let newest = end_record(ch, true)?;
        let mut oldest = end_record(ch, false)?;
        let mut mark = self.mark_left(ch, ar);
        let mut evidence = match (&mark, &newest) {
            (Some(mark), Some(newest)) => self
                .lost_tail(ch, mark, (ar, at), newest.0)
                .unwrap_or_else(|e| {
                    log!("{ch} : nothing to show for a lost tail: {e}");
                    None
                }),
            _ => None,
        };
        let (mut reported, mut tried, mut void) = (false, false, false);
        loop {
            // Before anything else is decided, so that no way out of here
            // leaves a known gap unreported.
            if !reported && (void || oldest.as_ref().is_none_or(|(o, _)| *o != ar + 1)) {
                let ends = [oldest.as_ref(), newest.as_ref()];
                self.gap(ch, (ar, at), ends, evidence.as_deref())?;
                reported = true;
            }
            let from = mark.clone().or_else(|| oldest.clone());
            let (from, newest) = match (from, &newest) {
                (Some(from), Some(newest)) => (from, newest),
                (None, None) => {
                    self.empty(ch)?;
                    return Ok(Turn::Through);
                }
                // Truly empty only if both samples say so; if they disagree
                // the log is being refilled right now: keep the anchor.
                _ => {
                    log!("{ch} : oldest/newest disagree during recovery");
                    break;
                }
            };
            if from.0 > newest.0 || (tried && self.run.capture_over()) {
                break;
            }
            tried = true;
            match step(ch, &from, newest, false)? {
                Step::Slice(slice) => {
                    // Later marks are of what the log no longer has.
                    if let Some((kept, _)) = mark {
                        self.state.marks.entry(ch.to_owned()).or_default().cut(kept);
                    } else {
                        self.state.marks.remove(ch);
                    }
                    return self.commit(ch, ids, slice);
                }
                Step::Wrapped(left) => {
                    // More is gone than the stop explained, so what was
                    // reported of it is not left to stand alone.
                    if evidence.take().is_some() && reported {
                        (reported, void) = (false, true);
                    }
                    mark = None;
                    oldest = Some(left);
                }
                // The same, told before this run gives up: the next one may
                // find the log going on right after the anchor's number.
                Step::Moved if evidence.is_some() && reported => {
                    evidence = None;
                    (reported, void) = (false, true);
                    mark = None;
                    oldest = end_record(ch, false).unwrap_or(oldest);
                }
                Step::Moved => break,
                Step::Refused(e) => return Err(e),
            }
        }
        if !reported {
            return Err(moved("recovery"));
        }
        log!("{ch} : log moved during recovery; again next run");
        Ok(Turn::Stopped)
    }

    /// The latest of a channel's earlier anchors that is still in its log. A
    /// failure to look only means reading from the oldest record.
    fn mark_left(&self, ch: &str, ar: u64) -> Option<(u64, String)> {
        let marks = self.state.marks.get(ch).map(Marks::all).unwrap_or_default();
        match tail::surviving(ch, marks.iter().filter(|m| m.record < ar)) {
            Ok(found) => found.map(|m| (m.record, m.time.clone())),
            Err(e) => {
                log!("{ch} : earlier anchors not looked for: {e}");
                None
            }
        }
    }

    /// What shows of an unclean stop that cost the channel its last records, as
    /// fields for its gap. None where any of it cannot be had.
    fn lost_tail(
        &self,
        ch: &str,
        mark: &(u64, String),
        anchor: (u64, &str),
        newest: u64,
    ) -> Result<Option<Vec<[String; 2]>>> {
        let read = self.state.read.get(ch);
        let Some(read) = read.filter(|t| time::parse_exact(t).is_some()) else {
            return Ok(None);
        };
        let Some(marks) = self.state.system_marks.get(ch) else {
            return Ok(None);
        };
        let Some(cut) = survived(ch, mark, anchor, newest)? else {
            return Ok(None);
        };
        let Some(boots) = tail::boots(marks.all())? else {
            return Ok(None);
        };
        Ok(Some(vec![
            pair("survived record", cut.record.to_string()),
            pair("survived time", cut.time),
            pair("resumed", cut.resumed),
            pair("read", read.as_str()),
            pair("alive", boots.alive),
            pair("boot", boots.first),
            pair("unclean stop", boots.unclean),
            pair("next boot", boots.next),
            pair("last alive", boots.last_alive),
        ]))
    }

    /// Reports a gap (sender event 1), durable before the anchor changes. The
    /// detector's reset is saved at once, so a recovery that stops short
    /// cannot leave the activity from before the gap for the next run to count
    /// on. `evidence` is what [`Capture::lost_tail`] found.
    fn gap(
        &mut self,
        ch: &str,
        (ar, at): (u64, &str),
        [oldest, newest]: [Option<&(u64, String)>; 2],
        evidence: Option<&[[String; 2]]>,
    ) -> Result<()> {
        let id = |r: Option<&(u64, String)>| r.map_or_else(String::new, |(n, _)| n.to_string());
        let mut fields = vec![
            pair("channel", ch),
            pair("anchor record", ar.to_string()),
            pair("anchor time", at),
            pair("oldest", id(oldest)),
            pair("newest", id(newest)),
        ];
        fields.extend_from_slice(evidence.unwrap_or_default());
        let gap = WireEvent::sender(1, time::format_utc(time::now()), fields);
        self.queue(vec![gap])?;
        self.state.reset_activity();
        self.save()
    }

    /// Queues the selected events of a verified slice (and for Sysmon the
    /// file activity reports it reaches), then moves the anchor and the
    /// activity together to its last record. A record the sender would have
    /// read and cannot is reported instead (sender event 5), and so is a run of
    /// missing numbers, once; one whose event ID it does not read is passed over
    /// unseen.
    fn complete(&mut self, ch: &str, ids: &[u32], items: &[Item]) -> Result<()> {
        let sysmon = ch == SYSMON_CHANNEL;
        // A copy, committed only with the anchor.
        let mut activity = None;
        let mut out = Vec::new();
        for item in items {
            let r = match item {
                Item::Read(_, r) => r,
                Item::Unreadable(_, e) => {
                    out.push(unreadable(ch, item, None, e));
                    continue;
                }
                Item::Missing(first, last) => {
                    out.push(unreadable(ch, item, None, &missing(*first, *last)));
                    continue;
                }
            };
            let read = |id: u32| ids.contains(&id) || (sysmon && id == 11);
            if r.event_id.is_some_and(|id| !read(id)) {
                continue;
            }
            let mut known = r.event_id;
            let parsed = r.xml().and_then(|xml| {
                let p = Parsed::new(&xml)?;
                let id = known.map_or_else(|| p.event_id(), Ok)?;
                known = Some(id);
                if read(id) {
                    p.whole()?;
                }
                Ok((id, p))
            });
            let (event_id, p) = match parsed {
                Ok((id, _)) if !read(id) => continue,
                Ok(found) => found,
                Err(e) => {
                    out.push(unreadable(ch, item, known, &e));
                    continue;
                }
            };
            let wanted = ids.contains(&event_id);
            let counted = sysmon && event_id == 11;
            let reports = if counted && select::provider_ok(ch, 11, &p) {
                activity
                    .get_or_insert_with(|| self.state.activity_for(&self.run.config.activity))
                    .count(&p)
            } else {
                Vec::new()
            };
            if wanted && event_id == 7036 && ch == SYSTEM {
                out.extend(service_change(p, r));
            } else if wanted && select::select(ch, event_id, &p) {
                out.push(p.into_wire(r.message()));
            }
            out.extend(reports);
        }
        if !out.is_empty() {
            let n = out.len();
            self.queue(out)?;
            log!("{ch} : {n} event(s) queued");
        }
        if let Some(last) = items.last() {
            // After the posts are durable.
            let anchor = Anchor {
                record: last.last(),
                time: last.time(),
            };
            self.state.anchors.insert(ch.to_owned(), anchor);
            self.state.reading = None;
            self.state.starts.remove(ch);
            self.state.looks.remove(ch);
            if let Some(mut activity) = activity {
                activity.prune();
                self.state.commit_activity(activity);
            }
            self.save()?;
        }
        Ok(())
    }
}

/// A record the sender cannot read, reported about itself (sender event 5).
/// Its time is the record's own, so a re-read gives the identical event, or
/// now where that is not known.
fn unreadable(ch: &str, item: &Item, event_id: Option<u32>, why: &Error) -> WireEvent {
    let why: String = event::visible(&why.to_string())
        .chars()
        .take(ERROR_MAX)
        .collect();
    let number = item.number().to_string();
    log!("{ch} : record {number} could not be read, reported: {why}");
    let time = Some(item.time())
        .filter(|t| time::is_wire_time(t))
        .unwrap_or_else(|| time::format_utc(time::now()));
    let event_id = event_id.map_or_else(String::new, |id| id.to_string());
    WireEvent::sender(
        5,
        time,
        vec![
            pair("channel", ch),
            pair("record", number),
            pair("event", event_id),
            pair("error", why),
        ],
    )
}

/// What a System 7036 goes on the wire as: a SQL Server stop with its service
/// named, a start as sender event 6, one that cannot be read as sender event
/// 4, and any other service's not at all.
fn service_change(p: Parsed, r: &Record) -> Option<WireEvent> {
    if !select::provider_ok(SYSTEM, 7036, &p) {
        return None;
    }
    let text = match event::decode_7036(p.binary.as_deref()) {
        Ok(text) => text,
        Err(why) => return Some(unreadable_7036(&p, &why)),
    };
    let (service, change) = select::sql_change(&text)?;
    let service = pair("service", service);
    Some(match change {
        SqlChange::Stopped => {
            let mut e = p.into_wire(r.message());
            e.fields.push(service);
            e
        }
        // Built only from the source record, as an event 4 is.
        SqlChange::Running => {
            let mut fields = vec![pair("record", p.record.to_string()), service];
            fields.extend(params(&p));
            WireEvent::sender(6, p.time.clone().unwrap_or_default(), fields)
        }
    })
}

/// A 7036's first `param1` and first `param2`, where it has them.
fn params(p: &Parsed) -> impl Iterator<Item = [String; 2]> {
    ["param1", "param2"]
        .into_iter()
        .filter_map(|name| Some(pair(name, p.first(name)?)))
}

/// A 7036 the sender cannot read, reported about itself (sender event 4).
/// Built only from the source record, so a re-read gives the identical
/// event.
fn unreadable_7036(p: &Parsed, why: &event::Unreadable) -> WireEvent {
    let mut fields = vec![
        pair("record", p.record.to_string()),
        pair("reason", why.wire()),
    ];
    fields.extend(params(p));
    WireEvent::sender(4, p.time.clone().unwrap_or_default(), fields)
}
