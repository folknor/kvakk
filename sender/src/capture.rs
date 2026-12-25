//! Capture (contract "What the sender owes"): per configured channel, read
//! every record after the anchor, unfiltered, in slices, choose afterwards
//! what to send, queue it durably, then move the anchor. Runs under
//! capture.lock, never across network I/O.
//!
//! Continuity: before a slice, the anchor's record must still be in the
//! channel with the anchor's time; the slice must continue one by one from
//! it; after the slice the anchor must be there still. Anything else means
//! the channel was cleared, wrapped past the anchor or renumbered: a gap
//! (sender event 1) unless the oldest record is exactly the anchor's plus
//! one, then the channel is read again from its oldest record. A gap is
//! queued before the anchor changes, so a crash cannot turn it into a quiet
//! start.
//!
//! With no anchor (contract "No anchor", kvakk#50) a channel is read from
//! where the sender's duty for it began: from its oldest record if it was
//! recorded empty, else from its first recent one ([`Capture::walk`]).
//!
//! No one record stops its channel (contract "Records that cannot be read",
//! kvakk#64). One that cannot be parsed, rendered or fetched is reported
//! (sender event 5) and the anchor moves on, onto it if it is the last. Its
//! time may then be unknown, and is kept as "". Only a channel that gives no
//! other record either, or a read that runs out of time, is a failed read.

use std::{path::PathBuf, time::Duration};

use crate::{
    error::{Error, Result},
    event::{self, Parsed, WireEvent, pair},
    eventlog::{self, Record},
    files,
    log::log,
    posts,
    run::Run,
    select::{self, SqlChange},
    state::{Anchor, State},
    sysmon, time,
    wire::channels::{APPLICATION, SYSMON_CHANNEL, SYSTEM},
};

/// How long a periodic run waits for capture.lock before leaving the
/// capture to the run that holds it.
pub(crate) const PERIODIC_WAIT: Duration = Duration::from_secs(30);
/// The same for an event run, which exists to capture.
pub(crate) const EVENTS_WAIT: Duration = Duration::from_secs(120);
/// Records per read slice; the anchor is saved after each.
const SLICE: usize = 2000;

/// How far back the first read of a channel goes: a periodic run comes every
/// 5 minutes, so this covers what was written between the sender being set up
/// and its first run, with as much again for a late start.
const LOOKBACK: i64 = time::minutes(10);

/// Characters of an error an unreadable record's report carries.
const ERROR_MAX: usize = 300;

/// A record's `System/TimeCreated/@SystemTime`, freshly rendered; "" when it
/// cannot be known.
fn record_time(r: &Record) -> String {
    r.xml()
        .ok()
        .and_then(|xml| event::time_of(&xml).map(str::to_owned))
        .unwrap_or_default()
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
        Err(e) if e.is_timeout() => return Err(e),
        Err(e) => e,
    };
    if !answers(channel, record)? {
        return Err(first);
    }
    // Asked again now that the channel is known to answer, so a failure of
    // the channel that has just passed is not taken for the record's.
    let again = match eventlog::mark(channel, record) {
        Ok(r) => return Ok(found(r)),
        Err(e) if e.is_timeout() => return Err(e),
        Err(e) => e,
    };
    match eventlog::extent(channel) {
        Ok(Some((oldest, newest))) if (oldest..=newest).contains(&record) => {
            Ok(Fetched::Unreadable(again))
        }
        Ok(_) => Ok(Fetched::Absent),
        Err(_) => Err(again),
    }
}

/// Does the channel answer apart from the record numbered `record`: the
/// next number, with a record or with nothing, or else its oldest or newest
/// record?
fn answers(channel: &str, record: u64) -> Result<bool> {
    let next =
        eventlog::range(channel, record + 1, 1).map(|r| r.is_some_and(|r| r.broken.is_none()));
    if passed(next)? {
        return Ok(true);
    }
    Ok(passed(eventlog::oldest(channel).map(|r| r.is_some()))?
        || passed(eventlog::newest(channel).map(|r| r.is_some()))?)
}

/// An error is no answer, but one that ran out of time ends the asking.
fn passed(answer: Result<bool>) -> Result<bool> {
    match answer {
        Err(e) if e.is_timeout() => Err(e),
        other => Ok(other.unwrap_or(false)),
    }
}

/// Is the record numbered `record` still in the channel with this time?
/// One that could be read when it was anchored and cannot be now does not
/// hold: nothing shows it is the same record. One already unreadable then
/// (an unknown time) holds by its number.
fn mark_holds(channel: &str, record: u64, time: &str) -> Result<bool> {
    Ok(match fetch(channel, record)? {
        Fetched::Here(r) => time_holds(&record_time(&r), time),
        Fetched::Absent => false,
        Fetched::Unreadable(_) => time.is_empty(),
    })
}

/// The number and time of the channel's newest or oldest record, `None`
/// when it is empty. Where the record itself does not give its number, the
/// log's metadata does.
fn end_record(channel: &str, newest: bool) -> Result<Option<(u64, String)>> {
    let found = if newest {
        eventlog::newest(channel)
    } else {
        eventlog::oldest(channel)
    };
    let failed = match found {
        Ok(None) => return Ok(None),
        Ok(Some(r)) => match r.record_id {
            Some(n) => return Ok(Some((n, record_time(&r)))),
            None => Error::new("a record without a readable number"),
        },
        Err(e) if e.is_timeout() => return Err(e),
        Err(e) => e,
    };
    match eventlog::extent(channel) {
        Ok(Some((first, last))) => {
            let number = if newest { last } else { first };
            Ok(Some((number, String::new())))
        }
        _ => Err(failed),
    }
}

/// A record of a slice, or why there is none under that number.
struct Item {
    number: u64,
    record: Result<Record>,
}

impl Item {
    fn time(&self) -> String {
        self.record.as_ref().map(record_time).unwrap_or_default()
    }
}

struct Slice {
    items: Vec<Item>,
    /// Whether the channel ended here. A full slice, or one cut at a record
    /// that could not be fetched, has more after it.
    end: bool,
}

/// Records numbered `from` and above, oldest first, if the first is
/// exactly `from` and each next one follows by one; a record whose number
/// cannot be read has the one it follows to. `None` when they do not or the
/// results went stale.
fn read_from(channel: &str, from: u64) -> Result<Option<Slice>> {
    let Some(read) = eventlog::range(channel, from, SLICE)? else {
        return Ok(None);
    };
    let one = |record| Slice {
        items: vec![Item {
            number: from,
            record,
        }],
        end: false,
    };
    match read.broken {
        // Broken at its first record: that one by itself.
        Some(e) if read.records.is_empty() => match fetch(channel, from)? {
            Fetched::Here(r) => Ok(Some(one(Ok(r)))),
            Fetched::Unreadable(e) => Ok(Some(one(Err(e)))),
            Fetched::Absent => Err(e),
        },
        broken => {
            let end = broken.is_none() && read.records.len() < SLICE;
            let mut items = Vec::with_capacity(read.records.len());
            for (r, number) in read.records.into_iter().zip(from..) {
                if r.record_id.is_some_and(|n| n != number) {
                    return Ok(None);
                }
                items.push(Item {
                    number,
                    record: Ok(r),
                });
            }
            Ok(Some(Slice { items, end }))
        }
    }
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
    /// The log moved.
    Moved,
}

struct Capture<'a> {
    run: &'a Run,
    state: State,
    paths: Vec<PathBuf>,
}

/// Captures every configured channel. Returns the queue files this
/// capture wrote, for the event run to send first.
pub(crate) fn capture(run: &Run, wait: Duration) -> Result<Vec<PathBuf>> {
    let Some(lock) = files::lock(&run.root.capture_lock(), wait)? else {
        log!("capture.lock held by another run; it captures");
        return Ok(Vec::new());
    };
    let mut c = Capture {
        run,
        state: State::load(&run.root.state())?,
        paths: Vec::new(),
    };
    c.state.settle_activity(&run.config.activity);
    c.note_starts();
    // Application first, so that a SQL Server's word that a shutdown ends it
    // is queued ahead of the stop it explains, unless both are written between
    // the two reads (contract "Sysmon and services"); the rest in the config's
    // order.
    let mut channels: Vec<_> = run.config.channels.iter().collect();
    channels.sort_by_key(|(ch, _)| ch != APPLICATION);
    for (ch, ids) in channels {
        if run.over_budget() {
            log!("run budget spent; capture continues next run");
            break;
        }
        match c.channel(ch, ids) {
            Ok(true) => c.read_through(ch),
            Ok(false) => {}
            Err(e) => {
                // Every failed pass sends id 2, not only the first; the
                // channel's read time stays as it was.
                log!("read {ch} failed: {e}");
                let gap = WireEvent::sender(
                    2,
                    time::format_utc(time::now()),
                    vec![pair("channel", ch.as_str()), pair("error", e.to_string())],
                );
                c.queue(vec![gap])?;
                c.state.reset_activity();
                c.save()?;
            }
        }
    }
    drop(lock);
    Ok(c.paths)
}

impl Capture<'_> {
    fn save(&self) -> Result<()> {
        self.state.save(&self.run.root.state())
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
        let paths = posts::queue_events(&self.run.root, &self.run.host, events)?;
        self.paths.extend(paths);
        Ok(())
    }

    /// The channel was read through to its end without a read error: the
    /// time kvakk compares with its latest id 2 to call it readable again.
    /// Taken after the capture, so later than any id 2 an earlier pass
    /// sent, and kept in memory only once it is on disk, so a failed save
    /// cannot publish it. The channel was read fine, so a failed save of
    /// this time alone is logged, not a read failure.
    fn read_through(&mut self, ch: &str) {
        let before = self
            .state
            .read
            .insert(ch.to_owned(), time::format_utc(time::now()));
        if let Err(e) = self.save() {
            match before {
                Some(t) => self.state.read.insert(ch.to_owned(), t),
                None => self.state.read.remove(ch),
            };
            log!("{ch} : read time not saved: {e}");
        }
    }

    /// One pass over a channel. `true` only when it verified the channel
    /// through to its end (or verified it empty), so the read time may move;
    /// `false` when it stopped early (run budget, a full slice, continuity
    /// broken, the log moving under it) and the rest waits for the next run.
    /// Those are not read errors.
    fn channel(&mut self, ch: &str, ids: &[u32]) -> Result<bool> {
        let mut sliced = false;
        if !self.state.anchors.contains_key(ch) {
            let end = self.first_read(ch, ids)?;
            if end || self.run.over_budget() {
                return Ok(end);
            }
            sliced = true;
        }
        let Some(anchor) = self.state.anchors.get(ch).cloned() else {
            return Ok(false);
        };
        let (mut ar, mut at) = (anchor.record, anchor.time);
        while mark_holds(ch, ar, &at)? {
            let Some(slice) = read_from(ch, ar + 1)? else {
                break;
            };
            if !mark_holds(ch, ar, &at)? {
                break;
            }
            self.complete(ch, ids, &slice.items)?;
            sliced = true;
            if slice.end {
                return Ok(true);
            }
            if self.run.over_budget() {
                return Ok(false);
            }
            if let Some(a) = self.state.anchors.get(ch) {
                (ar, at) = (a.record, a.time.clone());
            }
        }
        if sliced {
            // Continuity broke after progress: recover from the new anchor
            // next run.
            return Ok(false);
        }
        self.recover(ch, ids, ar, &at)
    }

    /// No anchor: from the oldest record if the log was recorded empty, since
    /// all of it is new, else from the first recent one. Not a gap. One slice;
    /// the newest record sampled first must still be there after it, so the
    /// log was not cleared meanwhile and what was read is of one log.
    fn first_read(&mut self, ch: &str, ids: &[u32]) -> Result<bool> {
        let Some((newest, t)) = end_record(ch, true)? else {
            return Ok(true);
        };
        let from = if self.state.emptied(ch) {
            end_record(ch, false)?
        } else {
            self.walk(ch, newest, &t)?
        };
        let mut next = from.filter(|(n, _)| *n <= newest);
        while let Some((from, since)) = next {
            if let Some(slice) = read_from(ch, from)?
                && let Some(first) = slice.items.first()
                && time_holds(&first.time(), &since)
            {
                if !mark_holds(ch, newest, &t)? {
                    break;
                }
                self.complete(ch, ids, &slice.items)?;
                return Ok(slice.end);
            }
            // Wrapped past it: what is left begins at the oldest.
            next = end_record(ch, false)?.filter(|(n, _)| (from + 1..=newest).contains(n));
        }
        log!("{ch} : log moved during its first read; again next run");
        Ok(false)
    }

    /// Where the first read of a channel never read begins: the first recent
    /// record, by its own time at or after the start noted for the channel or
    /// at most [`LOOKBACK`] ago, or the newest one if none is. Times need not
    /// follow the numbers (a clock may be set), so the records are gone through
    /// and not searched: the newest slice, and each slice before one that has a
    /// recent record. `None` when the log moved.
    fn walk(&self, ch: &str, newest: u64, t: &str) -> Result<Option<(u64, String)>> {
        let limit = time::now() - LOOKBACK;
        let since = self.state.start(ch).map_or(limit, |s| s.min(limit));
        // Compared to the millisecond, as the PowerShell sender does.
        let since = sysmon::millis(&time::format_utc(since)).unwrap_or(i64::MIN);
        let Some((oldest, _)) = end_record(ch, false)? else {
            return Ok(None);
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
                    return Ok(Some(found));
                }
                Chunk::Unfinished => {
                    log!("{ch} : run budget spent; its first read starts at record {low}");
                    return Ok(Some((low, String::new())));
                }
                Chunk::Moved => return Ok(None),
            }
            if low <= oldest {
                return Ok(Some(found));
            }
            if self.run.over_budget() {
                let n = found.0;
                log!("{ch} : run budget spent; its first read starts at record {n}");
                return Ok(Some(found));
            }
            high = low - 1;
        }
    }

    /// Goes through the records `low` to `high` for the first recent one. A
    /// record whose time is unknown goes with the one after it.
    fn chunk(&self, ch: &str, (low, high): (u64, u64), newest: u64, since: i64) -> Result<Chunk> {
        let mut at = low;
        let mut unknown = None;
        while at <= high {
            if at > low && self.run.over_budget() {
                return Ok(Chunk::Unfinished);
            }
            let slice = read_from(ch, at)?.filter(|s| !s.items.is_empty());
            let Some(slice) = slice else {
                // Wrapped past it, or else the log is changing.
                match end_record(ch, false)? {
                    Some((oldest, _)) if oldest > at => at = oldest,
                    _ => return Ok(Chunk::Moved),
                }
                unknown = None;
                continue;
            };
            for item in slice.items.iter().take_while(|i| i.number <= high) {
                at = item.number + 1;
                let time = item.time();
                match sysmon::millis(&time) {
                    None => {
                        unknown.get_or_insert(item.number);
                    }
                    Some(t) if t >= since => {
                        let (n, t) = unknown.map_or((item.number, time), |n| (n, String::new()));
                        return Ok(Chunk::Recent(n, t));
                    }
                    // The newest is read whatever its time, so those before it
                    // go with it.
                    Some(_) if item.number == newest => {}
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

    /// Continuity failed: cleared, wrapped past the anchor, or renumbered.
    fn recover(&mut self, ch: &str, ids: &[u32], ar: u64, at: &str) -> Result<bool> {
        let oldest = end_record(ch, false)?;
        let newest = end_record(ch, true)?;
        if oldest.as_ref().is_none_or(|(o, _)| *o != ar + 1) {
            let id = |r: &Option<(u64, String)>| {
                r.as_ref().map_or_else(String::new, |(n, _)| n.to_string())
            };
            let gap = WireEvent::sender(
                1,
                time::format_utc(time::now()),
                vec![
                    pair("channel", ch),
                    pair("anchor record", ar.to_string()),
                    pair("anchor time", at),
                    pair("oldest", id(&oldest)),
                    pair("newest", id(&newest)),
                ],
            );
            // Durable before the anchor changes. The reset is saved at once,
            // so a recovery that stops short cannot leave the activity from
            // before the gap for the next run to count on.
            self.queue(vec![gap])?;
            self.state.reset_activity();
            self.save()?;
        }
        let (Some((or, ot)), Some(_)) = (&oldest, &newest) else {
            // Truly empty only if both samples say so; if they disagree the
            // log is being refilled right now: keep the anchor.
            if oldest.is_none() && newest.is_none() {
                self.empty(ch)?;
                return Ok(true);
            }
            log!("{ch} : oldest/newest disagree during recovery; again next run");
            return Ok(false);
        };
        // Read again from the sampled oldest, inclusive: it must be the first
        // record read and still be there afterwards.
        if let Some(slice) = read_from(ch, *or)?
            && let Some(first) = slice.items.first()
            && time_holds(&first.time(), ot)
            && mark_holds(ch, *or, ot)?
        {
            self.complete(ch, ids, &slice.items)?;
            return Ok(slice.end);
        }
        log!("{ch} : log moved during recovery; again next run");
        Ok(false)
    }

    /// Queues the selected events of a verified slice (and for Sysmon the
    /// file activity reports it reaches), then moves the anchor and the
    /// activity together to its last record. A record the sender would have
    /// read and cannot is reported instead (sender event 5); one whose event
    /// ID it does not read is passed over unseen.
    fn complete(&mut self, ch: &str, ids: &[u32], items: &[Item]) -> Result<()> {
        let sysmon = ch == SYSMON_CHANNEL;
        // A copy, committed only with the anchor.
        let mut activity = self.state.activity_for(&self.run.config.activity);
        let mut out = Vec::new();
        for item in items {
            let r = match &item.record {
                Ok(r) => r,
                Err(e) => {
                    out.push(unreadable(ch, item, None, e));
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
                activity.count(&p)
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
                record: last.number,
                time: last.time(),
            };
            self.state.anchors.insert(ch.to_owned(), anchor);
            self.state.starts.remove(ch);
            if sysmon {
                activity.prune();
                self.state.activity = Some(activity);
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
    let number = item.number.to_string();
    log!("{ch} : record {number} could not be read, reported: {why}");
    let time = Some(item.time())
        .filter(|t| time::parse_rfc3339(t).is_some())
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
