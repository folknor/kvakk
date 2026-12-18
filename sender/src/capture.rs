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

use std::{path::PathBuf, time::Duration};

use crate::{
    error::Result,
    event::{self, Parsed, WireEvent, pair},
    eventlog::{self, Record},
    files,
    log::log,
    posts,
    run::Run,
    select,
    state::{Anchor, State},
    time,
    wire::channels::{SYSMON_CHANNEL, SYSTEM},
};

/// How long a periodic run waits for capture.lock before leaving the
/// capture to the run that holds it.
pub(crate) const PERIODIC_WAIT: Duration = Duration::from_secs(30);
/// The same for an event run, which exists to capture.
pub(crate) const EVENTS_WAIT: Duration = Duration::from_secs(120);
/// Records per read slice; the anchor is saved after each.
const SLICE: usize = 2000;

/// A record's `System/TimeCreated/@SystemTime`, freshly rendered.
fn record_time(r: &Record) -> Result<String> {
    Ok(Parsed::new(&r.xml()?)?.time.unwrap_or_default())
}

/// Is the record numbered `record` still in the channel with this time?
fn mark_holds(channel: &str, record: u64, time: &str) -> Result<bool> {
    match eventlog::mark(channel, record)? {
        Some(r) => Ok(record_time(&r)? == time),
        None => Ok(false),
    }
}

/// Records numbered `from` and above, oldest first, if the first is
/// exactly `from` and each next one follows by one. `None` when they do not
/// or the results went stale.
fn read_from(channel: &str, from: u64) -> Result<Option<Vec<Record>>> {
    let Some(records) = eventlog::range(channel, from, SLICE)? else {
        return Ok(None);
    };
    let follows = records.iter().zip(from..).all(|(r, n)| r.record_id == n);
    Ok(follows.then_some(records))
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
    for (ch, ids) in &run.config.channels {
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
        let Some(anchor) = self.state.anchors.get(ch).cloned() else {
            return self.first_read(ch, ids);
        };
        let (mut ar, mut at) = (anchor.record, anchor.time);
        let mut sliced = false;
        while mark_holds(ch, ar, &at)? {
            let Some(records) = read_from(ch, ar + 1)? else {
                break;
            };
            if !mark_holds(ch, ar, &at)? {
                break;
            }
            let n = records.len();
            self.complete(ch, ids, &records)?;
            sliced = true;
            if n < SLICE {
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

    /// No anchor: from the newest record onward, the newest itself included
    /// (it may be the detection that triggered this run). Not a gap.
    fn first_read(&mut self, ch: &str, ids: &[u32]) -> Result<bool> {
        let Some(newest) = eventlog::newest(ch)? else {
            return Ok(true);
        };
        let t = record_time(&newest)?;
        if let Some(records) = read_from(ch, newest.record_id)?
            && !records.is_empty()
            && mark_holds(ch, newest.record_id, &t)?
        {
            self.complete(ch, ids, &records)?;
            return Ok(records.len() < SLICE);
        }
        Ok(false)
    }

    /// Continuity failed: cleared, wrapped past the anchor, or renumbered.
    fn recover(&mut self, ch: &str, ids: &[u32], ar: u64, at: &str) -> Result<bool> {
        let oldest = eventlog::oldest(ch)?;
        let newest = eventlog::newest(ch)?;
        if oldest.as_ref().is_none_or(|o| o.record_id != ar + 1) {
            let id = |r: &Option<Record>| {
                r.as_ref()
                    .map_or_else(String::new, |r| r.record_id.to_string())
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
        let (Some(oldest), Some(_)) = (&oldest, &newest) else {
            // Truly empty only if both samples say so; if they disagree the
            // log is being refilled right now: keep the anchor.
            if oldest.is_none() && newest.is_none() {
                self.state.anchors.remove(ch);
                self.save()?;
                return Ok(true);
            }
            log!("{ch} : oldest/newest disagree during recovery; again next run");
            return Ok(false);
        };
        // Read again from the sampled oldest, inclusive: it must be the first
        // record read and still be there afterwards.
        let (or, ot) = (oldest.record_id, record_time(oldest)?);
        if let Some(records) = read_from(ch, or)?
            && let Some(first) = records.first()
            && record_time(first)? == ot
            && mark_holds(ch, or, &ot)?
        {
            self.complete(ch, ids, &records)?;
            return Ok(records.len() < SLICE);
        }
        log!("{ch} : log moved during recovery; again next run");
        Ok(false)
    }

    /// Queues the selected events of a verified slice (and for Sysmon the
    /// file activity reports it reaches), then moves the anchor and the
    /// activity together to its last record.
    fn complete(&mut self, ch: &str, ids: &[u32], records: &[Record]) -> Result<()> {
        let sysmon = ch == SYSMON_CHANNEL;
        // A copy, committed only with the anchor.
        let mut activity = self.state.activity_for(&self.run.config.activity);
        let mut out = Vec::new();
        for r in records {
            let wanted = ids.contains(&r.event_id);
            let counted = sysmon && r.event_id == 11;
            if !wanted && !counted {
                continue;
            }
            let p = Parsed::new(&r.xml()?)?;
            let reports = if counted && select::provider_ok(ch, 11, &p) {
                activity.count(&p)
            } else {
                Vec::new()
            };
            if wanted && select::select(ch, r.event_id, &p) {
                out.push(p.into_wire(r.message()));
            } else if wanted
                && r.event_id == 7036
                && ch == SYSTEM
                && select::provider_ok(ch, 7036, &p)
                && let Err(why) = event::decode_7036(p.binary.as_deref())
            {
                out.push(unreadable_7036(&p, &why));
            }
            out.extend(reports);
        }
        if !out.is_empty() {
            let n = out.len();
            self.queue(out)?;
            log!("{ch} : {n} event(s) queued");
        }
        if let Some(last) = records.last() {
            // After the posts are durable.
            let anchor = Anchor {
                record: last.record_id,
                time: record_time(last)?,
            };
            self.state.anchors.insert(ch.to_owned(), anchor);
            if sysmon {
                activity.prune();
                self.state.activity = Some(activity);
            }
            self.save()?;
        }
        Ok(())
    }
}

/// A 7036 the sender cannot read, reported about itself (sender event 4).
/// Built only from the source record, so a re-read gives the identical
/// event.
fn unreadable_7036(p: &Parsed, why: &event::Unreadable) -> WireEvent {
    let mut fields = vec![
        pair("record", p.record.to_string()),
        pair("reason", why.wire()),
    ];
    for name in ["param1", "param2"] {
        if let Some(v) = p.first(name) {
            fields.push(pair(name, v));
        }
    }
    WireEvent::sender(4, p.time.clone().unwrap_or_default(), fields)
}
