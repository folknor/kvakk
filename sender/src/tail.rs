//! What the System log tells of a stop that cost a channel its last records
//! (contract "Lost tails", kvakk#71). Windows writes a log's newest records to
//! disk a while after it takes them in, so a power loss or a crash drops them,
//! and the log goes on from what was left, under the same numbers.
//!
//! Facts only: whether they make a gap less than critical is kvakk's to say.
//! The boots since a channel was last read through are found by their place
//! after a System record seen before that read, not by the clock, which a boot
//! may have got wrong.

use crate::{
    capture::{mark_holds, number, record_time},
    error::{Error, Result},
    eventlog::{self, Find},
    state::Anchor,
    time,
    wire::channels::SYSTEM,
};

/// "The operating system started", the first thing a boot logs.
const BOOT: (&str, u32) = ("Microsoft-Windows-Kernel-General", 12);
/// "The system has rebooted without cleanly shutting down first", logged by
/// the boot that finds it so.
const UNCLEAN: (&str, u32) = ("Microsoft-Windows-Kernel-Power", 41);

/// The boots since a channel was last read through. Times are the records' own.
pub(crate) struct Boots {
    /// The first of them.
    pub(crate) first: String,
    /// When that one logged that the stop before it was unclean.
    pub(crate) unclean: String,
    /// The last sign of life before it.
    pub(crate) alive: String,
    /// The second, and the last sign of life before the latest: both "" when
    /// there was only one.
    pub(crate) next: String,
    pub(crate) last_alive: String,
}

/// The System record a query finds, as its number and time. One without
/// either cannot be judged by.
fn find(find: &Find) -> Result<Option<(u64, String)>> {
    let Some(r) = eventlog::find(SYSTEM, find)? else {
        return Ok(None);
    };
    let time = record_time(&r);
    match number(&r) {
        Some(n) if time::is_wire_time(&time) => Ok(Some((n, time))),
        _ => Err(Error::new("a System record without a number or a time")),
    }
}

/// The newest record of System, to know the log by later.
pub(crate) fn sample() -> Result<Option<Anchor>> {
    let newest = find(&Find {
        newest: true,
        ..Find::default()
    })?;
    Ok(newest.map(|(record, time)| Anchor { record, time }))
}

/// The latest of `marks` that is still in the channel, with its time.
pub(crate) fn surviving<'a>(
    channel: &str,
    marks: impl DoubleEndedIterator<Item = &'a Anchor>,
) -> Result<Option<&'a Anchor>> {
    for mark in marks.rev() {
        if mark_holds(channel, mark.record, &mark.time)? {
            return Ok(Some(mark));
        }
    }
    Ok(None)
}

/// The boots after the latest of `marks` that System still has. None where
/// that does not show, or where the first of them came after a clean stop.
pub(crate) fn boots(marks: &[Anchor]) -> Result<Option<Boots>> {
    let Some(mark) = surviving(SYSTEM, marks.iter())? else {
        return Ok(None);
    };
    let first = |source, above, below| {
        find(&Find {
            source: Some(source),
            above,
            below,
            newest: false,
        })
    };
    let before = |below| {
        find(&Find {
            below: Some(below),
            newest: true,
            ..Find::default()
        })
    };
    let Some((boot, time)) = first(BOOT, mark.record, None)? else {
        return Ok(None);
    };
    let next = first(BOOT, boot, None)?;
    let Some((_, unclean)) = first(UNCLEAN, boot, next.as_ref().map(|n| n.0))? else {
        return Ok(None);
    };
    let Some((_, alive)) = before(boot)? else {
        return Ok(None);
    };
    let (next, last_alive) = match next {
        None => (String::new(), String::new()),
        Some((_, next)) => {
            let latest = find(&Find {
                source: Some(BOOT),
                newest: true,
                ..Find::default()
            })?;
            let last = latest.map(|l| before(l.0)).transpose()?.flatten();
            let Some((_, last_alive)) = last else {
                return Ok(None);
            };
            (next, last_alive)
        }
    };
    Ok(Some(Boots {
        first: time,
        unclean,
        alive,
        next,
        last_alive,
    }))
}
