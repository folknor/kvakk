//! File activity reports (contract "Sysmon and services", sender event 3):
//! every Sysmon 11 a process makes is counted per `ProcessGuid`; a report
//! goes out when its file count reaches 500, 5,000, 50,000 and so on, and
//! when the folders it wrote a README.md into reach 20, 200, 2,000. A
//! process not counted for 24 hours is forgotten; a gap forgets them all.

use std::collections::BTreeMap;

use crate::{
    event::{Parsed, WireEvent, pair},
    select::{ascii_lower, final_name},
    state::Count,
    time,
};

const FILES_BASE: u64 = 500;
const NOTES_BASE: u64 = 20;

/// Forget a process not counted for this long.
pub(crate) const FORGET_AFTER: i64 = time::hours(24);

/// Is `n` a milestone: `base`, 10 times it, 100 times it, ...?
fn milestone(n: u64, base: u64) -> bool {
    let mut m = base;
    while m < n {
        match m.checked_mul(10) {
            Some(next) => m = next,
            None => return false,
        }
    }
    m == n
}

/// The counts still live at `now`: those counted within [`FORGET_AFTER`].
pub(crate) fn live(counts: &BTreeMap<String, Count>, now: i64) -> BTreeMap<String, Count> {
    counts
        .iter()
        .filter(|(_, c)| time::parse_rfc3339(&c.last).is_some_and(|t| t >= now - FORGET_AFTER))
        .map(|(k, c)| (k.clone(), c.clone()))
        .collect()
}

struct Report<'a> {
    reason: &'static str,
    guid: &'a str,
    count: u64,
    first: &'a str,
    time: &'a str,
}

fn report(p: &Parsed, r: &Report<'_>) -> WireEvent {
    let f = |name| p.first(name).unwrap_or_default().to_owned();
    WireEvent::sender(
        3,
        r.time.to_owned(),
        vec![
            pair("reason", r.reason),
            pair("ProcessGuid", r.guid),
            pair("Image", f("Image")),
            pair("User", f("User")),
            pair("count", r.count.to_string()),
            pair("record", p.record.to_string()),
            pair("first", r.first),
            pair("target", f("TargetFilename")),
        ],
    )
}

/// Counts one Sysmon 11 into `counts` and returns the reports it makes.
/// `now` is the run's time, kept as `last`. The record's own time stands
/// in for Sysmon's `UtcTime` when that is missing or malformed.
pub(crate) fn count(counts: &mut BTreeMap<String, Count>, p: &Parsed, now: &str) -> Vec<WireEvent> {
    let Some(guid) = p.first("ProcessGuid").filter(|g| !g.is_empty()) else {
        return Vec::new();
    };
    let utc = p
        .first("UtcTime")
        .and_then(time::sysmon_time)
        .or_else(|| p.time.clone())
        .unwrap_or_default();
    let c = counts.entry(guid.to_owned()).or_insert_with(|| Count {
        files: 0,
        notes: Vec::new(),
        first: utc.clone(),
        last: now.to_owned(),
    });
    now.clone_into(&mut c.last);
    c.files += 1;
    let mut out = Vec::new();
    if milestone(c.files, FILES_BASE) {
        let r = Report {
            reason: "files",
            guid,
            count: c.files,
            first: &c.first,
            time: &utc,
        };
        out.push(report(p, &r));
    }
    let target = p.first("TargetFilename").unwrap_or_default();
    if final_name(Some(target)) == "readme.md" {
        let dir = ascii_lower(target.rfind('\\').map_or("", |i| &target[..i]));
        if !c.notes.contains(&dir) {
            c.notes.push(dir);
            let n = u64::try_from(c.notes.len()).unwrap_or(u64::MAX);
            if milestone(n, NOTES_BASE) {
                let r = Report {
                    reason: "notes",
                    guid,
                    count: n,
                    first: &c.first,
                    time: &utc,
                };
                out.push(report(p, &r));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milestones() {
        let hits: Vec<u64> = (1..=60_000).filter(|n| milestone(*n, 500)).collect();
        assert_eq!(hits, [500, 5_000, 50_000]);
        assert!(milestone(20, 20) && milestone(200, 20) && !milestone(40, 20));
    }
}
