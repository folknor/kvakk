//! Requirement R4, the dead-man per host: a watched host with no fresh
//! heartbeat (the sender contract's "Fresh") for the configured threshold
//! ([`crate::timing::Timing::silent_after`], fifteen minutes by default)
//! goes silent, and its next fresh heartbeat is "back".
//!
//! Silence is the one decision made by the passage of time rather than by a
//! post, and it is stored like every other: the writer commits a
//! [`Record::Silence`](crate::record::Record::Silence) when a deadline has
//! passed, and the fresh heartbeat that ends it carries `back` in its own
//! record. Replay folds both in, so after a restart kvakk knows which hosts
//! are silent and neither repeats a silence nor forgets a "back".
//!
//! The writer checks deadlines before deciding anything else, at the
//! arrival it would decide at, so a fresh heartbeat processed after its
//! host's deadline finds the silence already committed and says "back"
//! rather than quietly resetting the clock. A deadline exactly reached is
//! not yet passed: a heartbeat arriving on it is on time.
//!
//! Which hosts are watched is itself stored ([`Record::Watch`]
//! (crate::record::Record::Watch)), written as one frame when the
//! configured set changes, as kvakk starts serving. A host added starts a
//! new watch: its baseline is that frame's arrival, and nothing from an
//! earlier time it was configured carries over. A host removed is dropped,
//! and a silence it had ends without a "back".
//!
//! kvakk's own downtime is not forgiven: the deadline runs from the last
//! fresh heartbeat whatever kvakk was doing, since any restart grace would
//! be renewed by every restart and a crash loop would hide a dead host for
//! good. A silence that overlaps kvakk's own start says so instead.
//!
//! Deadlines are judged against arrival, kvakk's wall clock as it reads,
//! and the silence threshold is measured either way: a host is due when its
//! baseline is more than the threshold behind the clock or more than
//! that ahead of it. A clock stepped forward can make every host due at
//! once. A clock stepped back by less than the span delays a silence by the
//! step (almost twice the threshold from the last fresh heartbeat at worst);
//! by more, it makes the host due at once, with a text naming the clock,
//! since how long the host has really been quiet is unknown. Either way the next
//! fresh heartbeat resets the baseline to the clock as it then reads.

use std::collections::BTreeMap;

use crate::{
    record::{Evidence, Silence},
    time::Ticks,
};

/// The default threshold, for tests written against it.
#[cfg(test)]
pub(crate) const SILENT_AFTER: Ticks = crate::timing::DEFAULT.silent_after;

/// One host's liveness, as the store has it.
#[derive(Debug, Clone, Copy)]
struct Host {
    /// The last fresh heartbeat's arrival, or when the watch began.
    baseline: Ticks,
    heard: bool,
    silent: bool,
    /// Non-fresh heartbeats since the baseline.
    evidence: Evidence,
}

impl Host {
    fn new(at: Ticks) -> Self {
        Self {
            baseline: at,
            heard: false,
            silent: false,
            evidence: Evidence::default(),
        }
    }
}

/// A stored heartbeat as the dead-man reads it.
pub(crate) struct Beat {
    pub(crate) fresh: bool,
    pub(crate) sent: Ticks,
    /// A reused id or content that broke the contract.
    pub(crate) faulty: bool,
}

/// Every host's liveness, rebuilt by replay through the same calls a live
/// commit makes.
pub(crate) struct Deadman {
    hosts: BTreeMap<String, Host>,
    /// How long a watched host may go without a fresh heartbeat (R4),
    /// as configured. A stored silence carries its exact baseline, so a
    /// changed threshold changes only future decisions, never how a
    /// committed silence reads.
    silent_after: Ticks,
}

impl Default for Deadman {
    fn default() -> Self {
        Self::new(crate::timing::DEFAULT.silent_after)
    }
}

impl Deadman {
    pub(crate) const fn new(silent_after: Ticks) -> Self {
        Self {
            hosts: BTreeMap::new(),
            silent_after,
        }
    }

    /// Folds in a stored watch, preserving the baseline of retained hosts.
    pub(crate) fn watch(&mut self, hosts: &[String], at: Ticks) {
        let mut previous = std::mem::take(&mut self.hosts);
        for key in hosts {
            self.hosts
                .entry(key.clone())
                .or_insert_with(|| previous.remove(key).unwrap_or_else(|| Host::new(at)));
        }
    }

    /// Whether the sorted configured keys differ from the watched set.
    /// Config requires at least one host, so an empty map needs a first watch.
    pub(crate) fn changed(&self, hosts: &[String]) -> bool {
        self.hosts.keys().ne(hosts)
    }

    /// Current hosts a replacement watch would remove and whether each is
    /// silent. The writer calls this after settling due deadlines.
    pub(crate) fn removed_hosts(&self, replacement: &[String]) -> Vec<(String, bool)> {
        self.hosts
            .iter()
            .filter_map(|(key, host)| {
                let key = key.as_str();
                if replacement
                    .iter()
                    .any(|candidate| candidate.as_str() == key)
                {
                    None
                } else {
                    Some((key.to_owned(), host.silent))
                }
            })
            .collect()
    }

    /// Folds in a stored silence.
    pub(crate) fn silence(&mut self, host: &str) {
        if let Some(h) = self.hosts.get_mut(host) {
            h.silent = true;
        }
    }

    /// Folds in a stored heartbeat from `host`, arrived at `at`.
    pub(crate) fn heartbeat(&mut self, host: &str, at: Ticks, beat: &Beat) {
        // Startup commits the watch before serving posts. Only that
        // record can enroll a host or start its deadline.
        let Some(h) = self.hosts.get_mut(host) else {
            return;
        };
        if beat.fresh {
            *h = Host {
                heard: true,
                ..Host::new(at)
            };
            return;
        }
        let e = &mut h.evidence;
        if beat.faulty {
            e.other = e.other.saturating_add(1);
        } else {
            e.late = e.late.saturating_add(1);
            e.offset = Some(beat.sent.saturating_sub(at));
        }
    }

    /// Whether `host` has a silence open, so a fresh heartbeat from it is
    /// "back".
    pub(crate) fn silent(&self, host: &str) -> bool {
        self.hosts.get(host).is_some_and(|h| h.silent)
    }

    /// Every silence due at `at`, in host order. `started` is this
    /// process's start, stored with each.
    pub(crate) fn due(&self, at: Ticks, started: Ticks) -> Vec<Silence> {
        let span = self.silent_after.unsigned_abs();
        self.hosts
            .iter()
            .filter_map(|(key, h)| {
                // Equality is still on time in either clock direction;
                // abs_diff handles both directions even at the tick limits.
                if h.silent || at.abs_diff(h.baseline) <= span {
                    return None;
                }
                Some(Silence {
                    host: key.clone(),
                    since: h.baseline,
                    heard: h.heard,
                    started,
                    evidence: h.evidence,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{TICKS_PER_HOUR, TICKS_PER_MINUTE};

    const M: Ticks = TICKS_PER_MINUTE;

    fn beat(fresh: bool, sent: Ticks, faulty: bool) -> Beat {
        Beat {
            fresh,
            sent,
            faulty,
        }
    }

    fn keys(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_deadline_reached_is_not_passed() {
        let mut d = Deadman::default();
        d.watch(&keys(&["qa"]), 0);
        assert!(d.due(15 * M, 0).is_empty());
        assert_eq!(d.due(15 * M + 1, 0).len(), 1);
        d.heartbeat("qa", 10 * M, &beat(true, 10 * M, false));
        assert!(d.due(25 * M, 0).is_empty());
        let s = d.due(25 * M + 1, 0);
        assert_eq!(s[0].since, 10 * M);
        assert!(s[0].heard);
    }

    #[test]
    fn the_threshold_is_configured() {
        let mut d = Deadman::new(20 * M);
        d.watch(&keys(&["qa"]), 0);
        assert!(d.due(20 * M, 0).is_empty());
        assert_eq!(d.due(20 * M + 1, 0).len(), 1);
    }

    #[test]
    fn extreme_ticks_preserve_the_strict_silence_threshold() {
        let mut d = Deadman::default();
        d.watch(&keys(&["qa"]), Ticks::MIN);
        let oldest_deadline = Ticks::MIN + SILENT_AFTER;
        assert!(d.due(oldest_deadline, Ticks::MIN).is_empty());
        let due = d.due(oldest_deadline + 1, Ticks::MIN);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].since, Ticks::MIN);

        d.heartbeat("qa", Ticks::MAX, &beat(true, Ticks::MAX, false));
        let rollback_boundary = Ticks::MAX - SILENT_AFTER;
        assert!(d.due(rollback_boundary, Ticks::MIN).is_empty());
        let due = d.due(rollback_boundary - 1, Ticks::MIN);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].since, Ticks::MAX);
    }

    #[test]
    fn extreme_late_evidence_clamps_the_signed_offset() {
        let mut d = Deadman::default();
        d.watch(&keys(&["qa"]), 0);
        for (arrival, sent) in [(Ticks::MIN, Ticks::MAX), (Ticks::MAX, Ticks::MIN)] {
            d.heartbeat("qa", arrival, &beat(false, sent, false));
            let evidence = d.due(16 * M, 0)[0].evidence;
            assert_eq!(evidence.offset, Some(sent));
        }
        assert_eq!(d.due(16 * M, 0)[0].evidence.late, 2);
    }

    #[test]
    fn evidence_groups_are_exclusive() {
        let mut d = Deadman::default();
        d.watch(&keys(&["qa"]), 0);
        d.heartbeat("qa", M, &beat(false, -4 * M, false));
        d.heartbeat("qa", 2 * M, &beat(false, 0, true));
        let e = d.due(16 * M, 0)[0].evidence;
        assert_eq!(
            e,
            Evidence {
                late: 1,
                offset: Some(-5 * M),
                other: 1,
            }
        );
    }

    #[test]
    fn watches_preserve_history_only_for_hosts_that_stay_enrolled() {
        let mut d = Deadman::default();
        d.heartbeat("qa", 0, &beat(true, 0, false));
        d.watch(&keys(&["qa"]), TICKS_PER_HOUR);
        assert!(d.due(75 * M, 0).is_empty());
        d.heartbeat("qa", 70 * M, &beat(true, 70 * M, false));
        d.watch(&keys(&["qa", "srv002"]), 80 * M);
        let due = d.due(86 * M, 0);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].host, "qa");
        assert!(due[0].heard);
        d.silence("qa");
        d.watch(&keys(&["srv002"]), 86 * M);
        d.watch(&keys(&["qa", "srv002"]), 87 * M);
        assert!(!d.silent("qa"));
        assert!(d.due(102 * M, 0).iter().all(|s| s.host != "qa"));
        assert!(!d.changed(&keys(&["qa", "srv002"])));
        assert!(d.changed(&keys(&["qa"])));
    }

    #[test]
    fn unwatched_hosts_are_ignored() {
        let mut d = Deadman::default();
        d.watch(&keys(&["qa"]), 0);
        d.heartbeat("old", M, &beat(true, M, false));
        assert!(!d.silent("old"));
        assert_eq!(d.due(20 * M, 0).len(), 1);
    }

    #[test]
    fn a_baseline_far_ahead_of_the_clock_is_due_at_once() {
        let mut d = Deadman::default();
        d.watch(&keys(&["qa"]), 0);
        d.heartbeat("qa", 100 * M, &beat(true, 100 * M, false));
        // Set back by less than the span: only delayed.
        assert!(d.due(86 * M, 0).is_empty());
        assert!(d.due(115 * M, 0).is_empty());
        // Set back by more: due now (crate::text then names the clock).
        let s = d.due(84 * M, 0);
        assert_eq!(s.len(), 1);
        // The next fresh heartbeat resets the baseline to the clock.
        d.silence("qa");
        d.heartbeat("qa", 85 * M, &beat(true, 85 * M, false));
        assert!(d.due(100 * M, 0).is_empty());
        assert_eq!(d.due(100 * M + 1, 0).len(), 1);
    }
}
