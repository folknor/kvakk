//! Requirement R4, the dead-man per host: a watched host with no fresh
//! heartbeat (the sender contract's "Fresh") for the configured threshold
//! ([`crate::timing::Timing::silent_after`], fifteen minutes by default)
//! goes silent, and its next fresh heartbeat is "back".
//!
//! Like summaries, hold pages and digests, silence can fall due without a
//! post. The writer commits a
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
//! Which hosts are watched is itself stored
//! ([`Record::Watch`](crate::record::Record::Watch)), written as one frame
//! when the configured set changes, as kvakk starts serving. A host added starts a
//! new watch: its baseline is that frame's arrival, and nothing from an
//! earlier time it was configured carries over. A host removed is dropped,
//! and a silence it had ends without a "back". A tailnet node enrolled by
//! its first accepted post starts its watch at that post's arrival, and
//! the post, a heartbeat, is its first liveness; a class rise stored for
//! it takes effect at once, as a promotion does.
//!
//! Each watched host has the class the watch stored for it
//! (`reference/protocol.md`, "Silence by class"). A server's dead-man is the
//! above. A client's is a long absence: no fresh heartbeat for
//! [`crate::timing::Timing::absent_after`] from the same baseline, stored as
//! a silence is, at warning, and ended by "back" the same way. A promotion
//! keeps the baseline, so a server deadline runs from the last fresh
//! heartbeat or the watch start, and an absence open when it lands becomes
//! a silence at once, alerted at critical, still with one "back". A
//! downgrade keeps an open silence open, as an absence, whatever its age.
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

use std::collections::{BTreeMap, HashMap};

use crate::{
    record::{Evidence, Silence, Watched},
    rules::Class,
    time::Ticks,
};

/// The default threshold, for tests written against it.
#[cfg(test)]
pub(crate) const SILENT_AFTER: Ticks = crate::timing::DEFAULT.silent_after;

/// One host's liveness, as the store has it.
#[derive(Debug, Clone, Copy)]
struct Host {
    /// Its class in the latest committed watch.
    class: Class,
    /// The last fresh heartbeat's arrival, or when the watch began.
    baseline: Ticks,
    heard: bool,
    /// The open silence, if any, at the level it now reads: a server's
    /// silence, or a client's long absence. A downgrade turns an open
    /// silence into an absence whatever its age; a promotion of a host
    /// with an absence open escalates it to a silence ([`Deadman::due_with`]).
    silent: Option<Class>,
    /// Non-fresh heartbeats since the baseline.
    evidence: Evidence,
}

impl Host {
    fn new(at: Ticks, class: Class) -> Self {
        Self {
            class,
            baseline: at,
            heard: false,
            silent: None,
            evidence: Evidence::default(),
        }
    }
}

/// A watched host's liveness, as the roster lists it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Liveness {
    /// Its class in the latest committed watch, or the rise since.
    pub(crate) class: Class,
    /// The open episode's level, as [`Host::silent`].
    pub(crate) silent: Option<Class>,
    /// The last fresh heartbeat's arrival since its watch began.
    pub(crate) last_fresh: Option<Ticks>,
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
    /// How long a watched server may go without a fresh heartbeat (R4),
    /// as configured. A stored silence carries its exact baseline, so a
    /// changed threshold changes only future decisions, never how a
    /// committed silence reads.
    silent_after: Ticks,
    /// How long a watched client may, before its long absence warns.
    absent_after: Ticks,
}

impl Default for Deadman {
    fn default() -> Self {
        Self::new(
            crate::timing::DEFAULT.silent_after,
            crate::timing::DEFAULT.absent_after,
        )
    }
}

impl Deadman {
    pub(crate) const fn new(silent_after: Ticks, absent_after: Ticks) -> Self {
        Self {
            hosts: BTreeMap::new(),
            silent_after,
            absent_after,
        }
    }

    /// Folds in a stored watch, preserving the baseline and open silence
    /// of retained hosts under their new class. A silence open on a host
    /// now a client reads as an absence from here on.
    pub(crate) fn watch(&mut self, hosts: &[Watched], at: Ticks) {
        let mut previous = std::mem::take(&mut self.hosts);
        for w in hosts {
            let mut h = previous
                .remove(&w.key)
                .unwrap_or_else(|| Host::new(at, w.class));
            h.class = w.class;
            if w.class == Class::Client && h.silent.is_some() {
                h.silent = Some(Class::Client);
            }
            self.hosts.entry(w.key.clone()).or_insert(h);
        }
    }

    /// Starts watching `host`, enrolled at `at` with `class`.
    pub(crate) fn enroll(&mut self, host: &str, class: Class, at: Ticks) {
        self.hosts.insert(host.to_owned(), Host::new(at, class));
    }

    /// Drops what is known of `host`, so a watch holding it starts it
    /// afresh.
    pub(crate) fn forget(&mut self, host: &str) {
        self.hosts.remove(host);
    }

    /// A watched host's class rose to `class` at once, keeping its
    /// baseline: an open absence becomes due as a silence.
    pub(crate) fn rise(&mut self, host: &str, class: Class) {
        if let Some(h) = self.hosts.get_mut(host) {
            h.class = class;
        }
    }

    /// Whether the sorted keys and classes differ from the watched set.
    /// Config requires at least one host, so an empty map needs a first
    /// watch. A client whose open silence is at a server's level (a
    /// promotion's escalation stored before its watch could be) needs the
    /// watch stored again, so the episode reads as an absence.
    pub(crate) fn changed(&self, hosts: &[Watched]) -> bool {
        self.hosts
            .iter()
            .map(|(k, h)| (k, h.class))
            .ne(hosts.iter().map(|w| (&w.key, w.class)))
            || self
                .hosts
                .values()
                .any(|h| h.class == Class::Client && h.silent == Some(Class::Server))
    }

    /// Current hosts a replacement watch would remove and whether each is
    /// silent. The writer calls this after settling due deadlines.
    pub(crate) fn removed_hosts(&self, replacement: &[Watched]) -> Vec<(String, bool)> {
        self.hosts
            .iter()
            .filter_map(|(key, host)| {
                if replacement.iter().any(|w| &w.key == key) {
                    None
                } else {
                    Some((key.clone(), host.silent.is_some()))
                }
            })
            .collect()
    }

    /// Folds in a stored silence, at the class it was judged by.
    pub(crate) fn silence(&mut self, host: &str, class: Class) {
        if let Some(h) = self.hosts.get_mut(host) {
            h.silent = Some(class);
        }
    }

    /// Folds in a stored heartbeat from `host`, arrived at `at`.
    pub(crate) fn heartbeat(&mut self, host: &str, at: Ticks, beat: &Beat) {
        // Startup commits the watch before serving posts. Only that
        // record, or the enrolling post folded just before this, starts a
        // host's deadline.
        let Some(h) = self.hosts.get_mut(host) else {
            return;
        };
        if beat.fresh {
            *h = Host {
                heard: true,
                ..Host::new(at, h.class)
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

    /// Whether `host` has a silence or absence open, so a fresh heartbeat
    /// from it is "back".
    pub(crate) fn silent(&self, host: &str) -> bool {
        self.hosts.get(host).is_some_and(|h| h.silent.is_some())
    }

    /// `host`'s class in the committed watch; none if unwatched.
    pub(crate) fn class(&self, host: &str) -> Option<Class> {
        self.hosts.get(host).map(|h| h.class)
    }

    /// Every watched host's liveness, in host order.
    pub(crate) fn hosts(&self) -> impl Iterator<Item = (&str, Liveness)> {
        self.hosts.iter().map(|(key, h)| {
            let liveness = Liveness {
                class: h.class,
                silent: h.silent,
                last_fresh: h.heard.then_some(h.baseline),
            };
            (key.as_str(), liveness)
        })
    }

    /// Every silence due at `at`, in host order, each host judged by its
    /// watched class ([`Self::due_with`]).
    #[cfg(test)]
    pub(crate) fn due(&self, at: Ticks, started: Ticks) -> Vec<Silence> {
        self.due_with(at, started, None)
    }

    /// Every silence due at `at`, in host order. `started` is this
    /// process's start, stored with each. `classes`, when given, judges
    /// the hosts it names by that class instead of the watch's: startup
    /// settles retained hosts by the class the new config gives them.
    ///
    /// A server is due once its baseline is more than the silence
    /// threshold away from `at`, a client once more than the absence
    /// threshold. A server with an absence open is due at once: the
    /// promotion escalates it to a silence, critical, and the episode
    /// still ends with one "back". Every host is looked at: they are as many
    /// as the owner watches.
    pub(crate) fn due_with(
        &self,
        at: Ticks,
        started: Ticks,
        classes: Option<&HashMap<String, Class>>,
    ) -> Vec<Silence> {
        self.hosts
            .iter()
            .filter_map(|(key, h)| {
                let class = classes.and_then(|c| c.get(key).copied()).unwrap_or(h.class);
                let due = match (h.silent, class) {
                    (Some(Class::Client), Class::Server) => true,
                    (Some(_), _) => false,
                    (None, _) => {
                        let span = match class {
                            Class::Server => self.silent_after,
                            Class::Client => self.absent_after,
                        }
                        .unsigned_abs();
                        // Equality is still on time in either clock
                        // direction; abs_diff handles both directions even
                        // at the tick limits.
                        at.abs_diff(h.baseline) > span
                    }
                };
                due.then(|| Silence {
                    host: key.clone(),
                    class,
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

    fn keys(v: &[&str]) -> Vec<Watched> {
        v.iter()
            .map(|s| Watched::legacy(s, Class::Server))
            .collect()
    }

    const DAY: Ticks = crate::time::TICKS_PER_DAY;

    fn client(key: &str) -> Vec<Watched> {
        vec![Watched::legacy(key, Class::Client)]
    }

    #[test]
    fn a_client_is_absent_after_its_own_threshold_and_warns_by_class() {
        let mut d = Deadman::new(15 * M, 2 * DAY);
        d.watch(&client("lap"), 0);
        assert!(d.due(2 * DAY, 0).is_empty());
        let s = d.due(2 * DAY + 1, 0);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].class, Class::Client);
        d.silence("lap", Class::Client);
        assert!(d.silent("lap"));
        assert!(d.due(10 * DAY, 0).is_empty());
        // The next fresh heartbeat ends it and keeps the class.
        d.heartbeat("lap", 10 * DAY, &beat(true, 10 * DAY, false));
        assert!(!d.silent("lap"));
        assert_eq!(d.class("lap"), Some(Class::Client));
        assert!(d.due(10 * DAY + 20 * M, 0).is_empty());
    }

    #[test]
    fn a_promotion_runs_from_the_last_fresh_heartbeat_and_escalates_an_open_absence() {
        let mut d = Deadman::new(15 * M, DAY);
        d.watch(&client("lap"), 0);
        d.heartbeat("lap", M, &beat(true, M, false));
        // Promoted an hour later, never absent: due on the server deadline
        // from the last fresh heartbeat.
        assert!(d.changed(&keys(&["lap"])));
        d.watch(&keys(&["lap"]), TICKS_PER_HOUR);
        let s = d.due(TICKS_PER_HOUR, 0);
        assert_eq!(
            (s[0].class, s[0].since, s[0].heard),
            (Class::Server, M, true)
        );

        // An absence open, then promoted: a critical silence at once.
        let mut d = Deadman::new(15 * M, DAY);
        d.watch(&client("lap"), 0);
        d.silence("lap", Class::Client);
        let promoted: HashMap<String, Class> = [("lap".to_owned(), Class::Server)].into();
        let s = d.due_with(2 * DAY, 0, Some(&promoted));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].class, Class::Server);
        d.silence("lap", Class::Server);
        assert!(d.due_with(3 * DAY, 0, Some(&promoted)).is_empty());
        // The watch then fails to store and the config is reverted: the
        // same watch is stored again, so the episode reads as an absence and
        // a later promotion escalates again.
        assert!(d.changed(&client("lap")));
        d.watch(&client("lap"), 3 * DAY);
        assert!(!d.changed(&client("lap")));
        d.watch(&keys(&["lap"]), 4 * DAY);
        assert_eq!(d.due(4 * DAY, 0)[0].class, Class::Server);
    }

    #[test]
    fn a_downgrade_keeps_an_open_silence_open_as_an_absence() {
        let mut d = Deadman::new(15 * M, DAY);
        d.watch(&keys(&["srv"]), 0);
        d.silence("srv", Class::Server);
        d.watch(&client("srv"), 30 * DAY);
        assert!(d.silent("srv"));
        assert!(d.due(50 * DAY, 0).is_empty());
        // Retained hosts settle by an override class before the watch:
        // a server overdue by minutes is not silent as a client.
        let mut d = Deadman::new(15 * M, DAY);
        d.watch(&keys(&["srv"]), 0);
        let demoted: HashMap<String, Class> = [("srv".to_owned(), Class::Client)].into();
        assert!(d.due_with(20 * M, 0, Some(&demoted)).is_empty());
        assert_eq!(d.due(20 * M, 0).len(), 1);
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
        let mut d = Deadman::new(20 * M, DAY);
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
        d.silence("qa", Class::Server);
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
        d.silence("qa", Class::Server);
        d.heartbeat("qa", 85 * M, &beat(true, 85 * M, false));
        assert!(d.due(100 * M, 0).is_empty());
        assert_eq!(d.due(100 * M + 1, 0).len(), 1);
    }
}
