//! Requirement R6's daily digest: per host its last fresh heartbeat, its
//! current state, new events of an alerting or counted kind received in the 24 hours
//! before the digest's slot (log clears listed with who cleared what, the
//! contract's "Log-cleared events"), or "all quiet". The owner reads it
//! with `kvakk --history`. It never goes to the phone.
//!
//! A digest is a decision made by the passage of time, stored like a
//! silence: when a slot (daily, 06:00 UTC unless configured) has come due, the writer computes
//! every value the digest reports from its index and commits a
//! [`Record::Digest`]; history renders that record
//! ([`crate::text`] words it, [`crate::publish`] cuts it into
//! publications). After downtime only the latest due slot gets a
//! digest, which says how many were missed. Events count by kvakk's
//! arrival, not their own time, so a backlog drained from a sender's queue
//! counts on the day it was received.
//!
//! The count of requests without a known token lives in memory
//! ([`crate::auth::Unauthorized`]); a digest reports it over the interval
//! this process actually counted, stated in the digest. A restart starts it
//! again, and what the run before had not yet reported is in no digest.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::{
    lag::{self, Versions},
    record::What,
    record::{
        AuditRow, Clear, Dedup, Detail, Effect, Frame, GapRow, HostDigest, Key, LsassRow, Outcome,
        Page, Principal, Record, StaffRow, StrengthRow, Uncleared, Verdict, key_bytes,
    },
    rules::{self, Class, Disposition, Kind, StateFinding, StateRule},
    settings,
    time::{TICKS_PER_DAY as DAY, Ticks},
};

// Replay rebuilds digest history from stored posts under the running
// slot (configured, `Timing::digest_at`) and the running KEEP and
// CLEARS_MAX, so changing one can alter which slot is due and what future
// digests show. A stored digest never changes. A changed slot keeps each
// digest's meaning, the 24 hours before its slot: the first digest on the
// new schedule can repeat part of a day the last one covered, or leave the
// hours from the last old slot to 24 hours before the first new one in
// neither, and the count of missed slots runs on the new schedule from the
// last stored slot.

/// The default slot, for tests written against it.
#[cfg(test)]
const AT: Ticks = crate::timing::DEFAULT.digest_at;

/// How many log clears a digest lists per host (delivery.md, the daily
/// digest). A window keeps no more details than this, live and on replay.
const CLEARS_MAX: usize = 200;

/// How many log clears one digest lists across every host. Their fields
/// are cut at [`KEPT`], but the host summaries also take space and nothing
/// bounds the number of hosts (enrolled nodes join without a config edit).
const CLEARS_TOTAL: usize = 1_000;

/// How many audit policy additions a digest lists per host (kvakk#20). The
/// rest are counted.
const AUDITS_MAX: usize = 50;

/// How many audit policy additions one digest lists across every host,
/// allocated like log clears.
const AUDITS_TOTAL: usize = 200;

/// How many alerts not cleared a digest lists per host, and across every
/// host, allocated like log clears. The rest are counted.
const UNCLEARED_MAX: usize = 16;
const UNCLEARED_TOTAL: usize = 256;

// The clear, audit and uncleared lists together always fit one frame. Host
// summaries also take space, so the append guard still checks the full
// digest.
const _: () = assert!(
    CLEARS_TOTAL * CLEAR_MAX_BYTES
        + AUDITS_TOTAL * AUDIT_MAX_BYTES
        + UNCLEARED_TOTAL * UNCLEARED_MAX_BYTES
        < crate::journal::MAX_PAYLOAD as usize
);

/// What the caller knows of one watched host when a digest is decided.
pub(crate) struct Look {
    /// Its configured display name, or its stored key if no longer
    /// configured. Orders the hosts and so the clear allocation.
    pub(crate) name: String,
    /// The class it is judged by now.
    pub(crate) class: Class,
    pub(crate) silent: bool,
    /// Its current heartbeat's findings, if one is current.
    pub(crate) state: Option<Vec<StateFinding>>,
    /// Current heartbeat versions, omitted on a retry without lag.
    pub(crate) versions: Option<Versions>,
    /// The alerts about it not cleared that `state` does not show, in key
    /// order.
    pub(crate) uncleared: Vec<Uncleared>,
}

impl Look {
    /// The alerts not cleared that are listed, the critical ones first, at
    /// most `room`, and how many are beyond them.
    fn uncleared(&self, room: usize) -> (Vec<Uncleared>, u32) {
        let mut rows = self.uncleared.clone();
        // Stable, so key order holds within each severity.
        rows.sort_by_key(|u| rules::key_severity(&u.what));
        let room = room.min(UNCLEARED_MAX);
        let more = rows.len().saturating_sub(room);
        rows.truncate(room);
        (rows, u32::try_from(more).unwrap_or(u32::MAX))
    }
}

/// The due slot's window starts at most two days before an arrival.
/// Round this cutoff down to keep whole windows.
const KEEP: Ticks = 2 * DAY;

// The needed window can begin as late as at - (2 * DAY - 1), just before
// the next slot. Pruning rounds the cutoff down to a whole slot.
// `at`, the daily slot, is validated to lie in [0, DAY).
const _: () = assert!(KEEP > DAY + (DAY - 1));

/// The latest slot at or before `t`, for slots `at` after midnight UTC.
fn latest_slot(t: Ticks, at: Ticks) -> Ticks {
    // The schedule calculation is in a wider type: a valid stored tick may
    // be close enough to i64::MIN that subtracting the slot or rounding down
    // would otherwise overflow. If its mathematical slot is out of range,
    // keep the earliest representable tick as the saturated boundary.
    let day = i128::from(DAY);
    let at = i128::from(at);
    let slot = (i128::from(t) - at).div_euclid(day) * day + at;
    Ticks::try_from(slot).unwrap_or(Ticks::MIN)
}

pub(crate) const fn previous_slot(slot: Ticks) -> Ticks {
    slot.saturating_sub(DAY)
}

/// What the store says a digest needs, rebuilt by replay through the same
/// [`Recent::apply`] a live commit uses.
pub(crate) struct Recent {
    /// One history per host in the latest committed watch.
    hosts: HashMap<String, HostRecent>,
    last_slot: Option<Ticks>,
    /// When the store's publication identity was written: the first kvakk
    /// that could publish a digest. Stored, so a restart does not move it.
    since: Option<Ticks>,
    /// Each day's slot, after midnight UTC, as configured.
    at: Ticks,
}

impl Default for Recent {
    fn default() -> Self {
        Self::new(crate::timing::DEFAULT.digest_at)
    }
}

#[derive(Default)]
struct HostRecent {
    last_fresh: Option<Ticks>,
    // Keyed by window start, which is itself a scheduled slot.
    windows: BTreeMap<Ticks, Window>,
    /// Network sensor flag sets and SQL Server stops held and not yet
    /// resolved or paged, by their key's bytes: a resolution counts them all
    /// (the flags beside the update it found), a page drops them. At most
    /// one entry per pending hold.
    held: BTreeMap<Vec<u8>, u64>,
}

#[derive(Default)]
struct Window {
    counts: BTreeMap<u8, u64>,
    /// Events of alerting kinds the client filter counted, by kind code.
    quieted: BTreeMap<u8, u64>,
    /// Warning state rules a client's heartbeats opened, by rule code.
    openings: BTreeMap<u8, u64>,
    clears: Vec<Clear>,
    /// Per staff account (the stored config entry): logons, reconnects.
    staff: BTreeMap<String, (u64, u64)>,
    /// The same per known logon (its stored label).
    known: BTreeMap<String, (u64, u64)>,
    /// Defender platform versions installed, at most [`UPDATES_MAX`].
    updates: BTreeSet<String>,
    /// Brief collection gaps per stored channel: how many, and
    /// the longest; at most [`GAPS_MAX`] channels.
    gaps: BTreeMap<String, (u64, Ticks)>,
    /// Brief gaps on channels beyond those.
    more_gaps: u64,
    /// Class rises stored in the window.
    rises: u64,
    /// The earliest audit policy additions, at most [`AUDITS_MAX`]; the
    /// kind's count holds them all.
    audits: Vec<AuditRow>,
    /// Current heartbeats that found the queue back at zero, as the ledger
    /// decided and stored them (kvakk#25).
    drains: u64,
    /// Strengthened Defender settings by stored threat (cut to [`KEPT`]):
    /// how many events set each, at most [`STRENGTHENED_MAX`] settings;
    /// the kind's count holds them all.
    strengthened: BTreeMap<String, u64>,
    /// Known LSASS accesses blocked, by stored threat, at most
    /// [`crate::asr::KNOWN_MAX`]: a config edited within the window can
    /// have listed more. The kind's count holds them all.
    lsass: BTreeMap<String, u64>,
}

/// How many strengthened Defender settings a digest lists per host, and
/// across all hosts, in byte order of display name then key: a rollout
/// touches a handful of settings on each host; the rest are counted.
pub(crate) const STRENGTHENED_MAX: usize = 16;
pub(crate) const STRENGTHENED_TOTAL: usize = 64;

/// How many channels' brief collection gaps a digest lists per host. A
/// sender reads a handful of channels; the rest are counted.
pub(crate) const GAPS_MAX: usize = 8;

/// How many Defender platform versions a digest names per host. A host
/// updates a few times a month; the count of updates stays exact beyond
/// this in the digest's counts.
pub(crate) const UPDATES_MAX: usize = 8;

impl Window {
    fn count(&mut self, kind: Kind) {
        let count = self.counts.entry(kind.code()).or_default();
        *count = count.saturating_add(1);
    }

    /// One staff or known logon (or a reconnect) under its stored label.
    /// Per-host limits apply to one config. Keep every label across reloads.
    fn logon(&mut self, kind: Kind, label: &str, reconnect: bool) {
        let rows = match kind {
            Kind::StaffLogon => &mut self.staff,
            Kind::KnownLogon => &mut self.known,
            _ => return,
        };
        let (logons, reconnects) = rows.entry(label.to_owned()).or_default();
        let n = if reconnect { reconnects } else { logons };
        *n = n.saturating_add(1);
    }

    /// Each warning state rule a client heartbeat opened, once.
    fn openings(&mut self, opened: &[What]) {
        for w in opened {
            if let What::State { rule, .. } | What::Resource { rule, .. } = w {
                let n = self.openings.entry(rule.code()).or_default();
                *n = n.saturating_add(1);
            }
        }
    }

    /// Holds a heartbeat resolved in time: a brief gap each.
    fn brief_gaps(&mut self, resolved: &[crate::record::Resolved]) {
        for r in resolved {
            let Some(channel) = r.key.what().unreadable_channel() else {
                continue;
            };
            let room = self.gaps.len() < GAPS_MAX;
            match self.gaps.get_mut(channel) {
                Some((n, longest)) => {
                    *n = n.saturating_add(1);
                    *longest = (*longest).max(r.after);
                }
                None if room => {
                    self.gaps.insert(channel.to_owned(), (1, r.after));
                }
                None => self.more_gaps = self.more_gaps.saturating_add(1),
            }
        }
    }

    /// One strengthened Defender setting, by its stored threat. A setting
    /// beyond [`STRENGTHENED_MAX`] is in the kind's count only.
    fn strengthen(&mut self, threat: &str) {
        let setting: String = threat.chars().take(KEPT).collect();
        let room = self.strengthened.len() < STRENGTHENED_MAX;
        match self.strengthened.get_mut(&setting) {
            Some(n) => *n = n.saturating_add(1),
            None if room => {
                self.strengthened.insert(setting, 1);
            }
            None => {}
        }
    }

    /// The strengthened settings listed, at most `room`, in byte order,
    /// and the events beyond them.
    fn strengthened(&self, room: usize) -> (Vec<StrengthRow>, u32) {
        let n = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
        let listed_rows = self.strengthened.iter().take(room);
        // The rest from the counts as kept, before any is clamped.
        let listed = listed_rows
            .clone()
            .fold(0u64, |sum, (_, &count)| sum.saturating_add(count));
        let rows: Vec<StrengthRow> = listed_rows
            .map(|(setting, &count)| StrengthRow {
                setting: setting.clone(),
                count: n(count),
            })
            .collect();
        let total = self
            .counts
            .get(&Kind::DefenderStrengthened.code())
            .copied()
            .unwrap_or(0);
        (rows, n(total.saturating_sub(listed)))
    }

    /// One known LSASS access, by its stored threat, whole: classification
    /// bounds it.
    fn lsass(&mut self, threat: &str) {
        let room = self.lsass.len() < crate::asr::KNOWN_MAX;
        match self.lsass.get_mut(threat) {
            Some(n) => *n = n.saturating_add(1),
            None if room => {
                self.lsass.insert(threat.to_owned(), 1);
            }
            None => {}
        }
    }

    /// The known LSASS accesses listed, at most `room`, in byte order, and
    /// the blocks beyond them.
    fn lsass_rows(&self, room: usize) -> (Vec<LsassRow>, u32) {
        let n = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
        let listed_rows = self.lsass.iter().take(room);
        let listed = listed_rows
            .clone()
            .fold(0u64, |sum, (_, &count)| sum.saturating_add(count));
        let rows = listed_rows
            .map(|(access, &count)| LsassRow {
                access: access.clone(),
                count: n(count),
            })
            .collect();
        let total = self
            .counts
            .get(&Kind::KnownLsassAccess.code())
            .copied()
            .unwrap_or(0);
        (rows, n(total.saturating_sub(listed)))
    }

    /// The log clears listed, at most `room`, and how many are beyond them.
    fn clear_rows(&self, room: usize) -> (Vec<Clear>, u32) {
        let rows: Vec<Clear> = self.clears.iter().take(room).cloned().collect();
        let total = self
            .counts
            .get(&Kind::LogCleared.code())
            .copied()
            .unwrap_or(0);
        let more = total.saturating_sub(u64::try_from(rows.len()).unwrap_or(u64::MAX));
        (rows, u32::try_from(more).unwrap_or(u32::MAX))
    }

    // Keep the earliest details, with commit order breaking arrival ties.
    fn keep_clear(&mut self, at: Ticks, event: impl FnOnce() -> Clear) {
        let pos = self.clears.partition_point(|c| c.arrival <= at);
        if pos < CLEARS_MAX {
            if self.clears.len() == CLEARS_MAX {
                self.clears.pop();
            }
            self.clears.insert(pos, event());
        }
    }

    // As for clears: the earliest, commit order breaking arrival ties.
    fn keep_audit(&mut self, at: Ticks, event: impl FnOnce() -> AuditRow) {
        let pos = self.audits.partition_point(|a| a.arrival <= at);
        if pos < AUDITS_MAX {
            if self.audits.len() == AUDITS_MAX {
                self.audits.pop();
            }
            self.audits.insert(pos, event());
        }
    }
}

impl HostRecent {
    /// A hold that paged, in the window from `start`: one alert of its
    /// key's kind, whatever it held.
    fn paged(&mut self, p: &Page, start: Ticks) {
        self.held.remove(key_bytes(&p.key));
        let kind = match p.key.what() {
            What::Event { kind, .. } => kind.kind(),
            _ => Kind::CollectionGap,
        };
        self.windows.entry(start).or_default().count(kind);
    }

    /// The holds a post ended or resolved, in the window from `start`.
    fn settled(&mut self, dedup: &Dedup, start: Ticks) {
        for page in &dedup.ended {
            self.paged(page, start);
        }
        if dedup.resolved.is_empty() {
            return;
        }
        // Holds a heartbeat resolved in time: a brief gap each.
        let window = self.windows.entry(start).or_default();
        window.brief_gaps(&dedup.resolved);
        // Flag holds an update resolved: each flag they held counts
        // beside that update, as one in the update's own post would. So
        // does a SQL Server stop once the service runs again, and a firewall
        // rule's delete once the rule is back.
        for r in &dedup.resolved {
            if let Some(n) = self.held.remove(key_bytes(&r.key)) {
                let kind = if r.key.what().is_sql_stop() {
                    Kind::SqlServerRestarted
                } else if r.key.what().is_firewall_delete() {
                    Kind::FirewallUndone
                } else {
                    Kind::DefenderUpdateFlag
                };
                let count = window.counts.entry(kind.code()).or_default();
                *count = count.saturating_add(n);
            }
        }
    }

    fn prune(&mut self, at: Ticks, slot: Ticks) {
        // Whole windows share counters. Keep a window that straddles the
        // cutoff, including its prefix in case the clock goes back.
        let first = latest_slot(at.saturating_sub(KEEP), slot);
        while self
            .windows
            .first_key_value()
            .is_some_and(|(&t, _)| t < first)
        {
            self.windows.pop_first();
        }
    }
}

impl Recent {
    pub(crate) fn new(at: Ticks) -> Self {
        Self {
            hosts: HashMap::new(),
            last_slot: None,
            since: None,
            at,
        }
    }

    /// Folds one committed frame in.
    pub(crate) fn apply(&mut self, frame: &Frame) {
        let at = frame.arrival;
        match &frame.record {
            Record::Watch(hosts) => {
                let mut previous = std::mem::take(&mut self.hosts);
                for h in hosts {
                    self.hosts
                        .entry(h.key.clone())
                        .or_insert_with(|| previous.remove(&h.key).unwrap_or_default());
                }
            }
            Record::Observed(o) if o.effect == Effect::Rise => self.rise(&o.host, at),
            Record::Digest(d) => {
                self.last_slot = Some(d.slot);
                // The digest is already decided. Its committed arrival
                // ages out idle hosts' history on replay as well as live.
                for h in self.hosts.values_mut() {
                    h.prune(at, self.at);
                }
            }
            Record::Identity(_) => {
                self.since.get_or_insert(at);
            }
            // A page is one collection gap, counted when it pages; the held
            // reports before it were never counted.
            // A flag page is the one warning its held flags make.
            Record::GapPages(pages) => {
                let start = latest_slot(at, self.at);
                for p in pages {
                    let Principal::Host(host) = p.key.subject() else {
                        continue;
                    };
                    if let Some(h) = self.hosts.get_mut(host) {
                        h.paged(p, start);
                        h.prune(at, self.at);
                    }
                }
            }
            Record::Post(p) => self.post(frame, p),
            _ => {}
        }
    }

    /// Folds one committed post in.
    fn post(&mut self, frame: &Frame, p: &crate::record::Post) {
        let at = frame.arrival;
        let Outcome::Accepted { detail, .. } = &p.outcome else {
            return;
        };
        // An enrolling post starts its host's history.
        let h = if p.enrolled.is_some() {
            self.hosts.entry(p.host.clone()).or_default()
        } else {
            let Some(h) = self.hosts.get_mut(&p.host) else {
                return;
            };
            h
        };
        let class = p.class();
        let slot = latest_slot(at, self.at);
        if let Some(q) = &p.client
            && !q.opened.is_empty()
        {
            h.windows.entry(slot).or_default().openings(&q.opened);
        }
        h.settled(&frame.dedup, slot);
        match &**detail {
            Detail::Heartbeat { fresh, drained, .. } => {
                if *fresh {
                    h.last_fresh = Some(at);
                }
                if drained.is_some() {
                    let window = h.windows.entry(slot).or_default();
                    window.drains = window.drains.saturating_add(1);
                }
            }
            Detail::Events(verdicts) => {
                let start = latest_slot(at, self.at);
                for (i, v) in verdicts.iter().enumerate() {
                    let Verdict::New(e) = v else { continue };
                    if let Some(what) = What::held_warning(e) {
                        let key = Key::new(Principal::Host(p.host.clone()), what);
                        let n = h.held.entry(key_bytes(&key).to_vec()).or_default();
                        *n = n.saturating_add(1);
                    }
                    if e.kind.disposition() == Disposition::Store {
                        continue;
                    }
                    let window = h.windows.entry(start).or_default();
                    match e.kind.disposition() {
                        Disposition::Alert(severity) if rules::quieted(class, severity) => {
                            let n = window.quieted.entry(e.kind.code()).or_default();
                            *n = n.saturating_add(1);
                        }
                        _ => window.count(e.kind),
                    }
                    if let Some(label) = &e.threat {
                        window.logon(e.kind, label, e.id == rules::RECONNECT);
                    }
                    if e.kind == Kind::DefenderPlatformUpdate
                        && let Some(version) = &e.threat
                        && window.updates.len() < UPDATES_MAX
                    {
                        window.updates.insert(version.chars().take(KEPT).collect());
                    }
                    if e.kind == Kind::DefenderStrengthened
                        && let Some(threat) = &e.threat
                    {
                        window.strengthen(threat);
                    }
                    if e.kind == Kind::KnownLsassAccess
                        && let Some(threat) = &e.threat
                    {
                        window.lsass(threat);
                    }
                    if e.kind == Kind::LogCleared {
                        window.keep_clear(at, || clear(at, e.id, p.body.events().get(i)));
                    }
                    if e.kind == Kind::AuditPolicyAdded {
                        window.keep_audit(at, || audit(at, p.body.events().get(i)));
                    }
                }
            }
        }
        h.prune(at, self.at);
    }

    /// A class rise of `host` stored at `at`, counted in its window.
    fn rise(&mut self, host: &str, at: Ticks) {
        if let Some(h) = self.hosts.get_mut(host) {
            let window = h.windows.entry(latest_slot(at, self.at)).or_default();
            window.rises = window.rises.saturating_add(1);
            h.prune(at, self.at);
        }
    }

    /// Empties `host`'s history: a watch gave the host to another node.
    pub(crate) fn forget(&mut self, host: &str) {
        if let Some(h) = self.hosts.get_mut(host) {
            *h = HostRecent::default();
        }
    }

    /// The latest committed watch's host keys, including hosts yet to post.
    pub(crate) fn watched(&self) -> impl Iterator<Item = &str> {
        self.hosts.keys().map(String::as_str)
    }

    /// The slot a digest is due for at `at`, with how many slots before it
    /// went without one. With no digest stored yet, the first is the first
    /// slot after the publication identity was stored; none before that.
    ///
    /// The anchor (the last digest's slot, or before any the slot the
    /// identity was stored in) lying ahead of the clock means the clock was
    /// set back past it: a digest is due for the current slot at once,
    /// with none counted as skipped, and the stored slot then follows the
    /// clock. A date can so get a second digest; a missing one would be
    /// worse, leaving a day's counts in no digest of the history. The
    /// skipped count runs from the anchor, so after such a correction it can
    /// include dates an earlier digest already covered.
    pub(crate) fn due(&self, at: Ticks) -> Option<(Ticks, u32)> {
        let slot = latest_slot(at, self.at);
        let anchor = self
            .last_slot
            .or_else(|| self.since.map(|t| latest_slot(t, self.at)))?;
        if anchor > at {
            return Some((slot, 0));
        }
        // Equality stays covered by the anchor, matching the inclusive
        // edge of the other deadlines. Only a strictly later slot is due.
        (slot > anchor).then(|| {
            // Count current schedule slots strictly between the anchor and
            // this slot. A stored slot can predate a schedule change.
            let skipped = (slot.abs_diff(latest_slot(anchor, self.at)) / DAY.unsigned_abs())
                .saturating_sub(1);
            (slot, u32::try_from(skipped).unwrap_or(u32::MAX))
        })
    }

    /// Every host of the latest committed watch for a digest at `slot`,
    /// each once, in byte order of display name then key. Log clears are
    /// allocated in that order until [`CLEARS_TOTAL`] runs out. `look`
    /// supplies what this history does not hold. Versions are compared
    /// among the hosts that are not silent and have a current heartbeat.
    pub(crate) fn hosts(&self, slot: Ticks, look: impl Fn(&str) -> Look) -> Vec<HostDigest> {
        fn eligible(l: &Look) -> Option<&Versions> {
            l.versions.as_ref().filter(|_| !l.silent)
        }
        let mut watched: Vec<(Look, &str)> = self.watched().map(|k| (look(k), k)).collect();
        watched.sort_unstable_by(|(a, ka), (b, kb)| (&a.name, ka).cmp(&(&b.name, kb)));
        let mut fleet = lag::Fleet::default();
        for (l, _) in &watched {
            if let Some(v) = eligible(l) {
                fleet.include(v);
            }
        }
        let mut room = CLEARS_TOTAL;
        let mut audit_room = AUDITS_TOTAL;
        let mut strength_room = STRENGTHENED_TOTAL;
        let mut lsass_room = crate::asr::KNOWN_TOTAL;
        let mut uncleared_room = UNCLEARED_TOTAL;
        watched
            .iter()
            .map(|(l, k)| {
                let rooms = Rooms {
                    clears: room,
                    audits: audit_room,
                    strengthened: strength_room,
                    lsass: lsass_room,
                    uncleared: uncleared_room,
                };
                let mut host = self.host(k, slot, l, rooms);
                room -= host.clears.len();
                audit_room -= host.audits.len();
                strength_room -= host.strengthened.len();
                lsass_room -= host.lsass.len();
                uncleared_room -= host.uncleared.len();
                if let Some(v) = eligible(l) {
                    host.lag = fleet.lag(v);
                }
                host
            })
            .collect()
    }

    /// One host's part of the digest for a scheduled `slot`. `rooms` are
    /// the remaining allowances across the digest.
    fn host(&self, host: &str, slot: Ticks, look: &Look, rooms: Rooms) -> HostDigest {
        let Rooms {
            clears: clear_room,
            audits: audit_room,
            strengthened: strength_room,
            lsass: lsass_room,
            uncleared: uncleared_room,
        } = rooms;
        let h = self.hosts.get(host);
        let window = h.and_then(|h| h.windows.get(&previous_slot(slot)));
        let counts = window
            .into_iter()
            .flat_map(|w| &w.counts)
            .filter_map(|(&code, &n)| {
                Some((Kind::from_code(code)?, u32::try_from(n).unwrap_or(u32::MAX)))
            })
            .collect();
        let (clears, more_clears) = window.map_or((Vec::new(), 0), |w| w.clear_rows(clear_room));
        let n = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
        let audits: Vec<AuditRow> = window
            .into_iter()
            .flat_map(|w| &w.audits)
            .take(audit_room)
            .cloned()
            .collect();
        let added = window
            .and_then(|w| w.counts.get(&Kind::AuditPolicyAdded.code()))
            .copied()
            .unwrap_or(0);
        let more_audits = n(added.saturating_sub(u64::try_from(audits.len()).unwrap_or(u64::MAX)));
        let (strengthened, more_strengthened) =
            window.map_or((Vec::new(), 0), |w| w.strengthened(strength_room));
        let (lsass, more_lsass) = window.map_or((Vec::new(), 0), |w| w.lsass_rows(lsass_room));
        let (uncleared, more_uncleared) = look.uncleared(uncleared_room);
        let rows = |of: fn(&Window) -> &BTreeMap<String, (u64, u64)>| {
            window
                .into_iter()
                .flat_map(of)
                .map(|(account, &(logons, reconnects))| StaffRow {
                    account: account.clone(),
                    logons: n(logons),
                    reconnects: n(reconnects),
                })
                .collect()
        };
        HostDigest {
            host: host.to_owned(),
            class: look.class,
            quieted: window
                .into_iter()
                .flat_map(|w| &w.quieted)
                .filter_map(|(&code, &v)| Some((Kind::from_code(code)?, n(v))))
                .collect(),
            openings: window
                .into_iter()
                .flat_map(|w| &w.openings)
                .filter_map(|(&code, &v)| Some((StateRule::from_code(code)?, n(v))))
                .collect(),
            last_fresh: h.and_then(|h| h.last_fresh),
            silent: look.silent,
            state: look.state.clone(),
            events: counts,
            clears,
            more_clears,
            staff: rows(|w| &w.staff),
            known: rows(|w| &w.known),
            updates: window
                .into_iter()
                .flat_map(|w| &w.updates)
                .cloned()
                .collect(),
            gaps: window
                .into_iter()
                .flat_map(|w| &w.gaps)
                .map(|(channel, &(count, longest))| GapRow {
                    channel: channel.chars().take(KEPT).collect(),
                    count: n(count),
                    longest,
                })
                .collect(),
            more_gaps: n(window.map_or(0, |w| w.more_gaps)),
            lag: lag::Lag::default(),
            rises: n(window.map_or(0, |w| w.rises)),
            audits,
            more_audits,
            drains: n(window.map_or(0, |w| w.drains)),
            strengthened,
            more_strengthened,
            lsass,
            more_lsass,
            uncleared,
            more_uncleared,
        }
    }
}

/// What a host's digest may still list of the allowances across the digest.
#[derive(Clone, Copy)]
struct Rooms {
    clears: usize,
    audits: usize,
    strengthened: usize,
    lsass: usize,
    uncleared: usize,
}

/// The characters of a field a digest keeps. Bounds the digest record.
/// The renderer shows fewer ([`crate::text::SHOWN`], asserted there), so a
/// cut value still shows as cut.
pub(crate) const KEPT: usize = 201;

/// Journal bytes per clear at the cut: arrival and ID, then three optional
/// strings (a tag, a u32 byte length and up to four UTF-8 bytes per char).
/// Tested against [`Frame::encode`].
const CLEAR_MAX_BYTES: usize = 16 + 3 * (1 + 4 + 4 * KEPT);

fn clear(arrival: Ticks, id: u64, event: Option<&serde_json::Value>) -> Clear {
    let get = |name: &str| {
        event
            .and_then(|e| rules::field(e, name))
            .map(|v| v.chars().take(KEPT).collect())
    };
    Clear {
        arrival,
        id,
        user: get("SubjectUserName"),
        channel: get("Channel"),
        backup: get("BackupPath"),
    }
}

/// Journal bytes per audit row at the cut: arrival, then four strings (a
/// u32 byte length and up to four UTF-8 bytes per char). Tested against
/// [`Frame::encode`].
const AUDIT_MAX_BYTES: usize = 8 + 4 * (4 + 4 * KEPT);

/// Journal bytes per alert not cleared at the most: a pool's, with its key
/// and rule codes, its bounded `guid`, the live flag, the time and its bounded
/// name (a tag and a u32 byte length each where a string or an optional is).
/// An unreadable channel's has one bounded value and less than this beside
/// it. Tested against [`Frame::encode`].
const UNCLEARED_MAX_BYTES: usize =
    (1 + 1 + 4 + rules::THREAT_MAX_BYTES + 1) + 8 + (1 + 4 + rules::THREAT_MAX_BYTES);

/// An addition's row from its stored event. The classifier required each
/// field once, so a missing one only reads empty on a record that broke
/// that. Subjects are trimmed before the cut, so padding cannot push out
/// the name the classifier found non-blank; the changes are normalized
/// whole ([`settings::audit_changes`]), so no token is cut.
fn audit(arrival: Ticks, event: Option<&serde_json::Value>) -> AuditRow {
    let get = |name: &str| event.and_then(|e| rules::field(e, name)).unwrap_or("");
    let cut = |v: &str| v.chars().take(KEPT).collect();
    AuditRow {
        arrival,
        user: cut(get("SubjectUserName").trim()),
        domain: cut(get("SubjectDomainName").trim()),
        subcategory: cut(get("SubcategoryGuid")),
        changes: cut(&settings::audit_changes(get("AuditPolicyChanges"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::TICKS_PER_HOUR;

    const H: Ticks = TICKS_PER_HOUR;

    /// A server with nothing looked up.
    fn look() -> Look {
        Look {
            name: String::new(),
            class: Class::Server,
            silent: false,
            state: None,
            versions: None,
            uncleared: Vec::new(),
        }
    }

    fn servers(v: &[&str]) -> Vec<crate::record::Watched> {
        v.iter()
            .map(|s| crate::record::Watched::legacy(s, Class::Server))
            .collect()
    }

    /// The latest slot on the default schedule.
    fn latest_slot(t: Ticks) -> Ticks {
        super::latest_slot(t, AT)
    }

    #[test]
    fn a_configured_slot_moves_the_schedule() {
        let r = Recent {
            last_slot: Some(AT),
            ..Recent::new(18 * H)
        };
        // Under the new schedule the next slot is 18:00 the same day.
        assert_eq!(r.due(17 * H), None);
        assert_eq!(r.due(18 * H), Some((18 * H, 0)));
        // A day later, the 18:00 slot of the first day counts as missed.
        assert_eq!(r.due(DAY + 18 * H), Some((DAY + 18 * H, 1)));
        assert_eq!(super::latest_slot(DAY + 17 * H, 18 * H), 18 * H);
    }

    #[test]
    fn slots_fall_at_six_utc() {
        assert_eq!(latest_slot(AT), AT);
        assert_eq!(latest_slot(AT - 1), AT - DAY);
        assert_eq!(latest_slot(AT + 23 * H), AT);
    }

    #[test]
    fn slot_arithmetic_saturates_at_the_tick_boundaries() {
        assert_eq!(latest_slot(Ticks::MIN), Ticks::MIN);
        assert_eq!(previous_slot(Ticks::MIN), Ticks::MIN);

        let at = Ticks::MIN + 2 * DAY;
        let slot = latest_slot(at);
        assert!(slot > Ticks::MIN && slot <= at);
        let due = Recent {
            last_slot: Some(Ticks::MIN),
            ..Recent::default()
        }
        .due(at);
        assert_eq!(due.map(|(due, _)| due), Some(slot));

        let slot = latest_slot(Ticks::MAX);
        assert!(Ticks::MAX - slot < DAY);
    }

    #[test]
    fn the_first_slot_follows_the_start_and_missed_ones_are_counted() {
        let mut r = Recent::default();
        assert_eq!(r.due(AT + DAY), None);
        r.since = Some(AT + H);
        assert_eq!(r.due(AT + H), None);
        assert_eq!(r.due(AT + DAY), Some((AT + DAY, 0)));
        // Restarts do not move the baseline; a first slot missed counts.
        assert_eq!(r.due(AT + 2 * DAY + H), Some((AT + 2 * DAY, 1)));
        r.last_slot = Some(AT + DAY);
        assert_eq!(r.due(AT + DAY + H), None);
        assert_eq!(r.due(AT + 4 * DAY + H), Some((AT + 4 * DAY, 2)));
    }

    #[test]
    fn a_clock_set_back_past_the_last_digest_gets_one_at_once() {
        let mut r = Recent {
            since: Some(AT + H),
            last_slot: Some(AT + 100 * DAY),
            ..Recent::default()
        };
        // Set back to before that slot: due now, nothing skipped.
        assert_eq!(r.due(AT + 3 * DAY + H), Some((AT + 3 * DAY, 0)));
        // Within the same slot, or after it: the usual rule.
        assert_eq!(r.due(AT + 100 * DAY + H), None);
        r.last_slot = Some(AT + 3 * DAY);
        assert_eq!(r.due(AT + 3 * DAY + 2 * H), None);
        assert_eq!(r.due(AT + 4 * DAY), Some((AT + 4 * DAY, 0)));
    }

    #[test]
    fn skipped_slots_follow_the_current_schedule_after_an_old_slot() {
        let mut r = Recent {
            last_slot: Some(AT - H),
            ..Recent::default()
        };
        assert_eq!(r.due(AT), Some((AT, 0)));
        assert_eq!(r.due(AT + DAY), Some((AT + DAY, 1)));
        r.last_slot = Some(AT + H);
        assert_eq!(r.due(AT + H), None);
        assert_eq!(r.due(AT + DAY), Some((AT + DAY, 0)));
    }

    fn rooms(clears: usize, audits: usize) -> Rooms {
        Rooms {
            clears,
            audits,
            strengthened: STRENGTHENED_TOTAL,
            lsass: crate::asr::KNOWN_TOTAL,
            uncleared: UNCLEARED_TOTAL,
        }
    }

    #[test]
    fn silent_hosts_neither_set_the_newest_version_nor_lag() {
        let mut r = Recent::default();
        for k in ["1", "2", "3"] {
            r.hosts.entry(k.to_owned()).or_default();
        }
        let hosts = r.hosts(AT, |k| Look {
            silent: k != "2",
            versions: Some(Versions {
                reporter: Some(("r".to_owned(), k.to_owned())),
                tailscale: Some(k.to_owned()),
            }),
            ..look()
        });
        assert_eq!(hosts.len(), 3);
        assert!(hosts.iter().all(|host| host.lag.is_empty()));
    }

    #[test]
    fn known_lsass_accesses_are_listed_up_to_the_caps_and_all_counted() {
        use crate::asr::{KNOWN_MAX, KNOWN_TOTAL};
        let mut r = Recent::default();
        // More hosts than the digest has room for, each with more programs
        // than a host lists, the first program twice.
        let hosts = KNOWN_TOTAL / KNOWN_MAX + 1;
        for h in 0..hosts {
            let window = r
                .hosts
                .entry(format!("h{h}"))
                .or_default()
                .windows
                .entry(AT)
                .or_default();
            for i in (0..KNOWN_MAX + 2).chain([0]) {
                window.count(Kind::KnownLsassAccess);
                window.lsass(&format!("p{i:02}"));
            }
        }
        let mut out = r.hosts(AT + DAY, |_| look());
        out.sort_by(|a, b| a.host.cmp(&b.host));
        let small = |n: usize| u32::try_from(n).expect("small");
        for host in &out[..hosts - 1] {
            assert_eq!(host.lsass.len(), KNOWN_MAX);
            assert_eq!(
                (host.lsass[0].access.as_str(), host.lsass[0].count),
                ("p00", 2)
            );
            assert_eq!(host.more_lsass, 2);
        }
        assert!(out[hosts - 1].lsass.is_empty());
        assert_eq!(out[hosts - 1].more_lsass, small(KNOWN_MAX + 3));
    }

    #[test]
    fn strengthened_settings_are_counted_and_listed_by_setting() {
        use crate::{
            content::EventFacts,
            record::{Dedup, Post},
        };
        let fact = |n: u8, threat: &str| {
            Verdict::New(EventFacts {
                identity: [n; 32],
                kind: Kind::DefenderStrengthened,
                threat: Some(threat.to_owned()),
                channel: "Microsoft-Windows-Windows Defender/Operational".to_owned(),
                provider: "Microsoft-Windows-Windows Defender".to_owned(),
                id: 5007,
            })
        };
        let a = "hklm\\software\\microsoft\\windows defender\\a = 1";
        let b = "hklm\\software\\microsoft\\windows defender\\b = 1";
        let mut r = Recent::default();
        r.apply(&Frame {
            seq: 0,
            arrival: 0,
            record: Record::Watch(servers(&["qa"])),
            dedup: Dedup::default(),
        });
        let mut verdicts = vec![fact(1, b), fact(2, a), fact(3, b)];
        // More settings than a host lists: the rest are counted.
        let others: Vec<String> = (0..STRENGTHENED_MAX)
            .map(|i| format!("hklm\\software\\microsoft\\windows defender\\x{i:02} = 1"))
            .collect();
        for (i, t) in others.iter().enumerate() {
            verdicts.push(fact(u8::try_from(10 + i).expect("small"), t));
        }
        r.apply(&Frame {
            seq: 1,
            arrival: H,
            record: Record::Post(Post {
                host: "qa".to_owned(),
                endpoint: crate::content::Endpoint::Events,
                digest: [0; 32],
                outcome: Outcome::Accepted {
                    id: "e".to_owned(),
                    reused: false,
                    findings: Vec::new(),
                    detail: Box::new(Detail::Events(verdicts)),
                },
                body: b"{}".to_vec().into(),
                client: None,
                enrolled: None,
            }),
            dedup: Dedup::default(),
        });
        let report = r.host("qa", AT, &look(), rooms(CLEARS_MAX, AUDITS_MAX));
        let total = u32::try_from(3 + STRENGTHENED_MAX).expect("small");
        assert_eq!(report.events, vec![(Kind::DefenderStrengthened, total)]);
        assert_eq!(report.strengthened.len(), STRENGTHENED_MAX);
        assert_eq!(
            report.strengthened[..2],
            [
                StrengthRow {
                    setting: a.to_owned(),
                    count: 1
                },
                StrengthRow {
                    setting: b.to_owned(),
                    count: 2
                },
            ]
        );
        // Two settings found no room: their events are the rest.
        assert_eq!(report.more_strengthened, 2);
        // The cap across the digest cuts rows, and counts what it cut.
        let mut cut = rooms(CLEARS_MAX, AUDITS_MAX);
        cut.strengthened = 1;
        let report = r.host("qa", AT, &look(), cut);
        assert_eq!(report.strengthened.len(), 1);
        assert_eq!(report.more_strengthened, total - 1);
    }

    #[test]
    fn a_posted_audit_addition_is_counted_and_listed_from_its_body() {
        use crate::{
            content::EventFacts,
            record::{Dedup, Post},
        };
        let fact = |n: u8, kind| {
            Verdict::New(EventFacts {
                identity: [n; 32],
                kind,
                threat: None,
                channel: "Security".to_owned(),
                provider: "Microsoft-Windows-Security-Auditing".to_owned(),
                id: 4719,
            })
        };
        let body = serde_json::json!({"events": [
            {"fields": [["SubjectUserName", "Administrator"]]},
            {"fields": [
                ["SubjectUserName", "Administrator"],
                ["SubjectDomainName", "DB"],
                ["SubcategoryGuid", "{0CCE9224-69AE-11D9-BED3-505054503030}"],
                ["AuditPolicyChanges", "%%8449, %%8451"],
            ]},
        ]});
        let mut r = Recent::default();
        r.apply(&Frame {
            seq: 0,
            arrival: 0,
            record: Record::Watch(servers(&["qa"])),
            dedup: Dedup::default(),
        });
        r.apply(&Frame {
            seq: 1,
            arrival: H,
            record: Record::Post(Post {
                host: "qa".to_owned(),
                endpoint: crate::content::Endpoint::Events,
                digest: [0; 32],
                outcome: Outcome::Accepted {
                    id: "e".to_owned(),
                    reused: false,
                    findings: Vec::new(),
                    // The list's index is the body's: the removal first.
                    detail: Box::new(Detail::Events(vec![
                        fact(1, Kind::AuditPolicyChanged),
                        fact(2, Kind::AuditPolicyAdded),
                    ])),
                },
                body: body.to_string().into_bytes().into(),
                client: None,
                enrolled: None,
            }),
            dedup: Dedup::default(),
        });
        let report = r.host("qa", AT, &look(), rooms(CLEARS_MAX, AUDITS_MAX));
        assert_eq!(
            report.events,
            vec![(Kind::AuditPolicyChanged, 1), (Kind::AuditPolicyAdded, 1)]
        );
        assert_eq!(
            report.audits,
            vec![AuditRow {
                arrival: H,
                user: "Administrator".to_owned(),
                domain: "DB".to_owned(),
                subcategory: "{0CCE9224-69AE-11D9-BED3-505054503030}".to_owned(),
                changes: "%%8449,%%8451".to_owned(),
            }]
        );
        assert_eq!(report.more_audits, 0);
    }

    #[test]
    fn counted_kinds_count_and_stored_only_kinds_do_not() {
        use crate::{
            content::EventFacts,
            record::{Dedup, Post},
        };
        let fact = |n: u8, kind| {
            Verdict::New(EventFacts {
                identity: [n; 32],
                kind,
                threat: None,
                channel: "c".to_owned(),
                provider: "p".to_owned(),
                id: 1,
            })
        };
        let update = |n: u8, version: &str| {
            Verdict::New(EventFacts {
                identity: [n; 32],
                kind: Kind::DefenderPlatformUpdate,
                threat: Some(version.to_owned()),
                channel: "c".to_owned(),
                provider: "p".to_owned(),
                id: 5007,
            })
        };
        let mut r = Recent::default();
        r.apply(&Frame {
            seq: 0,
            arrival: 0,
            record: Record::Watch(servers(&["qa"])),
            dedup: Dedup::default(),
        });
        r.apply(&Frame {
            seq: 1,
            arrival: H,
            record: Record::Post(Post {
                host: "qa".to_owned(),
                endpoint: crate::content::Endpoint::Events,
                digest: [0; 32],
                outcome: Outcome::Accepted {
                    id: "e".to_owned(),
                    reused: false,
                    findings: Vec::new(),
                    detail: Box::new(Detail::Events(vec![
                        fact(1, Kind::IpBanBlockRule),
                        fact(2, Kind::IpBanBlockRule),
                        fact(3, Kind::DefenderBookkeeping),
                        fact(4, Kind::LogonExcluded),
                        update(5, "4.18.3.4-0"),
                        update(6, "4.18.3.4-0"),
                        update(7, "4.18.1.2-0"),
                    ])),
                },
                body: b"{}".to_vec().into(),
                client: None,
                enrolled: None,
            }),
            dedup: Dedup::default(),
        });
        let report = r.host("qa", AT, &look(), rooms(CLEARS_MAX, AUDITS_MAX));
        assert_eq!(
            report.events,
            vec![
                (Kind::IpBanBlockRule, 2),
                (Kind::DefenderBookkeeping, 1),
                (Kind::DefenderPlatformUpdate, 3)
            ]
        );
        // Each version once, in byte order.
        assert_eq!(report.updates, vec!["4.18.1.2-0", "4.18.3.4-0"]);
    }

    #[test]
    fn brief_gaps_use_the_whole_channel_before_cutting_rows() {
        use crate::time::TICKS_PER_MINUTE;
        let prefix = "a".repeat(KEPT);
        let gap = |channel: String, minutes| crate::record::Resolved {
            key: Key::new(
                Principal::Host("srv002".to_owned()),
                What::unreadable(channel).expect("gap"),
            ),
            start: 0,
            deadline: H,
            after: minutes * TICKS_PER_MINUTE,
        };
        for order in [[("b", 1), ("c", 5)], [("c", 5), ("b", 1)]] {
            let mut r = Recent::default();
            let window = r
                .hosts
                .entry("srv002".to_owned())
                .or_default()
                .windows
                .entry(AT)
                .or_default();
            for (suffix, minutes) in order {
                window.brief_gaps(&[gap(format!("{prefix}{suffix}"), minutes)]);
            }
            for i in 0..7 {
                window.brief_gaps(&[gap(format!("z{i}"), 2)]);
            }
            let report = r.host("srv002", AT + DAY, &look(), rooms(CLEARS_MAX, AUDITS_MAX));
            assert_eq!(report.gaps.len(), GAPS_MAX);
            assert_eq!(report.more_gaps, 1);
            for (row, minutes) in report.gaps.iter().zip([1, 5]) {
                assert_eq!(row.channel, prefix);
                assert_eq!((row.count, row.longest), (1, minutes * TICKS_PER_MINUTE));
            }
            assert_eq!(report.gaps.last().expect("last").channel, "z5");
        }
    }

    fn logon(kind: Kind, n: u8, id: u64, account: &str) -> Verdict {
        Verdict::New(crate::content::EventFacts {
            identity: [n; 32],
            kind,
            threat: Some(account.to_owned()),
            channel: "Security".to_owned(),
            provider: "Microsoft-Windows-Security-Auditing".to_owned(),
            id,
        })
    }

    fn logons(seq: u64, verdicts: Vec<Verdict>) -> Frame {
        Frame {
            seq,
            arrival: H,
            record: Record::Post(crate::record::Post {
                host: "srv002".to_owned(),
                endpoint: crate::content::Endpoint::Events,
                digest: [0; 32],
                outcome: Outcome::Accepted {
                    id: "e".to_owned(),
                    reused: false,
                    findings: Vec::new(),
                    detail: Box::new(Detail::Events(verdicts)),
                },
                body: b"{}".to_vec().into(),
                client: None,
                enrolled: None,
            }),
            dedup: Dedup::default(),
        }
    }

    #[test]
    fn a_watched_host_keeps_every_logon_label_across_a_config_reload() {
        let mut r = Recent::default();
        for (seq, labels) in [(0, 0..100), (2, 100..101)] {
            r.apply(&Frame {
                seq,
                arrival: H,
                record: Record::Watch(servers(&["srv002"])),
                dedup: Dedup::default(),
            });
            let mut events = Vec::new();
            for i in labels {
                events.push(logon(Kind::StaffLogon, i, 4624, &format!(r"R\user{i:03}")));
                events.push(logon(
                    Kind::KnownLogon,
                    i + 101,
                    4778,
                    &format!(r"R\adm from 192.0.2.{i}"),
                ));
            }
            r.apply(&logons(seq + 1, events));
        }
        let report = r.host("srv002", AT, &look(), rooms(CLEARS_MAX, AUDITS_MAX));
        assert_eq!(report.staff.len(), 101);
        assert_eq!(report.known.len(), 101);
        assert_eq!(report.staff[100].account, r"R\user100");
        assert!(
            report
                .known
                .iter()
                .any(|row| row.account == r"R\adm from 192.0.2.100")
        );
    }

    #[test]
    fn staff_logons_count_per_account_with_reconnects_apart() {
        let staff = |n, id, account: &str| logon(Kind::StaffLogon, n, id, account);
        let mut r = Recent::default();
        r.apply(&Frame {
            seq: 0,
            arrival: 0,
            record: Record::Watch(servers(&["srv002"])),
            dedup: Dedup::default(),
        });
        r.apply(&logons(
            1,
            vec![
                staff(1, 4624, "R\\userb"),
                staff(2, 4778, "R\\userb"),
                staff(3, 4778, "R\\userb"),
                staff(4, 4624, "R\\ops"),
                logon(Kind::KnownLogon, 5, 4778, "R\\adm from 192.0.2.5"),
            ],
        ));
        let report = r.host("srv002", AT, &look(), rooms(CLEARS_MAX, AUDITS_MAX));
        assert_eq!(
            report.events,
            vec![(Kind::StaffLogon, 4), (Kind::KnownLogon, 1)]
        );
        assert_eq!(report.known.len(), 1);
        assert_eq!(report.known[0].reconnects, 1);
        let row = |account: &str, logons, reconnects| StaffRow {
            account: account.to_owned(),
            logons,
            reconnects,
        };
        assert_eq!(
            report.staff,
            vec![row("R\\ops", 1, 0), row("R\\userb", 1, 2)]
        );
    }

    #[test]
    fn windows_follow_arrival_time_when_the_clock_goes_back() {
        use crate::record::{Dedup, Digest, Post};

        let mut r = Recent::default();
        let body = br#"{"id":"e","host":"qa","sent":"2026-12-10T20:14:05Z","sender":"s","events":[{"channel":"Security","provider":"Microsoft-Windows-Eventlog","id":1102,"record":1,"time":"2026-12-10T20:14:03Z","level":4,"fields":[]}]}"#;
        let prepared = crate::content::prepare(
            crate::content::Endpoint::Events,
            &crate::json::parse_object(body).expect("object"),
            &crate::site::HostRules::default(),
        );
        let crate::content::Prepared::Accepted(a) = prepared else {
            panic!("accepted")
        };
        let new: Vec<Verdict> = a.events.into_iter().flatten().map(Verdict::New).collect();
        let watch = |seq, arrival, hosts| Frame {
            seq,
            arrival,
            record: Record::Watch(hosts),
            dedup: Dedup::default(),
        };
        r.apply(&watch(0, 0, servers(&["qa"])));
        let frame = |seq: u64, arrival: Ticks| Frame {
            seq,
            arrival,
            record: Record::Post(Post {
                host: "qa".to_owned(),
                endpoint: crate::content::Endpoint::Events,
                digest: [0; 32],
                outcome: Outcome::Accepted {
                    id: format!("e{seq}"),
                    reused: false,
                    findings: Vec::new(),
                    detail: Box::new(Detail::Events(new.clone())),
                },
                body: body.to_vec().into(),
                client: None,
                enrolled: None,
            }),
            dedup: Dedup::default(),
        };
        for (seq, at) in [(1, 0), (2, 36 * H), (3, 12 * H), (4, 66 * H)] {
            r.apply(&frame(seq, at));
        }
        let starts: Vec<Ticks> = r.hosts["qa"].windows.keys().copied().collect();
        assert_eq!(starts, vec![AT, AT + DAY, AT + 2 * DAY]);
        let report = r.host("qa", AT + DAY, &look(), rooms(CLEARS_MAX, AUDITS_MAX));
        assert_eq!(report.events, vec![(Kind::LogCleared, 1)]);
        assert_eq!(report.clears[0].arrival, 12 * H);

        r.apply(&watch(5, 66 * H, servers(&["qa", "new"])));
        assert_eq!(r.hosts["qa"].windows.len(), 3);

        // The host stops posting. A daily digest drops expired history
        // while retaining entries exactly at the cutoff.
        let digest = |seq, arrival| Frame {
            seq,
            arrival,
            record: Record::Digest(Digest {
                slot: latest_slot(arrival),
                skipped: 0,
                unauthorized: 0,
                unauthorized_since: 0,
                hosts: Vec::new(),
            }),
            dedup: Dedup::default(),
        };
        r.apply(&digest(6, 66 * H + KEEP));
        assert_eq!(r.hosts["qa"].windows.len(), 1);
        assert_eq!(r.hosts["qa"].windows[&(AT + 2 * DAY)].clears.len(), 1);
        r.apply(&digest(7, AT + 5 * DAY));
        assert!(r.hosts["qa"].windows.is_empty());

        let at = AT + 5 * DAY;
        r.apply(&frame(8, at));
        assert_eq!(r.hosts["qa"].windows[&at].clears.len(), 1);
        r.apply(&watch(9, at, servers(&["new"])));
        r.apply(&frame(10, at));
        assert!(!r.hosts.contains_key("qa"));
        r.apply(&watch(11, at, servers(&["qa", "new"])));
        assert!(r.hosts["qa"].windows.is_empty());
    }

    #[test]
    fn clear_storm_keeps_the_earliest_details_and_counts_all_events() {
        let mut r = Recent::default();
        let h = r.hosts.entry("qa".to_owned()).or_default();
        let window = h.windows.entry(AT).or_default();
        for id in 0..CLEARS_MAX {
            window.count(Kind::LogCleared);
            window.keep_clear(AT + 1, || {
                clear(AT + 1, u64::try_from(id).expect("test ID"), None)
            });
        }
        window.count(Kind::LogCleared);
        window.keep_clear(AT + 1, || panic!("a later tie cannot replace a detail"));
        window.count(Kind::LogCleared);
        window.keep_clear(AT, || clear(AT, 1102, None));
        window.count(Kind::Logon);
        assert_eq!(window.clears.len(), CLEARS_MAX);
        assert_eq!(window.clears[0].arrival, AT);
        assert_eq!(window.clears[1].id, 0);
        assert_eq!(
            window.clears.last().expect("clear").id,
            u64::try_from(CLEARS_MAX - 2).expect("test ID")
        );

        let report = r.host("qa", AT + DAY, &look(), rooms(1, AUDITS_MAX));
        let total = u32::try_from(CLEARS_MAX + 2).expect("test count");
        assert!(report.events.contains(&(Kind::LogCleared, total)));
        assert!(report.events.contains(&(Kind::Logon, 1)));
        assert_eq!(report.clears.len(), 1);
        assert_eq!(report.more_clears, total - 1);
        assert!(
            r.host("qa", AT, &look(), rooms(1, AUDITS_MAX))
                .events
                .is_empty()
        );
    }

    #[test]
    fn a_cut_clear_encodes_to_exactly_its_byte_bound() {
        use crate::record::{Dedup, Digest};

        let long = "\u{1F600}".repeat(KEPT + 5);
        let event = serde_json::json!({"fields": [
            ["SubjectUserName", long],
            ["Channel", long],
            ["BackupPath", long],
        ]});
        let cut = clear(1, 1102, Some(&event));
        for field in [&cut.user, &cut.channel, &cut.backup] {
            let field = field.as_deref().expect("field kept");
            assert_eq!(field.chars().count(), KEPT);
            assert_eq!(field.len(), 4 * KEPT);
        }
        let encoded = |clears: Vec<Clear>| {
            let frame = Frame {
                seq: 1,
                arrival: 1,
                record: Record::Digest(Digest {
                    slot: AT,
                    skipped: 0,
                    unauthorized: 0,
                    unauthorized_since: 0,
                    hosts: vec![HostDigest {
                        host: "qa".to_owned(),
                        class: Class::Server,
                        quieted: Vec::new(),
                        openings: Vec::new(),
                        last_fresh: None,
                        silent: false,
                        state: None,
                        events: Vec::new(),
                        clears,
                        more_clears: 0,
                        staff: Vec::new(),
                        known: Vec::new(),
                        updates: Vec::new(),
                        gaps: Vec::new(),
                        more_gaps: 0,
                        lag: lag::Lag::default(),
                        rises: 0,
                        audits: Vec::new(),
                        more_audits: 0,
                        drains: 0,
                        strengthened: Vec::new(),
                        more_strengthened: 0,
                        lsass: Vec::new(),
                        more_lsass: 0,
                        uncleared: Vec::new(),
                        more_uncleared: 0,
                    }],
                }),
                dedup: Dedup::default(),
            };
            frame.encode(usize::MAX).expect("encodes").len()
        };
        assert_eq!(encoded(vec![cut]) - encoded(Vec::new()), CLEAR_MAX_BYTES);
    }

    #[test]
    fn a_cut_audit_row_encodes_to_exactly_its_byte_bound() {
        use crate::record::{Dedup, Digest};

        let long = "\u{1F600}".repeat(KEPT + 5);
        let event = serde_json::json!({"fields": [
            ["SubjectUserName", long],
            ["SubjectDomainName", long],
            ["SubcategoryGuid", long],
            ["AuditPolicyChanges", long],
        ]});
        let cut = audit(1, Some(&event));
        for field in [&cut.user, &cut.domain, &cut.subcategory, &cut.changes] {
            assert_eq!(field.chars().count(), KEPT);
            assert_eq!(field.len(), 4 * KEPT);
        }
        let encoded = |audits: Vec<AuditRow>| {
            let frame = Frame {
                seq: 1,
                arrival: 1,
                record: Record::Digest(Digest {
                    slot: AT,
                    skipped: 0,
                    unauthorized: 0,
                    unauthorized_since: 0,
                    hosts: vec![HostDigest {
                        host: "qa".to_owned(),
                        class: Class::Server,
                        quieted: Vec::new(),
                        openings: Vec::new(),
                        last_fresh: None,
                        silent: false,
                        state: None,
                        events: Vec::new(),
                        clears: Vec::new(),
                        more_clears: 0,
                        staff: Vec::new(),
                        known: Vec::new(),
                        updates: Vec::new(),
                        gaps: Vec::new(),
                        more_gaps: 0,
                        lag: lag::Lag::default(),
                        rises: 0,
                        audits,
                        // Keeps the audit layout for an empty list too.
                        more_audits: 1,
                        drains: 0,
                        strengthened: Vec::new(),
                        more_strengthened: 0,
                        lsass: Vec::new(),
                        more_lsass: 0,
                        uncleared: Vec::new(),
                        more_uncleared: 0,
                    }],
                }),
                dedup: Dedup::default(),
            };
            frame.encode(usize::MAX).expect("encodes").len()
        };
        assert_eq!(encoded(vec![cut]) - encoded(Vec::new()), AUDIT_MAX_BYTES);
    }

    fn uncleared(rule: StateRule, resource: &str, pool: Option<&str>) -> Uncleared {
        Uncleared {
            what: What::Resource {
                rule,
                resource: resource.to_owned(),
                live: true,
            },
            since: 1,
            pool: pool.map(str::to_owned),
        }
    }

    #[test]
    fn alerts_not_cleared_are_listed_critical_first_up_to_the_caps() {
        let mut r = Recent::default();
        let hosts = UNCLEARED_TOTAL / UNCLEARED_MAX + 1;
        for h in 0..hosts {
            r.hosts.entry(format!("h{h:02}")).or_default();
        }
        let warning =
            |i: usize| uncleared(StateRule::FilesystemFillWarning, &format!("/m{i:02}"), None);
        let critical = uncleared(StateRule::FilesystemUnread, "/z", None);
        let look = || Look {
            uncleared: (0..UNCLEARED_MAX)
                .map(warning)
                .chain([critical.clone()])
                .collect(),
            ..look()
        };
        let mut out = r.hosts(AT, |_| look());
        out.sort_by(|a, b| a.host.cmp(&b.host));
        let last = out.pop().expect("a host beyond the room");
        for h in &out {
            assert_eq!(h.uncleared.len(), UNCLEARED_MAX);
            assert_eq!(h.uncleared[..2], [critical.clone(), warning(0)]);
            assert_eq!(h.more_uncleared, 1);
        }
        assert!(last.uncleared.is_empty());
        assert_eq!(
            last.more_uncleared,
            u32::try_from(UNCLEARED_MAX + 1).expect("small")
        );
    }

    #[test]
    fn the_largest_alert_not_cleared_encodes_to_exactly_its_byte_bound() {
        use crate::record::{Dedup, Digest};

        let long = "x".repeat(rules::THREAT_MAX_BYTES);
        let mut r = Recent::default();
        r.hosts.entry("qa".to_owned()).or_default();
        let encoded = |rows: Vec<Uncleared>| {
            // One more than fits, so that the layout is the same without.
            let mut hosts = r.hosts(AT, |_| look());
            hosts[0].uncleared = rows;
            hosts[0].more_uncleared = 1;
            let digest = Digest {
                slot: AT,
                skipped: 0,
                unauthorized: 0,
                unauthorized_since: 0,
                hosts,
            };
            Frame {
                seq: 1,
                arrival: 1,
                record: Record::Digest(digest),
                dedup: Dedup::default(),
            }
            .encode(usize::MAX)
            .expect("encodes")
            .len()
        };
        let none = encoded(Vec::new());
        let pool = uncleared(StateRule::PoolUnhealthy, &long, Some(&long));
        assert_eq!(encoded(vec![pool]) - none, UNCLEARED_MAX_BYTES);
        let gap = Uncleared {
            what: What::unreadable(long).expect("a gap"),
            since: 1,
            pool: None,
        };
        assert!(encoded(vec![gap]) - none < UNCLEARED_MAX_BYTES);
    }

    #[test]
    fn audit_additions_are_listed_earliest_first_up_to_the_caps() {
        let row = |arrival| AuditRow {
            arrival,
            user: "Administrator".to_owned(),
            domain: "DB".to_owned(),
            subcategory: "{G}".to_owned(),
            changes: "%%8449".to_owned(),
        };
        let mut r = Recent::default();
        for (key, n) in [("a", AUDITS_MAX + 3), ("b", AUDITS_MAX)] {
            let window = r
                .hosts
                .entry(key.to_owned())
                .or_default()
                .windows
                .entry(AT)
                .or_default();
            // Out of order: the window keeps the earliest.
            for t in (0..n).rev() {
                window.count(Kind::AuditPolicyAdded);
                window.keep_audit(Ticks::try_from(t).expect("small"), || {
                    row(Ticks::try_from(t).expect("small"))
                });
            }
        }
        let a = r.host("a", AT + DAY, &look(), rooms(CLEARS_MAX, AUDITS_MAX));
        assert_eq!(a.audits.len(), AUDITS_MAX);
        assert_eq!(a.audits[0], row(0));
        assert_eq!(a.more_audits, 3);
        // The room left across the digest bounds the next host.
        let b = r.host("b", AT + DAY, &look(), rooms(CLEARS_MAX, 1));
        assert_eq!(b.audits, vec![row(0)]);
        assert_eq!(b.more_audits, u32::try_from(AUDITS_MAX - 1).expect("small"));
        // The kind is counted with the rest.
        assert_eq!(
            a.events,
            vec![(
                Kind::AuditPolicyAdded,
                u32::try_from(AUDITS_MAX + 3).expect("small")
            )]
        );
    }

    #[test]
    fn clears_are_allocated_by_display_name_then_key() {
        let mut r = Recent::default();
        for (key, n) in [("a", CLEARS_MAX), ("b", CLEARS_MAX), ("c", 1)] {
            let window = r
                .hosts
                .entry(key.to_owned())
                .or_default()
                .windows
                .entry(AT)
                .or_default();
            for id in 0..n {
                window.count(Kind::LogCleared);
                window.keep_clear(AT, || clear(AT, u64::try_from(id).expect("test ID"), None));
            }
        }
        for key in ["d", "e", "f", "g"] {
            let window = r
                .hosts
                .entry(key.to_owned())
                .or_default()
                .windows
                .entry(AT)
                .or_default();
            for id in 0..CLEARS_MAX {
                window.count(Kind::LogCleared);
                window.keep_clear(AT, || clear(AT, u64::try_from(id).expect("test ID"), None));
            }
        }
        // "c" is named first, "a" and "b" share a name and fall back to key.
        let name = |k: &str| match k {
            "c" => "A".to_owned(),
            "a" | "b" => "B".to_owned(),
            k => format!("C{k}"),
        };
        let hosts = r.hosts(AT + DAY, |k| Look {
            name: name(k),
            ..look()
        });
        let order: Vec<(&str, usize)> = hosts
            .iter()
            .map(|h| (h.host.as_str(), h.clears.len()))
            .collect();
        let spent: usize = order.iter().map(|&(_, n)| n).sum();
        assert_eq!(spent, CLEARS_TOTAL);
        assert_eq!(
            &order[..3],
            &[("c", 1), ("a", CLEARS_MAX), ("b", CLEARS_MAX)]
        );
        // The budget runs out inside "f"; "g" after it lists none.
        let f = CLEARS_TOTAL - 1 - 4 * CLEARS_MAX;
        assert_eq!(&order[5..], &[("f", f), ("g", 0)]);
        assert_eq!(
            hosts[5].more_clears,
            u32::try_from(CLEARS_MAX - f).expect("count")
        );
        assert_eq!(
            hosts[6].more_clears,
            u32::try_from(CLEARS_MAX).expect("count")
        );
    }
}
