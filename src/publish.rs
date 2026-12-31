//! What reaches the owner's phone (R6): ntfy messages, "publications",
//! derived from committed frames, and the in-memory log subscribers read
//! them from ([`Outbox`]).
//!
//! The store is the outbox. Every alerting decision is stored with its
//! frame (rules, dead-man, dedup, digest), and a frame's publications are a
//! function of those stored decisions alone: which alerts a frame shows,
//! in [`text::alerts`] order, grouped by the host they are about in order
//! of first appearance, cut into publications of at most [`PER`] alerts.
//! Within one publication, alerts whose lines are identical share one line
//! ending in how many they are ([`merged`]); that changes no membership.
//! Membership is fixed by counts, never by rendered length, so a later
//! kvakk that words an alert differently still puts it under the same id.
//! A digest renders as one publication per host plus one for kvakk itself,
//! cut the same way, but only for `kvakk --history` and the machines that
//! read the history ([`crate::claims::past`]): it never enters the outbox
//! ([`render`]).
//!
//! An id is 12 base62 characters of SHA-256 over the store's identity
//! ([`crate::record::Record::Identity`]), the frame's sequence number, the
//! subject and the chunk's index. The official app drops a message whose id
//! it already has, so the same frame published again after a restart is
//! harmless. A new store has a new identity and can reuse an id by chance.
//! A store restored from a backup and then written to again can also reuse
//! ids the phone has seen; that is accepted.
//!
//! The writer publishes after each commit; replay after a restart publishes
//! the retained frames again (within the [`Retention`] by kvakk's clock at
//! start, at most its cap; see [`Replay`]). In the log a publication ages
//! by elapsed time, never by the wall clock. There is no delivery cursor
//! in kvakk: the phone's
//! `since=<id>` says where it is, and the subscription replays from a
//! margin before it ([`crate::subscribe`]), so an alert committed just
//! before a crash reaches the phone when it reconnects. Pushing never waits
//! on a subscriber: each one reads the shared log at its own position.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    ops::Range,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio::sync::{oneshot, watch};
// Delivery's one monotonic clock, shared with subscribe.rs. In production it
// is std's. Under a paused test runtime it is the paused clock, but only on
// that runtime's threads: the store thread reads real time. A paused test
// must create, push to and read an outbox on one runtime, never compare a
// deadline the store thread stamped with paused time.
use tokio::time::Instant;

use crate::{
    contract::health_problem,
    record::{Frame, Principal, Record},
    rules::Severity,
    text,
    time::{
        SECONDS_PER_DAY, SECONDS_PER_MINUTE, Ticks, duration_from_ticks, ticks_from_seconds,
        unix_seconds,
    },
};

/// The one topic kvakk serves.
pub(crate) const TOPIC: &str = "alerts";

/// The ntfy event names kvakk sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventKind {
    Open,
    Keepalive,
    Message,
}

impl EventKind {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Keepalive => "keepalive",
            Self::Message => "message",
        }
    }
}

/// Alerts, or digest lines, per publication.
pub(crate) const PER: usize = 8;

/// The most UTF-8 bytes one rendered alert or digest line takes, marker
/// included. An alert can accumulate many individually bounded fields,
/// including repeated event fields. The stored event and the threat used
/// to decide its R5 key stay whole.
pub(crate) const LINE_MAX: usize = 16 * 1024;

/// Ends a line cut at [`LINE_MAX`].
const CUT: &str = " [alert cut at 16 KiB]";

/// A publication's title stays far below this: a configured host name, a
/// severity word and a part count.
const TITLE_ROOM: usize = 1024;

// One publication must fit one poll, or a poll could never move past it.
// serde_json escapes a control character as six bytes, the worst case.
const _: () = assert!(6 * (PER * (LINE_MAX + 1) + TITLE_ROOM) + 256 <= POLL_BYTES);

/// `line` cut to [`LINE_MAX`] bytes at a character boundary, with [`CUT`].
fn capped(line: String) -> String {
    capped_with(line, "")
}

/// `line` with `suffix` after it, the line cut (with [`CUT`]) so that the
/// whole stays within [`LINE_MAX`] bytes and the suffix is never cut.
fn capped_with(mut line: String, suffix: &str) -> String {
    let room = LINE_MAX - suffix.len();
    if line.len() > room {
        let mut end = room - CUT.len();
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
        line.push_str(CUT);
    }
    line.push_str(suffix);
    line
}

/// A message's alerts with identical lines merged: each distinct
/// (severity, text), compared whole before any cut, at its first
/// appearance with how many alerts share it. Only within one message, so
/// which alerts share a message, and its id, never depend on the wording.
fn merged<'a>(chunk: &[&'a text::Alert]) -> Vec<(&'a text::Alert, usize)> {
    let mut out: Vec<(&text::Alert, usize)> = Vec::new();
    for &a in chunk {
        match out
            .iter_mut()
            .find(|(b, _)| b.severity == a.severity && b.text == a.text)
        {
            Some((_, n)) => *n += 1,
            None => out.push((a, 1)),
        }
    }
    out
}

/// How long publications stay for replay by default.
const RETAIN_SECS: i64 = 7 * SECONDS_PER_DAY;
/// [`RETAIN_SECS`] as elapsed time, which is what the live log ages by.
#[cfg(test)]
const RETAIN: Duration = Duration::from_secs(RETAIN_SECS.unsigned_abs());
/// At most this many publications stay for replay by default.
const CAP: usize = 10_000;

/// The bounds of the receiver config's optional `[outbox]` table.
const RETAIN_DAYS_MAX: u32 = 90;
const CAP_MIN: usize = 1_000;
const CAP_MAX: usize = 50_000;

const _: () = {
    assert!(RETAIN_SECS % SECONDS_PER_DAY == 0);
    assert!(RETAIN_SECS > 0 && RETAIN_SECS <= 90 * SECONDS_PER_DAY);
    assert!(RETAIN_DAYS_MAX == 90);
    assert!(CAP_MIN <= CAP && CAP <= CAP_MAX);
    // A known id's margin is a small part of the smallest cap.
    assert!(MARGIN * 10 <= CAP_MIN as u64);
};

/// How long and how many publications stay for replay: the same policy
/// for startup replay ([`Replay`]) and the live log ([`Outbox`]). A
/// changed value applies from the next start on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Retention {
    /// Whole seconds, a whole number of days.
    secs: i64,
    cap: usize,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            secs: RETAIN_SECS,
            cap: CAP,
        }
    }
}

impl Retention {
    /// As elapsed time, which is what the live log ages by.
    fn elapsed(self) -> Duration {
        Duration::from_secs(self.secs.unsigned_abs())
    }

    /// How many items to drop from the front to reach the cap.
    const fn excess(self, len: usize) -> usize {
        len.saturating_sub(self.cap)
    }
}

/// The `[outbox]` table as written; every field optional.
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawOutbox {
    retain_days: Option<u32>,
    cap: Option<usize>,
}

impl RawOutbox {
    /// Validates each field given, the default standing for each absent.
    /// An error names the field and its rule, never the value.
    pub(crate) fn validate(self) -> Result<Retention, String> {
        let mut r = Retention::default();
        if let Some(days) = self.retain_days {
            if !(1..=RETAIN_DAYS_MAX).contains(&days) {
                return Err(format!("retain_days must be 1 to {RETAIN_DAYS_MAX}"));
            }
            r.secs = i64::from(days) * SECONDS_PER_DAY;
        }
        if let Some(cap) = self.cap {
            if !(CAP_MIN..=CAP_MAX).contains(&cap) {
                return Err(format!("cap must be {CAP_MIN} to {CAP_MAX}"));
            }
            r.cap = cap;
        }
        Ok(r)
    }
}

macro_rules! health_window {
    ($(#[$doc:meta])* $duration:ident, $problem:ident, $minutes:literal, $prefix:literal) => {
        $(#[$doc])*
        const $duration: Duration = Duration::from_secs($minutes * SECONDS_PER_MINUTE.unsigned_abs());
        /// The health problem reported for this window, naming its minutes.
        pub(crate) const $problem: &str = concat!($prefix, stringify!($minutes), " minutes");
    };
}

health_window!(
    /// How long without any subscriber is a problem.
    ABSENT,
    ABSENT_PROBLEM,
    15,
    "no ntfy subscription has been active for over "
);
health_window!(
    /// How long a priority 5 publication pushed live may wait to be handed
    /// on ([`Outbox::handed`]) before that is a problem, whether or not any
    /// stream is held.
    UNSENT,
    UNSENT_PROBLEM,
    2,
    "a priority 5 message has not been handed to any ntfy stream for over "
);
health_window!(
    /// The same for a priority 4 publication, a warning or a critical's
    /// summary: long enough for a phone that lost its network to be back.
    HIGH_UNSENT,
    HIGH_UNSENT_PROBLEM,
    5,
    "a priority 4 message has not been handed to any ntfy stream for over "
);
/// Subscriptions at once.
pub(crate) const SUBSCRIBERS: usize = 8;

/// One ntfy message, rendered once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Publication<Id = String> {
    pub(crate) id: Id,
    /// Unix seconds: the frame's arrival.
    pub(crate) time: i64,
    pub(crate) title: String,
    pub(crate) message: String,
    pub(crate) presentation: Presentation,
    pub(crate) about: About,
    pub(crate) origin: Origin,
}

/// What a publication is about, for whoever reads it as data: what its title
/// says in words, made of the same principal. The phone is not sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Default))]
pub(crate) enum About {
    /// A host, by its name as its title spells it.
    Host(String),
    /// A machine, by its key: one that was refused, or whose note it is.
    Machine(String),
    /// A refused tailnet node, by its stable ID.
    Node(String),
    /// A refused tailnet peer that is no node.
    Address(String),
    /// Whoever holds the ntfy token.
    Ntfy,
    /// kvakk itself, in its part of the digest.
    #[cfg_attr(test, default)]
    Kvakk,
}

impl About {
    fn of(subject: &Principal, name: &impl Fn(&str) -> String) -> Self {
        match subject {
            Principal::Host(h) => Self::Host(name(h)),
            Principal::Ntfy => Self::Ntfy,
            Principal::Node(id) => Self::Node(id.clone()),
            Principal::Address(ip) => Self::Address(ip.to_string()),
            Principal::Machine(key) => Self::Machine(key.clone()),
        }
    }

    const fn parts(&self) -> (&'static str, Option<&String>) {
        match self {
            Self::Host(n) => ("host", Some(n)),
            Self::Machine(n) => ("machine", Some(n)),
            Self::Node(n) => ("node", Some(n)),
            Self::Address(n) => ("address", Some(n)),
            Self::Ntfy => ("ntfy", None),
            Self::Kvakk => ("kvakk", None),
        }
    }

    /// Bytes of its name, before any escape.
    pub(crate) fn name_len(&self) -> usize {
        self.parts().1.map_or(0, String::len)
    }

    /// As the claims' answers have it (`reference/protocol.md`, "What is
    /// answered").
    pub(crate) fn value(&self) -> serde_json::Value {
        match self.parts() {
            (kind, Some(name)) => json!({"kind": kind, "name": name}),
            (kind, None) => json!({"kind": kind}),
        }
    }
}

/// The single ntfy mapping used for alerts, logons and digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presentation {
    /// Alerts: the worst severity names the tag, and the priority is the
    /// loudest of the alerts' own ([`Presentation::priority`]).
    Alert {
        severity: Severity,
        priority: u8,
    },
    Digest,
    /// A machine's note, at the priority it asked for.
    Note {
        priority: u8,
    },
}

impl Presentation {
    /// One alert's ntfy priority. An R5 summary only counts repeats of an
    /// alert already sent, up to a window ago, so it is 2, which makes no
    /// sound (kvakk#76). A critical's still sounds, one below its alert: its
    /// repeats can differ in what the alert told, and nothing else says so.
    pub(crate) const fn priority(severity: Severity, summary: bool) -> u8 {
        match (severity, summary) {
            (Severity::Critical, false) => 5,
            (Severity::Critical, true) | (Severity::Warning, false) => 4,
            (Severity::Notice | Severity::Info, false) => 3,
            (Severity::Warning | Severity::Notice | Severity::Info, true) => 2,
        }
    }

    /// A single alert's presentation.
    pub(crate) const fn alert(severity: Severity, summary: bool) -> Self {
        Self::Alert {
            severity,
            priority: Self::priority(severity, summary),
        }
    }

    /// What sort of message it is, as `GET history` says it. Good news is
    /// what [`claimable`] leaves out of an alerting frame, by the same test.
    pub(crate) const fn sort(self) -> &'static str {
        match self {
            Self::Alert {
                severity: Severity::Info,
                ..
            } => "good-news",
            Self::Alert { .. } => "alert",
            Self::Digest => "digest",
            Self::Note { .. } => "note",
        }
    }

    /// The ntfy priority and tag.
    pub(crate) const fn ntfy(self) -> (u8, &'static str) {
        match self {
            Self::Alert { severity, priority } => (
                priority,
                match severity {
                    Severity::Critical => "rotating_light",
                    Severity::Warning => "warning",
                    Severity::Notice => "key",
                    Severity::Info => "white_check_mark",
                },
            ),
            Self::Digest => (3, "calendar"),
            Self::Note { priority } => (priority, "robot"),
        }
    }
}

/// The inputs to the publication id other than the store identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Default))]
pub(crate) struct Origin {
    seq: u64,
    subject: String,
    chunk: usize,
}

impl Origin {
    /// The subject for a log line: a machine's is stored under an older word.
    fn shown(&self) -> std::borrow::Cow<'_, str> {
        self.subject.strip_prefix("agent ").map_or_else(
            || (&*self.subject).into(),
            |k| format!("machine {k}").into(),
        )
    }
}

impl Publication<String> {
    /// The message as ntfy's JSON has it.
    pub(crate) fn value(&self) -> serde_json::Value {
        let (priority, tag) = self.presentation.ntfy();
        json!({
            "id": self.id,
            "time": self.time,
            "event": EventKind::Message.name(),
            "topic": TOPIC,
            "title": self.title,
            "message": self.message,
            "priority": priority,
            "tags": [tag],
        })
    }

    /// The ntfy JSON line, newline included.
    pub(crate) fn line(&self) -> String {
        let mut s = self.value().to_string();
        s.push('\n');
        s
    }
}

/// A publication before its id: what replay keeps until the store's
/// identity is known, so it never holds the frames themselves. Its type
/// makes it impossible to mistake this for a publishable publication.
#[derive(Debug, Clone)]
pub(crate) struct Draft {
    p: Publication<()>,
}

impl Draft {
    pub(crate) fn finish(self, identity: &[u8; 16]) -> Publication {
        let Self { p } = self;
        let Origin {
            seq,
            subject,
            chunk,
        } = &p.origin;
        Publication {
            id: publication_id(identity, *seq, subject, *chunk),
            time: p.time,
            title: p.title,
            message: p.message,
            presentation: p.presentation,
            about: p.about,
            origin: p.origin,
        }
    }
}

/// What startup publishes again: the publications of the stored frames
/// within the [`Retention`] of kvakk's clock as read once at start, at most
/// its cap, each with the monotonic deadline it leaves the log at.
///
/// kvakk's clock is read here and nowhere else in retention. A restart
/// while the clock is wrong ahead drops recent alerts from replay, and
/// that is accepted: a store and clock reading after a year of real
/// downtime look the same as after a year-forward step, and anchoring on
/// the last arrival instead would publish alerts far older than the
/// retention. From start on, retention is elapsed time, which no clock
/// step moves.
///
/// Only [`Replay::finish`] builds a nonempty one, after the replay buffer
/// has applied the same count cap as the live log, so the writer can never
/// be handed more than the cap.
#[derive(Debug, Default)]
pub(crate) struct Replayed(Vec<(Draft, Instant)>);

impl IntoIterator for Replayed {
    type Item = (Draft, Instant);
    type IntoIter = std::vec::IntoIter<(Draft, Instant)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Builds [`Replayed`] as the store replays.
pub(crate) struct Replay {
    wall: Ticks,
    at: Instant,
    retention: Retention,
    drafts: VecDeque<(Draft, Instant)>,
}

impl Replay {
    pub(crate) fn new(retention: Retention) -> Self {
        Self::at(crate::time::now(), Instant::now(), retention)
    }

    /// Replay judged against wall clock reading `wall`, taken at `at`.
    pub(crate) fn at(wall: Ticks, at: Instant, retention: Retention) -> Self {
        Self {
            wall,
            at,
            retention,
            drafts: VecDeque::new(),
        }
    }

    /// Keeps `frame`'s publications if it arrived within retention: until
    /// the retention after its arrival, a future-dated one for all of it.
    pub(crate) fn frame(&mut self, frame: &Frame, name: &impl Fn(&str) -> String) {
        if let Some(deadline) = self.deadline(frame.arrival) {
            self.keep(phone_drafts(frame, name), deadline);
        }
    }

    /// When a frame that arrived at `arrival` leaves the log, if it is
    /// within retention at all.
    fn deadline(&self, arrival: Ticks) -> Option<Instant> {
        let retain = ticks_from_seconds(self.retention.secs);
        let age = self.wall.saturating_sub(arrival).max(0);
        let left = u64::try_from(retain.checked_sub(age)?).ok()?;
        Some(self.at + duration_from_ticks(left))
    }

    fn keep(&mut self, drafts: Vec<Draft>, deadline: Instant) {
        let discard = self
            .retention
            .excess(self.drafts.len().saturating_add(drafts.len()));
        let from_buffer = discard.min(self.drafts.len());
        drop(self.drafts.drain(..from_buffer));
        self.drafts.extend(
            drafts
                .into_iter()
                .skip(discard - from_buffer)
                .map(|d| (d, deadline)),
        );
    }

    /// The kept publications in sequence order. No deadline is earlier
    /// than one before it (a running maximum), so the log expires from its
    /// front alone: after the clock was set back between two arrivals, the
    /// later-stored but earlier-dated one stays as long as the one ahead
    /// of it, never shorter than its own retention.
    pub(crate) fn finish(self) -> Replayed {
        let mut last = self.at;
        Replayed(
            self.drafts
                .into_iter()
                .map(|(d, deadline)| {
                    last = last.max(deadline);
                    (d, last)
                })
                .collect(),
        )
    }
}

/// What of a frame goes to the phone: its publications, except a digest's.
/// The owner's ruling (kvakk#34): the daily digest is stored and read as
/// history, never pushed, so it takes no place in the outbox,
/// live or replayed, and no subscriber is ever served it.
fn phone_drafts(frame: &Frame, name: &impl Fn(&str) -> String) -> Vec<Draft> {
    if matches!(frame.record, Record::Digest(_)) {
        return Vec::new();
    }
    drafts(frame, name)
}

/// A frame's publications for the outbox ([`phone_drafts`]). `name` spells
/// a host key as configured.
pub(crate) fn render(
    frame: &Frame,
    identity: &[u8; 16],
    name: &impl Fn(&str) -> String,
) -> Vec<Publication> {
    phone_drafts(frame, name)
        .into_iter()
        .map(|d| d.finish(identity))
        .collect()
}

/// A note's one publication: a message of its own, worded and titled only
/// from what its record stored, never grouped with kvakk's alerts, under a
/// subject no group or digest takes.
fn note_draft(frame: &Frame, n: &crate::record::Note) -> Draft {
    Draft {
        p: Publication {
            id: (),
            time: unix_seconds(frame.arrival),
            title: text::note_title(&n.name, n.note.title.as_deref()),
            message: capped(text::note_message(&n.note.message)),
            presentation: Presentation::Note {
                priority: n.note.priority,
            },
            about: About::Machine(n.machine.clone()),
            origin: Origin {
                seq: frame.seq,
                subject: format!("note {}", n.machine),
                chunk: 0,
            },
        },
    }
}

/// A frame's publications without their ids, a digest's included: what
/// `kvakk --history` prints. The outbox takes [`phone_drafts`].
pub(crate) fn drafts(frame: &Frame, name: &impl Fn(&str) -> String) -> Vec<Draft> {
    let time = unix_seconds(frame.arrival);
    let draft = |subject, chunk, about, title, message, presentation| Draft {
        p: Publication {
            id: (),
            time,
            title,
            message,
            presentation,
            about,
            origin: Origin {
                seq: frame.seq,
                subject,
                chunk,
            },
        },
    };
    if let Record::Digest(d) = &frame.record {
        let mut out = Vec::new();
        for (host, title, lines) in text::digest(d, frame.arrival, name) {
            let about = host
                .as_deref()
                .map_or(About::Kvakk, |h| About::Host(name(h)));
            // Nothing after the space for kvakk's own part: ids are made of it.
            let subject = host.unwrap_or_default();
            let lines: Vec<String> = lines.into_iter().map(capped).collect();
            let chunks = lines.chunks(PER).count();
            for (i, chunk) in lines.chunks(PER).enumerate() {
                out.push(draft(
                    format!("digest {subject}"),
                    i,
                    about.clone(),
                    text::part(&title, i, chunks),
                    chunk.join("\n"),
                    Presentation::Digest,
                ));
            }
        }
        return out;
    }
    if let Record::Note(n) = &frame.record {
        return vec![note_draft(frame, n)];
    }
    let alerts = text::alerts(frame);
    layout(alerts.iter().map(|a| (&a.subject, a.alone, a.event)))
        .into_iter()
        .map(|slot| {
            let chunk: Vec<&text::Alert> = slot.members.iter().map(|&i| &alerts[i]).collect();
            let who = text::who(&chunk[0].subject, name);
            let about = About::of(&chunk[0].subject, name);
            if slot.alone {
                let a = chunk[0];
                return draft(
                    slot.subject,
                    slot.chunk,
                    about,
                    text::logon_title(&who),
                    capped(a.text.clone()),
                    Presentation::alert(a.severity, a.summary),
                );
            }
            let worst = worst(chunk.iter().map(|a| a.severity));
            let priority = chunk
                .iter()
                .map(|a| Presentation::priority(a.severity, a.summary))
                .max()
                .unwrap_or(3);
            // The title and the ntfy priority already say the severity; a
            // line repeats it only where the message mixes severities.
            let mixed = chunk.iter().any(|a| a.severity != worst);
            let lines: Vec<String> = merged(&chunk)
                .into_iter()
                .map(|(a, n)| {
                    let text = if mixed { a.line() } else { a.text.clone() };
                    capped_with(text, &text::repeated(n))
                })
                .collect();
            draft(
                slot.subject,
                slot.chunk,
                about,
                text::part(&text::group_title(&who, worst), slot.chunk, slot.chunks),
                lines.join("\n"),
                Presentation::Alert {
                    severity: worst,
                    priority,
                },
            )
        })
        .collect()
}

fn worst(severities: impl Iterator<Item = Severity>) -> Severity {
    severities.min().unwrap_or(Severity::Info)
}

/// One publication of an alerting frame before it is worded: its id's
/// subject and chunk, and which of the frame's alerts it holds.
struct Slot {
    subject: String,
    chunk: usize,
    /// How many chunks its subject has.
    chunks: usize,
    alone: bool,
    /// Positions among the frame's alerts, in order; never empty.
    members: Vec<usize>,
}

/// Which publications a frame's alerts make, from each alert's subject,
/// whether it stands alone, and its event: the one place that groups them,
/// for the phone and for the claims ([`claimable`]). Its result for a frame
/// already stored is a storage contract (`reference/delivery.md`,
/// "Messages"): ids, order and membership. A change of grouping applies to
/// later frames only and keeps this one for the rest.
fn layout<'a>(alerts: impl Iterator<Item = (&'a Principal, bool, Option<u32>)>) -> Vec<Slot> {
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    let mut out = Vec::new();
    for (i, (subject, alone, event)) in alerts.enumerate() {
        let key = match subject {
            Principal::Host(h) => format!("host {h}"),
            Principal::Ntfy => "ntfy".to_owned(),
            Principal::Node(id) => format!("node {id}"),
            Principal::Address(ip) => format!("peer {ip}"),
            // The word is of an older kvakk, and stays: ids are made of it.
            Principal::Machine(key) => format!("agent {key}"),
        };
        // A logon is a message of its own (the owner's ruling: every logon
        // notifies), under a subject no group or digest can take, so its id
        // is stable however the frame's other alerts group.
        if alone {
            let at = event.unwrap_or(u32::MAX);
            out.push(Slot {
                subject: format!("logon {key} {at}"),
                chunk: 0,
                chunks: 1,
                alone,
                members: vec![i],
            });
            continue;
        }
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(i),
            None => groups.push((key, vec![i])),
        }
    }
    for (key, members) in groups {
        let chunks = members.chunks(PER).count();
        for (chunk, members) in members.chunks(PER).enumerate() {
            out.push(Slot {
                subject: key.clone(),
                chunk,
                chunks,
                alone: false,
                members: members.to_vec(),
            });
        }
    }
    out
}

/// The publications of `frame` a machine may claim ([`crate::claims`]), each
/// with its position among all of the frame's ([`drafts`]) and its id: every
/// alert message but one that is good news alone. Never a digest or a note.
/// Words nothing, so it costs what the stored decisions cost to read.
pub(crate) fn claimable(frame: &Frame, identity: &[u8; 16]) -> Vec<(usize, String)> {
    // A digest and a note show nothing here: they are no alerts.
    let alerts = crate::rules::shown(frame);
    layout(alerts.iter().map(|o| (&o.subject, o.alone, o.event)))
        .into_iter()
        .enumerate()
        .filter(|(_, s)| worst(s.members.iter().map(|&i| alerts[i].severity)) != Severity::Info)
        .map(|(at, s)| (at, publication_id(identity, frame.seq, &s.subject, s.chunk)))
        .collect()
}

/// How many publications `frame` makes, a digest's included: as many as
/// [`drafts`] gives.
pub(crate) fn count(frame: &Frame) -> usize {
    match &frame.record {
        Record::Digest(_) => drafts(frame, &str::to_owned).len(),
        Record::Note(_) => 1,
        _ => {
            let alerts = crate::rules::shown(frame);
            layout(alerts.iter().map(|o| (&o.subject, o.alone, o.event))).len()
        }
    }
}

/// The post events each publication of `frame` is about, in order.
#[cfg(test)]
pub(crate) fn events(frame: &Frame) -> Vec<Vec<Option<u32>>> {
    let alerts = crate::rules::shown(frame);
    layout(alerts.iter().map(|o| (&o.subject, o.alone, o.event)))
        .into_iter()
        .map(|s| s.members.iter().map(|&i| alerts[i].event).collect())
        .collect()
}

/// A publication id's length in base62 characters.
pub(crate) const ID_LEN: usize = 12;

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn publication_id(identity: &[u8; 16], seq: u64, subject: &str, chunk: usize) -> String {
    let mut h = Sha256::new();
    h.update(identity);
    h.update(seq.to_le_bytes());
    h.update((subject.len() as u64).to_le_bytes());
    h.update(subject.as_bytes());
    h.update((chunk as u64).to_le_bytes());
    let d: [u8; 32] = h.finalize().into();
    let mut prefix = [0; 16];
    prefix.copy_from_slice(&d[..16]);
    let mut n = u128::from_le_bytes(prefix);
    let mut s = String::with_capacity(ID_LEN);
    for _ in 0..ID_LEN {
        // The base62 digit fits entirely in the low byte.
        let digit = usize::from((n % 62).to_le_bytes()[0]);
        s.push(char::from(BASE62[digit]));
        n /= 62;
    }
    s
}

/// Where a subscription starts reading.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Since {
    /// Every retained publication: `all`, `none`, or none given.
    All,
    /// A nonnumeric id: replay from its margin if retained, otherwise all.
    Id(String),
    /// Unix seconds: start at the first retained publication at or after it.
    Time(u64),
    /// Twelve digits can be either a message id or Unix seconds. The log
    /// checks the id first, then treats it as a timestamp if absent.
    Given { id: String, time: u64 },
}

impl Since {
    /// A `since` query value. Relative durations such as `10m` are not
    /// supported and, like any other unknown id, replay everything retained.
    pub(crate) fn parse(value: &str) -> Self {
        match value {
            "all" | "none" | "" => Self::All,
            digits if digits.bytes().all(|b| b.is_ascii_digit()) => {
                // Every publication time comes from signed 100 ns ticks, so a
                // value beyond u64 seconds cannot match any retained message.
                let time = digits.parse::<u64>().unwrap_or(u64::MAX);
                if digits.len() == ID_LEN {
                    Self::Given {
                        id: digits.to_owned(),
                        time,
                    }
                } else {
                    Self::Time(time)
                }
            }
            id => Self::Id(id.to_owned()),
        }
    }
}

/// A retained publication with its ntfy JSON line, rendered once.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub(crate) p: Arc<Publication>,
    pub(crate) line: Bytes,
    /// When it leaves the log; never earlier than any entry's before it.
    deadline: Instant,
}

/// How far before a known `since` id replay starts: at least this many
/// publications and this many seconds, so a cursor the app saved ahead of
/// a message it had not yet stored still gets that message again.
const MARGIN: u64 = 50;
const MARGIN_SECS: i64 = 10 * SECONDS_PER_MINUTE;

/// The most a poll answers with.
pub(crate) const POLL_BYTES: usize = 1 << 20;

struct Log {
    /// The position of `entries[0]`; positions count every publication
    /// ever pushed in this process.
    floor: u64,
    entries: VecDeque<Entry>,
    /// Each retained id's latest position.
    ids: HashMap<String, u64>,
    /// Position of the most recent timestamp lower than its predecessor.
    /// Once this is at or before the floor, retained times are ordered.
    last_time_step: u64,
    retention: Retention,
}

impl Log {
    fn end(&self) -> u64 {
        self.floor + self.entries.len() as u64
    }

    fn at(&self, pos: u64) -> Option<&Entry> {
        self.entries
            .get(usize::try_from(pos.checked_sub(self.floor)?).ok()?)
    }

    /// Drops what is past its deadline at `now`, or over the cap. Deadlines
    /// never decrease along the log, so the front is the first to go.
    fn prune(&mut self, now: Instant) {
        let mut over_cap = self.retention.excess(self.entries.len());
        while self
            .entries
            .front()
            .is_some_and(|e| e.deadline <= now || over_cap > 0)
        {
            if let Some(e) = self.entries.pop_front() {
                if self.ids.get(&e.p.id) == Some(&self.floor) {
                    self.ids.remove(&e.p.id);
                }
                self.floor += 1;
                over_cap = over_cap.saturating_sub(1);
            }
        }
    }

    fn id_start(&self, pos: u64) -> u64 {
        let time = self.at(pos).map_or(0, |e| e.p.time);
        let cutoff = time.saturating_sub(MARGIN_SECS);
        let by_time = self.first_at_or_after(i128::from(cutoff));
        by_time.min(pos.saturating_sub(MARGIN)).max(self.floor)
    }

    fn time_start(&self, seconds: u64) -> u64 {
        // A backward clock step can put older timestamps after the first
        // match. Replay still starts there and follows publication order:
        // the extra replay is harmless because the app drops IDs it holds.
        self.first_at_or_after(i128::from(seconds))
    }

    fn first_at_or_after(&self, cutoff: i128) -> u64 {
        let before = |e: &Entry| i128::from(e.p.time) < cutoff;
        let offset = if self.last_time_step <= self.floor {
            self.entries.partition_point(before)
        } else {
            self.entries
                .iter()
                .position(|e| !before(e))
                .unwrap_or(self.entries.len())
        };
        self.floor + offset as u64
    }

    fn cursor(&self, since: &Since) -> Option<u64> {
        match since {
            Since::Id(id) | Since::Given { id, .. } => self.ids.get(id).copied(),
            Since::All | Since::Time(_) => None,
        }
    }

    /// Where `since` starts.
    fn start_without_id(&self, since: &Since) -> u64 {
        match since {
            Since::Time(time) | Since::Given { time, .. } => self.time_start(*time),
            Since::All | Since::Id(_) => self.floor,
        }
    }
}

/// Keep replay and live collision details until the publication logger
/// can report them. A stalled logger can only hold this many pending.
const COLLISION_LOG_CAP: usize = 64;

struct Collision {
    id: String,
    earlier: Origin,
    later: Origin,
}

struct Health {
    subscribers: VecDeque<oneshot::Sender<()>>,
    /// Since when no subscription slot has been occupied (process start first).
    absent_since: Instant,
    /// When a subscriber last missed a deadline or fell behind the log.
    failed: Option<Instant>,
    /// The priorities whose publications are waited on, the higher first.
    watches: [Watch; 2],
    collided: bool,
    pending_collisions: Vec<Collision>,
    skipped_collisions: usize,
}

/// The publications of one ntfy priority pushed live that have not been
/// handed on yet. Never filled by replay: kvakk keeps no record of what
/// streams took before a restart.
struct Watch {
    priority: u8,
    window: Duration,
    problem: &'static str,
    /// Positions in the log, each with when it was pushed.
    unsent: BTreeMap<u64, Instant>,
    /// When to report those that left the log before that: each from the end
    /// of its window until [`FAILED_FOR`] after its leaving. Merged where
    /// they overlap, in order. Those begun all hold now, and those yet to
    /// begin overlap each other, so there are never more than two.
    lost: Vec<(Instant, Instant)>,
}

impl Watch {
    const fn new(priority: u8, window: Duration, problem: &'static str) -> Self {
        Self {
            priority,
            window,
            problem,
            unsent: BTreeMap::new(),
            lost: Vec::new(),
        }
    }

    /// Moves what is below `floor` to the lost. True if there was any.
    fn sweep(&mut self, floor: u64, now: Instant) -> bool {
        self.lost.retain(|(_, end)| *end > now);
        let kept = self.unsent.split_off(&floor);
        let gone = std::mem::replace(&mut self.unsent, kept);
        // Pushed and lost in order, so neither bound is ever before the last.
        for pushed in gone.values() {
            let (from, end) = (*pushed + self.window, now + FAILED_FOR);
            match self.lost.last_mut() {
                Some(last) if from <= last.1 => last.1 = end,
                _ => self.lost.push((from, end)),
            }
        }
        !gone.is_empty()
    }

    fn overdue(&self, now: Instant) -> bool {
        let oldest = self.unsent.values().next();
        oldest.is_some_and(|pushed| now.duration_since(*pushed) > self.window)
            || self
                .lost
                .iter()
                .any(|(from, end)| *from < now && now < *end)
    }
}

impl Health {
    /// Drops the unsent publications below `floor`, the log's: one that left
    /// the log before it was handed on counts as a stream that fell behind.
    /// A stream that read it just before can still hand it on afterwards; the
    /// failure stands.
    fn sweep(&mut self, floor: u64) {
        let now = Instant::now();
        for watch in &mut self.watches {
            if watch.sweep(floor, now) {
                self.failed = Some(now);
            }
        }
    }
}

health_window!(
    /// How long a subscriber's failure is reported.
    FAILED_FOR,
    FAILED_PROBLEM,
    15,
    "an ntfy stream stalled or fell behind in the last "
);

/// The shared publication log.
pub(crate) struct Outbox {
    log: Mutex<Log>,
    health: Mutex<Health>,
    subscription_ids: AtomicU64,
    end: watch::Sender<u64>,
}

impl Default for Outbox {
    fn default() -> Self {
        Self::new(Retention::default())
    }
}

impl Outbox {
    pub(crate) fn new(retention: Retention) -> Self {
        Self {
            log: Mutex::new(Log {
                floor: 0,
                entries: VecDeque::new(),
                ids: HashMap::new(),
                last_time_step: 0,
                retention,
            }),
            health: Mutex::new(Health {
                subscribers: VecDeque::new(),
                absent_since: Instant::now(),
                failed: None,
                watches: [
                    Watch::new(5, UNSENT, UNSENT_PROBLEM),
                    Watch::new(4, HIGH_UNSENT, HIGH_UNSENT_PROBLEM),
                ],
                collided: false,
                pending_collisions: Vec::new(),
                skipped_collisions: 0,
            }),
            subscription_ids: AtomicU64::new(0),
            end: watch::channel(0).0,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Outbox {
    /// Allocates an id for a stream, stream event or WebSocket ping.
    pub(crate) fn next_subscription_id(&self) -> u64 {
        self.subscription_ids.fetch_add(1, Ordering::Relaxed)
    }

    /// Appends publications just committed, each for the retention from
    /// now by elapsed time, and wakes subscribers; never waits on them. No
    /// wall clock is read: a clock step cannot expire what is in the log.
    pub(crate) fn push(&self, pubs: Vec<Publication>) {
        let deadline = Instant::now() + lock(&self.log).retention.elapsed();
        self.append(pubs.into_iter().map(|p| (p, deadline)).collect(), true);
    }

    /// Appends what startup publishes again, with the deadlines
    /// [`Replay`] gave it.
    pub(crate) fn replay(&self, pubs: Vec<(Publication, Instant)>) {
        self.append(pubs, false);
    }

    /// `live` registers the publications waited on as unsent while the log
    /// lock is still held, so no stream can take one before it is waited on.
    fn append(&self, pubs: Vec<(Publication, Instant)>, live: bool) {
        if pubs.is_empty() {
            return;
        }
        let entries: Vec<Entry> = pubs
            .into_iter()
            .map(|(p, deadline)| Entry {
                line: Bytes::from(p.line()),
                p: Arc::new(p),
                deadline,
            })
            .collect();
        let mut collided = Vec::new();
        let mut log = lock(&self.log);
        let start = log.end();
        let mut pushed = Vec::new();
        for e in entries {
            let pos = log.end();
            if live {
                pushed.push((pos, e.p.presentation.ntfy().0));
            }
            if log
                .entries
                .back()
                .is_some_and(|last| last.p.time > e.p.time)
            {
                log.last_time_step = pos;
            }
            log.entries.push_back(e);
        }
        // Index only publications that survive this append's time and count
        // limits. Nothing can observe the intermediate log under this lock.
        log.prune(Instant::now());
        let end = log.end();
        for pos in start.max(log.floor)..end {
            let Some(id) = log.at(pos).map(|entry| entry.p.id.clone()) else {
                continue;
            };
            if let Some(earlier) = log.ids.insert(id, pos)
                && let (Some(old), Some(new)) = (log.at(earlier), log.at(pos))
            {
                collided.push((Arc::clone(&old.p), Arc::clone(&new.p)));
            }
        }
        {
            // Lock order: log, then health. Nothing takes them the other way.
            // Registered before the sweep, so one this append itself pruned
            // is a failure too.
            let mut health = lock(&self.health);
            let now = Instant::now();
            for watch in &mut health.watches {
                let watched = pushed.iter().filter(|(_, p)| *p == watch.priority);
                watch.unsent.extend(watched.map(|(pos, _)| (*pos, now)));
            }
            health.sweep(log.floor);
        }
        drop(log);
        if !collided.is_empty() {
            let mut health = lock(&self.health);
            health.collided = true;
            let room = COLLISION_LOG_CAP - health.pending_collisions.len();
            health.skipped_collisions = health
                .skipped_collisions
                .saturating_add(collided.len().saturating_sub(room));
            health
                .pending_collisions
                .extend(
                    collided
                        .into_iter()
                        .take(room)
                        .map(|(earlier, later)| Collision {
                            id: later.id.clone(),
                            earlier: earlier.origin.clone(),
                            later: later.origin.clone(),
                        }),
                );
        }
        self.end.send_replace(end);
    }

    /// Wakes on every push; its value is the log's end.
    pub(crate) fn changes(&self) -> watch::Receiver<u64> {
        self.end.subscribe()
    }

    pub(crate) fn end(&self) -> u64 {
        lock(&self.log).end()
    }

    /// The position a stream starting at `since` reads from. After a known
    /// id that is no later than the oldest publication still waited on: the
    /// id does not prove that the app got what is before it (a poll can cut
    /// off older messages and the app saves the newest id), so the stream
    /// offers it again.
    pub(crate) fn start(&self, since: &Since) -> u64 {
        let mut log = lock(&self.log);
        log.prune(Instant::now());
        let Some(pos) = log.cursor(since) else {
            return log.start_without_id(since);
        };
        let mut health = lock(&self.health);
        health.sweep(log.floor);
        let waiting = health.watches.iter().filter_map(|w| w.unsent.keys().next());
        waiting.copied().fold(log.id_start(pos), u64::min)
    }

    /// Up to `max` publications from `pos`, the position after them, and
    /// the number of publications skipped because `pos` fell out of the log.
    pub(crate) fn read(&self, pos: u64, max: usize) -> (Vec<Entry>, u64, u64) {
        let mut log = lock(&self.log);
        log.prune(Instant::now());
        let from = pos.max(log.floor);
        let batch: Vec<Entry> = (from..log.end())
            .take(max)
            .filter_map(|p| log.at(p).cloned())
            .collect();
        let next = from + batch.len() as u64;
        (batch, next, from - pos)
    }

    /// A poll's answer within [`POLL_BYTES`], in log order. After a
    /// retained id: the publications after it first, oldest first, then,
    /// if all of them fit, as much of the id's own and the margin before
    /// it as still fits, so neither can crowd out what follows the id.
    /// Otherwise the newest retained.
    pub(crate) fn poll_lines(&self, since: &Since) -> Vec<Bytes> {
        self.poll_with(since, |e| e.line.clone())
    }

    #[cfg(test)]
    pub(crate) fn poll(&self, since: &Since) -> Vec<Entry> {
        self.poll_with(since, Entry::clone)
    }

    fn poll_with<T>(&self, since: &Since, output: impl Fn(&Entry) -> T) -> Vec<T> {
        let mut log = lock(&self.log);
        log.prune(Instant::now());
        // Keep cursor resolution, budget selection and capture in one log
        // view: concurrent appends can evict the cursor or selected lines.
        // Capture only the rendered byte handles for HTTP. The handler
        // copies the payload after the guard has been dropped. The writer's
        // appends wait on this same lock; that stays, since a snapshot taken
        // any other way costs a copy of the log, and the time held here is
        // bounded by POLL_BYTES worth of reference-count bumps.
        let mut budget = POLL_BYTES;
        // This stop-on-first-unfit scan needs every line to fit by
        // construction. LINE_MAX bounds the combined text of all fields,
        // and the publication size bound keeps each encoded line within POLL_BYTES.
        let mut fits = |e: &&Entry| {
            let ok = e.line.len() <= budget;
            budget = budget.saturating_sub(e.line.len());
            ok
        };
        let mut out = Vec::new();
        if let Some(pos) = log.cursor(since) {
            // What follows the id goes first: its first line always fits
            // an empty budget, so a poll again from the last id returned
            // always moves on. The id's own line and the margin before it
            // follow only if everything after it fit, as room allows.
            let mut ahead: Vec<T> = (pos + 1..log.end())
                .filter_map(|p| log.at(p))
                .take_while(|e| fits(e))
                .map(&output)
                .collect();
            if ahead.len() as u64 == log.end() - pos - 1 {
                let from = log.id_start(pos);
                out = (from..=pos)
                    .rev()
                    .filter_map(|p| log.at(p))
                    .take_while(|e| fits(e))
                    .map(&output)
                    .collect();
                out.reverse();
            }
            out.append(&mut ahead);
        } else {
            let from = log.start_without_id(since);
            out = (from..log.end())
                .rev()
                .filter_map(|p| log.at(p))
                .take_while(|e| fits(e))
                .map(&output)
                .collect();
            out.reverse();
        }
        out
    }

    /// Takes a slot, displacing the oldest stream if all slots are taken.
    pub(crate) fn enter(self: &Arc<Self>) -> Subscriber {
        let (replace, replaced) = oneshot::channel();
        let mut h = lock(&self.health);
        if h.subscribers.len() == SUBSCRIBERS {
            drop(h.subscribers.pop_front());
        }
        h.subscribers.push_back(replace);
        Subscriber {
            outbox: Arc::clone(self),
            replaced,
        }
    }

    /// A subscriber missed a deadline or fell behind the log; reported for
    /// [`FAILED_FOR`].
    pub(crate) fn failing(&self) {
        lock(&self.health).failed = Some(Instant::now());
    }

    /// A stream handed on every publication of `range` that was in the log
    /// for it to read. What left the log meanwhile stays lost: the stream may
    /// have skipped it.
    pub(crate) fn handed(&self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let mut log = lock(&self.log);
        log.prune(Instant::now());
        let mut h = lock(&self.health);
        h.sweep(log.floor);
        for watch in &mut h.watches {
            while let Some((&pos, _)) = watch.unsent.range(range.clone()).next() {
                watch.unsent.remove(&pos);
            }
        }
    }

    /// What delivery knows it is failing at, for the heartbeat answer.
    pub(crate) fn problems(&self) -> Vec<&'static str> {
        let floor = {
            let mut log = lock(&self.log);
            log.prune(Instant::now());
            log.floor
        };
        let mut h = lock(&self.health);
        h.sweep(floor);
        let mut p = Vec::new();
        if h.subscribers.is_empty() && h.absent_since.elapsed() > ABSENT {
            p.push(ABSENT_PROBLEM);
        }
        let now = Instant::now();
        p.extend(
            h.watches
                .iter()
                .filter(|w| w.overdue(now))
                .map(|w| w.problem),
        );
        if h.failed.is_some_and(|t| t.elapsed() < FAILED_FOR) {
            p.push(FAILED_PROBLEM);
        }
        if h.collided {
            p.push(health_problem::COLLISION);
        }
        p
    }
}

/// A held subscription slot.
pub(crate) struct Subscriber {
    outbox: Arc<Outbox>,
    replaced: oneshot::Receiver<()>,
}

impl Subscriber {
    /// Runs the stream while it holds its slot. Eviction drops the sender.
    pub(crate) async fn until_replaced<T>(mut self, stream: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            _ = &mut self.replaced => None,
            outcome = stream => Some(outcome),
        }
    }
}

impl Drop for Subscriber {
    fn drop(&mut self) {
        let mut h = lock(&self.outbox.health);
        self.replaced.close();
        let before = h.subscribers.len();
        h.subscribers.retain(|s| !s.is_closed());
        if before != 0 && h.subscribers.is_empty() {
            h.absent_since = Instant::now();
        }
    }
}

/// Logs each publication pushed after replay to stderr, off the store
/// thread. Ordinary lines carry the id, priority, sequence and part.
/// Collision diagnostics also carry the publication subjects, including for
/// collisions found during startup replay. Titles and messages stay in the
/// store and the retained log (delivery.md, "Retained history").
///
/// The writer takes the starting position before settling the old watch.
/// Pending collision diagnostics, startup replay's among them, are drained
/// whatever the position.
///
/// The writes are synchronous ([`crate::log`]): a stalled stderr blocks the
/// worker running this, and every other caller of `log::emit` on the shared
/// stderr lock. Moving this task off the runtime would end the runtime's
/// direct wait on its writes but not the indirect one through that lock, so
/// it stays where it is.
pub(crate) async fn log(outbox: Arc<Outbox>, mut pos: u64) {
    const LOG_BATCH: usize = 64;
    let mut changes = outbox.changes();
    loop {
        let (collisions, skipped_collisions) = {
            let mut health = lock(&outbox.health);
            (
                std::mem::take(&mut health.pending_collisions),
                std::mem::take(&mut health.skipped_collisions),
            )
        };
        for Collision { id, earlier, later } in collisions {
            crate::log::error!(
                "publish",
                "id {id} collided: seq {} part {} subject {:?}, then seq {} part {} subject {:?}",
                earlier.seq,
                earlier.chunk,
                earlier.shown(),
                later.seq,
                later.chunk,
                later.shown()
            );
        }
        if skipped_collisions != 0 {
            crate::log::warning!(
                "publish",
                "the collision log outran its stderr copy, skipped {skipped_collisions}"
            );
        }
        let (batch, next, skipped) = outbox.read(pos, LOG_BATCH);
        if skipped != 0 {
            crate::log::warning!(
                "publish",
                "the log outran its stderr copy, skipped {skipped}"
            );
        }
        for e in &batch {
            let p = &e.p;
            let (priority, _) = p.presentation.ntfy();
            let Origin { seq, chunk, .. } = &p.origin;
            crate::log::info!("publish", "{} p{priority} seq {seq} part {chunk}", p.id);
        }
        pos = next;
        if batch.is_empty() && changes.changed().await.is_err() {
            return;
        }
    }
}

/// Checks that `reference/delivery.md` states the delivery numbers the code
/// uses. Each claim is matched as a whole phrase in its own context, so a
/// changed constant fails until the document follows.
#[cfg(test)]
pub(crate) mod doc {
    use std::time::Duration;

    /// The document with every run of whitespace made one space, so a
    /// phrase can span a line break.
    pub(crate) fn delivery() -> String {
        include_str!("../reference/delivery.md")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub(crate) fn states(doc: &str, phrase: &str) {
        assert!(
            doc.contains(phrase),
            "reference/delivery.md no longer says: {phrase}"
        );
    }

    /// A count as the document spells it: words up to twenty.
    pub(crate) fn word(n: usize) -> String {
        const WORDS: [&str; 21] = [
            "zero",
            "one",
            "two",
            "three",
            "four",
            "five",
            "six",
            "seven",
            "eight",
            "nine",
            "ten",
            "eleven",
            "twelve",
            "thirteen",
            "fourteen",
            "fifteen",
            "sixteen",
            "seventeen",
            "eighteen",
            "nineteen",
            "twenty",
        ];
        WORDS
            .get(n)
            .map_or_else(|| n.to_string(), |w| (*w).to_owned())
    }

    /// Whole seconds; a fraction would be lost in the prose.
    pub(crate) fn seconds(d: Duration) -> u64 {
        assert_eq!(d.subsec_nanos(), 0, "{d:?} is not whole seconds");
        d.as_secs()
    }

    /// Whole minutes.
    pub(crate) fn minutes(d: Duration) -> u64 {
        let s = seconds(d);
        let minute = crate::time::SECONDS_PER_MINUTE.unsigned_abs();
        assert_eq!(s % minute, 0, "{d:?} is not whole minutes");
        s / minute
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::TICKS_PER_DAY;

    #[test]
    fn delivery_md_states_the_publication_numbers() {
        use doc::{minutes, states, word};
        let d = doc::delivery();
        let per = word(PER);
        states(&d, &format!("cut into messages of at most {per};"));
        states(&d, &format!("{per} lines to a message"));
        let capitalized = format!("{}{}", per[..1].to_uppercase(), &per[1..]);
        states(&d, &format!("{capitalized} alerts at that bound"));
        assert_eq!(LINE_MAX % 1024, 0);
        let kib = LINE_MAX / 1024;
        states(&d, &format!("longer than {kib} KiB of UTF-8"));
        assert_eq!(CUT, format!(" [alert cut at {kib} KiB]"));
        states(&d, &format!("ends in `{CUT}`"));
        assert_eq!(POLL_BYTES % (1 << 20), 0);
        let mib = POLL_BYTES >> 20;
        states(&d, &format!("still fit one poll's {mib} MiB"));
        states(&d, &format!("A poll answers at most {mib} MiB"));
        states(&d, &format!("the older messages its {mib} MiB cut off"));
        assert_eq!(RETAIN_SECS % SECONDS_PER_DAY, 0);
        let days = RETAIN_SECS / SECONDS_PER_DAY;
        let cap = format!("{},{:03}", CAP / 1000, CAP % 1000);
        states(
            &d,
            &format!("Messages stay for replay for {days} days, at most {cap} of them"),
        );
        states(
            &d,
            &format!("holds the last {days} days of messages, at most {cap}, by default;"),
        );
        let thousands = |n: usize| format!("{},{:03}", n / 1000, n % 1000);
        states(
            &d,
            &format!(
                "`retain_days`, 1 to {RETAIN_DAYS_MAX}, and `cap`, {} to {} messages",
                thousands(CAP_MIN),
                thousands(CAP_MAX)
            ),
        );
        let margin = minutes(Duration::from_secs(MARGIN_SECS.unsigned_abs()));
        states(
            &d,
            &format!("at least {MARGIN} messages and at least {margin} minutes earlier"),
        );
        states(
            &d,
            &format!("up to {COLLISION_LOG_CAP} pending collision diagnostics"),
        );
        states(
            &d,
            &format!("There are {} subscription slots", word(SUBSCRIBERS)),
        );
        states(
            &d,
            &format!(
                "no subscription slot has been occupied for over {} minutes",
                minutes(ABSENT)
            ),
        );
        states(
            &d,
            &format!(
                "fell behind the retained log in the last {} minutes",
                minutes(FAILED_FOR)
            ),
        );
        states(
            &d,
            &format!(
                "has not been handed to any stream for over {} minutes",
                minutes(UNSENT)
            ),
        );
        states(
            &d,
            &format!(
                "or a priority 4 one for over {} minutes",
                minutes(HIGH_UNSENT)
            ),
        );
        assert!(UNSENT_PROBLEM.ends_with(&format!(" {} minutes", minutes(UNSENT))));
        assert!(HIGH_UNSENT_PROBLEM.ends_with(&format!(" {} minutes", minutes(HIGH_UNSENT))));
        // The heartbeat's problem texts name the same windows.
        assert!(ABSENT_PROBLEM.ends_with(&format!(" {} minutes", minutes(ABSENT))));
        assert!(FAILED_PROBLEM.ends_with(&format!(" {} minutes", minutes(FAILED_FOR))));
    }

    fn p(id: &str, time: i64) -> Publication {
        Publication {
            id: id.to_owned(),
            time,
            title: String::new(),
            message: String::new(),
            presentation: Presentation::Digest,
            about: About::default(),
            origin: Origin::default(),
        }
    }

    #[test]
    fn a_mixed_severity_message_uses_the_worst_alerts_priority_and_tag() {
        use crate::record::{Key, Principal, What, Window};

        let window = |what| Window {
            key: Key::new(Principal::Host("qa".to_owned()), what),
            start: 0,
            deadline: 1,
            count: 1,
            next: None,
            last: Some(1),
        };
        let frame = Frame {
            seq: 1,
            arrival: 1,
            record: Record::Summaries(vec![
                window(What::State {
                    rule: crate::rules::StateRule::Rejected,
                    live: true,
                }),
                window(What::PathRefused),
            ]),
            dedup: Default::default(),
        };
        let publications = render(&frame, &[0; 16], &str::to_owned);
        let [publication] = publications.as_slice() else {
            panic!("expected one grouped publication");
        };
        assert!(publication.message.starts_with("warning: "));
        assert!(publication.message.contains("\ncritical: "));
        let line: serde_json::Value =
            serde_json::from_str(&publication.line()).expect("ntfy message");
        // The critical summary's 4 is the loudest, the tag still the worst
        // severity's.
        assert_eq!(line["priority"], 4);
        assert_eq!(line["tags"], json!(["rotating_light"]));

        // One severity: the title and priority say it, the lines do not.
        let uniform = Frame {
            record: Record::Summaries(vec![window(What::PathRefused)]),
            ..frame
        };
        let publications = render(&uniform, &[0; 16], &str::to_owned);
        let [publication] = publications.as_slice() else {
            panic!("expected one publication");
        };
        assert_eq!(publication.title, "qa: critical");
        assert!(
            !publication.message.contains("critical: "),
            "{publication:?}"
        );
    }

    #[test]
    fn only_a_criticals_summary_sounds() {
        for (severity, alert, summary) in [
            (Severity::Critical, 5, 4),
            (Severity::Warning, 4, 2),
            (Severity::Notice, 3, 2),
            (Severity::Info, 3, 2),
        ] {
            assert_eq!(Presentation::alert(severity, false).ntfy().0, alert);
            assert_eq!(Presentation::alert(severity, true).ntfy().0, summary);
        }
    }

    #[test]
    fn identical_lines_in_one_message_share_a_line() {
        use crate::record::Principal;

        let alert = |severity, text: &str| text::Alert {
            severity,
            subject: Principal::Host("qa".to_owned()),
            seq: 1,
            event: None,
            text: text.to_owned(),
            key: None,
            alone: false,
            summary: false,
        };
        let chunk = [
            alert(Severity::Warning, "rule a"),
            alert(Severity::Warning, "rule b"),
            alert(Severity::Warning, "rule a"),
            alert(Severity::Critical, "rule a"),
            alert(Severity::Warning, "rule b"),
            alert(Severity::Warning, "rule a"),
        ];
        let m: Vec<(&str, Severity, usize)> = merged(&chunk.iter().collect::<Vec<_>>())
            .into_iter()
            .map(|(a, n)| (a.text.as_str(), a.severity, n))
            .collect();
        assert_eq!(
            m,
            vec![
                ("rule a", Severity::Warning, 3),
                ("rule b", Severity::Warning, 2),
                ("rule a", Severity::Critical, 1),
            ]
        );
        assert_eq!(text::repeated(1), "");
        assert_eq!(text::repeated(3), " (3x)");

        // The count is never cut, and the line stays within the bound.
        let long = capped_with("a".repeat(LINE_MAX), " (2x)");
        assert!(long.len() <= LINE_MAX);
        assert!(long.ends_with(&format!("{CUT} (2x)")));
        // Lines that differ only past the cut are not merged.
        let x = alert(Severity::Warning, &format!("{}x", "a".repeat(LINE_MAX)));
        let y = alert(Severity::Warning, &format!("{}y", "a".repeat(LINE_MAX)));
        assert_eq!(merged(&[&x, &y]).len(), 2);
    }

    /// A storage contract, not a preference: claims name publications of
    /// frames stored long ago, and the phone knows them by these ids. If
    /// this fails, a new grouping must leave stored frames their old one.
    #[test]
    fn the_layout_of_stored_frames_is_fixed() {
        let (qa, dc) = (
            Principal::Host("qa".to_owned()),
            Principal::Host("dc".to_owned()),
        );
        let mut alerts = vec![(&qa, false, None), (&dc, true, Some(3)), (&dc, false, None)];
        alerts.extend((0..8).map(|i| (&qa, false, Some(i))));
        alerts.push((&qa, true, None));
        let slots: Vec<(String, usize, usize, Vec<usize>)> = layout(alerts.into_iter())
            .into_iter()
            .map(|s| (s.subject, s.chunk, s.chunks, s.members))
            .collect();
        let slot = |subject: &str, chunk, chunks, members: &[usize]| {
            (subject.to_owned(), chunk, chunks, members.to_vec())
        };
        assert_eq!(
            slots,
            [
                slot("logon host dc 3", 0, 1, &[1]),
                slot("logon host qa 4294967295", 0, 1, &[11]),
                slot("host qa", 0, 2, &[0, 3, 4, 5, 6, 7, 8, 9]),
                slot("host qa", 1, 2, &[10]),
                slot("host dc", 0, 1, &[2]),
            ]
        );
        assert_eq!(publication_id(&[1; 16], 7, "host qa", 1), "cDW7KRTryIis");
    }

    #[test]
    fn ids_are_stable_and_spread() {
        let a = publication_id(&[1; 16], 7, "host qa", 0);
        assert_eq!(a.len(), 12);
        assert!(a.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_eq!(a, publication_id(&[1; 16], 7, "host qa", 0));
        assert_ne!(a, publication_id(&[2; 16], 7, "host qa", 0));
        assert_ne!(a, publication_id(&[1; 16], 7, "host qa", 1));
        assert_ne!(a, publication_id(&[1; 16], 7, "host dc", 0));
    }

    #[test]
    fn a_long_line_is_cut_at_a_char_boundary_with_the_marker() {
        let short = "a".repeat(LINE_MAX);
        assert_eq!(capped(short.clone()), short);
        // A two-byte char straddles the cut point.
        let long = format!(
            "{}{}",
            "a".repeat(LINE_MAX - CUT.len() - 1),
            "\u{e9}".repeat(CUT.len())
        );
        let cut = capped(long);
        assert!(cut.len() <= LINE_MAX);
        assert!(cut.ends_with(CUT));
        assert!(cut.starts_with(&"a".repeat(LINE_MAX - CUT.len() - 1)));
    }

    /// A publication time. Retention is elapsed time and never reads it, so
    /// any fixed value serves.
    const BASE: i64 = 1_800_000_000;

    fn base() -> i64 {
        BASE
    }

    fn given(s: &str) -> Since {
        Since::parse(s)
    }

    fn times(v: &[Entry], base: i64) -> Vec<i64> {
        v.iter().map(|e| e.p.time - base).collect()
    }

    #[test]
    fn a_known_id_replays_with_a_margin() {
        let o = Outbox::default();
        let t0 = base();
        o.push(
            (0..100)
                .map(|i| p(&format!("m{i}"), t0 + i * SECONDS_PER_MINUTE))
                .collect(),
        );
        // 10 minutes is 10 publications here; 50 publications is more.
        assert_eq!(o.start(&given("m80")), 30);
        assert_eq!(o.start(&given("m3")), 0);
        assert_eq!(o.start(&given("nope")), 0);
        assert_eq!(
            o.start(&given(&(t0 + 99 * SECONDS_PER_MINUTE).to_string())),
            99
        );
        assert_eq!(
            o.start(&given(&(t0 + 100 * SECONDS_PER_MINUTE).to_string())),
            100
        );
    }

    #[test]
    fn an_id_of_digits_is_an_id_first() {
        let o = Outbox::default();
        let t0 = base();
        o.push(vec![p("a", t0), p("123456789012", t0 + 1), p("b", t0 + 2)]);
        assert_eq!(o.start(&given("123456789012")), 0);
        assert_eq!(o.start(&given(&(t0 + 2).to_string())), 2);
    }

    #[test]
    fn time_lookup_finds_the_first_match_across_a_backward_step_and_prune() {
        let o = Outbox::default();
        let now = Instant::now();
        o.replay(vec![
            (p("a", 30), now + Duration::from_secs(60)),
            (p("b", 10), now + RETAIN),
            (p("c", 20), now + RETAIN),
        ]);
        assert_eq!(o.start(&Since::Time(20)), 0);
        let mut log = lock(&o.log);
        log.prune(now + Duration::from_secs(60));
        assert_eq!(log.time_start(20), 2);
    }

    fn draft(seq: u64) -> Draft {
        Draft {
            p: Publication {
                id: (),
                time: 0,
                title: String::new(),
                message: String::new(),
                presentation: Presentation::Digest,
                about: About::default(),
                origin: Origin {
                    seq,
                    ..Origin::default()
                },
            },
        }
    }

    #[test]
    fn replay_keeps_seven_days_by_the_clock_at_start() {
        let at = Instant::now();
        let wall = 1_000 * ticks_from_seconds(RETAIN_SECS);
        let r = Replay::at(wall, at, Retention::default());
        let day = TICKS_PER_DAY;
        let d = Duration::from_secs(SECONDS_PER_DAY.unsigned_abs());
        assert_eq!(r.deadline(wall), Some(at + RETAIN));
        assert_eq!(r.deadline(wall + 30 * day), Some(at + RETAIN));
        assert_eq!(r.deadline(wall - day), Some(at + RETAIN - d));
        assert_eq!(r.deadline(wall - 7 * day), Some(at));
        assert_eq!(r.deadline(wall - 7 * day - 1), None);
        assert_eq!(r.deadline(i64::MIN), None);
        assert_eq!(r.deadline(i64::MAX), Some(at + RETAIN));
    }

    #[test]
    fn replay_deadlines_never_decrease_along_the_log() {
        let at = Instant::now();
        let d = Duration::from_secs(SECONDS_PER_DAY.unsigned_abs());
        let mut r = Replay::at(0, at, Retention::default());
        // The clock was set back between "a" and "b": "b" is older by its
        // arrival, yet stays as long as "a" ahead of it.
        r.keep(vec![draft(1)], at + 6 * d);
        r.keep(vec![draft(2)], at + d);
        r.keep(vec![draft(3)], at + 7 * d);
        let got: Vec<Instant> = r.finish().into_iter().map(|(_, t)| t).collect();
        assert_eq!(got, vec![at + 6 * d, at + 6 * d, at + 7 * d]);
    }

    #[test]
    fn the_live_log_ages_by_elapsed_time_alone() {
        let o = Outbox::default();
        // Dated a year ago by a clock since stepped: still kept.
        o.push(vec![p("a", base() - 365 * SECONDS_PER_DAY)]);
        assert_eq!(o.read(0, 10).0.len(), 1);
        let mut log = lock(&o.log);
        log.prune(Instant::now() + RETAIN - Duration::from_secs(60));
        assert_eq!(log.entries.len(), 1);
        log.prune(Instant::now() + RETAIN);
        assert_eq!(log.entries.len(), 0);
    }

    #[test]
    fn retention_drops_the_old_and_readers_see_the_lag() {
        let o = Outbox::default();
        let t0 = base();
        let now = Instant::now();
        o.replay(vec![(p("a", t0), now), (p("b", t0), now + RETAIN)]);
        o.push(vec![p("c", t0 + 5)]);
        let (batch, next, skipped) = o.read(0, 10);
        assert_eq!(skipped, 1);
        assert_eq!(batch.len(), 2);
        assert_eq!(next, 3);
        assert_eq!(o.start(&given("a")), 1);
    }

    #[test]
    fn only_ids_shared_by_retained_publications_collide() {
        let o = Outbox::default();
        let now = Instant::now();
        o.replay(vec![(p("same", 1), now), (p("same", 2), now + RETAIN)]);
        assert!(o.problems().is_empty());
        assert_eq!(lock(&o.log).ids.get("same").copied(), Some(1));

        // The first retained copy has aged out when the next copy arrives.
        lock(&o.log)
            .entries
            .front_mut()
            .expect("retained copy")
            .deadline = now;
        o.push(vec![p("same", 3)]);
        assert!(o.problems().is_empty());
        assert_eq!(lock(&o.log).ids.get("same").copied(), Some(2));

        o.push(vec![p("same", 4)]);
        assert!(o.problems().contains(&health_problem::COLLISION));
        assert_eq!(lock(&o.log).ids.get("same").copied(), Some(3));
        assert_eq!(o.read(0, 10).0.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn no_subscriber_is_a_problem_only_after_the_absent_window() {
        let o = Arc::new(Outbox::default());
        tokio::time::advance(ABSENT).await;
        assert!(o.problems().is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(o.problems(), [ABSENT_PROBLEM]);
        // A subscriber ends it; its leaving starts the window again.
        let slot = o.enter();
        tokio::time::advance(2 * ABSENT).await;
        assert!(o.problems().is_empty());
        drop(slot);
        tokio::time::advance(ABSENT).await;
        assert!(o.problems().is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(o.problems(), [ABSENT_PROBLEM]);
    }

    fn urgent(id: &str) -> Publication {
        Publication {
            presentation: Presentation::alert(Severity::Critical, false),
            ..p(id, 1)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_priority_5_message_no_stream_took_is_a_problem_after_its_window() {
        let o = Arc::new(Outbox::default());
        let _slot = o.enter();
        o.push(vec![p("quiet", 1), urgent("loud")]);
        tokio::time::advance(UNSENT).await;
        assert!(o.problems().is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        // Reported with a subscriber held: that stream has not taken it.
        assert_eq!(o.problems(), [UNSENT_PROBLEM]);
        // Another position taken does not end it; its own does.
        o.handed(0..1);
        assert_eq!(o.problems(), [UNSENT_PROBLEM]);
        o.handed(1..2);
        assert!(o.problems().is_empty());
    }

    fn high(id: &str) -> Publication {
        Publication {
            presentation: Presentation::alert(Severity::Warning, false),
            ..p(id, 1)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn priority_4_waits_longer_and_hides_no_priority_5() {
        let second = Duration::from_secs(1);
        let o = Arc::new(Outbox::default());
        let _slot = o.enter();
        // A critical's summary is priority 4 too, and is waited on alike.
        o.push(vec![Publication {
            presentation: Presentation::alert(Severity::Critical, true),
            ..p("summary", 1)
        }]);
        tokio::time::advance(second).await;
        o.push(vec![urgent("loud")]);
        tokio::time::advance(UNSENT + second).await;
        assert_eq!(o.problems(), [UNSENT_PROBLEM]);
        tokio::time::advance(HIGH_UNSENT - UNSENT - second).await;
        assert_eq!(o.problems(), [UNSENT_PROBLEM, HIGH_UNSENT_PROBLEM]);
        o.handed(1..2);
        assert_eq!(o.problems(), [HIGH_UNSENT_PROBLEM]);
        o.handed(0..2);
        assert!(o.problems().is_empty());
    }

    #[test]
    fn a_stream_from_a_known_id_starts_no_later_than_what_waits() {
        let o = Outbox::default();
        let t0 = base();
        let at = |id: &str, i: i64, q: Publication| Publication {
            time: t0 + i * SECONDS_PER_MINUTE,
            ..Publication {
                id: id.to_owned(),
                ..q
            }
        };
        o.push(vec![at("a", 0, p("a", 0)), at("w", 1, high("w"))]);
        o.push(
            (2..200)
                .map(|i| at(&format!("m{i}"), i, p("", 0)))
                .collect(),
        );
        assert_eq!(o.start(&given("m150")), 1);
        // A time is the reader's own bound, and a poll keeps its margin.
        let time = given(&(t0 + 180 * SECONDS_PER_MINUTE).to_string());
        assert_eq!(o.start(&time), 180);
        assert_eq!(
            times(&o.poll(&given("m150")), t0)[0],
            100 * SECONDS_PER_MINUTE
        );
        // A stream that started after it does not settle it.
        o.handed(180..200);
        assert_eq!(o.start(&given("m150")), 1);
        o.handed(1..200);
        assert_eq!(o.start(&given("m150")), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn an_overdue_message_stays_reported_as_it_leaves_the_log() {
        let o = Outbox::default();
        o.push(vec![urgent("loud")]);
        tokio::time::advance(UNSENT + Duration::from_secs(1)).await;
        assert_eq!(o.problems(), [UNSENT_PROBLEM]);
        lock(&o.log).entries[0].deadline = Instant::now();
        assert_eq!(o.problems(), [UNSENT_PROBLEM, FAILED_PROBLEM]);
        tokio::time::advance(FAILED_FOR - Duration::from_secs(1)).await;
        assert!(o.problems().contains(&UNSENT_PROBLEM));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!o.problems().contains(&UNSENT_PROBLEM));
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_message_is_reported_after_its_window_for_as_long_as_the_failure() {
        let second = Duration::from_secs(1);
        let now = Instant::now();
        let mut w = Watch::new(4, HIGH_UNSENT, HIGH_UNSENT_PROBLEM);
        // Lost at once, every second for over an hour: always the same as asking
        // each loss by itself, and never more than two spans.
        let losses: Vec<u64> = (0..4000)
            .filter(|s| !(600..1440).contains(s) && !(1500..2600).contains(s))
            .collect();
        for s in 0..6000 {
            let t = now + s * second;
            if losses.binary_search(&u64::from(s)).is_ok() {
                w.unsent.insert(u64::from(s), t);
            }
            w.sweep(u64::MAX, t);
            assert!(w.lost.len() <= 2, "{} at {s}", w.lost.len());
            let own = losses.iter().filter(|l| **l <= u64::from(s)).any(|l| {
                let age = t.duration_since(now + Duration::from_secs(*l));
                age > HIGH_UNSENT && age < FAILED_FOR
            });
            assert_eq!(w.overdue(t), own, "at {s}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_replayed_priority_5_message_is_not_waited_on() {
        let o = Arc::new(Outbox::default());
        let _slot = o.enter();
        o.replay(vec![(
            urgent("old"),
            Instant::now() + Duration::from_secs(SECONDS_PER_DAY.unsigned_abs()),
        )]);
        tokio::time::advance(2 * UNSENT).await;
        assert!(o.problems().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_priority_5_message_evicted_untaken_is_a_stream_failure() {
        let o = Arc::new(Outbox::new(Retention {
            cap: CAP_MIN,
            ..Retention::default()
        }));
        let _slot = o.enter();
        o.push(vec![urgent("loud")]);
        o.push((0..CAP_MIN).map(|n| p(&format!("q{n}"), 1)).collect());
        assert_eq!(o.problems(), [FAILED_PROBLEM]);
        // Its window over, it is named, and a late receipt takes nothing back.
        o.handed(0..1);
        tokio::time::advance(UNSENT + Duration::from_secs(1)).await;
        assert_eq!(o.problems(), [UNSENT_PROBLEM, FAILED_PROBLEM]);
        tokio::time::advance(FAILED_FOR - UNSENT).await;
        assert!(o.problems().is_empty());
        // One pruned by the very append that brought it fails the same way.
        let mut batch = vec![urgent("loud2")];
        batch.extend((0..CAP_MIN).map(|n| p(&format!("r{n}"), 1)));
        o.push(batch);
        assert_eq!(o.problems(), [FAILED_PROBLEM]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_subscriber_failure_is_reported_for_its_window_alone() {
        let o = Arc::new(Outbox::default());
        let _slot = o.enter();
        o.failing();
        tokio::time::advance(FAILED_FOR - Duration::from_secs(1)).await;
        assert_eq!(o.problems(), [FAILED_PROBLEM]);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(o.problems().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_pushed_publication_leaves_exactly_at_retention() {
        let o = Outbox::default();
        o.push(vec![p("a", base())]);
        tokio::time::advance(RETAIN - Duration::from_secs(1)).await;
        assert_eq!(o.read(0, 10).0.len(), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        let (batch, next, skipped) = o.read(0, 10);
        assert!(batch.is_empty());
        assert_eq!((next, skipped), (1, 1));
    }

    #[test]
    fn replay_collision_diagnostics_wait_for_the_logger_with_a_bound() {
        let o = Outbox::default();
        let deadline = Instant::now() + RETAIN;
        o.replay(
            (0..COLLISION_LOG_CAP + 2)
                .map(|seq| {
                    let mut publication = p("same", 0);
                    publication.origin.seq = seq as u64;
                    (publication, deadline)
                })
                .collect(),
        );
        assert!(o.problems().contains(&health_problem::COLLISION));
        let health = lock(&o.health);
        assert_eq!(health.pending_collisions.len(), COLLISION_LOG_CAP);
        assert_eq!(health.skipped_collisions, 1);
        let first = &health.pending_collisions[0];
        assert_eq!(first.id, "same");
        assert_eq!(first.earlier.seq, 0);
        assert_eq!(first.later.seq, 1);
    }

    #[test]
    fn a_poll_stays_within_its_budget_and_puts_the_unseen_first() {
        let o = Outbox::default();
        let t0 = base();
        let big = |i: i64| Publication {
            message: "x".repeat(300_000),
            ..p(&format!("b{i}"), t0 + i)
        };
        o.push((0..6).map(big).collect());
        assert_eq!(times(&o.poll(&Since::All), t0), vec![3, 4, 5]);
        // b3 and after fill the budget; the margin before it gets the rest.
        assert_eq!(times(&o.poll(&given("b3")), t0), vec![3, 4, 5]);
        assert_eq!(times(&o.poll(&given("b4")), t0), vec![3, 4, 5]);
        // What follows the id comes before the id itself.
        assert_eq!(times(&o.poll(&given("b0")), t0), vec![1, 2, 3]);
    }

    #[test]
    fn a_poll_from_the_last_id_always_moves_on() {
        let o = Outbox::default();
        let t0 = base();
        // Two messages that cannot share one poll.
        let big = |i: i64| Publication {
            message: "x".repeat(POLL_BYTES * 3 / 5),
            ..p(&format!("b{i}"), t0 + i)
        };
        o.push((0..3).map(big).collect());
        assert_eq!(times(&o.poll(&given("b0")), t0), vec![1]);
        assert_eq!(times(&o.poll(&given("b1")), t0), vec![2]);
        // At the end there is nothing to move to: the id's own again.
        assert_eq!(times(&o.poll(&given("b2")), t0), vec![2]);
    }

    #[test]
    fn the_outbox_table_is_range_checked() {
        let parse = |text: &str| {
            toml::from_str::<RawOutbox>(text)
                .map_err(|e| e.to_string())?
                .validate()
        };
        assert_eq!(parse("").expect("empty"), Retention::default());
        let r = parse("retain_days = 90\ncap = 50000").expect("bounds");
        assert_eq!(r.secs, 90 * SECONDS_PER_DAY);
        assert_eq!(r.cap, CAP_MAX);
        assert_eq!(parse("cap = 1000").expect("floor").cap, CAP_MIN);
        for bad in [
            "retain_days = 0",
            "retain_days = 91",
            "cap = 999",
            "cap = 50001",
        ] {
            let e = parse(bad).expect_err(bad);
            assert!(e.contains(" must be "), "{e}");
        }
        assert!(parse("poll_bytes = 1").is_err());
    }

    #[test]
    fn a_configured_retention_rules_replay_and_the_live_log() {
        let short = RawOutbox {
            retain_days: Some(1),
            cap: Some(CAP_MIN),
        }
        .validate()
        .expect("valid");
        let at = Instant::now();
        let wall = 1_000 * TICKS_PER_DAY;
        let r = Replay::at(wall, at, short);
        assert_eq!(r.deadline(wall - TICKS_PER_DAY), Some(at));
        assert_eq!(r.deadline(wall - TICKS_PER_DAY - 1), None);
        let o = Outbox::new(short);
        o.push((0..=CAP_MIN).map(|i| p(&format!("m{i}"), base())).collect());
        let (batch, _, skipped) = o.read(0, CAP_MAX);
        assert_eq!((batch.len(), skipped), (CAP_MIN, 1));
    }

    #[test]
    fn a_new_stream_replaces_the_oldest_slot() {
        let o = Arc::new(Outbox::default());
        let mut held: Vec<_> = (0..SUBSCRIBERS).map(|_| o.enter()).collect();
        let newest = o.enter();
        assert!(matches!(
            held[0].replaced.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(matches!(
            held[1].replaced.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        drop(held);
        assert_eq!(lock(&o.health).subscribers.len(), 1);
        drop(newest);
        assert!(lock(&o.health).subscribers.is_empty());
    }
}
