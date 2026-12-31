//! Requirement R5, dedup and rate limiting: one alert per key within a
//! window, with a count, so a storm becomes one alert plus a summary.
//!
//! Every alert a record raises, apart from the dead-man's silence and
//! "back" (once per episode), an interactive logon (the owner ruled that
//! every one notifies, but for one a program asked for; [`crate::logins`]), an envelope refusal (the client quarantines
//! it, so it does not repeat) and an `id` reused for a different body (the
//! contract promises one alert per distinct body), carries a [`Key`]
//! ([`crate::rules::occurrences`]): for an event R5's (host, event ID,
//! threat), refined by kind, channel and provider; for a heartbeat state
//! rule (host, rule, whether the heartbeat became current), and for one
//! held per pool or filesystem its resource too; for content
//! breaking the contract (host, path, problem); for a path refusal, the
//! principal; and for a host refusal, the token's configured host, endpoint
//! and digest of the ASCII-lowercased claimed host name (or the missing-name
//! case).
//!
//! The first occurrence of a key with no window open alerts at once and
//! opens a window of the configured length
//! ([`crate::timing::Timing::dedup_window`], an hour by default); later occurrences while it is open are
//! counted. An occurrence exactly at the deadline is still inside it. When
//! the deadline has passed and the window counted repeats, the writer
//! commits a summary ([`Record::Summaries`]), which says when the last of
//! them arrived. What follows depends on the key's severity (kvakk#76). A
//! warning's summary is silent on the phone and ends the window for good, so
//! the next occurrence alerts afresh: a storm that goes on is one alert per
//! window, each of something that just happened, and a silent count between
//! them. After a critical's or a notice's the next window begins where that
//! one ended, so a storm that goes on is one alert and then one summary per
//! window: a critical's sounds, since its key can take in what the alert did
//! not tell (a log cleared a second time, by someone else), and a notice's
//! does not. A window that ends with nothing counted lapses without a
//! record, and the next occurrence alerts afresh.
//!
//! A live heartbeat state rule that can recover also has an episode: it
//! begins when the rule alerts (a mark opening its window) and ends only on
//! positive evidence that the condition is gone, a fresh heartbeat that
//! becomes current and shows it ([`crate::rules::recovered`]). That
//! heartbeat stores a [`Clearing`], which the owner hears at Info. The
//! episode outlives its R5 window: if the window is still open it closes
//! with the clearing, which reports its pending count, and a relapse alerts
//! at once; if it lapsed or was summarised first, the clearing carries no
//! window. A state that stays the same pages once (kvakk#28): while the
//! episode is open, every later occurrence of its key, and of the same
//! host, rule and resource from a sample that did not become current, is
//! absorbed, a mark with no opening and no count, so it neither alerts nor
//! is counted, and no summary follows. The current state is the digest's.
//! An absorbed sample is kept in its stored post only; it gets no
//! publication of its own. A live window that counted repeats before this
//! rule is summarised once at its deadline, with no successor. Windows of
//! samples that did not become current (queued, out of order) have no
//! episode and are never closed by recovery, so an old sample cannot hide
//! a live relapse: a live occurrence while only such a window is open
//! still alerts and opens the episode.
//!
//! One event key has an episode too: `kvakk-sender` 2, the sender's report
//! that it could not read a named channel. It ends when a fresh heartbeat
//! that becomes current shows, in `read`, a complete pass of that channel
//! later than the latest stored report (`reference/protocol.md`,
//! "Collection gaps"), and is then reported "readable again". Episodes are
//! derived by replay, not stored, so a report stored before this rule has
//! its episode open too, and the first such heartbeat ends it.
//!
//! A `kvakk-sender` 2 naming a channel is held, not alerted, under the
//! collection-gap grace ([`crate::timing::Timing::gap_grace`], kvakk#13):
//! the only critical alert kvakk holds back. When its key has no episode, no window
//! holding and no hold pending, the writer stores the report as
//! [`crate::rules::Kind::CollectionGapHeld`] and the frame opens a hold
//! ([`Hold`]) with a fixed deadline, its arrival plus the grace then
//! configured; later reports while it is pending join it. A fresh current
//! heartbeat showing the channel read again by the deadline (the deadline
//! itself included) resolves it ([`Resolved`]): the digest lists it, the
//! phone hears nothing. Once the deadline has passed, or the clock stepped
//! back by more than the grace, the writer commits a page
//! ([`Record::GapPages`]) that consumes the hold and alerts at critical
//! under the channel's key, opening its window and episode as an
//! unheld report would have, so a later read reports "readable again". A
//! hold also ends where its host's watch does: before the writer stores a
//! watch that removes or renames the host, or gives its name to another
//! node, it pages what is held under the name, whatever is left of the
//! grace, since what could resolve it no longer comes under that name. (A
//! token host's rename looks like a removal and an addition, so a removal
//! pages too.) An older kvakk stored such a watch with the holds pending and
//! never paged them; replay drops them there, as it did. Holds, like every
//! other decision here, are stored and replayed, never decided again.
//!
//! The same holds carry one warning (kvakk#15): a Defender 5007 setting
//! the network sensor flag on a server, with no platform update stored or
//! in its post to explain it, is stored as
//! [`crate::rules::Kind::DefenderUpdateFlagHeld`] and held on the exact
//! key its warning would have had, for [`FLAG_HOLD`] from its arrival,
//! fixed in the stored deadline. Later sets of the same key join, and so
//! does any other change with that warning key, which never opens a hold of
//! its own; none moves the deadline. (An older kvakk let one open a hold, so
//! replay does not ask what opened it.) A flag under an R5 window already
//! open is counted in it instead. A later events post from the host whose new platform
//! update is within [`FLAG_NEAR`], by the sender's times, of every flag
//! the hold took in resolves it by the deadline: the digest counts the
//! flags beside the update, and replay checks the stored offset against
//! an update in that post's body. Otherwise the hold pages in the same
//! [`Record::GapPages`] at the key's own severity, warning, opening its
//! window as an unheld warning would. A post that resolves a key's hold
//! and carries a new set of it opens a new hold for that set.
//!
//! And they carry a SQL Server stop that a shutdown of the host explains
//! (kvakk#62, [`crate::sqlstop`]), stored as
//! [`crate::rules::Kind::SqlServerStopHeld`] and held on its warning's key
//! for [`SQL_HOLD`], unless a window already holds there. The report that the
//! service runs again after the boot resolves it, and replay checks the
//! stored offset against that report's time. A post that rules that out, by a
//! second stop for instance, ends it before its deadline: the page is one of
//! that post's own decisions ([`Dedup::ended`]), so it is never stored
//! without its evidence, and it comes before the post's alerts, so a second
//! stop counts in the window it opens. A host has at most [`SQL_HOLDS`] of
//! them inside their grace once the holds are settled, as they are before a
//! post is stored: the first held, and the rest page at once. That bounds what one post can end, so one frame always
//! holds it all, also in a store that an older kvakk let grow past it.
//!
//! And a firewall rule's delete that a later add may answer (kvakk#75,
//! [`crate::firewall`]), stored as [`crate::rules::Kind::FirewallDeleteHeld`]
//! and held on its warning's key for [`FIREWALL_HOLD`]. Each is of exactly one
//! delete ([`Pending::place`]), and the add that answers that one resolves
//! it. Another event of its rule's ID, or a warning under its key, ends it
//! early as a stop's is. Replay checks that the post has an add of a rule at
//! the stored offset, each for one hold; that this add answers that delete is
//! the writer's to have judged. A host has at most [`FIREWALL_HOLDS`].
//!
//! Episodes, like windows, are keyed by host name and outlive a host's
//! removal from the config: a name enrolled again is the same name to the
//! owner, and its first current heartbeat that shows the condition gone
//! (a queue growth stored before kvakk#25 needs a second, for a baseline)
//! reports the old alert
//! cleared. A rule a config change stops finding (Tamper Protection no
//! longer required) keeps its episode, since nothing showed the condition
//! gone, and so does a pool, filesystem or channel that is reported no more:
//! there is at most one episode for each a host ever alerted on. While its
//! episode is open and current state does not show it, the digest names the
//! alert as not cleared ([`Windows::uncleared`], [`crate::digest`]).
//!
//! Windows are judged against kvakk's clock as it reads at each commit. A
//! window opened while the clock was ahead and then set back by more than
//! the window's length has ended: its count is summarised and the next
//! occurrence alerts afresh, with no successor window. A window with no
//! repeats is forgotten when a committed arrival falls outside it. Only
//! committed arrivals drive that cleanup, so replay and live folding
//! forget the same windows even if the clock stepped between commits.
//! A tick that commits nothing forgets nothing; that is the bound, and it
//! is enough: windows are only opened by commits, and every host's
//! heartbeats commit, so lapsed windows outlive their deadline only while
//! nothing at all is stored, when nothing new is opened either.
//!
//! Like every other decision these are made once, at commit, and stored in
//! the frame ([`crate::record::Dedup`]) with absolute deadlines; replay
//! folds them in and never re-decides alerts, so a later window length does not
//! re-judge the past. The writer checks a frame's decisions through the
//! same [`Windows::transition`] replay uses before appending it, so a
//! decision replay would refuse is never stored.
//!
//! What R5 does not bound: a flood of distinct keys (many threat names, for
//! instance) still alerts once per key.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, btree_map::Entry},
    fmt,
};

use crate::{
    body::Body,
    content::{Endpoint, EventFacts},
    contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER},
    firewall::Place,
    record::{
        Clearing, Dedup, Detail, Frame, Held, Hold, Key, Mark, Page, Principal, Record, Resolved,
        Uncleared, Verdict, What, Window, key_bytes, unreadable_report, window_size,
    },
    rules::{Class, Kind, Severity, key_severity},
    settings::{FirewallOperation, RuleOperation},
    sqlstop::{Open as Stopped, Wait},
    time::Ticks,
};

/// The default window, for tests written against it.
#[cfg(test)]
pub(crate) const WINDOW: Ticks = crate::timing::DEFAULT.dedup_window;

/// A stored frame whose dedup decisions cannot be replayed against the
/// preceding store state. The frame identity stays attached to the reason
/// through the journal boundary, with the position of the decision that
/// caused the refusal. Never the key itself: a key holds a host, channel,
/// provider and threat, and this error reaches the journal, which never
/// gets alert text (`reference/delivery.md`, "Retained history").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReplayError {
    seq: u64,
    arrival: Ticks,
    record_kind: &'static str,
    at: Option<At>,
    reason: &'static str,
}

/// Which of a frame's dedup decisions failed, zero-based in its list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum At {
    Cleared(usize),
    Mark(usize),
    Summary(usize),
    Hold(usize),
    Resolved(usize),
    Page(usize),
    Ended(usize),
}

impl ReplayError {
    /// `at` is none for a failure of the frame as a whole.
    pub(crate) fn for_frame(frame: &Frame, at: Option<At>, reason: &'static str) -> Self {
        Self::of(frame, at, reason)
    }

    /// [`Self::for_frame`] for any journal's payload.
    pub(crate) fn of(
        frame: &impl crate::journal::Stored,
        at: Option<At>,
        reason: &'static str,
    ) -> Self {
        Self {
            seq: frame.seq(),
            arrival: frame.arrival(),
            record_kind: frame.kind(),
            at,
            reason,
        }
    }
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (sequence {} arrival_ticks {} record {}",
            self.reason, self.seq, self.arrival, self.record_kind
        )?;
        match self.at {
            Some(At::Cleared(i)) => write!(f, " cleared {i}")?,
            Some(At::Mark(i)) => write!(f, " mark {i}")?,
            Some(At::Summary(i)) => write!(f, " summary {i}")?,
            Some(At::Hold(i)) => write!(f, " hold {i}")?,
            Some(At::Resolved(i)) => write!(f, " resolved {i}")?,
            Some(At::Page(i)) => write!(f, " page {i}")?,
            Some(At::Ended(i)) => write!(f, " ended {i}")?,
            None => {}
        }
        f.write_str(")")
    }
}

/// The most window bytes one summaries frame holds. A batch may contain a
/// single window larger than this, so reserve one maximal window and the
/// frame's fixed encoding overhead below.
const BATCH: usize = 4 << 20;

/// What a gap page and its opening mark add to the key bytes they hold:
/// the key encoding's fixed fields and timestamps.
const MAX_WINDOW_OVERHEAD: usize = 64;
const SUMMARY_FRAME_OVERHEAD: usize = 128;

/// A generous bound on one encoded window beyond its body-derived strings
/// (the body's channel, provider and threat text, at most `BODY_MAX`): the
/// key's host, which is the authenticated principal rather than body text,
/// at most `HOST_NAME_MAX` bytes; receiver-added literals and derived
/// threat text (a Linux key's channel and vdev prefix, a refusal's claim
/// digest); and the encoding's fixed fields and timestamps.
const MAX_WINDOW: usize = crate::contract::BODY_MAX + crate::contract::HOST_NAME_MAX + 1024;

// A batch holds windows totalling at most `BATCH`, or one window alone
// that is larger; the sum bounds both.
const _: () =
    assert!(BATCH + MAX_WINDOW + SUMMARY_FRAME_OVERHEAD <= crate::journal::MAX_PAYLOAD as usize);

/// Whether a span from `start` to `deadline` still runs at `at`: up to the
/// deadline, that included, and no further before the start than its own
/// length, past which kvakk's clock was set back and the span has ended.
pub(crate) fn runs(start: Ticks, deadline: Ticks, at: Ticks) -> bool {
    // Replay uses stored deadlines, which can span the entire tick range.
    let from = i128::from(start);
    at <= deadline && i128::from(at) >= from - (i128::from(deadline) - from)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Open {
    start: Ticks,
    deadline: Ticks,
    count: u32,
    /// The arrival of the last repeat counted, in the order stored; none
    /// while nothing is.
    last: Option<Ticks>,
}

impl Open {
    /// Whether an occurrence at `at` falls inside: up to the deadline, and
    /// no further before the start than the window's own length, so a
    /// window opened under a clock that was ahead, and then set back by
    /// more than that, has ended rather than counting silently until the
    /// clock reaches it again.
    fn holds(&self, at: Ticks) -> bool {
        // The deadline itself is included; `passed` below is strict, so
        // equality belongs to the window in the R5 checks.
        runs(self.start, self.deadline, at)
    }

    /// Whether a window not holding at `at` ended strictly after its
    /// deadline; equality is still held, so a successor may continue it.
    const fn passed(&self, at: Ticks) -> bool {
        at > self.deadline
    }

    /// The window as a clearing states it.
    const fn held(&self) -> Held {
        Held {
            start: self.start,
            deadline: self.deadline,
            count: self.count,
        }
    }
}

/// A hold not yet resolved or paged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    /// The opening frame's arrival.
    pub(crate) start: Ticks,
    pub(crate) deadline: Ticks,
    /// The sender's `time` of the report that opened it.
    pub(crate) since: Ticks,
    /// Reports it took in.
    pub(crate) count: u32,
    error: Option<String>,
    /// For a network sensor flag hold, the earliest and latest sender
    /// `time` of the flag sets it took in, read from their stored bodies:
    /// an update resolves it only within [`FLAG_NEAR`] of both. A gap
    /// hold has `since` for both, unused.
    pub(crate) first: Ticks,
    pub(crate) last: Ticks,
    /// For a SQL Server stop's hold, what it waits for.
    wait: Option<Wait>,
    /// The event that opened it.
    pub(crate) place: Place,
}

/// How long a network sensor flag set is held for its platform update
/// (kvakk#15): the [`FLAG_NEAR`] by which the update's event may follow it,
/// plus one 5-minute periodic sender run to carry it. Fixed at each hold's
/// opening as its stored deadline, so a later value never re-judges one.
pub(crate) const FLAG_HOLD: Ticks = 7 * crate::time::TICKS_PER_MINUTE;

/// How long a SQL Server stop that a shutdown explains is held for the
/// service to run again (kvakk#62): a boot with the service's start took two
/// and a half minutes, and the report of it waits for a sender run. Fixed at
/// each hold's opening, as [`FLAG_HOLD`].
pub(crate) const SQL_HOLD: Ticks = 15 * crate::time::TICKS_PER_MINUTE;

/// How many SQL Server stops of one host may be held at once, the first
/// held; one more pages at the next settling. SQL Server supports 50
/// instances on a machine, so one restart never meets it. Judged as holds are settled only, never on replay.
pub(crate) const SQL_HOLDS: usize = 64;

/// How long a firewall rule's delete is held for the rule to be added again
/// (kvakk#75): the ten minutes in which an add can answer it, and a 5-minute
/// periodic sender run to carry it. Fixed at each hold's opening, as
/// [`FLAG_HOLD`].
pub(crate) const FIREWALL_HOLD: Ticks = 15 * crate::time::TICKS_PER_MINUTE;

/// How many firewall rule deletes of one host may be held at once, as
/// [`SQL_HOLDS`]. A product has a handful of rules.
pub(crate) const FIREWALL_HOLDS: usize = 64;

/// The most a page that a post can end and its opening mark take: the key in
/// each (its host, its threat, and the literals of its event), their fixed
/// fields, and the error a hold keeps.
const ENDED_BYTES: usize = 2
    * (crate::contract::HOST_NAME_MAX + crate::rules::THREAT_MAX_BYTES + 256)
    + MAX_WINDOW_OVERHEAD
    + ERROR_BYTES;

/// The most bytes of [`Pending::error`].
const ERROR_BYTES: usize = 1024;
const _: () = assert!(
    4 * (crate::text::SHOWN + 1) <= ERROR_BYTES && crate::text::FIREWALL_DETAIL <= ERROR_BYTES
);

/// The most the holds one post ends add to its frame ([`Dedup::ended`]).
pub(crate) const ENDED_MAX_BYTES: usize = (SQL_HOLDS + FIREWALL_HOLDS) * ENDED_BYTES;

/// How close, by the sender's event times, a network sensor flag set must
/// be to a platform update on its host to be Defender's own: a platform
/// update's 5007s span about 20 seconds. Judged at commit only; replay
/// checks the stored resolution against its evidence, not against this.
pub(crate) const FLAG_NEAR: Ticks = 2 * crate::time::TICKS_PER_MINUTE;

/// The sender `time` of each new platform update
/// ([`Kind::DefenderPlatformUpdate`]) in a stored post, from its body.
/// Content checked every event's `time` at commit; one that would not read
/// again is left out.
pub(crate) fn update_times(verdicts: &[Verdict], body: &Body) -> Vec<Ticks> {
    let at: Vec<usize> = verdicts
        .iter()
        .enumerate()
        .filter(|(_, v)| matches!(v, Verdict::New(f) if f.kind == Kind::DefenderPlatformUpdate))
        .map(|(i, _)| i)
        .collect();
    at.into_iter()
        .filter_map(|i| event_time(body.events(), i))
        .collect()
}

/// The sender `time` of the event at `i` in a parsed body's event list.
pub(crate) fn event_time(events: &[serde_json::Value], i: usize) -> Option<Ticks> {
    events
        .get(i)?
        .get("time")
        .and_then(serde_json::Value::as_str)
        .and_then(crate::time::parse)
}

/// Whether `key` may stand under a hold: a `kvakk-sender` 2 naming a
/// channel, or the warning of a network sensor flag set, of a SQL Server stop
/// or of a firewall rule's delete.
fn holdable(key: &Key) -> bool {
    key.what().unreadable_channel().is_some() || key.what().is_held_warning()
}

/// The sender `time` of each new report in a stored post that SQL Server
/// runs, with the service's stored threat and what a stop of that service
/// would wait for.
fn running_times(verdicts: &[Verdict], body: &Body) -> Vec<(String, Wait, Ticks)> {
    let at: Vec<(usize, &String)> = verdicts
        .iter()
        .enumerate()
        .filter_map(|(i, v)| match v {
            Verdict::New(f) if f.kind == Kind::SqlServerRunning => Some((i, f.threat.as_ref()?)),
            _ => None,
        })
        .collect();
    at.into_iter()
        .filter_map(|(i, name)| {
            let events = body.events();
            let time = event_time(events, i)?;
            Some((name.clone(), Wait::of(events.get(i)), time))
        })
        .collect()
}

/// The sender `time` of each new add of a firewall rule in a stored post.
fn added_times(verdicts: &[Verdict], body: &Body) -> Vec<Ticks> {
    let added = |f: &EventFacts| {
        f.channel == FIREWALL_CHANNEL
            && f.provider == FIREWALL_PROVIDER
            && FirewallOperation::from_id(f.id)
                == Some(FirewallOperation::Rule(RuleOperation::Added))
    };
    let at: Vec<usize> = verdicts
        .iter()
        .enumerate()
        .filter(|(_, v)| matches!(v, Verdict::New(f) if added(f)))
        .map(|(i, _)| i)
        .collect();
    at.into_iter()
        .filter_map(|i| event_time(body.events(), i))
        .collect()
}

impl Pending {
    /// Whether the grace still runs at `at`: as [`Open::holds`], so a clock
    /// set back by more than the grace ends it rather than holding the page
    /// until the clock reaches it again.
    fn holds(&self, at: Ticks) -> bool {
        runs(self.start, self.deadline, at)
    }
}

/// An alert reported and not yet cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Episode {
    key: Key,
    /// The arrival of the frame that alerted.
    since: Ticks,
    /// For a pool, what the heartbeat that alerted called it.
    pool: Option<String>,
}

/// Every window, by key, and every live episode not yet cleared, rebuilt
/// by replay from the stored decisions.
pub(crate) struct Windows {
    open: BTreeMap<Vec<u8>, (Key, Open)>,
    episodes: BTreeMap<Vec<u8>, Episode>,
    /// Collection-gap holds pending, by key.
    holds: BTreeMap<Vec<u8>, (Key, Pending)>,
    /// The grace new holds get, as configured
    /// ([`crate::timing::Timing::gap_grace`]); zero holds nothing.
    grace: Ticks,
    /// How long a window stays open, as configured
    /// ([`crate::timing::Timing::dedup_window`]).
    ///
    /// Replay honours each stored deadline as written. A summary newly
    /// settled after a restart uses the running value to decide whether a
    /// successor opens and when it expires, so a change applies from there
    /// on.
    window: Ticks,
}

impl Default for Windows {
    fn default() -> Self {
        Self::new(
            crate::timing::DEFAULT.dedup_window,
            crate::timing::DEFAULT.gap_grace,
        )
    }
}

/// The name the heartbeat in `frame` gives the pool `key` is about.
fn pool_name(frame: &Frame, key: &Key) -> Option<String> {
    let Record::Post(p) = &frame.record else {
        return None;
    };
    let Some(Detail::Heartbeat { findings, .. }) = p.outcome.detail() else {
        return None;
    };
    findings
        .iter()
        .find(|f| f.what(true) == *key.what())
        .and_then(|f| f.pool_name().map(str::to_owned))
}

/// The live key whose open episode absorbs an occurrence of `key`
/// (kvakk#28): for a heartbeat state rule that recovers, live or from a
/// sample that did not become current, the live key of the same host,
/// rule and resource. None for every other key, collection gaps and
/// unclassed nodes included: their episodes absorb nothing.
fn absorber(key: &Key) -> Option<Key> {
    let what = match key.what() {
        What::State { rule, .. } if rule.recovers() => What::State {
            rule: *rule,
            live: true,
        },
        What::Resource { rule, resource, .. } if rule.recovers() => What::Resource {
            rule: *rule,
            resource: resource.clone(),
            live: true,
        },
        _ => return None,
    };
    Some(Key::new(key.subject().clone(), what))
}

/// Whether `key` is itself a live state key that begins an episode, so a
/// repeat of it in the frame that opens it is absorbed, not counted.
fn live_state(key: &Key) -> bool {
    absorber(key).is_some_and(|live| key_bytes(&live) == key_bytes(key))
}

/// Whether a window of `key` that counted repeats is followed by the next
/// one, in which an occurrence only counts. Not a warning's (kvakk#76): its
/// summary is silent ([`crate::publish::Presentation::priority`]), so what
/// comes after it must alert by itself or never be heard. A critical's
/// summary sounds, and a notice's repeats are routine. Nor a live state's,
/// counted before kvakk#28: its episode absorbs every later repeat.
///
/// Decides new summaries only. Replay takes a stored one's successor as it
/// is, a warning's of before too.
fn rolls(key: &Key) -> bool {
    !live_state(key) && key_severity(key.what()) != Severity::Warning
}

/// A frame's arrival and checked edits: each key it touches, with the
/// window it leaves there (`None`: removed). Made by
/// [`Windows::transition`] without changing anything, so the writer can
/// check a frame before appending it and fold this in only once it is
/// stored; replay checks and folds the same way.
pub(crate) struct Delta {
    arrival: Ticks,
    edits: BTreeMap<Vec<u8>, Option<(Key, Open)>>,
    /// Episodes begun (`Some`) or ended (`None`).
    episodes: BTreeMap<Vec<u8>, Option<Episode>>,
    /// Holds opened or changed (`Some`) or ended (`None`).
    holds: BTreeMap<Vec<u8>, Option<(Key, Pending)>>,
}

impl Delta {
    /// The hold pending at `bytes` as this frame has left it so far.
    fn hold<'a>(&'a self, base: &'a Windows, bytes: &[u8]) -> Option<&'a (Key, Pending)> {
        match self.holds.get(bytes) {
            Some(edit) => edit.as_ref(),
            None => base.holds.get(bytes),
        }
    }

    /// Whether an episode is open at `bytes` as this frame has left it.
    fn episode(&self, base: &Windows, bytes: &[u8]) -> bool {
        self.episodes
            .get(bytes)
            .map_or_else(|| base.episodes.contains_key(bytes), Option::is_some)
    }

    /// The window at `bytes` as this frame has left it so far.
    fn get<'a>(&'a self, base: &'a Windows, bytes: &[u8]) -> Option<&'a (Key, Open)> {
        match self.edits.get(bytes) {
            Some(edit) => edit.as_ref(),
            None => base.open.get(bytes),
        }
    }

    /// Returns the bytes of a window that must be open exactly as named.
    fn checked_window(
        &self,
        base: &Windows,
        frame: &Frame,
        w: &Window,
        at: At,
    ) -> Result<(Vec<u8>, Open), ReplayError> {
        let stated = Held {
            start: w.start,
            deadline: w.deadline,
            count: w.count,
        };
        let bytes = key_bytes(&w.key).to_vec();
        // A summary stored before kvakk#76 does not say when the last was.
        match self.get(base, &bytes) {
            Some((_, open))
                if open.held() == stated && (w.last.is_none() || w.last == open.last) =>
            {
                Ok((bytes, *open))
            }
            _ => Err(ReplayError::for_frame(
                frame,
                Some(at),
                "dedup close or summary differs from the open window",
            )),
        }
    }
}

impl Windows {
    pub(crate) const fn new(window: Ticks, grace: Ticks) -> Self {
        Self {
            open: BTreeMap::new(),
            episodes: BTreeMap::new(),
            holds: BTreeMap::new(),
            window,
            grace,
        }
    }

    /// Whether a new unreadable report under `key` arriving at `at` is held
    /// rather than alerted: a hold is pending for it, or the grace is set
    /// and the key has neither an episode nor a window holding at `at`.
    pub(crate) fn holding(&self, key: &Key, at: Ticks) -> bool {
        let bytes = key_bytes(key);
        self.holds.contains_key(bytes)
            || (self.grace > 0
                && !self.episodes.contains_key(bytes)
                && !self.open.get(bytes).is_some_and(|(_, o)| o.holds(at)))
    }

    /// Whether a warning that may wait, a network sensor flag set, a SQL
    /// Server stop or a firewall rule's delete, can be held under `key` arriving at `at`: a hold is
    /// pending for it, or no window holds at `at`. One under an open window
    /// is counted in it like any repeat. True also with no hold pending, so
    /// it is no answer to whether an event that may only join one is held:
    /// that is [`Self::pending`]'s.
    pub(crate) fn can_hold_warning(&self, key: &Key, at: Ticks) -> bool {
        let bytes = key_bytes(key);
        self.holds.contains_key(bytes) || !self.open.get(bytes).is_some_and(|(_, o)| o.holds(at))
    }

    /// The hold pending under `key`, if any.
    pub(crate) fn pending(&self, key: &Key) -> Option<&Pending> {
        self.holds.get(key_bytes(key)).map(|(_, p)| p)
    }

    /// The network sensor flag holds pending for `host`, each with its key.
    pub(crate) fn flag_holds<'a>(
        &'a self,
        host: &'a str,
    ) -> impl Iterator<Item = (&'a Key, &'a Pending)> + 'a {
        self.holds.values().filter_map(move |(k, p)| {
            (k.what().is_update_flag() && *k.subject() == Principal::Host(host.to_owned()))
                .then_some((k, p))
        })
    }

    /// The firewall rule deletes held and pending for `host`, each with its
    /// key.
    pub(crate) fn firewall_holds<'a>(
        &'a self,
        host: &'a str,
    ) -> impl Iterator<Item = (&'a Key, &'a Pending)> + 'a {
        self.holds.values().filter_map(move |(k, p)| {
            (k.what().is_firewall_delete()
                && matches!(k.subject(), Principal::Host(h) if h == host))
            .then_some((k, p))
        })
    }

    /// The SQL Server stops of `host` held and pending, for
    /// [`crate::sqlstop`] to judge a post by. The holds are the only record
    /// of what waits.
    pub(crate) fn stopped(&self, host: &str) -> Vec<Stopped> {
        self.holds
            .values()
            .filter(|(k, _)| matches!(k.subject(), Principal::Host(h) if h == host))
            .filter_map(|(k, p)| {
                let What::Event {
                    threat: Some(name), ..
                } = k.what()
                else {
                    return None;
                };
                Some(Stopped::held(name.clone(), p.since, p.wait.clone()?))
            })
            .collect()
    }

    /// Folds in a committed frame: [`Self::transition`], then
    /// [`Self::fold`], for tests. An error changes nothing. kvakk itself
    /// goes through the ledger's index, which checks and folds every part.
    #[cfg(test)]
    fn apply(&mut self, frame: &Frame) -> Result<(), ReplayError> {
        let delta = self.transition(frame)?;
        self.fold(delta);
        Ok(())
    }

    /// Whether `key`'s live episode is open: alerted on and not yet cleared,
    /// whether or not its window still holds.
    pub(crate) fn episode_open(&self, key: &Key) -> bool {
        self.episodes.contains_key(key_bytes(key))
    }

    /// The alerts about `subject` whose episodes are open, in key order. A
    /// scan, asked once a day for each host.
    pub(crate) fn uncleared<'a>(
        &'a self,
        subject: &'a Principal,
    ) -> impl Iterator<Item = Uncleared> + 'a {
        self.episodes
            .values()
            .filter(move |e| e.key.subject() == subject)
            .map(|e| Uncleared {
                what: e.key.what().clone(),
                since: e.since,
                pool: e.pool.clone(),
            })
    }

    /// Drops every window, episode and hold about `subject`: a host a watch
    /// gives to another node starts with none of its predecessor's.
    pub(crate) fn purge(&mut self, subject: &Principal) {
        self.open.retain(|_, (k, _)| k.subject() != subject);
        self.holds.retain(|_, (k, _)| k.subject() != subject);
        self.episodes.retain(|_, e| e.key.subject() != subject);
    }

    /// Takes in a delta [`Self::transition`] made against this same state.
    pub(crate) fn fold(&mut self, delta: Delta) {
        for (bytes, edit) in delta.edits {
            match edit {
                Some(window) => self.open.insert(bytes, window),
                None => self.open.remove(&bytes),
            };
        }
        for (bytes, edit) in delta.episodes {
            match edit {
                Some(begun) => self.episodes.insert(bytes, begun),
                None => self.episodes.remove(&bytes),
            };
        }
        for (bytes, edit) in delta.holds {
            match edit {
                Some(hold) => self.holds.insert(bytes, hold),
                None => self.holds.remove(&bytes),
            };
        }
        // A scan of every window for each frame, and one for each settling
        // ([`Self::due`]), on purpose. Keeping the windows by when they end
        // too would need both ends of each, since the clock can go back, and
        // starts to pay at more alerts an hour than an owner would let go on
        // (`reference/performance.md`, "The cost of a post").
        self.open
            .retain(|_, (_, open)| open.count > 0 || open.holds(delta.arrival));
    }

    /// Checks a frame's dedup decisions against the windows and returns
    /// their effect, changing nothing. Edits are staged in order
    /// (clearings, marks, summaries), each seeing the ones before it, as
    /// [`Self::decide`] does.
    pub(crate) fn transition(&self, frame: &Frame) -> Result<Delta, ReplayError> {
        // The stored deadlines are authoritative. The current window length
        // and current alert rules cannot validate historical decisions.
        let at = frame.arrival;
        let mut delta = Delta {
            arrival: at,
            edits: BTreeMap::new(),
            episodes: BTreeMap::new(),
            holds: BTreeMap::new(),
        };
        // The frame's shape first, so a malformed summary frame is blamed
        // as a whole rather than on whichever entry fails first.
        let gaps = !frame.dedup.holds.is_empty()
            || !frame.dedup.resolved.is_empty()
            || !frame.dedup.ended.is_empty();
        if let Record::Summaries(windows) = &frame.record
            && (windows.is_empty()
                || !frame.dedup.marks.is_empty()
                || !frame.dedup.cleared.is_empty()
                || gaps)
        {
            return Err(ReplayError::for_frame(
                frame,
                None,
                "invalid dedup summary frame",
            ));
        }
        if let Record::GapPages(pages) = &frame.record
            && (pages.is_empty() || !frame.dedup.cleared.is_empty() || gaps)
        {
            return Err(ReplayError::for_frame(
                frame,
                None,
                "invalid gap page frame",
            ));
        }
        if let Record::Watch(hosts) = &frame.record {
            // The writer has paged these before the watch
            // ([`Self::pages_due`]). In a store of an older kvakk, which
            // did not, they end here unpaged, as they did then.
            for (bytes, (key, _)) in &self.holds {
                let Principal::Host(h) = key.subject() else {
                    continue;
                };
                if !hosts.iter().any(|w| &w.key == h) {
                    delta.holds.insert(bytes.clone(), None);
                }
            }
        }
        let cleared = self.stage_clearings(frame, &mut delta)?;
        self.stage_resolved(frame, &mut delta)?;
        self.stage_ended(frame, &mut delta)?;
        self.stage_pages(frame, &mut delta)?;
        self.stage_marks(frame, &mut delta, &cleared)?;
        self.stage_holds(frame, &mut delta)?;
        self.stage_boot(frame, &mut delta);
        self.stage_summaries(frame, &mut delta)?;
        Ok(delta)
    }

    /// Stages the holds a heartbeat resolved: each pending exactly as
    /// stored and its grace still running, once, on a fresh heartbeat that
    /// became current, from the hold's own host.
    fn stage_resolved(&self, frame: &Frame, delta: &mut Delta) -> Result<(), ReplayError> {
        if frame.dedup.resolved.is_empty() {
            return Ok(());
        }
        let Record::Post(post) = &frame.record else {
            return Err(ReplayError::for_frame(
                frame,
                None,
                "gap resolution on a record that is not a post",
            ));
        };
        let heartbeat = post.endpoint == Endpoint::Heartbeat
            && matches!(
                post.outcome.detail(),
                Some(Detail::Heartbeat { current: true, .. })
            );
        // A flag hold's evidence: the sender `time` of each new platform
        // update the post carries, from its stored body.
        let updates: Vec<Ticks> = match post.outcome.detail() {
            Some(Detail::Events(verdicts)) => update_times(verdicts, &post.body),
            _ => Vec::new(),
        };
        // A held stop's: the service running again.
        let running = match post.outcome.detail() {
            Some(Detail::Events(verdicts)) => running_times(verdicts, &post.body),
            _ => Vec::new(),
        };
        // A held delete's: a firewall rule added, each add for one of them.
        let mut added = match post.outcome.detail() {
            Some(Detail::Events(verdicts)) => added_times(verdicts, &post.body),
            _ => Vec::new(),
        };
        if !heartbeat && updates.is_empty() && running.is_empty() && added.is_empty() {
            return Err(ReplayError::for_frame(
                frame,
                None,
                "gap resolution on a record that is not a current heartbeat",
            ));
        }
        for (i, r) in frame.dedup.resolved.iter().enumerate() {
            let bytes = key_bytes(&r.key);
            // A channel by a current heartbeat's read, at least zero after
            // the report; a flag by a new platform update in the post at
            // exactly the stored offset from the hold's first flag, either
            // side of it.
            let evidence = if r.key.what().unreadable_channel().is_some() {
                heartbeat && r.after >= 0
            } else if let What::Event {
                threat: Some(name), ..
            } = r.key.what()
                && r.key.what().is_sql_stop()
            {
                // By its service, whatever name Windows logged the start
                // under. The name is taken too: an older kvakk checked that
                // alone, and what it stored must replay.
                r.after >= 0
                    && delta.hold(self, bytes).is_some_and(|(_, p)| {
                        let ours = |n: &String, w: &Wait| {
                            n == name || p.wait.as_ref().is_some_and(|p| p.same_service(w))
                        };
                        p.since.checked_add(r.after).is_some_and(|t| {
                            running.iter().any(|(n, w, at)| ours(n, w) && *at == t)
                        })
                    })
            } else if r.key.what().is_firewall_delete() {
                delta
                    .hold(self, bytes)
                    .and_then(|(_, p)| p.since.checked_add(r.after))
                    .and_then(|t| added.iter().position(|&a| a == t))
                    .map(|i| added.swap_remove(i))
                    .is_some()
            } else {
                r.key.what().is_update_flag()
                    && delta.hold(self, bytes).is_some_and(|(_, p)| {
                        p.since
                            .checked_add(r.after)
                            .is_some_and(|u| updates.contains(&u))
                    })
            };
            let valid = r.key.subject() == &Principal::Host(post.host.clone())
                && evidence
                && delta.hold(self, bytes).is_some_and(|(_, p)| {
                    p.start == r.start && p.deadline == r.deadline && p.holds(frame.arrival)
                });
            if !valid {
                return Err(ReplayError::for_frame(
                    frame,
                    Some(At::Resolved(i)),
                    "invalid gap resolution",
                ));
            }
            delta.holds.insert(bytes.to_vec(), None);
        }
        Ok(())
    }

    /// Stages one page: a pending hold as it stands, once, but for an error
    /// that a page of an older kvakk leaves out. Whether its grace is over
    /// is the caller's to check.
    fn stage_page(
        &self,
        frame: &Frame,
        delta: &mut Delta,
        page: &Page,
        at: At,
    ) -> Result<(), ReplayError> {
        let bytes = key_bytes(&page.key);
        let valid = delta.hold(self, bytes).is_some_and(|(_, p)| {
            p.start == page.start
                && p.deadline == page.deadline
                && p.since == page.since
                && p.count == page.count
                // Pages written before errors were stored have no value to check.
                && page
                    .error
                    .as_ref()
                    .is_none_or(|error| p.error.as_ref() == Some(error))
        });
        if !valid {
            return Err(ReplayError::for_frame(frame, Some(at), "invalid gap page"));
        }
        delta.holds.insert(bytes.to_vec(), None);
        Ok(())
    }

    /// Stages the holds a post ended before their deadline: SQL Server stops
    /// and firewall rule deletes of its own host, each opening its window here. Why the post ends them
    /// is not judged again.
    fn stage_ended(&self, frame: &Frame, delta: &mut Delta) -> Result<(), ReplayError> {
        if frame.dedup.ended.is_empty() {
            return Ok(());
        }
        let host = events_host(frame).ok_or_else(|| {
            ReplayError::for_frame(frame, None, "holds ended by a record of no events")
        })?;
        for (i, page) in frame.dedup.ended.iter().enumerate() {
            let at = At::Ended(i);
            let opens = frame
                .dedup
                .marks
                .iter()
                .any(|m| m.opened.is_some() && key_bytes(&m.key) == key_bytes(&page.key));
            let ours = matches!(page.key.subject(), Principal::Host(h) if h == host);
            // One past its grace has paged in the settling before the post.
            let early = runs(page.start, page.deadline, frame.arrival);
            let kind = page.key.what().is_sql_stop() || page.key.what().is_firewall_delete();
            if !kind || !ours || !opens || !early {
                return Err(ReplayError::for_frame(
                    frame,
                    Some(at),
                    "invalid ended hold",
                ));
            }
            self.stage_page(frame, delta, page, at)?;
        }
        Ok(())
    }

    /// Notes the boot an events post states with the SQL Server stops of
    /// its host still held after it, those it brought included.
    fn stage_boot(&self, frame: &Frame, delta: &mut Delta) {
        let Some(host) = events_host(frame) else {
            return;
        };
        let ours = |k: &Key| {
            k.what().is_sql_stop() && matches!(k.subject(), Principal::Host(h) if h == host)
        };
        let brought = delta.holds.values().flatten();
        let pending: Vec<Key> = self
            .holds
            .values()
            .chain(brought)
            .map(|(k, _)| k)
            .filter(|k| ours(k))
            .cloned()
            .collect();
        if pending.is_empty() {
            return;
        }
        let Record::Post(post) = &frame.record else {
            return;
        };
        let Some(boot) = crate::sqlstop::boot(post.body.object()) else {
            return;
        };
        for key in pending {
            let bytes = key_bytes(&key);
            if let Some((_, mut p)) = delta.hold(self, bytes).cloned() {
                if let Some(wait) = &mut p.wait {
                    wait.saw(boot, p.since);
                }
                delta.holds.insert(bytes.to_vec(), Some((key, p)));
            }
        }
    }

    /// Stages a page frame's pages, each a pending hold, once
    /// ([`Self::stage_page`]). Its opening mark is checked with the marks. Why it pages is not
    /// judged again: a hold whose host leaves the watch pages inside its
    /// grace, before the watch that says so is stored, a stop beyond those
    /// its host may have held does too, and so did one that an older kvakk
    /// ended with its host's next post, before the two were one frame.
    fn stage_pages(&self, frame: &Frame, delta: &mut Delta) -> Result<(), ReplayError> {
        let Record::GapPages(pages) = &frame.record else {
            return Ok(());
        };
        for (i, page) in pages.iter().enumerate() {
            self.stage_page(frame, delta, page, At::Page(i))?;
        }
        // Every page alerts: one opening mark for each, and nothing else.
        let opened: BTreeSet<&[u8]> = frame
            .dedup
            .marks
            .iter()
            .filter(|m| m.opened.is_some() && m.counted == 0)
            .map(|m| key_bytes(&m.key))
            .collect();
        let paged: BTreeSet<&[u8]> = pages.iter().map(|p| key_bytes(&p.key)).collect();
        if opened != paged || frame.dedup.marks.len() != pages.len() {
            return Err(ReplayError::for_frame(
                frame,
                None,
                "gap pages without their opening marks",
            ));
        }
        Ok(())
    }

    /// Stages the holds a frame opened and the held reports it carries:
    /// a hold opens on an unreadable key with no hold pending, no episode
    /// and no window holding, with a deadline after the frame, and only
    /// with a held report of its own in the frame; every held report joins
    /// a hold pending once the frame's holds are open.
    fn stage_holds(&self, frame: &Frame, delta: &mut Delta) -> Result<(), ReplayError> {
        let at = frame.arrival;
        let reports = held_keys(frame)?;
        self.stage_held(frame, delta, at, &reports)
    }
}

/// The host of an accepted events post.
fn events_host(frame: &Frame) -> Option<&str> {
    match &frame.record {
        Record::Post(p) if matches!(p.outcome.detail(), Some(Detail::Events(_))) => Some(&p.host),
        _ => None,
    }
}

/// A frame's held reports and held network sensor flags, by position, with
/// the key each stands under. A flag is held only on a server, and only
/// as a flag's warning key; anything else is refused.
fn held_keys(frame: &Frame) -> Result<Vec<(usize, Key)>, ReplayError> {
    {
        let mut bad = false;
        let reports: Vec<(usize, Key)> = match &frame.record {
            Record::Post(p) => match p.outcome.detail() {
                Some(Detail::Events(verdicts)) => verdicts
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| match v {
                        Verdict::New(f) if f.kind == Kind::CollectionGapHeld => {
                            let channel = unreadable_report(f)?;
                            let what = What::unreadable(channel.to_owned())?;
                            Some((i, Key::new(Principal::Host(p.host.clone()), what)))
                        }
                        Verdict::New(f)
                            if matches!(
                                f.kind,
                                Kind::DefenderUpdateFlagHeld
                                    | Kind::SqlServerStopHeld
                                    | Kind::FirewallDeleteHeld
                            ) =>
                        {
                            // Held only on a server, and only as its warning's
                            // key; anything else is no hold of ours.
                            if p.class() != crate::rules::Class::Server {
                                bad = true;
                            }
                            let Some(what) = What::held_warning(f) else {
                                bad = true;
                                return None;
                            };
                            Some((i, Key::new(Principal::Host(p.host.clone()), what)))
                        }
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        };
        if bad {
            return Err(ReplayError::for_frame(
                frame,
                None,
                "held warning on a client or under another key",
            ));
        }
        Ok(reports)
    }
}

impl Windows {
    /// [`Self::stage_holds`] past collecting the frame's held keys.
    fn stage_held(
        &self,
        frame: &Frame,
        delta: &mut Delta,
        at: Ticks,
        reports: &[(usize, Key)],
    ) -> Result<(), ReplayError> {
        // A held flag's sender `time`, which it must have: the hold and
        // its resolution are judged by it.
        let events = || match &frame.record {
            Record::Post(post) => post.body.events(),
            _ => &[],
        };
        let mut times = BTreeMap::new();
        for (i, key) in reports {
            if key.what().is_held_warning() {
                let Some(t) = event_time(events(), *i) else {
                    return Err(ReplayError::for_frame(
                        frame,
                        None,
                        "held warning without its time",
                    ));
                };
                times.insert(*i, t);
            }
        }
        let mut reported = BTreeMap::new();
        for (i, key) in reports {
            reported.entry(key_bytes(key)).or_insert(*i);
        }
        for (i, h) in frame.dedup.holds.iter().enumerate() {
            let bytes = key_bytes(&h.key);
            let event = reported.get(bytes);
            // A held warning's starts at its first event's own time.
            let since = !h.key.what().is_held_warning()
                || event.and_then(|e| times.get(e)) == Some(&h.since);
            let valid = holdable(&h.key)
                && since
                && event.is_some()
                && h.deadline > at
                && delta.hold(self, bytes).is_none()
                && !delta.episode(self, bytes)
                && !delta.get(self, bytes).is_some_and(|(_, o)| o.holds(at));
            if !valid {
                return Err(ReplayError::for_frame(
                    frame,
                    Some(At::Hold(i)),
                    "invalid gap hold",
                ));
            }
            let posted = event.and_then(|&i| events().get(i));
            let error = if h.key.what().is_firewall_delete() {
                posted.map(crate::text::firewall_delete_detail)
            } else {
                posted
                    .and_then(|event| crate::rules::field(event, "error"))
                    .filter(|error| !error.is_empty())
                    .map(|error| error.chars().take(crate::text::SHOWN + 1).collect())
            };
            let pending = Pending {
                start: at,
                deadline: h.deadline,
                since: h.since,
                count: 0,
                error,
                first: h.since,
                last: h.since,
                wait: h.key.what().is_sql_stop().then(|| Wait::of(posted)),
                place: (frame.seq, event.copied().unwrap_or(usize::MAX)),
            };
            delta
                .holds
                .insert(bytes.to_vec(), Some((h.key.clone(), pending)));
        }
        for (i, key) in reports {
            let bytes = key_bytes(key);
            let Some((k, mut p)) = delta.hold(self, bytes).cloned() else {
                return Err(ReplayError::for_frame(
                    frame,
                    None,
                    "held gap report without a pending hold",
                ));
            };
            if times.contains_key(i) && !p.holds(at) {
                return Err(ReplayError::for_frame(
                    frame,
                    None,
                    "held warning joining a hold past its deadline",
                ));
            }
            if key.what().is_firewall_delete() && p.count > 0 {
                return Err(ReplayError::for_frame(
                    frame,
                    None,
                    "firewall rule delete joining another's hold",
                ));
            }
            p.count = p.count.saturating_add(1);
            if let Some(&t) = times.get(i) {
                p.first = p.first.min(t);
                p.last = p.last.max(t);
            }
            delta.holds.insert(bytes.to_vec(), Some((k, p)));
        }
        Ok(())
    }

    /// Stages a frame's clearings; returns the keys cleared.
    fn stage_clearings(
        &self,
        frame: &Frame,
        delta: &mut Delta,
    ) -> Result<BTreeSet<Vec<u8>>, ReplayError> {
        let at = frame.arrival;
        let mut cleared = BTreeSet::new();
        for (i, c) in frame.dedup.cleared.iter().enumerate() {
            let bytes = key_bytes(&c.key).to_vec();
            let window = delta.get(self, &bytes).map(|(_, open)| *open);
            // A held window must be the open one exactly. Without one, no
            // window may remain but an empty lapsed one: a counted window
            // past its deadline is a summary owed first.
            let valid = c.key.what().episodic()
                && delta.episode(self, &bytes)
                && match c.held {
                    Some(h) => window.is_some_and(|o| o.held() == h && o.holds(at)),
                    None => window.is_none_or(|o| o.count == 0 && !o.holds(at)),
                };
            if !valid {
                return Err(ReplayError::for_frame(
                    frame,
                    Some(At::Cleared(i)),
                    "invalid dedup clearing",
                ));
            }
            delta.edits.insert(bytes.clone(), None);
            delta.episodes.insert(bytes.clone(), None);
            cleared.insert(bytes);
        }
        Ok(cleared)
    }

    fn stage_marks(
        &self,
        frame: &Frame,
        delta: &mut Delta,
        cleared: &BTreeSet<Vec<u8>>,
    ) -> Result<(), ReplayError> {
        let at = frame.arrival;
        let expected = frame.mark_keys();
        let mut remaining: BTreeSet<_> = expected.iter().map(key_bytes).collect();
        for (i, m) in frame.dedup.marks.iter().enumerate() {
            let bytes = key_bytes(&m.key);
            // Recovery evidence and a finding of the same rule contradict.
            if cleared.contains(bytes) {
                return Err(ReplayError::for_frame(
                    frame,
                    Some(At::Mark(i)),
                    "dedup mark on a key cleared in the same frame",
                ));
            }
            // A held key alerts only through its page.
            if delta.hold(self, bytes).is_some() {
                return Err(ReplayError::for_frame(
                    frame,
                    Some(At::Mark(i)),
                    "dedup mark on a held gap",
                ));
            }
            if !remaining.remove(bytes) {
                return Err(ReplayError::for_frame(
                    frame,
                    Some(At::Mark(i)),
                    "unexpected or duplicate dedup mark",
                ));
            }
            let previous = delta.get(self, bytes).map(|(_, open)| *open);
            let open = match m.opened {
                Some(deadline) => {
                    if deadline <= at || previous.is_some_and(|o| o.holds(at) || o.count > 0) {
                        return Err(ReplayError::for_frame(
                            frame,
                            Some(At::Mark(i)),
                            "invalid dedup window opening",
                        ));
                    }
                    if m.key.what().episodic() {
                        // Repeats of a report under an open gap episode open
                        // a window each time the last one ended. The alert
                        // not cleared is still the first.
                        let begun = match delta.episodes.get(bytes) {
                            Some(edit) => edit.clone(),
                            None => self.episodes.get(bytes).cloned(),
                        }
                        .unwrap_or_else(|| Episode {
                            key: m.key.clone(),
                            since: at,
                            pool: pool_name(frame, &m.key),
                        });
                        delta.episodes.insert(bytes.to_vec(), Some(begun));
                    }
                    Open {
                        start: at,
                        deadline,
                        count: m.counted,
                        last: (m.counted > 0).then_some(at),
                    }
                }
                // Absorbed by the open episode of its live state key
                // (kvakk#28): no alert, no count, the window untouched.
                None if m.counted == 0 => {
                    let open =
                        absorber(&m.key).is_some_and(|live| delta.episode(self, key_bytes(&live)));
                    if !open {
                        return Err(ReplayError::for_frame(
                            frame,
                            Some(At::Mark(i)),
                            "dedup mark absorbed without an open episode",
                        ));
                    }
                    continue;
                }
                None => {
                    let mut open = previous
                        .filter(|o| o.holds(at) && m.counted > 0)
                        .ok_or_else(|| {
                            ReplayError::for_frame(
                                frame,
                                Some(At::Mark(i)),
                                "invalid dedup count-only mark",
                            )
                        })?;
                    open.count = open.count.saturating_add(m.counted);
                    open.last = Some(at);
                    open
                }
            };
            delta
                .edits
                .insert(bytes.to_vec(), Some((m.key.clone(), open)));
        }
        if !remaining.is_empty() {
            return Err(ReplayError::for_frame(frame, None, "missing dedup mark"));
        }
        Ok(())
    }

    fn stage_summaries(&self, frame: &Frame, delta: &mut Delta) -> Result<(), ReplayError> {
        let at = frame.arrival;
        if let Record::Summaries(windows) = &frame.record {
            for (i, w) in windows.iter().enumerate() {
                let (bytes, open) = delta.checked_window(self, frame, w, At::Summary(i))?;
                // A successor at its deadline is still open, matching the
                // inclusive boundary used when `due` creates it below.
                let invalid_successor = w
                    .next
                    .is_some_and(|deadline| deadline < at || !open.passed(at));
                if open.holds(at) || open.count == 0 || invalid_successor {
                    return Err(ReplayError::for_frame(
                        frame,
                        Some(At::Summary(i)),
                        "invalid dedup summary",
                    ));
                }
                let successor = w.next.map(|deadline| {
                    let open = Open {
                        start: w.deadline,
                        deadline,
                        count: 0,
                        last: None,
                    };
                    (w.key.clone(), open)
                });
                delta.edits.insert(bytes, successor);
            }
        }
        Ok(())
    }

    /// Decides a frame at `at`: `closing` are the live state keys its
    /// recovery evidence ends, `keys` its alerts' keys in record order.
    /// The writer settles due windows first, so a recovered key's window
    /// either holds or counted nothing.
    pub(crate) fn decide(&self, keys: &[Key], closing: &[Key], at: Ticks) -> Dedup {
        let alerted: BTreeSet<&[u8]> = keys.iter().map(key_bytes).collect();
        let mut cleared = Vec::new();
        let mut gone = BTreeSet::new();
        for k in closing {
            let bytes = key_bytes(k);
            // Cleared once is gone, and a key this frame also alerts on is
            // not over (the transition refuses both).
            if gone.contains(bytes)
                || alerted.contains(bytes)
                || !k.what().episodic()
                || !self.episodes.contains_key(bytes)
            {
                continue;
            }
            let held = match self.open.get(bytes) {
                Some((_, o)) if o.holds(at) => Some(o.held()),
                // A summary is owed first; never reached after settling.
                Some((_, o)) if o.count > 0 => continue,
                _ => None,
            };
            cleared.push(Clearing {
                key: k.clone(),
                held,
            });
            gone.insert(bytes.to_vec());
        }
        // A state that stays the same pages once, when its episode begins
        // (kvakk#28): an occurrence of a state key whose live key's episode
        // is open, and not ended by this frame, is absorbed into it. A
        // relapse after a clearing alerts afresh.
        let absorbed = |key: &Key| {
            absorber(key).is_some_and(|live| {
                let bytes = key_bytes(&live);
                self.episodes.contains_key(bytes) && !gone.contains(bytes)
            })
        };
        let mut positions: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut marks: Vec<Mark> = Vec::new();
        for key in keys {
            match positions.entry(key_bytes(key).to_vec()) {
                Entry::Occupied(position) => {
                    let mark = &mut marks[*position.get()];
                    // Absorbed, or a live state opening its episode here.
                    if (mark.opened.is_none() && mark.counted == 0) || live_state(key) {
                        continue;
                    }
                    mark.counted = mark.counted.saturating_add(1);
                }
                Entry::Vacant(position) => {
                    position.insert(marks.len());
                    if absorbed(key) {
                        marks.push(Mark {
                            key: key.clone(),
                            opened: None,
                            counted: 0,
                        });
                        continue;
                    }
                    let bytes = key_bytes(key);
                    let open = self.open.get(bytes).is_some_and(|(_, o)| o.holds(at));
                    marks.push(Mark {
                        key: key.clone(),
                        opened: (!open).then(|| at.saturating_add(self.window)),
                        counted: u32::from(open),
                    });
                }
            }
        }
        Dedup {
            marks,
            cleared,
            holds: Vec::new(),
            resolved: Vec::new(),
            ended: Vec::new(),
        }
    }

    /// Adds a frame's collection-gap decisions at `at` to `dedup`: `held`
    /// are its held reports' keys with each report's sender `time`, in
    /// record order, so a key with no hold pending opens one at its first
    /// report; `reads` are the unreadable keys its read evidence shows
    /// read again, with the read's time, which resolve a pending hold
    /// whose grace still runs.
    pub(crate) fn decide_gaps(
        &self,
        dedup: &mut Dedup,
        held: &[(Key, Ticks)],
        reads: &[(Key, Ticks)],
        at: Ticks,
    ) {
        // Resolutions first: a hold this frame resolves is gone, and a held
        // report of the same key in it opens a new one.
        let mut gone = BTreeSet::new();
        for (key, read) in reads {
            let bytes = key_bytes(key);
            let Some((_, p)) = self.holds.get(bytes) else {
                continue;
            };
            if !p.holds(at) || !gone.insert(bytes.to_vec()) {
                continue;
            }
            // A flag's update may precede it; a channel's read never counts
            // from before its report.
            let after = read.saturating_sub(p.since);
            dedup.resolved.push(Resolved {
                key: key.clone(),
                start: p.start,
                deadline: p.deadline,
                after: if key.what().is_held_warning() {
                    after
                } else {
                    after.max(0)
                },
            });
        }
        let mut opened = BTreeSet::new();
        for (key, since) in held {
            let bytes = key_bytes(key);
            if (self.holds.contains_key(bytes) && !gone.contains(bytes))
                || !opened.insert(bytes.to_vec())
            {
                continue;
            }
            let grace = if key.what().is_update_flag() {
                FLAG_HOLD
            } else if key.what().is_sql_stop() {
                SQL_HOLD
            } else if key.what().is_firewall_delete() {
                FIREWALL_HOLD
            } else {
                self.grace
            };
            dedup.holds.push(Hold {
                key: key.clone(),
                deadline: at.saturating_add(grace),
                since: *since,
            });
        }
    }

    /// The pending holds whose grace has ended at `at`, the SQL Server stops
    /// beyond the first [`SQL_HOLDS`] of a host and its firewall rule deletes
    /// beyond the first [`FIREWALL_HOLDS`], and, while the watch is
    /// about to change, every hold of a host not in `retained`, the hosts
    /// that stay the same host in it. Earliest deadline first, at most one
    /// batch. A scan: a pending hold is a rarer thing than a window
    /// ([`Self::fold`]).
    pub(crate) fn pages_due(
        &self,
        at: Ticks,
        retained: Option<&HashMap<String, Class>>,
    ) -> Vec<Page> {
        let excess = self.excess(at);
        let leaving = |key: &Key| {
            retained
                .is_some_and(|r| matches!(key.subject(), Principal::Host(h) if !r.contains_key(h)))
        };
        let mut size = 0;
        let mut out =
            self.pages(|key, p| !p.holds(at) || leaving(key) || excess.contains(key_bytes(key)));
        let fits = out
            .iter()
            .take_while(|p| {
                // A page and the opening mark it makes each hold the key once.
                size += 2 * key_bytes(&p.key).len()
                    + MAX_WINDOW_OVERHEAD
                    + p.error.as_ref().map_or(0, String::len);
                size <= BATCH
            })
            .count();
        out.truncate(fits.max(1));
        out
    }

    /// The SQL Server stops still in their grace at `at` beyond the first
    /// [`SQL_HOLDS`] of their host, and its firewall rule deletes beyond the
    /// first [`FIREWALL_HOLDS`]. One whose grace is over takes none of
    /// those places: it pages anyway, and must not cost another its wait.
    fn excess(&self, at: Ticks) -> BTreeSet<&[u8]> {
        let sql: fn(&What) -> bool = What::is_sql_stop;
        [(sql, SQL_HOLDS), (What::is_firewall_delete, FIREWALL_HOLDS)]
            .into_iter()
            .flat_map(|(of_kind, most)| {
                let mut held: BTreeMap<&str, Vec<(Ticks, &[u8])>> = BTreeMap::new();
                for (bytes, (key, p)) in &self.holds {
                    if of_kind(key.what())
                        && p.holds(at)
                        && let Principal::Host(host) = key.subject()
                    {
                        held.entry(host).or_default().push((p.start, bytes));
                    }
                }
                held.into_values().flat_map(move |mut of| {
                    of.sort_unstable();
                    of.into_iter().skip(most).map(|(_, bytes)| bytes)
                })
            })
            .collect()
    }

    /// The pending holds under `keys`, which can no longer be resolved:
    /// all of them, as many as they are.
    pub(crate) fn pages_of(&self, keys: &[Key]) -> Vec<Page> {
        self.pages(|key, _| keys.contains(key))
    }

    /// The pending holds `wanted`, earliest deadline first.
    fn pages(&self, wanted: impl Fn(&Key, &Pending) -> bool) -> Vec<Page> {
        let mut due: Vec<(&Vec<u8>, &Key, &Pending)> = self
            .holds
            .iter()
            .filter(|(_, (k, p))| wanted(k, p))
            .map(|(b, (k, p))| (b, k, p))
            .collect();
        due.sort_by_key(|(b, _, p)| (p.deadline, *b));
        due.into_iter()
            .map(|(_, key, p)| Page {
                key: key.clone(),
                start: p.start,
                deadline: p.deadline,
                since: p.since,
                count: p.count,
                error: p.error.clone(),
            })
            .collect()
    }

    /// The windows whose deadline has passed at `at` with repeats counted,
    /// earliest deadline first, at most one batch. Each rolls into the next
    /// window if its key does ([`rolls`]) and that one has not passed too.
    /// Found by a scan, as in [`Self::fold`].
    pub(crate) fn due(&self, at: Ticks) -> Vec<Window> {
        let mut due: Vec<(&Vec<u8>, &Key, &Open)> = self
            .open
            .iter()
            .filter(|(_, (_, o))| o.count > 0 && !o.holds(at))
            .map(|(b, (k, o))| (b, k, o))
            .collect();
        due.sort_by_key(|(b, _, o)| (o.deadline, *b));
        let mut out = Vec::new();
        let mut size = 0;
        for (_, key, o) in due {
            let next = o.deadline.checked_add(self.window).filter(|_| rolls(key));
            // Keep the successor through its deadline; if downtime passed
            // it, no successor remains open.
            let w = Window {
                key: key.clone(),
                start: o.start,
                deadline: o.deadline,
                count: o.count,
                next: next.filter(|&deadline| o.passed(at) && at <= deadline),
                last: o.last,
            };
            size += window_size(&w);
            if size > BATCH && !out.is_empty() {
                break;
            }
            out.push(w);
        }
        out
    }
}

/// Unkeyed alerts are always shown. For each key, the stored opening
/// authorizes showing its first occurrence.
pub(crate) fn shown(dedup: &Dedup, keys: &[Option<&Key>]) -> Vec<bool> {
    let mut openings: BTreeMap<_, _> = dedup
        .marks
        .iter()
        .map(|mark| (key_bytes(&mark.key).to_vec(), mark.opened.is_some()))
        .collect();
    keys.iter()
        .map(|k| {
            let Some(k) = k else { return true };
            openings.get_mut(key_bytes(k)).is_some_and(std::mem::take)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        record::{Principal, What},
        rules::StateRule,
    };

    use crate::time::TICKS_PER_MINUTE as M;

    /// A live state key for the rule stored as `code` (1 to 10).
    fn key(code: u8) -> Key {
        Key::new(
            Principal::Host("qa".to_owned()),
            What::State {
                rule: StateRule::from_code(code).expect("a state rule code"),
                live: true,
            },
        )
    }

    fn commit(w: &mut Windows, at: Ticks, record: Record, dedup: Dedup) -> Frame {
        let f = Frame {
            seq: 0,
            arrival: at,
            record,
            dedup,
        };
        w.apply(&f).expect("valid transition");
        f
    }

    fn heartbeat(dedup: &Dedup) -> Record {
        use crate::{
            record::{Outcome, Post},
            rules::{StateFinding, StateRule},
        };
        let findings = dedup
            .marks
            .iter()
            .map(|m| match m.key.what() {
                What::State {
                    rule: StateRule::RealtimeOff,
                    ..
                } => StateFinding::RealtimeOff,
                What::State {
                    rule: StateRule::BehaviorOff,
                    ..
                } => StateFinding::BehaviorOff,
                What::State {
                    rule: StateRule::TamperOff,
                    ..
                } => StateFinding::TamperOff,
                What::State {
                    rule: StateRule::Threats,
                    ..
                } => StateFinding::Threats(1),
                What::State {
                    rule: StateRule::Rejected,
                    ..
                } => StateFinding::Rejected(1),
                other => panic!("unexpected test key: {other:?}"),
            })
            .collect();
        Record::Post(Post {
            host: "qa".to_owned(),
            endpoint: Endpoint::Heartbeat,
            digest: [0; 32],
            outcome: Outcome::Accepted {
                id: "a".to_owned(),
                reused: false,
                findings: vec![],
                detail: Box::new(Detail::Heartbeat {
                    fresh: true,
                    sent: 0,
                    back: false,
                    current: !dedup
                        .marks
                        .iter()
                        .any(|m| matches!(m.key.what(), What::State { live: false, .. })),
                    queue: None,
                    findings,
                    drained: None,
                }),
            },
            body: Vec::new().into(),
            client: None,
            enrolled: None,
        })
    }

    fn post(w: &mut Windows, at: Ticks, keys: &[Key], closing: &[Key]) -> Dedup {
        let d = w.decide(keys, closing, at);
        commit(w, at, heartbeat(&d), d.clone());
        d
    }

    #[test]
    fn a_storm_is_one_alert_then_a_summary_per_window() {
        let mut w = Windows::default();
        let k = queued(1);
        let d = post(&mut w, 0, &[k.clone(), k.clone(), k.clone()], &[]);
        assert_eq!(d.marks[0].opened, Some(WINDOW));
        assert_eq!(d.marks[0].counted, 2);
        assert_eq!(
            shown(&d, &[Some(&k), Some(&k), None]),
            vec![true, false, true]
        );
        // On the deadline: still inside.
        let d = post(&mut w, WINDOW, std::slice::from_ref(&k), &[]);
        assert_eq!(d.marks[0].opened, None);
        assert!(w.due(WINDOW).is_empty());
        let due = w.due(WINDOW + 1);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].count, 3);
        assert_eq!(due[0].next, Some(2 * WINDOW));
        commit(&mut w, WINDOW + 1, Record::Summaries(due), Dedup::default());
        // Rolled: the next occurrence is counted, not alerted.
        let d = post(&mut w, WINDOW + 2, std::slice::from_ref(&k), &[]);
        assert_eq!(d.marks[0].opened, None);
        // Summarised only after its successor passed too (kvakk was down):
        // nothing stays open, and the next occurrence alerts afresh.
        let due = w.due(3 * WINDOW + 1);
        assert_eq!(due[0].next, None, "the successor had passed too");
        commit(
            &mut w,
            3 * WINDOW + 1,
            Record::Summaries(due),
            Dedup::default(),
        );
        assert!(w.due(10 * WINDOW).is_empty());
        let d = post(&mut w, 10 * WINDOW, &[k], &[]);
        assert!(d.marks[0].opened.is_some());
    }

    /// A warning, in samples that did not become current: no episode.
    fn warning() -> Key {
        let what = What::State {
            rule: StateRule::Rejected,
            live: false,
        };
        assert_eq!(key_severity(&what), Severity::Warning);
        Key::new(Principal::Host("qa".to_owned()), what)
    }

    /// kvakk#76: what follows a warning's silent summary alerts by itself.
    #[test]
    fn a_warnings_summary_ends_its_window_for_good() {
        let mut w = Windows::default();
        let k = warning();
        post(&mut w, 0, std::slice::from_ref(&k), &[]);
        post(&mut w, M, std::slice::from_ref(&k), &[]);
        // Still going on at the deadline: no different.
        post(&mut w, WINDOW, std::slice::from_ref(&k), &[]);
        let due = w.due(WINDOW + 1);
        assert_eq!(
            (due[0].count, due[0].last, due[0].next),
            (2, Some(WINDOW), None)
        );
        commit(&mut w, WINDOW + 1, Record::Summaries(due), Dedup::default());
        assert!(w.open.is_empty());
        let d = post(&mut w, WINDOW + 1, &[k], &[]);
        assert_eq!(d.marks[0].opened, Some(2 * WINDOW + 1));
    }

    #[test]
    fn a_window_knows_when_its_last_repeat_arrived() {
        let mut w = Windows::default();
        let k = queued(1);
        // Repeats in the post that opened it.
        post(&mut w, 5 * M, &[k.clone(), k.clone()], &[]);
        let end = 5 * M + WINDOW + 1;
        assert_eq!(w.due(end)[0].last, Some(5 * M));
        post(&mut w, 9 * M, std::slice::from_ref(&k), &[]);
        // The last stored, not the latest: the clock was set back.
        post(&mut w, 2 * M, std::slice::from_ref(&k), &[]);
        let due = w.due(end);
        assert_eq!(due[0].last, Some(2 * M));
        // Replay refuses another time.
        let mut wrong = due.clone();
        wrong[0].last = Some(9 * M);
        let summaries = |windows| Frame {
            seq: 2,
            arrival: end,
            record: Record::Summaries(windows),
            dedup: Dedup::default(),
        };
        assert!(w.transition(&summaries(wrong)).is_err());
        // The next window starts without one.
        w.apply(&summaries(due)).expect("the summary replays");
        let (_, next) = w.open.values().next().expect("a critical's rolls");
        assert_eq!((next.count, next.last), (0, None));
    }

    /// A store of before kvakk#76: a warning's summary with a next window and
    /// no time of its last repeat. That window counts, and is then the last.
    #[test]
    fn a_warnings_stored_successor_is_replayed_as_it_was() {
        let mut w = Windows::default();
        let k = warning();
        post(&mut w, 0, &[k.clone(), k.clone()], &[]);
        let mut old = w.due(WINDOW + 1);
        old[0].next = Some(2 * WINDOW);
        old[0].last = None;
        commit(&mut w, WINDOW + 1, Record::Summaries(old), Dedup::default());
        let d = post(&mut w, WINDOW + M, std::slice::from_ref(&k), &[]);
        assert_eq!((d.marks[0].opened, d.marks[0].counted), (None, 1));
        let due = w.due(2 * WINDOW + 1);
        assert_eq!((due[0].last, due[0].next), (Some(WINDOW + M), None));
    }

    #[test]
    fn a_committed_arrival_forgets_elapsed_empty_windows() {
        let mut live = Windows::default();
        let mut replay = Windows::default();
        let k = queued(1);
        let d = live.decide(std::slice::from_ref(&k), &[], 0);
        let first = commit(&mut live, 0, heartbeat(&d), d);
        replay.apply(&first).expect("opening replays");

        let last_inside = commit(
            &mut live,
            WINDOW,
            Record::Watch(Vec::new()),
            Dedup::default(),
        );
        replay.apply(&last_inside).expect("deadline replays");
        assert_eq!(live.open.len(), 1);
        assert_eq!(replay.open.len(), 1);

        let elapsed = commit(
            &mut live,
            WINDOW + 1,
            Record::Watch(Vec::new()),
            Dedup::default(),
        );
        replay.apply(&elapsed).expect("elapsed window replays");
        assert!(live.open.is_empty());
        assert!(replay.open.is_empty());
        assert_eq!(live.decide(&[k], &[], 0).marks[0].opened, Some(WINDOW));
    }

    #[test]
    fn replay_handles_decoded_windows_spanning_the_tick_range() {
        let mut w = Windows::default();
        let k = queued(1);
        let dedup = Dedup {
            marks: vec![Mark {
                key: k.clone(),
                opened: Some(Ticks::MAX),
                counted: 0,
            }],
            ..Dedup::default()
        };
        commit(&mut w, Ticks::MIN, heartbeat(&dedup), dedup);
        let d = post(&mut w, Ticks::MAX, &[k], &[]);
        assert_eq!(d.marks[0].opened, None);
        assert_eq!(d.marks[0].counted, 1);
    }

    #[test]
    fn a_due_window_can_end_without_a_representable_successor() {
        let mut w = Windows::default();
        let k = queued(1);
        post(&mut w, Ticks::MAX - WINDOW - 1, &[k.clone(), k], &[]);
        let due = w.due(Ticks::MAX);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].next, None);
        commit(&mut w, Ticks::MAX, Record::Summaries(due), Dedup::default());
        assert!(w.open.is_empty());
    }

    #[test]
    fn a_window_from_a_clock_far_ahead_ends_without_a_successor() {
        let mut w = Windows::default();
        let k = queued(1);
        let ahead = 1_000 * WINDOW;
        post(&mut w, ahead, &[k.clone(), k.clone()], &[]);
        // Set back by less than the window: still inside.
        let d = w.decide(std::slice::from_ref(&k), &[], ahead - WINDOW);
        assert_eq!(d.marks[0].opened, None);
        // Set back by more: summarised, with no successor, then a fresh alert.
        let due = w.due(0);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].next, None);
        commit(&mut w, 0, Record::Summaries(due), Dedup::default());
        let d = post(&mut w, 1, &[k], &[]);
        assert_eq!(d.marks[0].opened, Some(1 + WINDOW));
    }

    #[test]
    fn replay_refuses_a_successor_for_a_window_ended_backwards() {
        let mut w = Windows::default();
        let k = queued(1);
        post(&mut w, WINDOW * 10, &[k.clone(), k], &[]);
        let mut due = w.due(0);
        due[0].next = Some(WINDOW);
        assert!(
            w.apply(&Frame {
                seq: 2,
                arrival: 0,
                record: Record::Summaries(due),
                dedup: Dedup::default(),
            })
            .is_err()
        );
    }

    /// The same rule as [`key`], from a sample that did not become current.
    fn queued(code: u8) -> Key {
        Key::new(
            Principal::Host("qa".to_owned()),
            What::State {
                rule: StateRule::from_code(code).expect("a state rule code"),
                live: false,
            },
        )
    }

    #[test]
    fn an_unchanged_state_pages_once_until_it_clears() {
        // kvakk#28: Tamper Protection off on every heartbeat.
        let mut w = Windows::default();
        let k = key(3);
        let d = post(&mut w, 0, &[k.clone(), k.clone()], &[]);
        assert_eq!(d.marks[0].opened, Some(WINDOW));
        assert_eq!(d.marks[0].counted, 0);
        // A queued sample of the same state, flushed by a reinstalled
        // sender: absorbed, not paged.
        let d = post(&mut w, M, std::slice::from_ref(&queued(3)), &[]);
        assert_eq!((d.marks[0].opened, d.marks[0].counted), (None, 0));
        assert_eq!(shown(&d, &[Some(&queued(3))]), vec![false]);
        for i in 1..30 {
            let d = post(&mut w, i * 5 * M, std::slice::from_ref(&k), &[]);
            assert_eq!((d.marks[0].opened, d.marks[0].counted), (None, 0), "{i}");
            assert!(w.due(i * 5 * M + 1).is_empty(), "{i}");
        }
        // Past any window: still absorbed, never a summary.
        let d = post(&mut w, 10 * WINDOW, std::slice::from_ref(&k), &[]);
        assert_eq!((d.marks[0].opened, d.marks[0].counted), (None, 0));
        assert!(w.due(20 * WINDOW).is_empty());
        // Cleared once, then a relapse pages again.
        let d = post(&mut w, 11 * WINDOW, &[], std::slice::from_ref(&k));
        assert_eq!(d.cleared.len(), 1);
        let d = post(&mut w, 12 * WINDOW, std::slice::from_ref(&k), &[]);
        assert!(d.marks[0].opened.is_some());
        // Another rule's episode absorbs nothing of this one.
        let d = post(&mut w, 12 * WINDOW + M, std::slice::from_ref(&key(1)), &[]);
        assert!(d.marks[0].opened.is_some());
    }

    #[test]
    fn a_queued_sample_alone_keeps_its_own_window_and_a_live_one_still_pages() {
        let mut w = Windows::default();
        let d = post(&mut w, 0, std::slice::from_ref(&queued(3)), &[]);
        assert!(d.marks[0].opened.is_some());
        let d = post(&mut w, M, std::slice::from_ref(&queued(3)), &[]);
        assert_eq!((d.marks[0].opened, d.marks[0].counted), (None, 1));
        // The live state begins its episode even with the queued window open.
        let d = post(&mut w, 2 * M, std::slice::from_ref(&key(3)), &[]);
        assert!(d.marks[0].opened.is_some());
    }

    #[test]
    fn replay_refuses_an_absorbed_mark_without_an_open_episode() {
        for k in [key(3), queued(3)] {
            let mut w = Windows::default();
            let dedup = Dedup {
                marks: vec![Mark {
                    key: k.clone(),
                    opened: None,
                    counted: 0,
                }],
                ..Dedup::default()
            };
            let frame = Frame {
                seq: 0,
                arrival: 0,
                record: heartbeat(&dedup),
                dedup,
            };
            assert!(w.apply(&frame).is_err(), "{k:?}");
        }
    }

    #[test]
    fn a_live_window_counted_before_absorption_ends_without_a_successor() {
        let mut w = Windows::default();
        let k = key(3);
        // As stored before kvakk#28: an opening, then a count.
        let opening = Dedup {
            marks: vec![Mark {
                key: k.clone(),
                opened: Some(WINDOW),
                counted: 0,
            }],
            ..Dedup::default()
        };
        commit(&mut w, 0, heartbeat(&opening), opening);
        let count = Dedup {
            marks: vec![Mark {
                key: k.clone(),
                opened: None,
                counted: 1,
            }],
            ..Dedup::default()
        };
        commit(&mut w, M, heartbeat(&count), count);
        let due = w.due(WINDOW + 1);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].next, None);
        commit(&mut w, WINDOW + 1, Record::Summaries(due), Dedup::default());
        let d = post(&mut w, WINDOW + 2, &[k], &[]);
        assert_eq!((d.marks[0].opened, d.marks[0].counted), (None, 0));
    }

    /// Commits a live state's opening at `at` with `counted` repeats, as
    /// stored before kvakk#28 absorbed them.
    fn legacy(w: &mut Windows, at: Ticks, k: &Key, counted: u32) {
        let d = Dedup {
            marks: vec![Mark {
                key: k.clone(),
                opened: Some(at + WINDOW),
                counted,
            }],
            ..Dedup::default()
        };
        commit(w, at, heartbeat(&d), d);
    }

    #[test]
    fn recovery_closes_and_a_relapse_alerts() {
        let mut w = Windows::default();
        let k = key(1);
        legacy(&mut w, 0, &k, 1);
        let d = post(&mut w, 10 * M, &[], std::slice::from_ref(&k));
        assert_eq!(d.cleared.len(), 1);
        assert_eq!(d.cleared[0].held.map(|h| h.count), Some(1));
        let d = post(&mut w, 15 * M, std::slice::from_ref(&k), &[]);
        assert!(d.marks[0].opened.is_some());
        // A closing key with no episode records nothing.
        assert!(w.decide(&[], &[key(2)], 20 * M).cleared.is_empty());
    }

    #[test]
    fn an_episode_outlives_its_window_and_clears_once() {
        let mut w = Windows::default();
        let k = key(1);
        post(&mut w, 0, std::slice::from_ref(&k), &[]);
        // The window lapses with nothing counted; the episode stays.
        post(&mut w, 2 * WINDOW, &[], &[]);
        assert!(w.open.is_empty());
        let d = post(&mut w, 3 * WINDOW, &[], std::slice::from_ref(&k));
        assert_eq!(d.cleared.len(), 1);
        assert_eq!(d.cleared[0].held, None);
        // Cleared: a second recovery says nothing.
        assert!(
            w.decide(&[], std::slice::from_ref(&k), 4 * WINDOW)
                .cleared
                .is_empty()
        );

        // A summarised window: the clearing follows the summary.
        legacy(&mut w, 10 * WINDOW, &k, 1);
        let due = w.due(13 * WINDOW);
        assert_eq!(due[0].next, None);
        commit(
            &mut w,
            13 * WINDOW,
            Record::Summaries(due),
            Dedup::default(),
        );
        let d = post(&mut w, 13 * WINDOW, &[], std::slice::from_ref(&k));
        assert_eq!(d.cleared.len(), 1);
        assert_eq!(d.cleared[0].held, None);
    }

    #[test]
    fn replay_refuses_a_clearing_that_skips_a_summary_or_has_no_episode() {
        let mut w = Windows::default();
        let k = key(1);
        legacy(&mut w, 0, &k, 1);
        let skip = Dedup {
            marks: Vec::new(),
            cleared: vec![Clearing {
                key: k.clone(),
                held: None,
            }],
            ..Dedup::default()
        };
        let frame = |dedup: Dedup| Frame {
            seq: 1,
            arrival: 2 * WINDOW,
            record: Record::Watch(Vec::new()),
            dedup,
        };
        assert!(w.transition(&frame(skip.clone())).is_err());
        assert!(Windows::default().transition(&frame(skip)).is_err());
        // Not live: no episode, never cleared.
        let queued = Key::new(
            Principal::Host("qa".to_owned()),
            What::State {
                rule: StateRule::RealtimeOff,
                live: false,
            },
        );
        let mut q = Windows::default();
        post(&mut q, 0, std::slice::from_ref(&queued), &[]);
        assert!(q.episodes.is_empty());
        assert!(q.decide(&[], &[queued], M).cleared.is_empty());
    }

    #[test]
    fn inconsistent_close_and_summary_counts_are_rejected() {
        let k = key(1);
        let mut w = Windows::default();
        legacy(&mut w, 0, &k, 1);
        let mut closing = w.decide(&[], std::slice::from_ref(&k), M);
        if let Some(h) = &mut closing.cleared[0].held {
            h.count += 1;
        }
        assert!(
            w.apply(&Frame {
                seq: 2,
                arrival: M,
                record: Record::Watch(Vec::new()),
                dedup: closing,
            })
            .is_err()
        );

        let mut w = Windows::default();
        legacy(&mut w, 0, &k, 1);
        let at = WINDOW + 1;
        let mut due = w.due(at);
        due[0].count += 1;
        assert!(
            w.apply(&Frame {
                seq: 2,
                arrival: at,
                record: Record::Summaries(due),
                dedup: Dedup::default(),
            })
            .is_err()
        );
    }

    /// Whatever the writer decides, settling first as it does, replay
    /// accepts: random keys, recovery closes and clock steps both ways.
    #[test]
    fn every_decision_passes_the_replay_check() {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut w = Windows::default();
        let mut at: Ticks = 1_000 * WINDOW;
        let span = u64::try_from(3 * WINDOW).expect("positive");
        for step in 0..20_000 {
            let jump = Ticks::try_from(next(span)).expect("small");
            at += match next(10) {
                0 => -jump,
                1..=3 => jump,
                _ => jump / 100,
            };
            // Exact deadlines matter: land on one now and then.
            if next(8) == 0
                && let Some((_, o)) = w.open.values().next()
            {
                at = o.deadline;
            }
            loop {
                let due = w.due(at);
                if due.is_empty() {
                    break;
                }
                let f = Frame {
                    seq: step,
                    arrival: at,
                    record: Record::Summaries(due),
                    dedup: Dedup::default(),
                };
                w.apply(&f).expect("summaries pass");
            }
            let mut pick = |n: u64| -> Vec<Key> {
                let len = next(n);
                (0..len)
                    .map(|_| key(u8::try_from(next(4) + 1).expect("small")))
                    .collect()
            };
            let keys = pick(5);
            let closing = pick(3);
            let dedup = w.decide(&keys, &closing, at);
            let f = Frame {
                seq: step,
                arrival: at,
                record: heartbeat(&dedup),
                dedup,
            };
            w.apply(&f).expect("decisions pass");
        }
    }

    /// A frame failing late, after valid staged edits, changes nothing.
    #[test]
    fn a_refused_transition_leaves_the_windows_unchanged() {
        let mut w = Windows::default();
        post(&mut w, 0, &[key(1), key(2)], &[]);
        let before = (w.open.clone(), w.episodes.clone());
        let mut d = w.decide(&[], &[key(1), key(2)], M);
        // A key both alerted and recovered is not cleared.
        assert!(w.decide(&[key(1)], &[key(1)], M).cleared.is_empty());
        // Clearing a key and marking it in one frame is refused.
        let mut both = w.decide(&[key(1)], &[], M);
        both.cleared = d.cleared[..1].to_vec();
        let frame = |dedup| Frame {
            seq: 1,
            arrival: M,
            record: heartbeat(&dedup),
            dedup,
        };
        assert!(w.apply(&frame(both)).is_err());
        // The same clearing twice is refused: the second sees the first.
        d.cleared.push(d.cleared[0].clone());
        assert!(w.apply(&frame(d)).is_err());
        assert!((w.open.clone(), w.episodes.clone()) == before);
    }

    #[test]
    fn replay_requires_exactly_the_records_keys() {
        let who = Principal::Host("qa".to_owned());
        let expected = Key::new(who.clone(), What::PathRefused);
        let w = Windows::default();
        let mut frame = Frame {
            seq: 1,
            arrival: 0,
            record: Record::PathRefused(who, None),
            dedup: w.decide(&[expected], &[], 0),
        };
        assert!(w.transition(&frame).is_ok());
        frame.dedup.marks[0].key = Key::new(Principal::Host("other".to_owned()), What::PathRefused);
        assert!(matches!(w.transition(&frame), Err(e) if e.at == Some(At::Mark(0))));
        frame.dedup.marks.clear();
        assert!(matches!(w.transition(&frame), Err(e) if e.reason == "missing dedup mark"));
        frame.record = Record::Watch(Vec::new());
        frame.dedup = w.decide(&[key(1)], &[], 0);
        assert!(matches!(w.transition(&frame), Err(e) if e.at == Some(At::Mark(0))));
    }

    #[test]
    fn showing_a_keyed_alert_requires_a_stored_opening() {
        let k = key(1);
        assert_eq!(
            shown(&Dedup::default(), &[Some(&k), None]),
            vec![false, true]
        );
    }
}
