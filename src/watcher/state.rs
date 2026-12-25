//! What the watcher must not forget across a restart: the incident it has
//! mailed about and not yet closed, the mails it still owes the owner,
//! whether its mail path is known to be failing ([`Fault`]), and which mail
//! failures no receiver has yet acknowledged hearing of ([`Tally`]).
//!
//! One small JSON file, `data/watcher.json`, rewritten whole on every change
//! (temporary file, fsync, rename, fsync of the directory), so a crash
//! leaves either the old state or the new. It is not a store: nothing is
//! kept once it is no longer owed. An unreadable file, unsupported format
//! version or unknown field refuses the start. The format has a numeric
//! `version` and requires explicit nulls for absent values. An older
//! version's file is brought up to the current format first, given only
//! what that version did not have ([`upgrade`]), so a member missing from a
//! file that should have it is refused, never guessed.
//!
//! A write that fails neither stops the watcher nor holds anything back. It
//! goes on from memory, tries the write again at every change and 30 seconds
//! after the last try, and mails the owner when a retry fails too
//! ([`super::Watch::persist`]). Stopping was worse: where the disk took the
//! old state but not the larger one with an incident and its mail, every
//! restart posted a fresh heartbeat, decided again, failed again and never
//! mailed. Nor may it stop its heartbeats and leave it to the receiver's
//! dead-man, whose alert goes to the phone, and the phone being gone may be
//! the very thing to mail about. So what a decision needs to reach the owner
//! is SMTP, not this file, and a heartbeat vouches that the watcher probes
//! and can post, not that its state is on disk.
//!
//! What it costs: until a write works again, a restart goes back to the file
//! as last written. An incident opened since, mail not yet sent and mail
//! failures not yet reported are forgotten, though a receiver still unwell
//! opens an incident anew, and mail already sent may be repeated. A write that blocks rather than fails holds
//! up everything, heartbeats included, for as long as it does.
//!
//! An unconfirmed failure lives in the judge's monotonic confirmation
//! window ([`super::judge`]). Keeping it in memory lets each run judge
//! consecutive probes without using wall time to count across downtime.
//! Each restart, including one after a reinstall, starts that window
//! fresh. A persistent loss of answers can cost another two minutes of
//! confirmation per restart, so repeated restarts can keep deferring the
//! opening mail. A degraded answer still opens the incident immediately.

use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{self, Write},
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::tuning::Tuning;
use crate::{
    contract::Mail as MailReport,
    data::{DataFile, Root},
    time::Ticks,
};

const VERSION: u64 = 6;

/// The version before [`Incident::waiting`], still read ([`upgrade`]) and
/// written back as [`VERSION`] by the save every start makes.
const VERSION_NO_WAITING: u64 = 5;

/// The version before `check_streak`, still read like the next.
const VERSION_NO_STREAK: u64 = 4;

/// Login checks that must fail in a row before a failed check is held and
/// counted.
const CHECK_CONFIRM: u64 = 2;

const TRUNCATED: &str = "...";

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    /// Always [`VERSION`]: [`upgrade`] has seen to it.
    version: u64,
    /// The incident mailed as open and not yet closed.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(crate) incident: Option<Incident>,
    /// Rendered mails, oldest first; [`State::owed`] gives the length.
    outbox: VecDeque<Mail>,
    /// Mails dropped at the cap that no sent mail has reported yet.
    dropped: u64,
    /// The mail path's last conclusive failure, until evidence clears it.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    fault: Option<Fault>,
    /// Failures by kind, and how many of them a receiver has acknowledged
    /// storing a heartbeat about ([`Tally`]).
    check_failures: Tally,
    send_failures: Tally,
    /// Login checks failed in a row, up to [`CHECK_CONFIRM`]: below it a
    /// failed check is not yet a failure ([`State::record_outcome`]).
    /// Version 4 files have none and load as no streak.
    check_streak: u64,
    /// The head stays in the durable queue during SMTP. After a restart
    /// any unfinished attempt is eligible to retry.
    #[serde(skip)]
    head_in_flight: bool,
    /// The strongest success seen in this run: a send proves the whole
    /// path, a check only the login. No fault held is no evidence by
    /// itself (the state may be new or restored from before a failure), so
    /// `mail` reports only what this run has proved.
    #[serde(skip)]
    proved: Option<Fault>,
    /// The receiver's last stored answer listed a send failure alert open
    /// for this host. Learned afresh from every answer, never persisted:
    /// the receiver, not this file, knows what it still holds, so a
    /// restart, a restored file or a retarget cannot make it wrong for
    /// longer than one heartbeat.
    #[serde(skip)]
    receiver_send_open: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            version: VERSION,
            incident: None,
            outbox: VecDeque::new(),
            dropped: 0,
            fault: None,
            check_failures: Tally::default(),
            send_failures: Tally::default(),
            check_streak: 0,
            head_in_flight: false,
            proved: None,
            receiver_send_open: false,
        }
    }
}

/// One kind's failures, so one that starts and clears between two
/// heartbeats still reaches the owner: `failed` counts every failure,
/// `acked` how many of them a heartbeat a receiver answered (and so stored)
/// had reported. While `failed` is ahead, every heartbeat lists the kind in
/// `mail_failed`. A count, not a flag: an answer acknowledges only through
/// the count its heartbeat was built with, so a failure recorded while it
/// was in flight stays owed. Durable, so a restart never forgets one. A
/// heartbeat stored whose answer was lost is sent again under a new `id`
/// and counted at the receiver as a repeat, a recount of reports rather
/// than of failures.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
struct Tally {
    failed: u64,
    acked: u64,
}

impl Tally {
    const fn owed(self) -> bool {
        self.failed > self.acked
    }
}

/// What one heartbeat reports of the mail path, and the failure counts it
/// was built with, for [`State::acknowledge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) mail: Option<MailReport>,
    /// `mail_failed`: `check-failed` and `send-failed`, each while owed.
    pub(crate) failed: Vec<MailReport>,
    through: (u64, u64),
}

/// Why the watcher believes it cannot mail the owner. Held durably, so a
/// restart, an evicted mail or a drop never makes the failure look cleared:
/// only a successful send clears it, or, for a failed check, a successful
/// check. Every operation uses a fresh connection ([`super::mail`]), so
/// either success proves the login as it stands.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Fault {
    /// A login check (connect, TLS, login, NOOP) failed.
    Check,
    /// A send failed. A check cannot clear it: the login may work while
    /// the recipient or the message is refused.
    Send,
}

/// Brings a file's object from any version still read to the current format,
/// adding what its version did not have. [`State`] itself has no defaults, so
/// a current file that lacks a member is refused: a lost streak or waiting
/// priority would forget a failed check or repeat a mail, and the save at
/// start would then write the guess over the evidence.
fn upgrade(state: &mut Map<String, Value>) -> Result<(), String> {
    let version = state
        .get("version")
        .and_then(Value::as_u64)
        .ok_or("no numeric version")?;
    if ![VERSION, VERSION_NO_WAITING, VERSION_NO_STREAK].contains(&version) {
        return Err(format!("unsupported version {version}, expected {VERSION}"));
    }
    if version <= VERSION_NO_STREAK {
        add(state, "check_streak", Value::from(0))?;
    }
    if version <= VERSION_NO_WAITING {
        match state.get_mut("incident") {
            // An alert waiting then is mailed about, perhaps once more.
            Some(Value::Object(incident)) => add(incident, "waiting", Value::Null)?,
            // A missing one is refused by the decoding.
            Some(Value::Null) | None => {}
            Some(_) => return Err("the incident is not an object".to_owned()),
        }
    }
    state.insert("version".to_owned(), Value::from(VERSION));
    Ok(())
}

/// Adds a member the file's version does not have; one there is unknown.
fn add(object: &mut Map<String, Value>, name: &str, value: Value) -> Result<(), String> {
    match object.insert(name.to_owned(), value) {
        None => Ok(()),
        Some(_) => Err(format!("{name} is not in a file of this version")),
    }
}

fn decode(bytes: &[u8]) -> Result<State, String> {
    let mut state = crate::json::parse_object(bytes)?;
    upgrade(&mut state)?;
    serde_json::from_value(Value::Object(state)).map_err(|e| e.to_string())
}

/// An [`Incident::waiting`]: null or a priority the watcher mails about. One
/// above those would suppress every real one.
fn read_waiting<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    let waiting = Option::<u8>::deserialize(d)?;
    match waiting {
        None | Some(4 | 5) => Ok(waiting),
        Some(p) => Err(serde::de::Error::custom(format!(
            "waiting priority {p} is not 4 or 5"
        ))),
    }
}

/// An incident stays open until two consecutive healthy answers confirm recovery.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Incident {
    /// The receiver it is about: only an answer from this one closes it.
    pub(crate) url: String,
    /// The first failed probe it counts from, by the watcher's clock.
    pub(crate) first: Ticks,
    /// Each distinct thing seen, at the time first seen.
    pub(crate) seen: Vec<Observation>,
    /// At least one distinct observation exceeded the retained detail.
    pub(crate) more: bool,
    /// The highest priority of which an overdue message was mailed about,
    /// queued with that mail; none again once no message is overdue
    /// ([`super::judge`]). Older files have no such member ([`upgrade`]).
    #[serde(deserialize_with = "read_waiting")]
    pub(crate) waiting: Option<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    pub(crate) at: Ticks,
    /// Detailed text retained in the local incident state.
    pub(crate) what: String,
    /// Text rendered in mail. Probe producers must keep this safe to send.
    pub(crate) mail: String,
}

/// A mail as it is submitted, every retry alike: the same `Message-ID`, date
/// and text, so a duplicate from an uncertain submission is recognisable.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mail {
    pub(crate) id: String,
    pub(crate) created: Ticks,
    pub(crate) subject: String,
    pub(crate) body: String,
    /// Unreported drops when first prepared for SMTP, including zero.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(crate) reported_drops: Option<u64>,
}

impl Incident {
    pub(crate) const fn new(url: String, first: Ticks) -> Self {
        Self {
            url,
            first,
            seen: Vec::new(),
            more: false,
            waiting: None,
        }
    }

    /// Bounds both text fields, retains the first distinct observations,
    /// then records only whether any detail was omitted. True if changed.
    pub(super) fn note(&mut self, mut o: Observation, tuning: Tuning) -> bool {
        o.what = bounded(o.what, tuning.incident_what_bytes);
        o.mail = bounded(o.mail, tuning.incident_mail_bytes);
        if self.more || self.seen.iter().any(|s| s.what == o.what) {
            return false;
        }
        if self.seen.len() < tuning.incident_seen_cap {
            self.seen.push(o);
        } else {
            self.more = true;
        }
        true
    }
}

fn bounded(mut text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes - TRUNCATED.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str(TRUNCATED);
    text
}

impl State {
    /// Reads the state; none on disk is the empty state.
    pub(crate) fn load(root: &Root) -> Result<Self, String> {
        Self::load_from(&root.file(DataFile::WatcherState))
    }

    fn load_from(path: &Path) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(bytes) => decode(&bytes)
                .map_err(|e| format!("{}: unreadable watcher state: {e}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: cannot read: {e}", path.display())),
        }
    }

    /// Writes the state durably, replacing what was there.
    pub(crate) fn save(&self, root: &Root) -> Result<(), String> {
        let file = root.file(DataFile::WatcherState);
        let temp = root.file(DataFile::WatcherTemp);
        self.save_to(&temp, &file)
            .map_err(|e| format!("{}: cannot write the watcher state: {e}", file.display()))
    }

    fn save_to(&self, temp: &Path, file: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(temp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(temp, file)?;
        let dir = file.parent().unwrap_or_else(|| Path::new("."));
        File::open(dir)?.sync_all()
    }

    /// Mails dropped at the cap that no sent mail has reported yet.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }

    pub(crate) const fn fault(&self) -> Option<Fault> {
        self.fault
    }

    /// The heartbeat's `mail`: a fault held, durable across restarts, is
    /// reported at once. Otherwise only what this run proved: `ok` after a
    /// send succeeded, `check-ok` after only a check did, nothing before
    /// either. The receiver clears a failed send only on `ok`, so a check
    /// passing after lost state cannot clear an alert no send has answered.
    pub(crate) const fn mail_report(&self) -> Option<MailReport> {
        match (self.fault, self.proved) {
            (Some(Fault::Check), _) => Some(MailReport::CheckFailed),
            (Some(Fault::Send), _) => Some(MailReport::SendFailed),
            (None, Some(Fault::Send)) => Some(MailReport::Ok),
            (None, Some(Fault::Check)) => Some(MailReport::CheckOk),
            (None, None) => None,
        }
    }

    /// The heartbeat's mail members as they stand: `mail`, and the failures
    /// no receiver has acknowledged.
    pub(crate) fn report(&self) -> Report {
        let mut failed = Vec::new();
        if self.check_failures.owed() {
            failed.push(MailReport::CheckFailed);
        }
        if self.send_failures.owed() {
            failed.push(MailReport::SendFailed);
        }
        Report {
            mail: self.mail_report(),
            failed,
            through: (self.check_failures.failed, self.send_failures.failed),
        }
    }

    /// A receiver answered (and so stored) the heartbeat built from
    /// `sent`: the failures it reported are acknowledged, never one
    /// recorded since. True if anything changed, so the caller knows to
    /// save.
    pub(super) fn acknowledge(&mut self, sent: &Report) -> bool {
        let before = (self.check_failures, self.send_failures);
        let (check, send) = sent.through;
        for (tally, through) in [
            (&mut self.check_failures, check),
            (&mut self.send_failures, send),
        ] {
            tally.acked = tally.acked.max(through.min(tally.failed));
        }
        before != (self.check_failures, self.send_failures)
    }

    /// What a stored heartbeat's answer said of the receiver's send alert.
    pub(super) const fn receiver_answered(&mut self, send_open: bool) {
        self.receiver_send_open = send_open;
    }

    /// Whether the mail worker, with nothing owed, should send a proving
    /// mail rather than check the login: a send failure is held here, or
    /// the receiver holds one open and this run has not yet proved a send.
    /// Nothing else can end a send alert: a check proves only the login,
    /// and the `ok` that ends it must be this run's evidence, never read
    /// from disk (a stale or restored file could clear a newer failure).
    /// After a proof, `ok` rides every heartbeat until one becomes
    /// current at the receiver and clears the alert; no second proof is
    /// sent for the same open alert in a run, whatever a later login check
    /// does, so a stale clock or a content fault that keeps every
    /// heartbeat from becoming current costs one proving send recorded as
    /// successful per run, and both of those are alerted at the receiver on
    /// their own.
    pub(super) fn wants_proof(&self) -> bool {
        self.outbox.is_empty()
            && !self.head_in_flight
            && (self.fault == Some(Fault::Send)
                || (self.receiver_send_open && self.proved != Some(Fault::Send)))
    }

    /// Records a check's or a send's outcome. True if the state changed
    /// (the fault, or a failure counted), so the caller knows to save.
    ///
    /// A failed check is a failure only once the check fails twice running
    /// (kvakk#29): one that passes on its retry, as at a boot whose network
    /// was not up yet, is neither held nor counted. The streak is durable, so
    /// a restart loop with a broken login still confirms it, and any success
    /// ends it.
    pub(super) fn record_outcome(&mut self, op: Fault, ok: bool) -> bool {
        let streak = self.check_streak;
        let confirmed = match (ok, op) {
            (true, _) => {
                self.check_streak = 0;
                true
            }
            (false, Fault::Send) => {
                self.send_failures.failed = self.send_failures.failed.saturating_add(1);
                true
            }
            (false, Fault::Check) => {
                self.check_streak = self.check_streak.saturating_add(1).min(CHECK_CONFIRM);
                if self.check_streak < CHECK_CONFIRM {
                    false
                } else {
                    // The confirming failure brings the one it confirms.
                    let n = if streak < CHECK_CONFIRM {
                        CHECK_CONFIRM
                    } else {
                        1
                    };
                    self.check_failures.failed = self.check_failures.failed.saturating_add(n);
                    true
                }
            }
        };
        if !confirmed {
            return true;
        }
        let next = match (ok, op, self.fault) {
            (true, Fault::Send, _) | (true, Fault::Check, Some(Fault::Check)) => None,
            (false, Fault::Send, _) => Some(Fault::Send),
            (false, Fault::Check, None) => Some(Fault::Check),
            (_, _, held) => held,
        };
        let changed = !ok || next != self.fault || streak != self.check_streak;
        self.fault = next;
        if ok && self.proved != Some(Fault::Send) {
            self.proved = Some(op);
        }
        changed
    }

    /// Bytes the state takes on disk, for the coordinator's tests.
    #[cfg(test)]
    pub(super) fn size(&self) -> usize {
        serde_json::to_vec(self).expect("state").len()
    }

    /// Mails owed, including one being sent.
    pub(crate) fn owed(&self) -> usize {
        self.outbox.len()
    }

    /// Queues `mail`, dropping the oldest waiting mail at the cap.
    pub(super) fn push(&mut self, mail: Mail, tuning: Tuning) {
        if self.outbox.len() >= tuning.mail_outbox_cap {
            self.outbox.remove(usize::from(self.head_in_flight));
            self.dropped = self.dropped.saturating_add(1);
        }
        self.outbox.push_back(mail);
    }

    /// The mail first in line, for the coordinator's tests.
    #[cfg(test)]
    pub(super) fn head(&self) -> Option<&Mail> {
        self.outbox.front()
    }

    pub(super) fn can_start_mail(&self) -> bool {
        !self.head_in_flight && !self.outbox.is_empty()
    }

    /// Start at most one attempt, freezing its drop report. True if it was
    /// frozen now, on the first attempt: the caller writes the state before
    /// it sends. Drops that occur after this stay owed for a later mail.
    pub(super) fn prepare_head(&mut self) -> Option<(Mail, bool)> {
        if self.head_in_flight {
            return None;
        }
        let head = self.outbox.front_mut()?;
        let first_attempt = head.reported_drops.is_none();
        head.reported_drops.get_or_insert(self.dropped);
        self.head_in_flight = true;
        Some((head.clone(), first_attempt))
    }

    /// Apply only the result for the active head. A successful send retires
    /// its frozen report. While it is active, only increments can change
    /// the drop count, so any later drops stay owed.
    pub(super) fn finish_mail(&mut self, id: &str, sent: bool) -> Result<(), String> {
        if self.head_in_flight
            && let Some(head) = self.outbox.front()
            && head.id == id
            && let Some(reported) = head.reported_drops
        {
            self.head_in_flight = false;
            if sent {
                self.outbox.pop_front();
                self.dropped = self.dropped.saturating_sub(reported);
            }
            return Ok(());
        }
        Err(format!(
            "SMTP result for {id} does not match an active mail"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{super::tuning, *};

    fn mail(id: &str) -> Mail {
        Mail {
            id: id.to_owned(),
            created: 1,
            subject: "s".to_owned(),
            body: "b".to_owned(),
            reported_drops: None,
        }
    }

    /// A root for tests whose saves must not reach the working directory.
    fn root(name: &str) -> Root {
        let dir = crate::journal::tests::dir(name);
        std::fs::create_dir(dir.join(crate::data::DIR)).expect("data dir");
        Root::at(&dir).expect("root")
    }

    #[test]
    fn the_cap_drops_the_oldest_but_never_the_mail_in_flight() {
        let mut s = State::default();
        for i in 0..tuning::DEFAULT.mail_outbox_cap {
            s.push(mail(&i.to_string()), tuning::DEFAULT);
        }
        s.outbox[0].reported_drops = Some(0);
        assert!(s.prepare_head().is_some());
        assert!(s.prepare_head().is_none());
        s.push(mail("new"), tuning::DEFAULT);
        assert_eq!(s.outbox.len(), tuning::DEFAULT.mail_outbox_cap);
        assert_eq!(s.outbox[0].id, "0");
        assert_eq!(s.outbox[1].id, "2");
        assert_eq!(s.dropped, 1);
        s.finish_mail("0", false).expect("failed attempt");
        s.push(mail("newer"), tuning::DEFAULT);
        assert_eq!(s.outbox[0].id, "2");
        assert_eq!(s.dropped, 2);
    }

    #[test]
    fn a_result_applies_only_to_its_own_mail() {
        let mut s = State::default();
        let mut a = mail("a");
        a.reported_drops = Some(2);
        s.push(a, tuning::DEFAULT);
        for i in 1..tuning::DEFAULT.mail_outbox_cap {
            s.push(mail(&i.to_string()), tuning::DEFAULT);
        }
        s.dropped = 2;
        assert!(s.finish_mail("a", true).is_err());
        assert!(s.prepare_head().is_some());
        s.push(mail("new"), tuning::DEFAULT);
        assert!(s.finish_mail("new", true).is_err());
        assert_eq!(s.outbox.len(), tuning::DEFAULT.mail_outbox_cap);
        assert_eq!(s.dropped, 3);
        s.finish_mail("a", false).expect("failed attempt");
        let (retry, first) = s.prepare_head().expect("retry mail");
        assert_eq!(retry.reported_drops, Some(2));
        assert!(!first);
        s.finish_mail("a", true).expect("successful retry");
        assert_eq!(s.outbox.front().map(|m| m.id.as_str()), Some("2"));
        assert_eq!(s.dropped, 1);
    }

    #[test]
    fn only_a_success_of_the_right_kind_clears_a_fault() {
        let mut s = State::default();
        // No operation concluded yet: no evidence either way.
        assert_eq!(s.mail_report(), None);
        assert!(!s.record_outcome(Fault::Check, true));
        // A passing check proves the login only.
        assert_eq!(s.mail_report(), Some(MailReport::CheckOk));
        // One failed check is not yet a failure, but its streak is saved.
        assert!(s.record_outcome(Fault::Check, false));
        assert_eq!(s.fault(), None);
        assert!(s.record_outcome(Fault::Check, false));
        assert_eq!(s.fault(), Some(Fault::Check));
        assert_eq!(s.mail_report(), Some(MailReport::CheckFailed));
        // A fault restored from disk is reported before any operation.
        let restored = State {
            fault: Some(Fault::Send),
            ..State::default()
        };
        assert_eq!(restored.mail_report(), Some(MailReport::SendFailed));
        assert!(s.record_outcome(Fault::Send, false));
        assert_eq!(s.fault(), Some(Fault::Send));
        // A login that works says nothing about a refused send; only the
        // ended check streak is saved.
        assert!(s.record_outcome(Fault::Check, true));
        assert_eq!(s.fault(), Some(Fault::Send));
        assert!(!s.record_outcome(Fault::Check, true));
        // Counted, so saved, though the fault held is unchanged.
        assert!(s.record_outcome(Fault::Check, false));
        assert!(s.record_outcome(Fault::Check, false));
        assert_eq!(s.fault(), Some(Fault::Send));
        assert!(s.record_outcome(Fault::Send, true));
        assert_eq!(s.fault(), None);
        assert_eq!(s.mail_report(), Some(MailReport::Ok));
        // A send proved stays proved through a later passing check.
        assert!(!s.record_outcome(Fault::Check, true));
        assert_eq!(s.mail_report(), Some(MailReport::Ok));
        assert!(s.record_outcome(Fault::Check, false));
        assert!(s.record_outcome(Fault::Send, true));
        assert_eq!(s.fault(), None);
    }

    #[test]
    fn a_proof_is_wanted_only_while_a_send_is_unproved_and_nothing_is_owed() {
        let mut s = State::default();
        assert!(!s.wants_proof());
        s.receiver_answered(true);
        assert!(s.wants_proof());
        // A check proves nothing of a send.
        s.record_outcome(Fault::Check, true);
        assert!(s.wants_proof());
        s.record_outcome(Fault::Send, true);
        assert!(!s.wants_proof());
        // A later failed check holds its own fault and is retried as a
        // check; it never asks for a second proof of the send.
        s.record_outcome(Fault::Check, false);
        assert!(!s.wants_proof());
        // A failed send is held, open alert or not, until a send succeeds.
        s.receiver_answered(false);
        s.record_outcome(Fault::Send, false);
        assert!(s.wants_proof());
        // Owed mail proves the path by itself and goes first.
        s.push(mail("a"), tuning::DEFAULT);
        assert!(!s.wants_proof());
    }

    #[test]
    fn a_failure_stays_reported_until_an_answer_covers_it() {
        let mut s = State::default();
        assert!(s.report().failed.is_empty());
        // A failed check that passes on its retry is no failure at all.
        assert!(s.record_outcome(Fault::Check, false));
        assert_eq!(s.report().failed, []);
        assert_eq!(s.report().mail, None);
        assert!(s.record_outcome(Fault::Check, true));
        assert_eq!(s.report().failed, []);
        // A pass ended that streak: one more failure starts a new one.
        s.record_outcome(Fault::Check, false);
        assert_eq!(s.report().failed, []);
        s.record_outcome(Fault::Check, false);
        assert_eq!(s.report().mail, Some(MailReport::CheckFailed));
        assert_eq!(s.report().through, (2, 0));
        s.record_outcome(Fault::Check, true);
        // Cleared before any heartbeat: still owed to the receiver.
        let first = s.report();
        assert_eq!(first.mail, Some(MailReport::CheckOk));
        assert_eq!(first.failed, [MailReport::CheckFailed]);
        // Failures recorded while that heartbeat is in flight.
        s.record_outcome(Fault::Check, false);
        s.record_outcome(Fault::Check, false);
        s.record_outcome(Fault::Send, false);
        assert!(s.acknowledge(&first));
        assert_eq!(
            s.report().failed,
            [MailReport::CheckFailed, MailReport::SendFailed]
        );
        let second = s.report();
        assert!(s.acknowledge(&second));
        assert!(s.report().failed.is_empty());
        // An old answer arriving late acknowledges nothing more.
        assert!(!s.acknowledge(&first));
    }

    #[test]
    fn an_incident_keeps_distinct_observations() {
        let mut i = Incident::new("u".to_owned(), 5);
        let o = |what: &str| Observation {
            at: 9,
            what: what.to_owned(),
            mail: what.to_owned(),
        };
        assert!(i.note(o("timed out"), tuning::DEFAULT));
        assert!(!i.note(o("timed out"), tuning::DEFAULT));
        for n in 1..tuning::DEFAULT.incident_seen_cap {
            assert!(i.note(o(&n.to_string()), tuning::DEFAULT));
        }
        assert_eq!(i.seen.len(), tuning::DEFAULT.incident_seen_cap);
        assert!(!i.more);
        assert!(!i.note(o("timed out"), tuning::DEFAULT));
        assert!(i.note(o("first omitted problem"), tuning::DEFAULT));
        assert!(i.more);
        assert!(!i.note(o("first omitted problem"), tuning::DEFAULT));
        assert!(!i.note(o("another problem"), tuning::DEFAULT));
    }

    #[test]
    fn state_survives_a_round_trip_and_a_missing_file_is_empty() {
        let root = root("watcher-state");
        let file = root.file(DataFile::WatcherState);
        let temp = root.file(DataFile::WatcherTemp);
        assert_eq!(State::load_from(&file), Ok(State::default()));
        let mut s = State {
            incident: Some(Incident {
                waiting: Some(4),
                ..Incident::new("u".to_owned(), 7)
            }),
            ..State::default()
        };
        let mut a = mail("a");
        a.reported_drops = Some(0);
        s.push(a, tuning::DEFAULT);
        let prepared = s.prepare_head().expect("mail");
        s.save_to(&temp, &file).expect("save");
        let mut loaded = State::load_from(&file).expect("load");
        assert_eq!(loaded.prepare_head(), Some(prepared));
        assert_eq!(loaded, s);
        std::fs::write(&file, b"{").expect("write");
        assert!(State::load_from(&file).is_err());
    }

    #[test]
    fn a_check_streak_survives_a_restart_and_a_pass_saved_ends_it() {
        let root = root("watcher-streak");
        let file = root.file(DataFile::WatcherState);
        let temp = root.file(DataFile::WatcherTemp);
        let mut s = State::default();
        assert!(s.record_outcome(Fault::Check, false));
        s.save_to(&temp, &file).expect("save");
        // A restart loop with a broken login still confirms it.
        let mut loaded = State::load_from(&file).expect("load");
        assert!(loaded.record_outcome(Fault::Check, false));
        assert_eq!(loaded.fault(), Some(Fault::Check));
        // A pass changes only the streak, and asks to be saved, so a later
        // lone failure after a restart is not paired with the old one.
        let mut s = State::default();
        s.record_outcome(Fault::Check, false);
        assert!(s.record_outcome(Fault::Check, true));
        s.save_to(&temp, &file).expect("save");
        let mut loaded = State::load_from(&file).expect("load");
        loaded.record_outcome(Fault::Check, false);
        assert_eq!(loaded.fault(), None);
        assert!(loaded.report().failed.is_empty());
        // A send success ends a streak too.
        let mut s = State::default();
        s.record_outcome(Fault::Check, false);
        assert!(s.record_outcome(Fault::Send, true));
        s.record_outcome(Fault::Check, false);
        assert_eq!(s.fault(), None);
    }

    #[test]
    fn state_requires_its_version_and_rejects_unknown_fields() {
        let decode = |s: &str| super::decode(s.as_bytes());
        let state = concat!(
            r#"{"version":4,"incident":null,"outbox":[],"dropped":0,"fault":null,"#,
            r#""check_failures":{"failed":0,"acked":0},"send_failures":{"failed":0,"acked":0}}"#
        );
        assert_eq!(decode(state), Ok(State::default()));
        let failing = state.replace(r#""fault":null"#, r#""fault":"send""#);
        assert_eq!(decode(&failing).map(|s| s.fault()), Ok(Some(Fault::Send)));
        let five = state.replace(r#""version":4"#, r#""version":5,"check_streak":1"#);
        let current = five.replace(r#""version":5"#, r#""version":6"#);
        let streak = || State {
            check_streak: 1,
            ..State::default()
        };
        assert_eq!(decode(&five), Ok(streak()));
        assert_eq!(decode(&current), Ok(streak()));
        let open = |state: &str, waiting: &str| {
            let open = format!(r#"{{"url":"u","first":0,"seen":[],"more":false{waiting}}}"#);
            state.replace(r#""incident":null"#, &format!(r#""incident":{open}"#))
        };
        let opened = |waiting| Incident {
            waiting,
            ..Incident::new("u".to_owned(), 0)
        };
        assert_eq!(
            decode(&open(state, "")).map(|s| s.incident),
            Ok(Some(opened(None)))
        );
        for (state, waiting) in [
            (open(&five, ""), None),
            (open(&current, r#","waiting":null"#), None),
            (open(&current, r#","waiting":4"#), Some(4)),
            (open(&current, r#","waiting":5"#), Some(5)),
        ] {
            let expected = State {
                incident: Some(opened(waiting)),
                ..streak()
            };
            assert_eq!(decode(&state), Ok(expected), "{state}");
        }
        for invalid in [
            // What a version should have is never guessed, and what it does
            // not have is unknown.
            state.replace(r#""version":4"#, r#""version":6"#),
            state.replace(r#""version":4"#, r#""version":5"#),
            state.replace(r#""version":4"#, r#""version":4,"check_streak":0"#),
            open(&current, ""),
            open(&five, r#","waiting":null"#),
            open(state, r#","waiting":null"#),
            open(&current, r#","waiting":3"#),
            open(&current, r#","waiting":6"#),
            open(&current, r#","waiting":4,"waiting":5"#),
            five.replace(r#""incident":null"#, r#""incident":["u",0,[],false,null]"#),
            current.replace(r#""version":6"#, r#""version":"6""#),
            state.replace(r#""version":4"#, r#""version":7"#),
            state.replace(r#""version":4,"#, ""),
            state.replace(r#""version":4"#, r#""version":3"#),
            state.replace(r#""incident":null,"#, ""),
            state.replace(r#","fault":null"#, ""),
            state.replace(r#","send_failures":{"failed":0,"acked":0}"#, ""),
            state.replace(r#""acked":0}}"#, r#""acked":0,"extra":0}}"#),
            state.replace(r#""fault":null"#, r#""fault":"other""#),
            state.replace(r#""dropped":0"#, r#""dropped":0,"extra":null"#),
            state.replace(
                "null",
                r#"{"url":"u","first":0,"seen":[],"more":false,"extra":0}"#,
            ),
            state.replace(
                "null",
                r#"{"url":"u","first":0,"seen":[{"at":0,"what":"w","mail":"m","extra":0}],"more":false}"#,
            ),
            state.replace(
                "[]",
                r#"[{"id":"a","created":0,"subject":"s","body":"b","reported_drops":null,"extra":0}]"#,
            ),
            state.replace("[]", r#"[{"id":"a","created":0,"subject":"s","body":"b"}]"#),
        ] {
            assert!(decode(&invalid).is_err(), "{invalid}");
        }
    }
}
