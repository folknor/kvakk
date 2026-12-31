//! What each host's firewall rules were last reported to be, so that a rule
//! event can be judged by what it changed (kvakk#53, kvakk#63).
//!
//! A change reports only the rule it leaves, and a delete only the rule's
//! name and ID, so neither says by itself whether access was opened or
//! closed. With the rule's last reported state from the stored bodies two
//! things can be told, whatever program did them: an inbound allow rule was
//! only disabled or deleted ([`Kind::FirewallNarrowed`]), or a rule deleted
//! moments ago is back exactly as it was ([`Kind::FirewallRestored`]), as an
//! installer or a service that rebuilds its rules leaves it.
//!
//! A delete is judged too by whether the rule comes back (kvakk#75). The
//! delete of an outbound allow rule that is put back is
//! [`Kind::FirewallUndone`]; one not put back in its own post may wait for a
//! later one ([`Judged::waits`], held by [`crate::dedup`]). A rule never
//! reported here gives its delete no meaning: it may have blocked something.
//! So the add of a rule of its name by the same program is never routine, but
//! the add ([`Kind::FirewallReplaced`]) covers a same-post or held delete.
//! If the delete already warned, the add warns separately.
//!
//! A remembered state is only as good as the history behind it. Whatever
//! puts that in doubt, a record the sender lost, an event out of order or
//! one that cannot be read, forgets every state of the host and grants
//! nothing in its own post, so the events after it warn until the rules are
//! reported again, by events dated after the hole ([`crate::rules::loss`]).
//! Only an event that is late and nothing else, its place shown by the records
//! and times on both sides of it, puts no other rule in doubt (kvakk#77): its
//! post is granted nothing either, but what later events reported stays known.
//! It judges by what is stored: a correction that arrives
//! after a verdict cannot change it (`reference/protocol.md`, "Security
//! settings").

use std::collections::{BTreeMap, HashMap};

use sha2::{Digest, Sha256};

use crate::{
    body::Body,
    content::EventFacts,
    contract::channels::{EVENTLOG_PROVIDER, FIREWALL_CHANNEL, FIREWALL_PROVIDER, SENDER, SYSTEM},
    record::Verdict,
    rules::{Fields, Kind, loss},
    settings::{self, FirewallOperation, RuleOperation},
    time::{TICKS_PER_MINUTE, Ticks, ticks_from_seconds},
};

/// How long after a rule's delete, by the events' own times, the same rule
/// may come back: an installer or a restart takes a few minutes.
const RESTORE: Ticks = 10 * TICKS_PER_MINUTE;

/// How far an event's time may lie before that of a lower record: Windows
/// stamps records written at once slightly out of order. Any more, and the
/// record numbers may be from before and after a clear.
const SLACK: Ticks = ticks_from_seconds(1);

/// How many events' places are kept to tell a late event by: more than two
/// full posts hold.
const PLACES: usize = 1024;

/// The `Flags` bit that follows `Active`.
const FLAG_ACTIVE: u64 = 1;

/// A rule as an event reported it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    /// Every reported property but whether the rule is active, hashed.
    rest: [u8; 32],
    active: bool,
    /// An inbound rule whose action is allow, nothing more.
    inbound_allow: bool,
    /// The same outbound.
    outbound_allow: bool,
}

/// A rule believed to exist.
#[derive(Clone)]
struct Rule {
    /// `None` when its last report could not be read whole, or was forgotten.
    state: Option<State>,
    /// It is, or was since it was added, one of the families whose events
    /// are judged by their own rules alone ([`settings::protected_rule`]).
    /// Outlives the state: only a delete ends it, in a post that lost
    /// nothing.
    protected: bool,
    /// The record that last reported it.
    record: u64,
}

/// Which stored event is meant: its frame's sequence number and its place in
/// that post.
pub(crate) type Place = (u64, usize);

/// A rule SYSTEM deleted moments ago, not yet put back.
#[derive(Clone)]
struct Deletion {
    rule: String,
    /// `None` if it was not known what the rule was.
    state: Option<State>,
    name: Option<String>,
    writer: String,
    time: Ticks,
    place: Place,
}

impl Deletion {
    /// Whether an answer to it leaves nothing to warn of: not of a block rule
    /// or a bypass, which protected nothing while it was gone, nor of an
    /// inbound allow, which is routine without one.
    fn undoable(&self) -> bool {
        self.state.is_none_or(|s| s.outbound_allow)
    }

    /// Whether its warning may wait for an answer in a later post. One of a
    /// rule not known does only where an installed program or Windows
    /// Installer wrote it: any other writer says too little to wait for.
    fn waits(&self) -> bool {
        self.state.map_or_else(
            || settings::installed_program(&self.writer),
            |s| s.outbound_allow,
        )
    }
}

/// What a post's firewall events are by the history of the host's rules.
/// Empty for a post in which the history has a hole.
#[derive(Default)]
pub(crate) struct Judged {
    /// Events by their place in the post, each at most once.
    pub(crate) kinds: Vec<(usize, Kind)>,
    /// Deletes of the post that nothing in it answers, but a later one may.
    pub(crate) waits: Vec<usize>,
    /// Deletes of earlier posts that an add of this one answers, with the
    /// add's time.
    pub(crate) undone: Vec<(Place, Ticks)>,
    /// Deletes of earlier posts whose rule ID is in use again, or deleted
    /// again, without an answer: none can come any more.
    pub(crate) voided: Vec<Place>,
}

/// One host's firewall rules, rebuilt by replay from stored events.
#[derive(Clone, Default)]
pub(crate) struct Firewall {
    rules: HashMap<String, Rule>,
    deleted: Vec<Deletion>,
    /// The latest event time taken in.
    time: Option<Ticks>,
    /// Where the history last had a hole: nothing up to here says what a
    /// rule is, however late it arrives.
    floor: Option<Ticks>,
    /// The highest record taken in since the channel was last known to have
    /// been cleared or to have a gap.
    record: Option<u64>,
    /// The highest [`PLACES`] records of the rule events taken in since the
    /// last hole, late ones too, with their times.
    places: BTreeMap<u64, Ticks>,
    /// The latest time of those below them that are no longer kept.
    below: Option<Ticks>,
}

/// Where a rule event stands among those taken in before it.
enum Order {
    /// After them all, as record and time.
    Next(u64, Ticks),
    /// Between them: its post came late, and nothing else is wrong.
    Late(u64),
    /// Neither can be told.
    Broken,
}

/// What one event of a post means to the memory.
enum Step {
    /// A rule added, changed or deleted.
    Rule(RuleOperation),
    /// The history up to here has a hole; `restarted` when the channel's
    /// record numbers may have begun again.
    Lost { restarted: bool },
}

/// How a new event bears on the memory; `None` for one that does not. A
/// setting is no rule, and a channel that could not be read for a while
/// (`kvakk-sender` 2) is read on from where it was. The Windows Firewall
/// service emptying a store of its own is taken to leave the rules known here
/// alone ([`settings::service_store_cleared`]). Any other deletion of a whole
/// store, and a reset, may have ended any rule, since no rule event says which
/// store its rule is in, or put others in their place unreported: a hole.
fn step(f: &EventFacts, fields: Fields<'_>) -> Option<Step> {
    let names = |field: &str| loss::may_be(fields, field, &[FIREWALL_CHANNEL]);
    match (f.channel.as_str(), f.provider.as_str(), f.id) {
        (FIREWALL_CHANNEL, FIREWALL_PROVIDER, id) => match FirewallOperation::from_id(id) {
            Some(FirewallOperation::Profile | FirewallOperation::Global) => None,
            Some(FirewallOperation::AllDeleted) if settings::service_store_cleared(fields) => None,
            Some(FirewallOperation::Rule(operation)) => Some(Step::Rule(operation)),
            // Anything the channel holds that is not known may have too.
            Some(FirewallOperation::AllDeleted | FirewallOperation::Reset) | None => {
                Some(Step::Lost { restarted: false })
            }
        },
        (FIREWALL_CHANNEL, _, _) => Some(Step::Lost { restarted: false }),
        (SENDER, SENDER, 1) if names("channel") => Some(Step::Lost { restarted: true }),
        // It names the record it skipped, so the numbers go on.
        (SENDER, SENDER, 5) if names("channel") => Some(Step::Lost { restarted: false }),
        (SYSTEM, EVENTLOG_PROVIDER, 104) if names("Channel") => {
            Some(Step::Lost { restarted: true })
        }
        _ => None,
    }
}

/// The state an add or a change reports: no field twice, a `Direction` and an
/// `Action`, and `Active` 0 or 1 and in step with `Flags`. `Origin` counts, since it says whether
/// the rule is the host's own or a policy's.
fn state(fields: Fields<'_>) -> Option<State> {
    let active = match fields.one("Active").ok()? {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    let flags: u64 = fields.one("Flags").ok()?.parse().ok()?;
    if (flags & FLAG_ACTIVE != 0) != active {
        return None;
    }
    let (direction, action) = (fields.one("Direction").ok()?, fields.one("Action").ok()?);
    let inbound_allow = direction == "1" && action == settings::ALLOW;
    let outbound_allow = direction == "2" && action == settings::ALLOW;
    let mut names: Vec<&str> = fields.0.iter().map(|&(name, _)| name).collect();
    names.sort_unstable();
    if names.windows(2).any(|n| n[0] == n[1]) {
        return None;
    }
    let others = (flags & !FLAG_ACTIVE).to_string();
    let mut properties: Vec<(&str, &str)> = fields
        .0
        .iter()
        .copied()
        .filter(|&(name, _)| {
            name == "Origin" || (name != "Active" && settings::firewall_rule_property(name))
        })
        .map(|(name, value)| (name, if name == "Flags" { &*others } else { value }))
        .collect();
    properties.sort_unstable();
    let encoded = serde_json::json!(properties).to_string();
    Some(State {
        rest: Sha256::digest(encoded.as_bytes()).into(),
        active,
        inbound_allow,
        outbound_allow,
    })
}

/// One event of a post that means something here.
struct Report<'a> {
    /// Its place in the post.
    at: usize,
    step: Step,
    /// Its time, if usable.
    time: Option<Ticks>,
    record: Option<u64>,
    /// Whether it warns if the history of the rules does not count it.
    warns: bool,
    fields: Vec<(&'a str, &'a str)>,
}

/// One rule event in its place.
struct Event<'a> {
    operation: RuleOperation,
    fields: Fields<'a>,
    time: Ticks,
    record: u64,
    place: Place,
    warns: bool,
}

/// What a post holds of this.
struct Read<'a> {
    reports: Vec<Report<'a>>,
    /// Whether an event may be missing that no report tells of.
    missing: bool,
    /// When a loss was that has no usable time of its own ([`loss::bound`]),
    /// worked out only where there may be one.
    undated: Option<Ticks>,
}

/// Whether an event of this kind warns but for its rule's history: the same
/// before a post is decided and once it is stored, whatever was decided here.
const fn warns(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::FirewallChanged | Kind::FirewallRestored | Kind::FirewallReplaced
    )
}

/// Reads what each event is and says, and of the kind it was given only
/// [`warns`], so a post reads the same before it is decided and once it is
/// stored. None if it moves nothing here.
fn read<'a>(verdicts: &[Verdict], body: &'a Body, arrival: Ticks) -> Option<Read<'a>> {
    let relevant = |v: &Verdict| match v {
        // An event that could not be judged may have been any.
        Verdict::Malformed => true,
        Verdict::New(f) => matches!(f.channel.as_str(), FIREWALL_CHANNEL | SENDER | SYSTEM),
        Verdict::Known => false,
    };
    // A post without a verdict may hold no list to give one.
    if !verdicts.is_empty() && !verdicts.iter().any(relevant) {
        return None;
    }
    let events = body.events();
    let reports: Vec<Report<'_>> = verdicts
        .iter()
        .enumerate()
        .filter(|(_, v)| relevant(v))
        .filter_map(|(at, v)| {
            let (Verdict::New(f), Some(event)) = (v, events.get(at)) else {
                return None;
            };
            let fields: Vec<_> = crate::rules::event_fields(event).collect();
            Some(Report {
                at,
                step: step(f, Fields(&fields))?,
                time: loss::usable(crate::dedup::event_time(events, at), arrival),
                record: event.get("record").and_then(serde_json::Value::as_u64),
                warns: warns(f.kind),
                fields,
            })
        })
        .collect();
    let malformed = verdicts.iter().any(|v| matches!(v, Verdict::Malformed));
    let missing = malformed || loss::unlisted(body.object());
    if !missing && reports.is_empty() {
        return None;
    }
    let undated = (missing || reports.iter().any(|r| r.time.is_none()))
        .then(|| loss::bound(body.object(), arrival));
    Some(Read {
        reports,
        missing,
        undated,
    })
}

impl Firewall {
    /// What the events of a post that arrives at `arrival`, to be stored as
    /// frame `seq`, are by what the host's rules were.
    pub(crate) fn judge(
        &self,
        verdicts: &[Verdict],
        body: &Body,
        (arrival, seq): (Ticks, u64),
    ) -> Judged {
        read(verdicts, body, arrival)
            .map_or_else(Judged::default, |post| self.clone().advance(post, seq))
    }

    /// Takes in an events post stored as frame `seq` that arrived at
    /// `arrival`. It moves the memory as [`Self::judge`] did a copy, whose
    /// answer is stored.
    pub(crate) fn take(&mut self, verdicts: &[Verdict], body: &Body, (arrival, seq): (Ticks, u64)) {
        if let Some(post) = read(verdicts, body, arrival) {
            self.advance(post, seq);
        }
    }

    /// Takes in a post's reports in the order listed.
    fn advance(&mut self, post: Read<'_>, seq: u64) -> Judged {
        let mut out = Judged::default();
        // When the latest event that may be missing was, if one may be.
        let mut hole = post.undated.filter(|_| post.missing);
        let mut lose = |time: Option<Ticks>| {
            hole = hole.max(time.or(post.undated));
        };
        let mut marked: Vec<String> = Vec::new();
        let mut late = false;
        for r in post.reports {
            let fields = Fields(&r.fields);
            match r.step {
                Step::Lost { restarted } => {
                    lose(r.time);
                    if restarted {
                        self.record = None;
                    }
                    self.time = self.time.max(r.time);
                }
                Step::Rule(operation) => {
                    // Seen protected by any of the post's events, whatever its
                    // place: a delete of it ends that only if nothing is lost.
                    // An event with several IDs marks each.
                    let named = settings::protected_rule(fields);
                    let ids = fields.all("RuleId").filter(|id| !id.is_empty());
                    marked.extend(
                        ids.filter(|&id| named || self.rules.get(id).is_some_and(|r| r.protected))
                            .map(str::to_owned),
                    );
                    let (record, time) = match self.order(r.time, r.record) {
                        Order::Next(record, time) => (record, time),
                        Order::Late(record) => {
                            late = true;
                            if self.late(operation, fields, record).is_err() {
                                lose(r.time);
                            }
                            continue;
                        }
                        Order::Broken => {
                            lose(r.time);
                            continue;
                        }
                    };
                    let event = Event {
                        operation,
                        fields,
                        time,
                        record,
                        place: (seq, r.at),
                        warns: r.warns,
                    };
                    if self.rule(&event, &mut out).is_err() {
                        lose(Some(time));
                    }
                }
            }
        }
        if hole.is_some() {
            self.floor = self.floor.max(self.time).max(hole);
            // The hole may lie before an event judged above, wherever in the
            // post it was found.
            self.forget(marked);
            return Judged::default();
        }
        if late {
            // What came before it was judged without it.
            return Judged::default();
        }
        let waits = self.deleted.iter().filter(|d| d.place.0 == seq);
        out.waits = waits.filter(|d| d.waits()).map(|d| d.place.1).collect();
        out
    }

    /// Forgets what every rule was. A protected rule stays known as one, and
    /// so do those `marked`.
    fn forget(&mut self, marked: Vec<String>) {
        self.deleted.clear();
        self.places.clear();
        self.below = None;
        self.rules.retain(|_, r| {
            r.state = None;
            r.protected
        });
        self.rules.extend(marked.into_iter().map(|id| {
            let rule = Rule {
                state: None,
                protected: true,
                record: 0,
            };
            (id, rule)
        }));
    }

    /// Where an event stands. The next one is later than all before it by its
    /// record and, within [`SLACK`], its time, which must be later than the
    /// last hole without any; the marks move on either way. A late one has
    /// records on both sides, and with it in its place every time is still as
    /// it would have to be had all come in order: a log that began again, or a
    /// clock set back, does not pass for a post that came late.
    fn order(&mut self, time: Option<Ticks>, record: Option<u64>) -> Order {
        let last = self.record;
        let latest = self.time;
        self.record = last.max(record);
        self.time = latest.max(time);
        let (Some(time), Some(record)) = (time, record) else {
            return Order::Broken;
        };
        if Some(time) <= self.floor {
            return Order::Broken;
        }
        let follows = |t: Ticks, before: Ticks| t >= before.saturating_sub(SLACK);
        let order = if last.is_none_or(|last| record > last) {
            if latest.is_some_and(|latest| !follows(time, latest)) {
                return Order::Broken;
            }
            Order::Next(record, time)
        } else {
            let before = self.places.range(..record).map(|p| *p.1).max();
            let after = self.places.range(record..).map(|p| *p.1).min();
            let between = before.is_some_and(|t| follows(time, t))
                && self.below.is_none_or(|t| follows(time, t))
                && after.is_some_and(|t| follows(t, time));
            if !between || self.places.contains_key(&record) {
                return Order::Broken;
            }
            Order::Late(record)
        };
        self.places.insert(record, time);
        if self.places.len() > PLACES {
            self.below = self.below.max(self.places.pop_first().map(|p| p.1));
        }
        order
    }

    /// Takes in a late rule event. It says nothing of a rule reported since,
    /// and of any other only that what is known of it is out of date. No
    /// deletion of the rule is answered any more, since it may not have been
    /// of the rule remembered. An error if it does not say which rule it is
    /// about.
    fn late(
        &mut self,
        operation: RuleOperation,
        fields: Fields<'_>,
        record: u64,
    ) -> Result<(), ()> {
        let id = rule_id(fields)?;
        self.deleted.retain(|d| d.rule != id);
        let named = settings::protected_rule(fields);
        if let Some(rule) = self.rules.get_mut(id) {
            rule.protected |= named;
            if rule.record > record {
                return Ok(());
            }
            rule.state = None;
            rule.record = record;
            if operation == RuleOperation::Deleted && !rule.protected {
                self.rules.remove(id);
            }
        } else if operation != RuleOperation::Deleted {
            let rule = Rule {
                state: None,
                protected: named,
                record,
            };
            self.rules.insert(id.to_owned(), rule);
        }
        Ok(())
    }

    /// Drops the deletions of `rule`, whose ID is named again, noting those
    /// of posts before `seq`.
    fn void(&mut self, rule: &str, seq: u64, out: &mut Judged) {
        self.deleted.retain(|d| {
            if d.rule == rule && d.place.0 != seq {
                out.voided.push(d.place);
            }
            d.rule != rule
        });
    }

    /// The deletion that `event`, an add that leaves rule `id` as `new`, puts
    /// back or replaces, taken out, and what that makes of the add.
    fn answered(&mut self, event: &Event<'_>, id: &str, new: State) -> Option<(Deletion, Kind)> {
        let writer = writer(event.fields)?;
        let near = |d: &Deletion| {
            (0..=RESTORE).contains(&event.time.saturating_sub(d.time)) && d.writer == writer
        };
        // Prefer the deletion this add will void anyway.
        let first = |fits: &dyn Fn(&Deletion) -> bool| {
            let fitting = self.deleted.iter().enumerate().filter(|(_, d)| fits(d));
            let first = fitting.min_by_key(|(_, d)| d.rule != id);
            first.map(|(at, _)| at)
        };
        if let Some(at) = first(&|d| near(d) && d.state == Some(new)) {
            return Some((self.deleted.remove(at), Kind::FirewallRestored));
        }
        // Not one that warns of nothing, and not the ID of a rule that was
        // known: that one came back as another.
        let name = name(event.fields).filter(|_| event.warns)?;
        if self
            .deleted
            .iter()
            .any(|d| d.rule == id && d.state.is_some())
        {
            return None;
        }
        let at = first(&|d| near(d) && d.state.is_none() && d.name.as_deref() == Some(name))?;
        Some((self.deleted.remove(at), Kind::FirewallReplaced))
    }

    /// Takes in one rule event in its place; an error if it does not say
    /// which rule it is about.
    fn rule(&mut self, event: &Event<'_>, out: &mut Judged) -> Result<(), ()> {
        let &Event {
            operation,
            fields,
            time,
            record,
            place,
            ..
        } = event;
        let (seq, at) = place;
        let id = rule_id(fields)?;
        // The next record may be earlier by SLACK. Keep the deletion
        // that much longer. The add itself must still be within RESTORE.
        self.deleted
            .retain(|d| time.saturating_sub(d.time) <= RESTORE + SLACK);
        let before = self.rules.remove(id);
        let protected =
            settings::protected_rule(fields) || before.as_ref().is_some_and(|r| r.protected);
        if operation == RuleOperation::Deleted {
            self.void(id, seq, out);
            if protected {
                return Ok(());
            }
            let state = before.and_then(|r| r.state);
            let name = name(fields).map(str::to_owned);
            if let Some(writer) = writer(fields)
                && (state.is_some() || name.is_some())
            {
                self.deleted.push(Deletion {
                    rule: id.to_owned(),
                    state,
                    name,
                    writer: writer.to_owned(),
                    time,
                    place,
                });
            }
            if state.is_some_and(|s| s.inbound_allow) {
                out.kinds.push((at, Kind::FirewallNarrowed));
            }
            return Ok(());
        }
        let state = state(fields);
        let kind = match (state, &before) {
            _ if protected => None,
            // Added where none is known: is it one just deleted?
            (Some(new), None) if operation == RuleOperation::Added => {
                self.answered(event, id, new).map(|(deletion, kind)| {
                    if deletion.undoable() {
                        if deletion.place.0 == seq {
                            out.kinds.push((deletion.place.1, Kind::FirewallUndone));
                        } else {
                            out.undone.push((deletion.place, time));
                        }
                    }
                    kind
                })
            }
            (
                Some(new),
                Some(Rule {
                    state: Some(old), ..
                }),
            ) if operation == RuleOperation::Changed => {
                let disabled = old.active && !new.active && old.rest == new.rest;
                (disabled && old.inbound_allow).then_some(Kind::FirewallNarrowed)
            }
            _ => None,
        };
        out.kinds.extend(kind.map(|k| (at, k)));
        // Reuse voids the old deletion even when another rule matched.
        self.void(id, seq, out);
        let rule = Rule {
            state,
            protected,
            record,
        };
        self.rules.insert(id.to_owned(), rule);
        Ok(())
    }
}

/// The one rule a rule event is about; an error if it does not name one.
fn rule_id(fields: Fields<'_>) -> Result<&str, ()> {
    let id = fields.one("RuleId").ok();
    id.filter(|r| !r.is_empty()).ok_or(())
}

/// The one program that says it wrote a rule event as SYSTEM.
fn writer(fields: Fields<'_>) -> Option<&str> {
    let writer = fields.one("ModifyingApplication").ok()?;
    (!writer.is_empty() && fields.one("ModifyingUser") == Ok(settings::SYSTEM_SID))
        .then_some(writer)
}

/// The one name a rule event gives its rule.
fn name(fields: Fields<'_>) -> Option<&str> {
    fields.one("RuleName").ok().filter(|n| !n.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "C:\\Program Files\\Agent\\agent.exe";
    const NETSH: &str = "C:\\Windows\\System32\\netsh.exe";
    const ADD: u64 = 2097;
    const CHANGE: u64 = 2099;
    const DELETE: u64 = 2006;
    const SECOND: Ticks = ticks_from_seconds(1);
    const NOON: Ticks = 1_000_000 * SECOND;

    type Pairs = Vec<(&'static str, &'static str)>;

    /// A rule as an add or a change reports it, with `edits` applied.
    fn rule(id: &'static str, edits: &[(&'static str, &'static str)]) -> Pairs {
        let mut pairs = vec![
            ("RuleId", id),
            ("RuleName", "Agent"),
            ("Origin", "1"),
            ("ApplicationPath", APP),
            ("ServiceName", ""),
            ("Direction", "1"),
            ("LocalPorts", "41200"),
            ("Action", "3"),
            ("Flags", "5"),
            ("Active", "1"),
            ("ModifyingUser", "S-1-5-18"),
            ("ModifyingApplication", NETSH),
            ("RuleStatus", "65536"),
        ];
        for &(name, value) in edits {
            match pairs.iter_mut().find(|p| p.0 == name) {
                Some(p) => p.1 = value,
                None => pairs.push((name, value)),
            }
        }
        pairs
    }

    fn gone(id: &'static str) -> Pairs {
        vec![
            ("RuleId", id),
            ("RuleName", "Agent"),
            ("ModifyingUser", "S-1-5-18"),
            ("ModifyingApplication", NETSH),
        ]
    }

    const OFF: [(&str, &str); 2] = [("Active", "0"), ("Flags", "4")];

    /// An event as (channel, provider, id, record, ticks after noon, fields).
    type Event = (&'static str, &'static str, u64, u64, Ticks, Pairs);

    fn fw(id: u64, record: u64, at: i64, fields: Pairs) -> Event {
        fw_ticks(id, record, at * SECOND, fields)
    }

    fn fw_ticks(id: u64, record: u64, at: Ticks, fields: Pairs) -> Event {
        (FIREWALL_CHANNEL, FIREWALL_PROVIDER, id, record, at, fields)
    }

    /// One post's new events, an hour after noon.
    fn post(memory: &mut Firewall, events: Vec<Event>) -> Vec<(usize, Kind)> {
        let mut kinds = judged(memory, 1, events).kinds;
        kinds.sort_unstable_by_key(|k| k.0);
        kinds
    }

    /// All that is judged of one stored as frame `seq`.
    fn judged(memory: &mut Firewall, seq: u64, events: Vec<Event>) -> Judged {
        let mut verdicts = Vec::new();
        let mut list = Vec::new();
        for (channel, provider, id, record, at, fields) in events {
            verdicts.push(Verdict::New(EventFacts {
                identity: [0; 32],
                kind: Kind::FirewallChanged,
                threat: None,
                channel: channel.to_owned(),
                provider: provider.to_owned(),
                id,
            }));
            list.push(serde_json::json!({
                "record": record, "fields": fields,
                "time": crate::time::rfc3339(NOON + at),
            }));
        }
        let body = Body::from(
            serde_json::json!({ "events": list })
                .to_string()
                .into_bytes(),
        );
        let arrival = NOON + crate::time::TICKS_PER_HOUR;
        let judged = memory.judge(&verdicts, &body, (arrival, seq));
        memory.take(&verdicts, &body, (arrival, seq));
        judged
    }

    /// Each event in a post of its own: what each was judged.
    fn each(events: Vec<Event>) -> Vec<Option<Kind>> {
        let mut memory = Firewall::default();
        events
            .into_iter()
            .zip(1..)
            .map(|(e, seq)| {
                let kinds = judged(&mut memory, seq, vec![e]).kinds;
                kinds.first().map(|r| r.1)
            })
            .collect()
    }

    const NARROWED: Option<Kind> = Some(Kind::FirewallNarrowed);
    const RESTORED: Option<Kind> = Some(Kind::FirewallRestored);

    #[test]
    fn a_rule_put_back_as_it_was_is_routine_once() {
        let events = || {
            vec![
                fw(ADD, 1, 0, rule("a", &[])),
                fw(DELETE, 2, 60, gone("a")),
                fw(ADD, 3, 61, rule("b", &[])),
                // The one deletion is spent.
                fw(ADD, 4, 62, rule("c", &[])),
            ]
        };
        let expected = vec![None, NARROWED, RESTORED, None];
        assert_eq!(each(events()), expected);
        // The same whether they come in one post or four.
        assert_eq!(
            post(&mut Firewall::default(), events()),
            vec![(1, Kind::FirewallNarrowed), (2, Kind::FirewallRestored)]
        );
        // Under its own ID too.
        let same = vec![
            fw(ADD, 1, 0, rule("a", &[])),
            fw(DELETE, 2, 60, gone("a")),
            fw(ADD, 3, 61, rule("a", &[])),
        ];
        assert_eq!(each(same), vec![None, NARROWED, RESTORED]);
    }

    #[test]
    fn a_put_back_can_reuse_another_deleted_rules_id() {
        for (other, last) in [(&[("LocalPorts", "41201")][..], None), (&[], RESTORED)] {
            let events = vec![
                fw(ADD, 1, 0, rule("a", &[])),
                fw(ADD, 2, 1, rule("b", other)),
                fw(DELETE, 3, 2, gone("a")),
                fw(DELETE, 4, 3, gone("b")),
                fw(ADD, 5, 4, rule("b", &[])),
                // Reuse voids B's deletion. If both matched, A is still available.
                fw(ADD, 6, 5, rule("c", other)),
            ];
            assert_eq!(
                each(events),
                vec![None, None, NARROWED, NARROWED, RESTORED, last]
            );
        }
    }

    #[test]
    fn a_clock_reversal_keeps_the_deletion_without_extending_the_window() {
        for (at, expected) in [(600 * SECOND, RESTORED), (600 * SECOND + 1, None)] {
            let events = vec![
                fw(ADD, 1, -1, rule("a", &[])),
                fw(DELETE, 2, 0, gone("a")),
                fw_ticks(CHANGE, 3, 600 * SECOND + SECOND / 2, rule("z", &[])),
                fw_ticks(ADD, 4, at, rule("a", &[])),
            ];
            assert_eq!(each(events), vec![None, NARROWED, None, expected]);
        }
    }

    #[test]
    fn a_rule_put_back_otherwise_warns() {
        let user = [("ModifyingUser", "S-1-5-21-1-2-3-1001")];
        for (at, edits) in [
            (661, &[][..]),
            // Dated before the delete it would undo.
            (59, &[]),
            (61, &[("LocalPorts", "41201")][..]),
            (61, &[("ApplicationPath", "C:\\x.exe")]),
            (61, &[("Origin", "2")]),
            (61, &[("RuleName", "Other")]),
            (61, &OFF),
            (61, &[("ModifyingApplication", APP)]),
            (61, &user),
            (61, &[("Policy", "new")]),
        ] {
            let events = vec![
                fw(ADD, 1, 0, rule("a", &[])),
                fw(DELETE, 2, 60, gone("a")),
                fw(ADD, 3, at, rule("b", edits)),
            ];
            assert_eq!(each(events), vec![None, NARROWED, None], "{edits:?}");
        }
        // Deleted by a person: the same person's add warns too.
        let mut by_hand = gone("a");
        by_hand[2] = user[0];
        let events = vec![
            fw(ADD, 1, 0, rule("a", &[])),
            fw(DELETE, 2, 60, by_hand),
            fw(ADD, 3, 61, rule("b", &user)),
        ];
        assert_eq!(each(events), vec![None, NARROWED, None]);
        // The deleted rule turns out to be there, or the new ID to be taken.
        for (between, last) in [
            (fw(CHANGE, 3, 61, rule("a", &[("Action", "2")])), None),
            // Of the second delete it is not known what it deleted.
            (fw(DELETE, 3, 61, gone("a")), Some(Kind::FirewallReplaced)),
            (fw(ADD, 3, 61, rule("b", &[("Action", "2")])), None),
        ] {
            let events = vec![
                fw(ADD, 1, 0, rule("a", &[])),
                fw(DELETE, 2, 60, gone("a")),
                between,
                fw(ADD, 4, 62, rule("b", &[])),
            ];
            assert_eq!(each(events), vec![None, NARROWED, None, last]);
        }
    }

    #[test]
    fn only_closing_a_known_inbound_allow_narrows() {
        let judged = |first: &[(&'static str, &'static str)], second: Event| {
            each(vec![fw(ADD, 1, 0, rule("a", first)), second])[1]
        };
        let off = |edits: &[(&'static str, &'static str)]| {
            let all: Vec<_> = OFF.iter().chain(edits).copied().collect();
            fw(CHANGE, 2, 60, rule("a", &all))
        };
        assert_eq!(judged(&[], off(&[])), NARROWED);
        assert_eq!(judged(&[], fw(DELETE, 2, 60, gone("a"))), NARROWED);
        assert_eq!(judged(&OFF, fw(CHANGE, 2, 60, rule("a", &[]))), None);
        for (first, second) in [
            // A block turned into a disabled allow is no closing.
            (&[("Action", "2")][..], off(&[])),
            (&[("Action", "2")], off(&[("Action", "2")])),
            (&[("Action", "2")], fw(DELETE, 2, 60, gone("a"))),
            (&[("Action", "1")], fw(DELETE, 2, 60, gone("a"))),
            (&[("Direction", "2")], fw(DELETE, 2, 60, gone("a"))),
            // Another property with it, or another bit of `Flags`.
            (&[], off(&[("RemoteAddresses", "*")])),
            (&[], off(&[("Flags", "0")])),
            (&[], off(&[("Flags", "5")])),
            // Nothing was enabled, or its state could not be read.
            (&OFF, off(&[])),
            (&[("Active", "2")], off(&[])),
            (&[("Flags", "x")], fw(DELETE, 2, 60, gone("a"))),
        ] {
            assert_eq!(judged(first, second), None, "{first:?}");
        }
        // Never reported before.
        assert_eq!(each(vec![off(&[])]), vec![None]);
        // A field twice is no state, and replaces the one before.
        for field in [("Action", "2"), ("ModifyingUser", "S-1-5-18")] {
            let mut twice = rule("a", &[]);
            twice.push(field);
            let events = vec![
                fw(ADD, 1, 0, rule("a", &[])),
                fw(CHANGE, 2, 1, twice),
                fw(DELETE, 3, 2, gone("a")),
            ];
            assert_eq!(each(events), vec![None; 3], "{field:?}");
        }
    }

    #[test]
    fn a_protected_rule_stays_one_until_it_is_deleted() {
        for mark in [
            ("ServiceName", "windefend"),
            ("RuleName", "IPBan_Block_0"),
            ("RuleName", "IPBan_EmergingThreats_0"),
        ] {
            let mut twice = rule("a", &[]);
            twice.push(("Action", "3"));
            let events = vec![
                fw(ADD, 1, 0, rule("a", &[mark])),
                fw(CHANGE, 2, 1, twice),
                fw(CHANGE, 3, 2, rule("a", &[])),
                // Forgotten, but for the mark.
                (
                    SENDER,
                    SENDER,
                    5,
                    0,
                    3 * SECOND,
                    vec![("channel", FIREWALL_CHANNEL)],
                ),
                fw(CHANGE, 5, 4, rule("a", &[])),
                fw(DELETE, 6, 5, gone("a")),
                fw(ADD, 7, 6, rule("a", &[])),
                fw(DELETE, 8, 7, gone("a")),
            ];
            let mut expected = vec![None; 7];
            expected.push(NARROWED);
            assert_eq!(each(events), expected, "{mark:?}");
        }
    }

    /// A protected rule is known as one even from an event that is out of
    /// order, and a delete that may be old does not end it.
    #[test]
    fn a_protected_rule_outlives_lost_history() {
        let guard = [("ServiceName", "WinDefend")];
        let clear = || {
            let fields = vec![("Channel", FIREWALL_CHANNEL)];
            (SYSTEM, EVENTLOG_PROVIDER, 104, 9, SECOND, fields)
        };
        let after = || {
            vec![
                fw(CHANGE, 101, 3, rule("a", &[])),
                fw(DELETE, 102, 4, gone("a")),
            ]
        };
        for first in [
            // An old change names the family.
            vec![
                vec![fw(ADD, 100, 0, rule("a", &[]))],
                vec![fw(CHANGE, 99, 1, rule("a", &guard))],
            ],
            // One that does not say once which rule it is about.
            vec![vec![fw(ADD, 100, 1, {
                let mut twice = rule("a", &guard);
                twice.push(("RuleId", "a"));
                twice
            })]],
            // A delete beside a clear, perhaps from before the add.
            vec![
                vec![fw(ADD, 100, 1, rule("a", &guard))],
                vec![clear(), fw(DELETE, 98, 1, gone("a"))],
            ],
        ] {
            let mut memory = Firewall::default();
            for events in first
                .into_iter()
                .chain(after().into_iter().map(|e| vec![e]))
            {
                assert_eq!(post(&mut memory, events), vec![]);
            }
        }
    }

    #[test]
    fn lost_history_forgets_every_rule() {
        let named = vec![("channel", FIREWALL_CHANNEL)];
        let other = vec![("channel", "Security")];
        let no_id = rule("", &[]);
        for (event, forgets) in [
            ((SENDER, SENDER, 1, 0, 30 * SECOND, named.clone()), true),
            ((SENDER, SENDER, 1, 0, 30 * SECOND, Vec::new()), true),
            ((SENDER, SENDER, 5, 0, 30 * SECOND, named.clone()), true),
            // About no channel it names: an empty or a repeated one.
            (
                (SENDER, SENDER, 1, 0, 30 * SECOND, vec![("channel", "")]),
                true,
            ),
            (
                (SENDER, SENDER, 5, 0, 30 * SECOND, vec![("channel", "")]),
                true,
            ),
            (
                (
                    SENDER,
                    SENDER,
                    5,
                    0,
                    30 * SECOND,
                    [other.clone(), other.clone()].concat(),
                ),
                true,
            ),
            (
                (
                    SYSTEM,
                    EVENTLOG_PROVIDER,
                    104,
                    9,
                    30 * SECOND,
                    vec![("Channel", "")],
                ),
                true,
            ),
            (
                (
                    SYSTEM,
                    EVENTLOG_PROVIDER,
                    104,
                    9,
                    30 * SECOND,
                    vec![("Channel", FIREWALL_CHANNEL)],
                ),
                true,
            ),
            // A number kvakk does not know.
            (fw(2101, 2, 30, Vec::new()), true),
            (fw(CHANGE, 2, 30, no_id), true),
            // An old event, a clock set back, and a date to come.
            (fw(CHANGE, 1, 30, rule("z", &[])), true),
            (fw(CHANGE, 2, -30, rule("z", &[])), true),
            (
                fw(
                    CHANGE,
                    2,
                    crate::time::SECONDS_PER_HOUR + 121,
                    rule("z", &[]),
                ),
                true,
            ),
            ((SENDER, SENDER, 1, 0, 30 * SECOND, other.clone()), false),
            ((SENDER, SENDER, 5, 0, 30 * SECOND, other), false),
            ((SENDER, SENDER, 2, 0, 30 * SECOND, named), false),
            (
                (
                    SYSTEM,
                    EVENTLOG_PROVIDER,
                    104,
                    9,
                    30 * SECOND,
                    vec![("Channel", "Application")],
                ),
                false,
            ),
            (fw(2003, 2, 30, Vec::new()), false),
            (fw(2082, 2, 30, Vec::new()), false),
            // Records written at once may be stamped out of order.
            (fw(CHANGE, 2, -1, rule("z", &[])), false),
        ] {
            let about = format!("{} {}", event.0, event.2);
            let first = fw(ADD, 1, 0, rule("a", &[]));
            let last = fw(DELETE, 3, 60, gone("a"));
            let expected = (!forgets).then_some(Kind::FirewallNarrowed);
            let apart = each(vec![first, event.clone(), last]);
            assert_eq!(apart, vec![None, None, expected], "{about}");
            // Wherever in the post the hole shows, it grants nothing.
            let mut memory = Firewall::default();
            post(&mut memory, vec![fw(ADD, 1, 0, rule("a", &[]))]);
            let together = post(
                &mut memory,
                vec![fw(DELETE, 3, 60, gone("a")), event.clone()],
            );
            if forgets {
                assert_eq!(together, vec![], "{about}");
            }
        }
    }

    /// All rules of a store deleted, or a reset, may have ended any rule;
    /// but the service's own store at its start, and a setting, end none.
    #[test]
    fn a_wipe_forgets_every_rule_but_for_the_services_own() {
        let clear = |store: &'static str| {
            vec![
                ("Store Type", store),
                (
                    "ModifyingUser",
                    "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052",
                ),
                ("ModifyingApplication", settings::SVCHOST),
            ]
        };
        for (id, fields, forgets) in [
            (2033, clear("2"), true),
            (2059, clear("2"), true),
            (2059, Vec::new(), true),
            (2032, Vec::new(), true),
            (2060, Vec::new(), true),
            (2033, clear("12"), false),
            (2059, clear("12"), false),
            (2002, Vec::new(), false),
            (2083, Vec::new(), false),
        ] {
            let judged = each(vec![
                fw(ADD, 1, 0, rule("a", &[])),
                fw(ADD, 2, 1, rule("b", &[])),
                fw(DELETE, 3, 2, gone("b")),
                fw(id, 4, 30, fields),
                // Known no more, and no longer put back.
                fw(ADD, 5, 31, rule("b", &[])),
                fw(DELETE, 6, 60, gone("a")),
            ]);
            let (back, narrowed) = if forgets {
                (None, None)
            } else {
                (RESTORED, NARROWED)
            };
            let expected = vec![None, None, NARROWED, None, back, narrowed];
            assert_eq!(judged, expected, "{id}");
        }
    }

    #[test]
    fn what_the_receiver_missed_is_never_guessed() {
        // The clock is set back between an allow and its change to a block.
        let events = vec![
            fw(ADD, 100, 600, rule("a", &[])),
            fw(CHANGE, 101, 480, rule("a", &[("Action", "2")])),
            fw(DELETE, 102, 660, gone("a")),
        ];
        assert_eq!(each(events), vec![None; 3]);
        // A late report of a skipped record does not let older ones teach.
        let events = vec![
            fw(CHANGE, 120, 120, rule("a", &[("Action", "2")])),
            (
                SENDER,
                SENDER,
                5,
                0,
                TICKS_PER_MINUTE,
                vec![("channel", FIREWALL_CHANNEL)],
            ),
            fw(CHANGE, 115, 90, rule("a", &[])),
            fw(DELETE, 130, 180, gone("a")),
        ];
        assert_eq!(each(events), vec![None; 4]);
        // Records count from one again after a clear.
        let events = vec![
            fw(ADD, 300, 0, rule("a", &[])),
            (
                SYSTEM,
                EVENTLOG_PROVIDER,
                104,
                7,
                SECOND,
                vec![("Channel", FIREWALL_CHANNEL)],
            ),
            fw(ADD, 2, 2, rule("b", &[])),
            fw(DELETE, 3, 3, gone("b")),
            fw(DELETE, 4, 4, gone("a")),
        ];
        assert_eq!(each(events), vec![None, None, None, NARROWED, None]);
        // An event of the post that content refused could have been any.
        let mut memory = Firewall::default();
        post(&mut memory, vec![fw(ADD, 1, 0, rule("a", &[]))]);
        memory.take(&[Verdict::Malformed], &b"{}".to_vec().into(), (NOON, 1));
        assert_eq!(post(&mut memory, vec![fw(DELETE, 2, 1, gone("a"))]), vec![]);
    }

    /// A rule reported before the hole, or at its very time, may arrive
    /// after it, its change to something else being what is missing.
    #[test]
    fn a_report_from_before_a_hole_says_nothing_of_a_rule() {
        let sent = crate::time::rfc3339(NOON);
        let unread = serde_json::json!({"sent": sent, "events": [{}]});
        let unlisted = serde_json::json!({"sent": sent});
        for (verdicts, body) in [(vec![Verdict::Malformed], unread), (vec![], unlisted)] {
            for (at, expected) in [
                (-30 * SECOND, None),
                // Within what records written at once may be out of order.
                (-SECOND / 2, None),
                (0, None),
                (1, NARROWED),
            ] {
                let mut memory = Firewall::default();
                let body = body.to_string().into_bytes().into();
                memory.take(&verdicts, &body, (NOON + SECOND, 1));
                let add = fw_ticks(ADD, 3, at, rule("a", &[]));
                assert_eq!(post(&mut memory, vec![add]), vec![]);
                let judged = post(&mut memory, vec![fw(DELETE, 5, 2, gone("a"))]);
                assert_eq!(judged.first().map(|r| r.1), expected, "{at}");
            }
        }
        // So with a hole that has a time of its own.
        let hole = vec![("channel", FIREWALL_CHANNEL)];
        let events = vec![
            (SENDER, SENDER, 1, 0, SECOND, hole),
            fw_ticks(ADD, 3, SECOND / 2, rule("a", &[])),
            fw(DELETE, 5, 2, gone("a")),
        ];
        assert_eq!(each(events), vec![None; 3]);
    }

    const MSI: &str = "C:\\Windows\\System32\\msiexec.exe";
    const OUT: (&str, &str) = ("Direction", "2");
    const UNDONE: Kind = Kind::FirewallUndone;
    const REPLACED: Kind = Kind::FirewallReplaced;

    /// A delete of a rule by `writer`.
    fn gone_by(id: &'static str, writer: &'static str) -> Pairs {
        let mut pairs = gone(id);
        pairs[3].1 = writer;
        pairs
    }

    #[test]
    fn a_known_outbound_allow_rule_waits_to_be_put_back() {
        // In one post both are routine.
        let known = || {
            let mut memory = Firewall::default();
            post(&mut memory, vec![fw(ADD, 1, 0, rule("a", &[OUT]))]);
            memory
        };
        let back = |at| fw(ADD, 3, at, rule("b", &[OUT]));
        let one = judged(
            &mut known(),
            2,
            vec![fw(DELETE, 2, 60, gone("a")), back(61)],
        );
        assert_eq!(one.kinds, vec![(0, UNDONE), (1, Kind::FirewallRestored)]);
        assert!(one.waits.is_empty() && one.undone.is_empty() && one.voided.is_empty());
        // In two the delete waits, whoever wrote it, and the add names it.
        let mut memory = known();
        let first = judged(&mut memory, 2, vec![fw(DELETE, 2, 60, gone("a"))]);
        assert_eq!((first.kinds, first.waits), (vec![], vec![0]));
        let then = judged(&mut memory, 3, vec![back(61)]);
        assert_eq!(then.kinds, vec![(0, Kind::FirewallRestored)]);
        assert_eq!(then.undone, vec![((2, 0), NOON + 61 * SECOND)]);
        // Too late, or as another rule, it answers nothing.
        for event in [
            back(661),
            fw(ADD, 3, 61, rule("b", &[OUT, ("Action", "2")])),
        ] {
            let mut memory = known();
            judged(&mut memory, 2, vec![fw(DELETE, 2, 60, gone("a"))]);
            let then = judged(&mut memory, 3, vec![event]);
            assert!(then.kinds.is_empty() && then.undone.is_empty());
        }
        // Its ID back as another rule, or deleted again: no answer can come.
        for event in [
            fw(ADD, 3, 61, rule("a", &[OUT, ("LocalPorts", "1")])),
            fw(DELETE, 3, 61, gone("a")),
        ] {
            let mut memory = known();
            judged(&mut memory, 2, vec![fw(DELETE, 2, 60, gone("a"))]);
            let then = judged(&mut memory, 3, vec![event]);
            assert_eq!(then.voided, vec![(2, 0)]);
            assert!(then.kinds.is_empty() && then.undone.is_empty());
        }
    }

    /// A block rule or a bypass deleted warns at once, put back or not, and so
    /// does an outbound allow rule that a user deletes.
    #[test]
    fn a_delete_that_opens_something_never_waits() {
        for edits in [
            &[("Action", "2")][..],
            &[("Action", "1")],
            &[OUT, ("Action", "2")],
            &[OUT, ("Action", "1")],
        ] {
            let mut memory = Firewall::default();
            post(&mut memory, vec![fw(ADD, 1, 0, rule("a", edits))]);
            let events = vec![
                fw(DELETE, 2, 60, gone_by("a", MSI)),
                fw(ADD, 3, 61, rule("b", edits)),
            ];
            let one = judged(&mut memory.clone(), 2, events);
            assert!(one.kinds.is_empty() && one.waits.is_empty(), "{edits:?}");
            let one = judged(&mut memory, 2, vec![fw(DELETE, 2, 60, gone_by("a", MSI))]);
            assert!(one.kinds.is_empty() && one.waits.is_empty(), "{edits:?}");
        }
        let mut memory = Firewall::default();
        post(&mut memory, vec![fw(ADD, 1, 0, rule("a", &[OUT]))]);
        let mut by_hand = gone("a");
        by_hand[2].1 = "S-1-5-21-1-2-3-1001";
        let one = judged(&mut memory, 2, vec![fw(DELETE, 2, 60, by_hand)]);
        assert!(one.kinds.is_empty() && one.waits.is_empty());
    }

    #[test]
    fn a_rule_never_reported_is_replaced_with_one_warning() {
        let by = |writer| [("ModifyingApplication", writer)];
        // In one post, and in two, each delete for one add.
        let events = |writer| {
            vec![
                fw(DELETE, 1, 0, gone_by("a", writer)),
                fw(DELETE, 2, 1, gone_by("b", writer)),
                fw(ADD, 3, 2, rule("c", &by(writer))),
                fw(ADD, 4, 3, rule("d", &by(writer))),
                fw(ADD, 5, 4, rule("e", &by(writer))),
            ]
        };
        for writer in [MSI, APP, NETSH] {
            assert_eq!(
                post(&mut Firewall::default(), events(writer)),
                [(0, UNDONE), (1, UNDONE), (2, REPLACED), (3, REPLACED)]
            );
            let mut memory = Firewall::default();
            let (gone, back) = (events(writer), events(writer).split_off(2));
            let first = judged(&mut memory, 1, gone.into_iter().take(2).collect());
            // Only what is installed is trusted to put it back.
            let waits = if writer == NETSH { vec![] } else { vec![0, 1] };
            assert_eq!((first.kinds, first.waits), (vec![], waits));
            let then = judged(&mut memory, 2, back);
            assert_eq!(then.kinds, vec![(0, REPLACED), (1, REPLACED)]);
            let places: Vec<_> = then.undone.iter().map(|u| u.0).collect();
            assert_eq!(places, [(1, 0), (1, 1)]);
        }
        // Another name, program, user or time is a rule of its own.
        for (at, edits) in [
            (1, &[("RuleName", "Other")][..]),
            (1, &[("ModifyingApplication", APP)]),
            (1, &[("ModifyingUser", "S-1-5-21-1-2-3-1001")]),
            (1, &[("ServiceName", "WinDefend")]),
            (601, &[]),
        ] {
            let edits: Vec<_> = by(MSI).into_iter().chain(edits.iter().copied()).collect();
            let events = vec![
                fw(DELETE, 1, 0, gone_by("a", MSI)),
                fw(ADD, 2, at, rule("b", &edits)),
            ];
            assert_eq!(post(&mut Firewall::default(), events), vec![], "{edits:?}");
        }
        // A delete without a name says nothing of what would replace it.
        let events = vec![
            fw(
                DELETE,
                1,
                0,
                vec![("RuleId", "a"), ("ModifyingUser", "S-1-5-18"), by(MSI)[0]],
            ),
            fw(ADD, 2, 1, rule("b", &by(MSI))),
        ];
        let one = judged(&mut Firewall::default(), 1, events);
        assert!(one.kinds.is_empty() && one.waits.is_empty());
        // What was known came back as another: two warnings, as ever.
        let events = vec![
            fw(ADD, 1, 0, rule("a", &[OUT])),
            fw(DELETE, 2, 1, gone_by("a", MSI)),
            fw(DELETE, 3, 2, gone_by("b", MSI)),
            fw(ADD, 4, 3, rule("a", &by(MSI))),
        ];
        let one = judged(&mut Firewall::default(), 1, events);
        assert_eq!((one.kinds, one.waits), (vec![], vec![2]));
    }

    /// An exact match is preferred to one of the same name alone.
    #[test]
    fn a_known_rule_put_back_leaves_the_unknown_one_waiting() {
        let mut memory = Firewall::default();
        let msi = ("ModifyingApplication", MSI);
        post(&mut memory, vec![fw(ADD, 1, 0, rule("a", &[OUT, msi]))]);
        let events = vec![
            fw(DELETE, 2, 1, gone_by("x", MSI)),
            fw(DELETE, 3, 2, gone_by("a", MSI)),
            fw(ADD, 4, 3, rule("b", &[OUT, msi])),
        ];
        let one = judged(&mut memory, 2, events);
        assert_eq!(one.kinds, vec![(1, UNDONE), (2, Kind::FirewallRestored)]);
        assert_eq!(one.waits, vec![0]);
    }

    /// A post with a hole answers and holds nothing, and ends nothing.
    #[test]
    fn a_hole_leaves_every_delete_to_warn() {
        let hole = || {
            let named = vec![("channel", FIREWALL_CHANNEL)];
            (SENDER, SENDER, 1, 0, 3 * SECOND, named)
        };
        let mut memory = Firewall::default();
        judged(&mut memory, 1, vec![fw(DELETE, 1, 0, gone_by("a", MSI))]);
        let msi = [("ModifyingApplication", MSI)];
        let events = vec![
            fw(ADD, 2, 1, rule("b", &msi)),
            fw(DELETE, 3, 2, gone_by("c", MSI)),
            hole(),
        ];
        let one = judged(&mut memory, 2, events);
        assert!(one.kinds.is_empty() && one.waits.is_empty());
        assert!(one.undone.is_empty() && one.voided.is_empty());
        let later = judged(&mut memory, 3, vec![fw(ADD, 4, 4, rule("d", &msi))]);
        assert!(later.kinds.is_empty() && later.undone.is_empty());
    }

    /// A reboot whose first post fails and comes after the next one: the late
    /// post is granted nothing, but the rules reported since stay known, so
    /// the reboot after it is routine.
    #[test]
    fn a_late_post_forgets_only_the_rules_it_names() {
        let known = || {
            let mut memory = Firewall::default();
            let first = vec![fw(ADD, 1, 0, rule("a", &[])), fw(ADD, 2, 0, rule("z", &[]))];
            assert_eq!(post(&mut memory, first), vec![]);
            memory
        };
        // Back under a new ID, and under its own.
        for id in ["b", "a"] {
            let mut memory = known();
            assert_eq!(
                post(&mut memory, vec![fw(ADD, 11, 61, rule(id, &[]))]),
                vec![]
            );
            assert_eq!(
                post(&mut memory, vec![fw(DELETE, 10, 60, gone("a"))]),
                vec![]
            );
            let next = vec![
                fw(DELETE, 20, 120, gone(id)),
                fw(ADD, 21, 121, rule("c", &[])),
                fw(DELETE, 22, 122, gone("z")),
            ];
            assert_eq!(
                post(&mut memory, next),
                vec![
                    (0, Kind::FirewallNarrowed),
                    (1, Kind::FirewallRestored),
                    (2, Kind::FirewallNarrowed)
                ],
                "{id}"
            );
        }
        // What a late event says of a rule is not taken for its state, and one
        // it deletes is known no more.
        for late in [
            fw(CHANGE, 10, 60, rule("a", &[("Action", "2")])),
            fw(CHANGE, 10, 60, rule("a", &[])),
            fw(DELETE, 10, 60, gone("a")),
        ] {
            let mut memory = known();
            post(&mut memory, vec![fw(ADD, 11, 61, rule("y", &[]))]);
            // Beside one in order, which it leaves to warn too.
            let both = vec![late, fw(DELETE, 12, 62, gone("y"))];
            assert_eq!(post(&mut memory, both), vec![]);
            assert_eq!(
                post(&mut memory, vec![fw(DELETE, 20, 120, gone("a"))]),
                vec![]
            );
        }
        // A deletion of the rule it names is answered no more.
        let mut memory = known();
        post(&mut memory, vec![fw(DELETE, 11, 61, gone("a"))]);
        let late = fw(CHANGE, 10, 60, rule("a", &[("Action", "2")]));
        assert_eq!(post(&mut memory, vec![late]), vec![]);
        assert_eq!(
            post(&mut memory, vec![fw(ADD, 12, 62, rule("b", &[]))]),
            vec![]
        );
        // A protected rule is one from a late event on, and a late delete does
        // not end it.
        let mut memory = known();
        post(&mut memory, vec![fw(ADD, 12, 62, rule("y", &[]))]);
        let guard = rule("a", &[("ServiceName", "WinDefend")]);
        post(&mut memory, vec![fw(CHANGE, 10, 60, guard)]);
        post(&mut memory, vec![fw(DELETE, 11, 61, gone("a"))]);
        post(&mut memory, vec![fw(CHANGE, 13, 63, rule("a", &[]))]);
        assert_eq!(
            post(&mut memory, vec![fw(DELETE, 14, 64, gone("a"))]),
            vec![]
        );
    }

    /// Late is only what stands between two events as it would have in order.
    #[test]
    fn a_restarted_log_or_a_clock_set_back_is_no_late_post() {
        let add = |record, at, id| fw(ADD, record, at, rule(id, &[]));
        let counted = |events: Vec<Event>| {
            let mut memory = Firewall::default();
            for e in events {
                assert_eq!(post(&mut memory, vec![e]), vec![]);
            }
            let last = post(&mut memory, vec![fw(DELETE, 900, 900, gone("a"))]);
            !last.is_empty()
        };
        let first = || add(100, 0, "a");
        assert!(counted(vec![
            first(),
            add(130, 240, "b"),
            add(110, 180, "c")
        ]));
        // Within the second that records written at once may be out of order.
        assert!(counted(vec![
            first(),
            add(130, 240, "b"),
            add(110, 241, "c")
        ]));
        // No record before it is known, as after an unreported clear.
        assert!(!counted(vec![first(), add(12, -1, "b")]));
        assert!(!counted(vec![
            first(),
            add(130, 240, "b"),
            add(12, 60, "c")
        ]));
        // Its time is not one between theirs.
        assert!(!counted(vec![
            first(),
            add(130, 240, "b"),
            add(110, 242, "c")
        ]));
        assert!(!counted(vec![
            first(),
            add(130, 240, "b"),
            add(110, -2, "c")
        ]));
        // A record taken in before, as another event.
        assert!(!counted(vec![
            first(),
            add(130, 240, "b"),
            add(100, 0, "c")
        ]));
        // Two late ones show between them that the clock was set back,
        // whichever comes first.
        for (one, other) in [((110, 180), (120, 60)), ((120, 60), (110, 180))] {
            let late = |(record, at), id| add(record, at, id);
            let events = vec![
                first(),
                add(130, 240, "b"),
                late(one, "c"),
                late(other, "d"),
            ];
            assert!(!counted(events));
        }
        // Too many since: no record before it is kept.
        let mut events = vec![first()];
        events.extend((0..PLACES as u64).map(|i| add(200 + 2 * i, 10, "b")));
        let last = PLACES as u64 * 2 + 200;
        events.push(add(150, 5, "c"));
        let mut memory = Firewall::default();
        for e in events {
            post(&mut memory, vec![e]);
        }
        let delete = fw(DELETE, last, 900, gone("a"));
        assert_eq!(post(&mut memory, vec![delete]), vec![]);
        // Those no longer kept still say how late it was by then.
        for (at, expected) in [(0, vec![]), (1, vec![(0, Kind::FirewallNarrowed)])] {
            let mut memory = Firewall::default();
            for e in [add(100, 2, "a"), add(101, 1, "b")] {
                post(&mut memory, vec![e]);
            }
            for i in 1..PLACES as u64 {
                post(&mut memory, vec![add(102 + i, 3, "d")]);
            }
            assert!(!memory.places.contains_key(&100) && memory.places.contains_key(&101));
            post(&mut memory, vec![add(102, at, "c")]);
            let delete = fw(DELETE, last, 900, gone("a"));
            assert_eq!(post(&mut memory, vec![delete]), expected, "{at}");
        }
    }
}
