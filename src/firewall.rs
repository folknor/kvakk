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
//! A remembered state is only as good as the history behind it. Whatever
//! puts that in doubt, a record the sender lost, an event out of order or
//! one that cannot be read, forgets every state of the host and grants
//! nothing in its own post, so the events after it warn until the rules are
//! reported again, by events dated after the hole ([`crate::rules::loss`]).
//! It judges by what is stored: a correction that arrives
//! after a verdict cannot change it (`reference/protocol.md`, "Security
//! settings").

use std::collections::HashMap;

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
}

/// A rule SYSTEM deleted moments ago, not yet put back.
#[derive(Clone)]
struct Deletion {
    rule: String,
    state: State,
    writer: String,
    time: Ticks,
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
    fields: Vec<(&'a str, &'a str)>,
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

/// Reads what each event is and says, never the kind it was given, so a post
/// reads the same before it is decided and once it is stored. None if it moves
/// nothing here.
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
    /// Which events of a post that arrives at `arrival` are routine by what
    /// the host's rules were, each with its index and kind.
    pub(crate) fn judge(
        &self,
        verdicts: &[Verdict],
        body: &Body,
        arrival: Ticks,
    ) -> Vec<(usize, Kind)> {
        read(verdicts, body, arrival).map_or_else(Vec::new, |post| self.clone().advance(post))
    }

    /// Takes in a stored events post that arrived at `arrival`. It moves the
    /// memory as [`Self::judge`] did a copy, whose answer is stored.
    pub(crate) fn take(&mut self, verdicts: &[Verdict], body: &Body, arrival: Ticks) {
        if let Some(post) = read(verdicts, body, arrival) {
            self.advance(post);
        }
    }

    /// Takes in a post's reports in the order listed.
    fn advance(&mut self, post: Read<'_>) -> Vec<(usize, Kind)> {
        let mut routine = Vec::new();
        // When the latest event that may be missing was, if one may be.
        let mut hole = post.undated.filter(|_| post.missing);
        let mut lose = |time: Option<Ticks>| {
            hole = hole.max(time.or(post.undated));
        };
        let mut marked: Vec<String> = Vec::new();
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
                    let (true, Some(time)) = (self.follows(r.time, r.record), r.time) else {
                        lose(r.time);
                        continue;
                    };
                    match self.rule(operation, fields, time) {
                        Ok(kind) => routine.extend(kind.map(|k| (r.at, k))),
                        Err(()) => lose(Some(time)),
                    }
                }
            }
        }
        if hole.is_some() {
            self.floor = self.floor.max(self.time).max(hole);
            // The hole may lie before an event judged above, wherever in the
            // post it was found.
            self.forget(marked);
            routine.clear();
        }
        routine
    }

    /// Forgets what every rule was. A protected rule stays known as one, and
    /// so do those `marked`.
    fn forget(&mut self, marked: Vec<String>) {
        self.deleted.clear();
        self.rules.retain(|_, r| {
            r.state = None;
            r.protected
        });
        self.rules.extend(marked.into_iter().map(|id| {
            let rule = Rule {
                state: None,
                protected: true,
            };
            (id, rule)
        }));
    }

    /// Whether an event is later than all before it, by its record and,
    /// within [`SLACK`], its time, which must be later than the last hole
    /// without any; the marks move on either way.
    fn follows(&mut self, time: Option<Ticks>, record: Option<u64>) -> bool {
        let in_time = time.is_some_and(|t| {
            Some(t) > self.floor
                && self
                    .time
                    .is_none_or(|latest| t >= latest.saturating_sub(SLACK))
        });
        let in_order = record.is_some_and(|r| self.record.is_none_or(|last| r > last));
        self.record = self.record.max(record);
        self.time = self.time.max(time);
        in_time && in_order
    }

    /// Takes in one rule event in its place; an error if it does not say
    /// which rule it is about.
    fn rule(
        &mut self,
        operation: RuleOperation,
        fields: Fields<'_>,
        time: Ticks,
    ) -> Result<Option<Kind>, ()> {
        let id = fields
            .one("RuleId")
            .ok()
            .filter(|r| !r.is_empty())
            .ok_or(())?;
        // The next record may be earlier by SLACK. Keep the deletion
        // that much longer. The add itself must still be within RESTORE.
        self.deleted
            .retain(|d| time.saturating_sub(d.time) <= RESTORE + SLACK);
        let before = self.rules.remove(id);
        let protected =
            settings::protected_rule(fields) || before.as_ref().is_some_and(|r| r.protected);
        // SYSTEM's own, by the one program that says it wrote it.
        let writer = fields
            .one("ModifyingApplication")
            .ok()
            .filter(|w| !w.is_empty() && fields.one("ModifyingUser") == Ok(settings::SYSTEM_SID));
        if operation == RuleOperation::Deleted {
            self.deleted.retain(|d| d.rule != id);
            let Some(state) = before.and_then(|r| r.state).filter(|_| !protected) else {
                return Ok(None);
            };
            if let Some(writer) = writer {
                self.deleted.push(Deletion {
                    rule: id.to_owned(),
                    state,
                    writer: writer.to_owned(),
                    time,
                });
            }
            return Ok(state.inbound_allow.then_some(Kind::FirewallNarrowed));
        }
        let state = state(fields);
        let kind = match (state, &before) {
            _ if protected => None,
            // Added where none is known: is it one just deleted?
            (Some(new), None) if operation == RuleOperation::Added => self
                .deleted
                .iter()
                .enumerate()
                .filter(|(_, d)| {
                    (0..=RESTORE).contains(&time.saturating_sub(d.time))
                        && d.state == new
                        && Some(d.writer.as_str()) == writer
                })
                // Prefer the deletion this add will void anyway.
                .min_by_key(|(_, d)| d.rule != id)
                .map(|(at, _)| at)
                .map(|at| {
                    self.deleted.remove(at);
                    Kind::FirewallRestored
                }),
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
        // Reuse voids the old deletion even when another rule matched.
        self.deleted.retain(|d| d.rule != id);
        self.rules.insert(id.to_owned(), Rule { state, protected });
        Ok(kind)
    }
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
        let judged = memory.judge(&verdicts, &body, arrival);
        memory.take(&verdicts, &body, arrival);
        judged
    }

    /// Each event in a post of its own: what each was judged.
    fn each(events: Vec<Event>) -> Vec<Option<Kind>> {
        let mut memory = Firewall::default();
        events
            .into_iter()
            .map(|e| post(&mut memory, vec![e]).first().map(|r| r.1))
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
        for between in [
            fw(CHANGE, 3, 61, rule("a", &[("Action", "2")])),
            fw(DELETE, 3, 61, gone("a")),
            fw(ADD, 3, 61, rule("b", &[("Action", "2")])),
        ] {
            let events = vec![
                fw(ADD, 1, 0, rule("a", &[])),
                fw(DELETE, 2, 60, gone("a")),
                between,
                fw(ADD, 4, 62, rule("b", &[])),
            ];
            assert_eq!(each(events), vec![None, NARROWED, None, None]);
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
        memory.take(&[Verdict::Malformed], &b"{}".to_vec().into(), NOON);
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
                memory.take(&verdicts, &body, NOON + SECOND);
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
}
