//! Which SQL Server stops a restart of the host explains (kvakk#62).
//!
//! A stop warns, but one that SQL Server itself put down to a shutdown of
//! Windows, and that ended with the same service running again after the next
//! boot, needs nobody. Three events tell it: Application 17147, which the
//! instance logs as Windows shuts it down; the stop; and the sender's report
//! that the service runs ([`Kind::SqlServerRunning`]), in a post that states
//! a boot between the two. Until the last of them a stop is held
//! ([`crate::dedup`]), and that hold is all that waits: which service, and
//! the boot first stated since, are kept with it ([`Wait`]), so nothing waits
//! once it is gone, however it went, and nothing that was never held does.
//! What is kept here is only when each service last changed and which 17147s
//! are unspent.
//!
//! Every doubt leaves a stop its warning: a stop explained by nothing, by a
//! 17147 another transition came after, or whose service another open stop's
//! name hides; a service that starts before the boot, or only after a second
//! boot that is told from the first; a record the sender lost; a time that
//! goes backwards (`reference/protocol.md`, "Sysmon and services"). The name
//! a start shows is none: its `service` says whose it is.

use std::{cell::LazyCell, collections::HashMap};

use crate::{
    body::Body,
    content::EventFacts,
    contract::channels::{APPLICATION, EVENTLOG_PROVIDER, SCM_PROVIDER, SENDER, SYSTEM},
    record::Verdict,
    rules::{Fields, Kind, loss},
    time::{TICKS_PER_MINUTE, Ticks},
};

/// How long before a stop its 17147 may be: SQL Server logs it as it begins
/// to end, seconds before (kvakk#62).
const EXPLAINS: Ticks = 2 * TICKS_PER_MINUTE;

/// How long after its stop the service must run again, by the events' times.
const RECOVERS: Ticks = 15 * TICKS_PER_MINUTE;

/// How far apart two posts may state one boot: each is worked out from the
/// clock and the uptime when the post is built, and the clock is adjusted.
/// Two boots closer than this would pass for one, but no sender run fits
/// between them; a clock set by more costs a page.
const SAME_BOOT: Ticks = TICKS_PER_MINUTE / 2;

/// Application: "SQL Server is terminating because of a system shutdown."
pub(crate) const SHUTDOWN_ID: u64 = 17147;

/// `kvakk-sender`: SQL Server reached the running state.
pub(crate) const RUNNING_ID: u64 = 6;

/// Whether `name` is SQL Server's service, the default instance's or a named
/// one's: the name it logs under in Application too.
pub(crate) fn is_service(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "mssqlserver"
        || name
            .strip_prefix("mssql$")
            .is_some_and(|i| !i.is_empty() && !i.contains('/'))
}

/// What a held stop's hold knows beyond any other's. Derived from stored
/// posts, live and on replay alike, and never stored itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Wait {
    /// The service, ASCII lowercased. None if its event names no one SQL
    /// Server service, which no other event is then of.
    service: Option<String>,
    /// The boot first stated after the stop.
    boot: Option<Ticks>,
}

impl Wait {
    /// The wait of the stop `event`, as posted.
    pub(crate) fn of(event: Option<&serde_json::Value>) -> Self {
        let pairs: Vec<_> = event
            .into_iter()
            .flat_map(crate::rules::event_fields)
            .collect();
        Self {
            service: service(Fields(&pairs)),
            boot: None,
        }
    }

    /// Whether both are of one known service.
    pub(crate) fn same_service(&self, other: &Self) -> bool {
        self.service.is_some() && self.service == other.service
    }

    /// Takes in a boot a post states, for a stop at `stop`.
    pub(crate) fn saw(&mut self, boot: Ticks, stop: Ticks) {
        if boot > stop {
            self.boot.get_or_insert(boot);
        }
    }
}

/// The SQL Server service an event names, ASCII lowercased.
fn service(fields: Fields<'_>) -> Option<String> {
    let service = fields.one("service").ok().filter(|s| is_service(s))?;
    Some(service.to_ascii_lowercase())
}

/// A stop the host's shutdown explains, its service not yet running again.
pub(crate) struct Open {
    /// Its stored threat, the service's display name: its warning's key.
    threat: String,
    time: Ticks,
    /// Its place in the post being judged, `None` for one held before it.
    at: Option<usize>,
    wait: Wait,
}

impl Open {
    /// A stop pending in a hold, under the threat of its key.
    pub(crate) fn held(threat: String, time: Ticks, wait: Wait) -> Self {
        Self {
            threat,
            time,
            at: None,
            wait,
        }
    }
}

#[derive(Clone, Default)]
struct Service {
    /// The latest stop or start: a 17147 no later explains nothing.
    time: Option<Ticks>,
    /// The times of its 17147s since.
    shutdowns: Vec<Ticks>,
}

/// What a post tells of a host's SQL Server stops.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Judged {
    /// Its stops that do not warn at once: recovered in the same post, or to
    /// be held.
    pub(crate) kinds: Vec<(usize, Kind)>,
    /// Earlier stops, by their threat, that recovered, and when.
    pub(crate) recovered: Vec<(String, Ticks)>,
    /// Earlier stops, by their threat, that no longer can.
    pub(crate) ended: Vec<String>,
}

/// When one host's SQL Server services changed, rebuilt by replay from
/// stored events. Which of their stops wait is not here but in their holds.
#[derive(Clone, Default)]
pub(crate) struct SqlServers {
    /// By service name, ASCII lowercased.
    services: HashMap<String, Service>,
    /// The latest time of any of these events.
    time: Option<Ticks>,
    /// Where the history last had a hole: nothing up to here explains,
    /// however late it arrives.
    floor: Option<Ticks>,
}

/// What one event of a post means here.
enum Step {
    Shutdown,
    Stop,
    Running,
    /// A stop or a start may be missing.
    Lost,
}

fn step(f: &EventFacts, fields: Fields<'_>) -> Option<Step> {
    let ours = |field: &str| loss::may_be(fields, field, &[SYSTEM, APPLICATION]);
    match (f.channel.as_str(), f.provider.as_str(), f.id) {
        (APPLICATION, provider, SHUTDOWN_ID) if is_service(provider) => Some(Step::Shutdown),
        (SYSTEM, SCM_PROVIDER, 7036) => Some(Step::Stop),
        (SENDER, SENDER, RUNNING_ID) => Some(Step::Running),
        // A 7036 the sender could not read is a stop or a start it missed.
        (SENDER, SENDER, 4) => Some(Step::Lost),
        (SENDER, SENDER, 1 | 5) if ours("channel") => Some(Step::Lost),
        (SYSTEM, EVENTLOG_PROVIDER, 104) if ours("Channel") => Some(Step::Lost),
        _ => None,
    }
}

/// The boot an events post states, by the sender's clock.
pub(crate) fn boot(body: Option<&serde_json::Map<String, serde_json::Value>>) -> Option<Ticks> {
    body?
        .get("boot")
        .and_then(serde_json::Value::as_str)
        .and_then(crate::time::parse)
}

/// A stop or a start in its place in the post.
struct Transition {
    at: usize,
    service: String,
    threat: String,
    time: Ticks,
    stop: bool,
}

/// What a post holds of this.
#[derive(Default)]
struct Read {
    boot: Option<Ticks>,
    shutdowns: Vec<(String, Ticks)>,
    transitions: Vec<Transition>,
    /// The latest time of any of its events here.
    latest: Option<Ticks>,
    /// When the latest stop or start that may be missing was, if one may be.
    hole: Option<Ticks>,
}

impl Read {
    fn lose(&mut self, at: Ticks) {
        self.hole = self.hole.max(Some(at));
    }
}

/// Reads what each event is and says, never the kind it was given, so a post
/// reads the same before it is decided and once it is stored.
fn read(verdicts: &[Verdict], body: &Body, arrival: Ticks) -> Read {
    let mut out = Read {
        boot: boot(body.object()),
        ..Read::default()
    };
    let undated = LazyCell::new(|| loss::bound(body.object(), arrival));
    // An event that could not be judged may have been any.
    let malformed = verdicts.iter().any(|v| matches!(v, Verdict::Malformed));
    if malformed || loss::unlisted(body.object()) {
        out.lose(*undated);
    }
    let events = body.events();
    for (at, v) in verdicts.iter().enumerate() {
        let (Verdict::New(f), Some(event)) = (v, events.get(at)) else {
            continue;
        };
        let pairs: Vec<_> = crate::rules::event_fields(event).collect();
        let fields = Fields(&pairs);
        let Some(step) = step(f, fields) else {
            continue;
        };
        let time = loss::usable(crate::dedup::event_time(events, at), arrival);
        out.latest = out.latest.max(time);
        let stop = match step {
            Step::Lost => {
                out.lose(time.unwrap_or_else(|| *undated));
                continue;
            }
            Step::Shutdown => {
                match time {
                    Some(t) => out.shutdowns.push((f.provider.to_ascii_lowercase(), t)),
                    None => out.lose(*undated),
                }
                continue;
            }
            Step::Stop => true,
            Step::Running => false,
        };
        let named = fields.one("param1").is_ok_and(|p| !p.is_empty());
        match (time, service(fields), &f.threat) {
            (Some(time), Some(service), Some(threat)) if named => {
                out.transitions.push(Transition {
                    at,
                    service,
                    threat: threat.clone(),
                    time,
                    stop,
                });
            }
            // It may be of any service.
            _ => out.lose(time.unwrap_or_else(|| *undated)),
        }
    }
    out
}

/// Whether a post may move the history, by its verdicts. One without any may
/// have held no list to give one.
fn concerns(verdicts: &[Verdict]) -> bool {
    verdicts.is_empty()
        || verdicts.iter().any(|v| match v {
            Verdict::New(f) => matches!(f.channel.as_str(), SYSTEM | APPLICATION | SENDER),
            Verdict::Malformed => true,
            Verdict::Known => false,
        })
}

impl SqlServers {
    /// What an events post that arrives at `arrival` tells of the stops: its
    /// own, and those `open`, held until then. All that a decision takes from
    /// it comes of this one answer.
    pub(crate) fn judge(
        &self,
        open: Vec<Open>,
        verdicts: &[Verdict],
        body: &Body,
        arrival: Ticks,
    ) -> Judged {
        // A post that concerns no service may still state the boot that ends
        // a held stop.
        if open.is_empty() && !concerns(verdicts) {
            return Judged::default();
        }
        self.clone().advance(read(verdicts, body, arrival), open)
    }

    /// Takes in a stored events post that arrived at `arrival`. It moves the
    /// history as [`Self::judge`] did a copy: the held stops bear on the
    /// answer alone, which is stored.
    pub(crate) fn take(&mut self, verdicts: &[Verdict], body: &Body, arrival: Ticks) {
        if concerns(verdicts) {
            self.advance(read(verdicts, body, arrival), Vec::new());
        }
    }

    fn advance(&mut self, post: Read, mut open: Vec<Open>) -> Judged {
        let mut out = Judged::default();
        self.time = self.time.max(post.latest);
        if post.hole.is_some() {
            self.floor = self.floor.max(self.time).max(post.hole);
            self.services.clear();
            out.ended.extend(open.into_iter().map(|o| o.threat));
            return out;
        }
        if let Some(boot) = post.boot {
            booted(&mut open, boot, &mut out);
        }
        for (service, time) in post.shutdowns {
            let s = self.services.entry(service).or_default();
            if Some(time) > self.floor && Some(time) > s.time {
                s.shutdowns.push(time);
            }
        }
        for t in post.transitions {
            self.transition(t, post.boot, &mut open, &mut out);
        }
        let waits = open.iter().filter_map(|o| o.at);
        out.kinds
            .extend(waits.map(|at| (at, Kind::SqlServerStopHeld)));
        out.kinds.sort_unstable_by_key(|&(at, _)| at);
        out
    }

    fn transition(
        &mut self,
        t: Transition,
        boot: Option<Ticks>,
        open: &mut Vec<Open>,
        out: &mut Judged,
    ) {
        let floor = self.floor;
        let s = self.services.entry(t.service.clone()).or_default();
        let ordered = Some(t.time) > floor && Some(t.time) >= s.time;
        let explained = ordered
            && s.shutdowns
                .iter()
                .any(|&d| d <= t.time && t.time - d <= EXPLAINS);
        // Whatever it is, the 17147s before it are spent.
        s.time = s.time.max(Some(t.time));
        let last = s.time;
        s.shutdowns.retain(|&d| Some(d) > last);
        let same = |o: &Open| o.wait.service.as_ref() == Some(&t.service);
        if !t.stop {
            for o in open.extract_if(.., |o| same(o)) {
                // Under whatever name: soon after a boot Windows can log a
                // start by the service's own name, where the stop had the
                // display name. The hold's key is the stop's.
                let again = ordered
                    && t.time - o.time <= RECOVERS
                    && boot.is_some_and(|b| o.time < b && b <= t.time);
                match (o.at, again) {
                    (Some(at), true) => out.kinds.push((at, Kind::SqlServerRestarted)),
                    (None, true) => out.recovered.push((o.threat, t.time)),
                    // The stop warns: as it was judged, or by its page.
                    (Some(_), false) => {}
                    (None, false) => out.ended.push(o.threat),
                }
            }
            return;
        }
        // A stop with one still open is not that one's recovery, and one
        // under the name of another service's open stop shares its warning.
        let before: Vec<Open> = open
            .extract_if(.., |o| same(o) || o.threat == t.threat)
            .collect();
        if explained && before.is_empty() {
            open.push(Open {
                threat: t.threat,
                time: t.time,
                at: Some(t.at),
                wait: Wait {
                    service: Some(t.service),
                    boot: None,
                },
            });
        }
        let stored = before.into_iter().filter(|o| o.at.is_none());
        out.ended.extend(stored.map(|o| o.threat));
    }
}

/// Ends each open stop that saw another boot without its service running in
/// between.
fn booted(open: &mut Vec<Open>, boot: Ticks, out: &mut Judged) {
    let ended = open.extract_if(.., |o| {
        o.wait
            .boot
            .is_some_and(|first| boot > o.time && first.abs_diff(boot) > SAME_BOOT.unsigned_abs())
    });
    out.ended.extend(ended.map(|o| o.threat));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{contract::channels::SECURITY, time::TICKS_PER_HOUR};

    const M: Ticks = TICKS_PER_MINUTE;
    /// The stop's time (kvakk#62): 17147 a second before, boot 13 seconds
    /// after, running 145 after.
    const STOP: Ticks = 1000 * TICKS_PER_HOUR;
    const S: Ticks = crate::time::ticks_from_seconds(1);
    const BOOT: Ticks = STOP + 13 * S;
    const RUN: Ticks = STOP + 145 * S;
    const EXPRESS: &str = "MSSQL$SQLEXPRESS";
    const NAME: &str = "SQL Server (SQLEXPRESS)";

    type Event = (
        &'static str,
        String,
        u64,
        Ticks,
        Vec<(&'static str, String)>,
    );

    fn shutdown(service: &str, time: Ticks) -> Event {
        (APPLICATION, service.to_owned(), SHUTDOWN_ID, time, vec![])
    }

    fn change(stop: bool, service: &str, name: &str, time: Ticks) -> Event {
        let fields = vec![("param1", name.to_owned()), ("service", service.to_owned())];
        if stop {
            (SYSTEM, SCM_PROVIDER.to_owned(), 7036, time, fields)
        } else {
            (SENDER, SENDER.to_owned(), RUNNING_ID, time, fields)
        }
    }

    fn stop(time: Ticks) -> Event {
        change(true, EXPRESS, NAME, time)
    }

    fn runs(time: Ticks) -> Event {
        change(false, EXPRESS, NAME, time)
    }

    fn lost(id: u64, channel: &'static str) -> Event {
        let fields = vec![("channel", channel.to_owned())];
        (SENDER, SENDER.to_owned(), id, STOP + 5 * S, fields)
    }

    fn cleared(channel: &'static str) -> Event {
        let fields = vec![("Channel", channel.to_owned())];
        let provider = EVENTLOG_PROVIDER.to_owned();
        (SYSTEM, provider, 104, STOP + 5 * S, fields)
    }

    /// Judges a post and then takes it in, as the ledger does.
    fn step(
        sql: &mut SqlServers,
        open: Vec<Open>,
        verdicts: &[Verdict],
        body: &serde_json::Value,
        arrival: Ticks,
    ) -> Judged {
        let body = Body::from(body.to_string().into_bytes());
        let judged = sql.judge(open, verdicts, &body, arrival);
        sql.take(verdicts, &body, arrival);
        judged
    }

    /// A post of `events`: its verdicts and its body.
    fn post(boot: Option<Ticks>, events: Vec<Event>) -> (Vec<Verdict>, serde_json::Value) {
        let mut verdicts = Vec::new();
        let mut list = Vec::new();
        for (channel, provider, id, time, fields) in events {
            let name = fields.iter().find(|f| f.0 == "param1");
            verdicts.push(Verdict::New(EventFacts {
                identity: [0; 32],
                kind: Kind::SqlServerStopped,
                threat: name.map(|f| f.1.clone()),
                channel: channel.to_owned(),
                provider,
                id,
            }));
            list.push(serde_json::json!({
                "time": crate::time::rfc3339(time), "fields": fields,
            }));
        }
        let mut body = serde_json::json!({ "events": list });
        if let Some(b) = boot {
            body["boot"] = crate::time::rfc3339(b).into();
        }
        (verdicts, body)
    }

    /// Judges posts in order, each with the boot it states: every stop's
    /// kind as (post, place), and what was recovered and ended, by post.
    fn judge(posts: Vec<(Option<Ticks>, Vec<Event>)>) -> Vec<Judged> {
        let mut sql = SqlServers::default();
        // The holds, as the store keeps them.
        let mut holds: Vec<(String, Ticks, Wait)> = Vec::new();
        posts
            .into_iter()
            .map(|(boot, events)| {
                let (verdicts, body) = post(boot, events);
                let open = holds
                    .iter()
                    .map(|(n, t, w)| Open::held(n.clone(), *t, w.clone()))
                    .collect();
                let judged = step(&mut sql, open, &verdicts, &body, STOP + TICKS_PER_HOUR);
                holds.retain(|(n, ..)| {
                    !judged.ended.contains(n) && judged.recovered.iter().all(|r| r.0 != *n)
                });
                for &(at, kind) in &judged.kinds {
                    if kind == Kind::SqlServerStopHeld {
                        let event = &body["events"][at];
                        let name = crate::rules::field(event, "param1").expect("a name");
                        let time = event["time"].as_str().and_then(crate::time::parse);
                        let time = time.expect("a time");
                        holds.push((name.to_owned(), time, Wait::of(Some(event))));
                    }
                }
                if let Some(b) = boot {
                    for (_, stop, wait) in &mut holds {
                        wait.saw(b, *stop);
                    }
                }
                judged
            })
            .collect()
    }

    fn held(at: usize) -> Judged {
        Judged {
            kinds: vec![(at, Kind::SqlServerStopHeld)],
            ..Judged::default()
        }
    }

    fn recovered(time: Ticks) -> Judged {
        Judged {
            recovered: vec![(NAME.to_owned(), time)],
            ..Judged::default()
        }
    }

    fn ended() -> Judged {
        Judged {
            ended: vec![NAME.to_owned()],
            ..Judged::default()
        }
    }

    #[test]
    fn a_stop_the_shutdown_explains_waits_for_the_service() {
        let down = || vec![shutdown(EXPRESS, STOP - S), stop(STOP)];
        assert_eq!(
            judge(vec![(None, down()), (Some(BOOT), vec![runs(RUN)])]),
            vec![held(1), recovered(RUN)]
        );
        // The evidence in a post before, the boot seen before the service.
        assert_eq!(
            judge(vec![
                (None, vec![shutdown(EXPRESS, STOP - S)]),
                (Some(BOOT), vec![stop(STOP)]),
                (
                    Some(BOOT + S),
                    vec![
                        lost(2, SECURITY),
                        lost(1, SECURITY),
                        lost(5, SECURITY),
                        cleared(SECURITY),
                    ],
                ),
                (Some(BOOT), vec![runs(RUN)]),
            ]),
            vec![
                Judged::default(),
                held(0),
                Judged::default(),
                recovered(RUN)
            ]
        );
        // All of it in one post: counted at once.
        let mut all = down();
        all.push(runs(RUN));
        let counted = Judged {
            kinds: vec![(1, Kind::SqlServerRestarted)],
            ..Judged::default()
        };
        assert_eq!(judge(vec![(Some(BOOT), all)]), vec![counted]);
    }

    /// As a default instance's restart was logged: the stop by the display
    /// name, the start 11 seconds after the boot by the service's own.
    #[test]
    fn a_start_under_the_service_name_is_the_stops() {
        const DEFAULT: &str = "MSSQLSERVER";
        const SHOWN: &str = "SQL Server (MSSQLSERVER)";
        let down = || {
            vec![
                shutdown(DEFAULT, STOP - 17 * S),
                change(true, DEFAULT, SHOWN, STOP),
            ]
        };
        let start = || change(false, DEFAULT, DEFAULT, BOOT + 11 * S);
        let back = Judged {
            recovered: vec![(SHOWN.to_owned(), BOOT + 11 * S)],
            ..Judged::default()
        };
        assert_eq!(
            judge(vec![(None, down()), (Some(BOOT), vec![start()])]),
            vec![held(1), back]
        );
        // The 17147 before, the stop and the start in one post.
        let mut all = down();
        all.push(start());
        let first = all.remove(0);
        let counted = Judged {
            kinds: vec![(0, Kind::SqlServerRestarted)],
            ..Judged::default()
        };
        assert_eq!(
            judge(vec![(None, vec![first]), (Some(BOOT), all)]),
            vec![Judged::default(), counted]
        );
    }

    #[test]
    fn a_stop_nothing_explains_warns() {
        for before in [
            vec![],
            vec![shutdown("MSSQLSERVER", STOP - S)],
            vec![shutdown(EXPRESS, STOP - 2 * M - S)],
            vec![shutdown(EXPRESS, STOP + S)],
            // Another stop or a start came between.
            vec![shutdown(EXPRESS, STOP - 3 * S), stop(STOP - 2 * S)],
            vec![shutdown(EXPRESS, STOP - 3 * S), runs(STOP - 2 * S)],
            // Two for one stop leave none for the next.
            vec![
                shutdown(EXPRESS, STOP - 5 * S),
                shutdown(EXPRESS, STOP - 4 * S),
                stop(STOP - 3 * S),
                runs(STOP - 2 * S),
            ],
        ] {
            let at = before.len();
            let mut events = before;
            events.push(stop(STOP));
            events.push(runs(RUN));
            let judged = judge(vec![(Some(BOOT), events)]);
            assert!(judged[0].kinds.iter().all(|k| k.0 != at), "{at}");
        }
        // No service, or one that is not SQL Server's.
        for service in ["", "SQLAgent$X"] {
            let events = vec![
                shutdown(EXPRESS, STOP - S),
                change(true, service, NAME, STOP),
            ];
            assert_eq!(judge(vec![(None, events)]), vec![Judged::default()]);
        }
    }

    #[test]
    fn a_held_stop_ends_when_it_cannot_recover() {
        let down = || (None, vec![shutdown(EXPRESS, STOP - S), stop(STOP)]);
        for (boot, events) in [
            // Running with no boot, before it, or too late.
            (None, vec![runs(RUN)]),
            (Some(STOP - S), vec![runs(RUN)]),
            (Some(BOOT), vec![runs(BOOT - S)]),
            (Some(BOOT), vec![runs(STOP + 15 * M + S)]),
            // Stopped again, explained or not, or under another name.
            (Some(BOOT), vec![stop(RUN)]),
            (Some(BOOT), vec![shutdown(EXPRESS, RUN - S), stop(RUN)]),
            (Some(BOOT), vec![change(true, EXPRESS, "Other", RUN)]),
            (Some(BOOT), vec![change(true, "MSSQLSERVER", NAME, RUN)]),
            // A hole, or a time that goes back.
            (Some(BOOT), vec![lost(1, SYSTEM), runs(RUN)]),
            (Some(BOOT), vec![lost(5, APPLICATION)]),
            (Some(BOOT), vec![lost(4, "")]),
            // About no log it names.
            (Some(BOOT), vec![lost(1, "")]),
            (Some(BOOT), vec![lost(5, "")]),
            (Some(BOOT), vec![cleared("")]),
            (Some(BOOT), vec![cleared(SYSTEM)]),
            (Some(BOOT), vec![runs(STOP - S)]),
        ] {
            let judged = judge(vec![down(), (boot, events)]);
            assert_eq!(judged, vec![held(1), ended()]);
        }
        // A second boot, whatever it brings.
        let judged = judge(vec![
            down(),
            (Some(BOOT), vec![]),
            (Some(BOOT + 31 * S), vec![runs(BOOT + M)]),
        ]);
        assert_eq!(judged, vec![held(1), Judged::default(), ended()]);
        // Another service's start is not this one's.
        let other = change(false, "MSSQLSERVER", NAME, RUN);
        assert_eq!(
            judge(vec![down(), (Some(BOOT), vec![other])]),
            vec![held(1), Judged::default()]
        );
    }

    #[test]
    fn a_stop_ends_every_wait_of_its_service_and_of_its_name() {
        let named = |names: &[&str]| Judged {
            ended: names.iter().map(|n| (*n).to_owned()).collect(),
            ..Judged::default()
        };
        let down = |service: &'static str, name: &str| {
            let events = vec![
                shutdown(service, STOP - S),
                change(true, service, name, STOP),
            ];
            (None, events)
        };
        // One's stop under the name another waits under.
        let clash = (None, vec![change(true, "MSSQLSERVER", "B", RUN)]);
        assert_eq!(
            judge(vec![down("MSSQLSERVER", "A"), down(EXPRESS, "B"), clash])[2],
            named(&["A", "B"])
        );
        // Its start under that name is only its own.
        let start = (Some(BOOT), vec![change(false, "MSSQLSERVER", "B", RUN)]);
        assert_eq!(
            judge(vec![down("MSSQLSERVER", "A"), down(EXPRESS, "B"), start])[2],
            Judged {
                recovered: vec![("A".to_owned(), RUN)],
                ..Judged::default()
            }
        );
        // Explained twice, then back, in one post: a start went unseen, so
        // neither stop is held or counted.
        let events = vec![
            shutdown(EXPRESS, STOP - 9 * S),
            stop(STOP - 8 * S),
            shutdown(EXPRESS, STOP - S),
            stop(STOP),
            runs(RUN),
        ];
        assert_eq!(judge(vec![(Some(BOOT), events)]), vec![Judged::default()]);
    }

    #[test]
    fn a_wait_of_no_known_service_ends_by_name_loss_or_boot_alone() {
        let wait = Wait::of(None);
        let take = |boot: Option<Ticks>, event: Option<Event>| {
            let mut wait = wait.clone();
            wait.saw(BOOT, STOP);
            wait.saw(STOP - S, STOP);
            assert_eq!(wait.boot, Some(BOOT));
            let open = vec![Open::held(NAME.to_owned(), STOP, wait)];
            let (verdicts, body) = post(boot, event.into_iter().collect());
            let mut sql = SqlServers::default();
            step(&mut sql, open, &verdicts, &body, STOP + TICKS_PER_HOUR)
        };
        assert_eq!(take(Some(BOOT), Some(runs(RUN))), Judged::default());
        assert_eq!(take(Some(BOOT), Some(stop(RUN))), ended());
        assert_eq!(take(None, Some(lost(1, SYSTEM))), ended());
        assert_eq!(take(Some(BOOT + 31 * S), None), ended());
    }

    #[test]
    fn a_hole_leaves_nothing_before_it_as_evidence() {
        let late = judge(vec![
            (None, vec![lost(1, SYSTEM)]),
            (None, vec![shutdown(EXPRESS, STOP + S), stop(STOP + 5 * S)]),
            (
                None,
                vec![shutdown(EXPRESS, STOP + 6 * S), stop(STOP + 7 * S)],
            ),
        ]);
        assert_eq!(late, vec![Judged::default(), Judged::default(), held(1)]);
        // A stop after its recovery is judged by itself.
        let events = vec![
            shutdown(EXPRESS, STOP - S),
            stop(STOP),
            runs(RUN),
            stop(RUN + S),
        ];
        let judged = judge(vec![(Some(BOOT), events)]);
        assert_eq!(judged[0].kinds, vec![(1, Kind::SqlServerRestarted)]);
    }

    /// Evidence from before the hole, or of its very time, may arrive after
    /// it, whether or not a stop was held then.
    #[test]
    fn a_hole_without_a_time_reaches_to_when_its_post_was_built() {
        let sent = crate::time::rfc3339(STOP);
        let ahead = |events| {
            let (verdicts, mut body) = post(None, events);
            body["sent"] = sent.clone().into();
            (verdicts, body)
        };
        let late = STOP + TICKS_PER_HOUR;
        let mut undated = lost(1, SYSTEM);
        undated.3 = late;
        for ((verdicts, body), cutoff) in [
            (
                (
                    vec![Verdict::Malformed],
                    serde_json::json!({"sent": sent, "events": [{}]}),
                ),
                STOP,
            ),
            ((vec![], serde_json::json!({"sent": sent})), STOP),
            // Dated by a clock that was ahead: as late as a time may be.
            (ahead(vec![undated]), STOP + 3 * M),
            (ahead(vec![stop(late)]), STOP + 3 * M),
            (ahead(vec![shutdown(EXPRESS, late)]), STOP + 3 * M),
        ] {
            let mut sql = SqlServers::default();
            let mut open = sql.clone();
            let judged = step(&mut sql, vec![], &verdicts, &body, STOP + M);
            assert_eq!(judged, Judged::default(), "{body}");
            let wait = vec![Open::held(NAME.to_owned(), STOP - M, Wait::of(None))];
            assert_eq!(step(&mut open, wait, &verdicts, &body, STOP + M), ended());
            for (down, expected) in [
                (cutoff - S, Judged::default()),
                (cutoff, Judged::default()),
                (cutoff + 1, held(1)),
            ] {
                let events = vec![shutdown(EXPRESS, down), stop(down + S)];
                let (verdicts, after) = post(None, events);
                for sql in [&sql, &open] {
                    let judged = step(&mut sql.clone(), vec![], &verdicts, &after, late);
                    assert_eq!(judged, expected, "{body}");
                }
            }
        }
    }

    /// An empty post holds nothing that could be missing.
    #[test]
    fn a_post_with_an_empty_list_is_no_hole() {
        let mut sql = SqlServers::default();
        let (verdicts, before) = post(None, vec![shutdown(EXPRESS, STOP - S)]);
        step(&mut sql, vec![], &verdicts, &before, STOP);
        let empty = serde_json::json!({"sent": crate::time::rfc3339(STOP), "events": []});
        step(&mut sql, vec![], &[], &empty, STOP);
        let (verdicts, after) = post(None, vec![stop(STOP)]);
        let judged = step(&mut sql, vec![], &verdicts, &after, STOP);
        assert_eq!(judged, held(0));
    }
}
