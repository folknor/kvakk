//! Which SQL Server stops a restart of the host explains (kvakk#62).
//!
//! A stop warns, but one that SQL Server itself put down to a shutdown of
//! Windows, and that ended with the same service running again after the next
//! boot, needs nobody. Three events tell it: Application 17147, which the
//! instance logs as Windows shuts it down; the stop; and the sender's report
//! that the service runs ([`Kind::SqlServerRunning`]), in a post that states
//! a boot between the two. Until the last of them a stop is held
//! ([`crate::dedup`]).
//!
//! Every doubt leaves a stop its warning: a stop explained by nothing, by a
//! 17147 another transition came after, or whose service another open stop's
//! name hides; a service that starts before the boot, under another name, or
//! only after a second boot that is told from the first; a record the sender lost; a time that goes backwards
//! (`reference/protocol.md`, "Sysmon and services").

use std::collections::HashMap;

use crate::{
    content::EventFacts,
    contract::channels::{APPLICATION, EVENTLOG_PROVIDER, SCM_PROVIDER, SENDER, SYSTEM},
    record::Verdict,
    rules::{Fields, Kind},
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

/// How far after its arrival an event may be dated, as for a heartbeat.
const AHEAD: Ticks = 2 * TICKS_PER_MINUTE;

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

/// A stop the host's shutdown explains, its service not yet running again.
#[derive(Clone)]
struct Open {
    /// Its stored threat, the service's display name: its warning's key.
    threat: String,
    time: Ticks,
    /// Its place in the post being judged, `None` once that is stored.
    at: Option<usize>,
    /// The boot first stated after it.
    boot: Option<Ticks>,
}

#[derive(Clone, Default)]
struct Service {
    /// The latest stop or start: a 17147 no later explains nothing.
    time: Option<Ticks>,
    /// The times of its 17147s since.
    shutdowns: Vec<Ticks>,
    open: Option<Open>,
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

/// One host's SQL Server services, rebuilt by replay from stored events.
#[derive(Clone, Default)]
pub(crate) struct SqlServers {
    /// By service name, ASCII lowercased.
    services: HashMap<String, Service>,
    /// The latest time of any of these events.
    time: Option<Ticks>,
    /// Where the history last had a hole: nothing up to here explains.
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
    // Of the logs read here, or of one the event does not say.
    let ours = |field: &str| {
        fields.one(field).map_or(true, |c| {
            [SYSTEM, APPLICATION]
                .iter()
                .any(|l| c.eq_ignore_ascii_case(l))
        })
    };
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
pub(crate) fn boot(body: &serde_json::Map<String, serde_json::Value>) -> Option<Ticks> {
    body.get("boot")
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
    lost: bool,
}

fn read(verdicts: &[Verdict], body: &[u8], arrival: Ticks) -> Read {
    let doc = crate::json::parse_object(body).unwrap_or_default();
    let mut out = Read {
        boot: boot(&doc),
        // An event that could not be judged may have been any.
        lost: verdicts.iter().any(|v| matches!(v, Verdict::Malformed)),
        ..Read::default()
    };
    let events = doc
        .get("events")
        .and_then(serde_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for (at, v) in verdicts.iter().enumerate() {
        let (Verdict::New(f), Some(event)) = (v, events.get(at)) else {
            continue;
        };
        let pairs: Vec<_> = crate::rules::event_fields(event).collect();
        let fields = Fields(&pairs);
        let Some(step) = step(f, fields) else {
            continue;
        };
        let time =
            crate::dedup::event_time(events, at).filter(|&t| t <= arrival.saturating_add(AHEAD));
        out.latest = out.latest.max(time);
        let stop = match step {
            Step::Lost => {
                out.lost = true;
                continue;
            }
            Step::Shutdown => {
                match time {
                    Some(t) => out.shutdowns.push((f.provider.to_ascii_lowercase(), t)),
                    None => out.lost = true,
                }
                continue;
            }
            Step::Stop => true,
            Step::Running => false,
        };
        let service = fields.one("service").ok().filter(|s| is_service(s));
        let named = fields.one("param1").is_ok_and(|p| !p.is_empty());
        match (time, service, &f.threat) {
            (Some(time), Some(service), Some(threat)) if named => {
                out.transitions.push(Transition {
                    at,
                    service: service.to_ascii_lowercase(),
                    threat: threat.clone(),
                    time,
                    stop,
                });
            }
            // It may be of any service.
            _ => out.lost = true,
        }
    }
    out
}

impl SqlServers {
    /// Takes in an events post's new events that arrived at `arrival`. Run
    /// on a copy to decide and on the index once committed, it moves the
    /// same.
    pub(crate) fn take(&mut self, verdicts: &[Verdict], body: &[u8], arrival: Ticks) -> Judged {
        let relevant = |v: &Verdict| match v {
            Verdict::New(f) => matches!(f.channel.as_str(), SYSTEM | APPLICATION | SENDER),
            Verdict::Malformed => true,
            Verdict::Known => false,
        };
        // A post without any may still state a boot.
        let waiting = self.services.values().any(|s| s.open.is_some());
        if !waiting && !verdicts.iter().any(relevant) {
            return Judged::default();
        }
        let post = read(verdicts, body, arrival);
        let mut out = Judged::default();
        self.time = self.time.max(post.latest);
        if post.lost {
            self.floor = self.floor.max(self.time);
            for s in std::mem::take(&mut self.services).into_values() {
                out.ended.extend(s.open.map(|o| o.threat));
            }
            return out;
        }
        self.booted(post.boot, &mut out);
        for (service, time) in post.shutdowns {
            let s = self.services.entry(service).or_default();
            if Some(time) > self.floor && Some(time) > s.time {
                s.shutdowns.push(time);
            }
        }
        for t in post.transitions {
            self.transition(t, post.boot, &mut out);
        }
        for s in self.services.values_mut() {
            if let Some(o) = &mut s.open
                && let Some(at) = o.at.take()
            {
                out.kinds.push((at, Kind::SqlServerStopHeld));
            }
        }
        out.kinds.sort_unstable_by_key(|&(at, _)| at);
        out
    }

    /// Notes the first boot after each open stop, and ends one that saw
    /// another without its service running in between.
    fn booted(&mut self, boot: Option<Ticks>, out: &mut Judged) {
        for s in self.services.values_mut() {
            let (Some(o), Some(boot)) = (&mut s.open, boot) else {
                continue;
            };
            if boot <= o.time {
                continue;
            }
            let first = *o.boot.get_or_insert(boot);
            if first.abs_diff(boot) > SAME_BOOT.unsigned_abs() {
                out.ended.extend(s.open.take().map(|o| o.threat));
            }
        }
    }

    fn transition(&mut self, t: Transition, boot: Option<Ticks>, out: &mut Judged) {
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
        let open = s.open.take();
        if !t.stop {
            let Some(o) = open else { return };
            // Under the name it stopped under, which is its hold's key.
            let again = ordered
                && o.threat == t.threat
                && t.time - o.time <= RECOVERS
                && boot.is_some_and(|b| o.time < b && b <= t.time);
            match (o.at, again) {
                (Some(at), true) => out.kinds.push((at, Kind::SqlServerRestarted)),
                (None, true) => out.recovered.push((o.threat, t.time)),
                // The stop warns: as it was judged, or by its page.
                (Some(_), false) => {}
                (None, false) => out.ended.push(o.threat),
            }
            return;
        }
        // A stop with one still open is not that one's recovery, and one
        // under the name of another service's open stop shares its warning.
        let mut before = Vec::from_iter(open);
        for other in self.services.values_mut() {
            before.extend(other.open.take_if(|o| o.threat == t.threat));
        }
        if explained && before.is_empty() {
            let open = Open {
                threat: t.threat,
                time: t.time,
                at: Some(t.at),
                boot: boot.filter(|&b| b > t.time),
            };
            self.services.entry(t.service).or_default().open = Some(open);
        }
        let stored = before.into_iter().filter(|o| o.at.is_none());
        out.ended.extend(stored.map(|o| o.threat));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::TICKS_PER_HOUR;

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

    /// Judges posts in order, each with the boot it states: every stop's
    /// kind as (post, place), and what was recovered and ended, by post.
    fn judge(posts: Vec<(Option<Ticks>, Vec<Event>)>) -> Vec<Judged> {
        let mut sql = SqlServers::default();
        posts
            .into_iter()
            .map(|(boot, events)| {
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
                sql.take(
                    &verdicts,
                    body.to_string().as_bytes(),
                    STOP + TICKS_PER_HOUR,
                )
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
                (Some(BOOT + S), vec![lost(2, "Security")]),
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
            // Under another name than its hold's.
            (Some(BOOT), vec![change(false, EXPRESS, "Other", RUN)]),
            // Stopped again, explained or not, or under another name.
            (Some(BOOT), vec![stop(RUN)]),
            (Some(BOOT), vec![shutdown(EXPRESS, RUN - S), stop(RUN)]),
            (Some(BOOT), vec![change(true, EXPRESS, "Other", RUN)]),
            (Some(BOOT), vec![change(true, "MSSQLSERVER", NAME, RUN)]),
            // A hole, or a time that goes back.
            (Some(BOOT), vec![lost(1, SYSTEM), runs(RUN)]),
            (Some(BOOT), vec![lost(5, APPLICATION)]),
            (Some(BOOT), vec![lost(4, "")]),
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
}
