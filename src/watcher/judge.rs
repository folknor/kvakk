//! When the receiver counts as unhealthy, and what the owner is told.
//!
//! Every probe ends in a [`Verdict`]. An incident opens on the first
//! `degraded` answer, which is the receiver's own authenticated report and
//! cannot come from a proxy in the way, or on a failed probe at or after
//! the confirmation interval (monotonic) since the first failure, with no
//! healthy answer between. That window is what keeps
//! a deploy of the receiver (a drain, a restart, a journal replay, Caddy's 502 in
//! between) from mailing. An open incident takes every later failure as one
//! more observation and mails nothing until two consecutive healthy answers
//! confirm recovery: one mail when it opens, one when it closes. Each mail
//! states its own times, so the pair reads true in whatever order and
//! however late they arrive.
//!
//! "Healthy" is what the receiver says of its own side. A `degraded` from
//! an absent subscriber clears when the receiver restarts, since the receiver
//! gives the phone time to reconnect after a start; the close
//! mail therefore says only that the receiver answers ok, never that alerts
//! reach the phone. The daily digest is what proves that.

use std::time::{Duration, Instant};

use super::state::{Incident, Observation};
use super::tuning::{self, Tuning};
use crate::time::{self, Ticks};

/// What one probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// A 200 from kvakk echoing the heartbeat's id, with `health` `ok`.
    Healthy,
    /// The same with `health` `degraded`; detailed and mail-safe text.
    Degraded { what: String, mail: String },
    /// Anything else, in words: nothing that proves the receiver healthy,
    /// and nothing it said about itself. Text is detailed and mail-safe.
    Failed { what: String, mail: String },
}

/// A mail to render.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Draft {
    pub(crate) subject: String,
    pub(crate) body: String,
}

/// What an observation changed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Nothing,
    /// The open incident gained an observation; save it.
    Changed,
    /// An incident opened or closed; save it and send this.
    Mail(Draft),
}

/// Who is watching what, for the mail text.
pub(crate) struct Who {
    pub(crate) host: String,
    pub(crate) url: String,
}

/// Failures seen while no incident is open and not yet confirmed.
struct Suspect {
    since: Instant,
    incident: Incident,
}

pub(crate) struct Judge {
    tuning: Tuning,
    suspect: Option<Suspect>,
    // A single healthy probe can be a brief improvement. An open incident,
    // whether opened in this run or loaded at start, closes only on two
    // consecutive healthy probes.
    recovery_seen: bool,
}

impl Judge {
    pub(super) const fn new(tuning: Tuning) -> Self {
        Self {
            tuning,
            suspect: None,
            recovery_seen: false,
        }
    }

    /// How long after the last probe started the next one is due.
    pub(crate) const fn interval(&self, incident: bool) -> Duration {
        if incident || self.suspect.is_some() {
            self.tuning.probe_watchful
        } else {
            self.tuning.probe_healthy
        }
    }

    /// Takes one verdict, seen at `mono` (monotonic) and `wall`.
    pub(crate) fn observe(
        &mut self,
        incident: &mut Option<Incident>,
        verdict: Verdict,
        mono: Instant,
        wall: Ticks,
        who: &Who,
    ) -> Outcome {
        let (what, mail, authoritative) = match verdict {
            Verdict::Healthy => {
                self.suspect = None;
                if !self.recovery_seen {
                    self.recovery_seen = incident.is_some();
                    return Outcome::Nothing;
                }
                self.recovery_seen = false;
                return incident
                    .take()
                    .map_or(Outcome::Nothing, |i| Outcome::Mail(back(&i, wall, who)));
            }
            Verdict::Degraded { what, mail } => (what, mail, true),
            Verdict::Failed { what, mail } => (what, mail, false),
        };
        self.recovery_seen = false;
        let o = Observation {
            at: wall,
            what,
            mail,
        };
        if let Some(i) = incident {
            return if i.note(o, self.tuning) {
                Outcome::Changed
            } else {
                Outcome::Nothing
            };
        }
        let s = self.suspect.get_or_insert_with(|| Suspect {
            since: mono,
            incident: Incident::new(who.url.clone(), wall),
        });
        s.incident.note(o, self.tuning);
        if !authoritative && mono.duration_since(s.since) < self.tuning.probe_confirm {
            return Outcome::Nothing;
        }
        let Some(s) = self.suspect.take() else {
            return Outcome::Nothing;
        };
        let draft = down(&s.incident, authoritative, who);
        *incident = Some(s.incident);
        Outcome::Mail(draft)
    }
}

impl Default for Judge {
    fn default() -> Self {
        Self::new(tuning::DEFAULT)
    }
}

fn lines(i: &Incident) -> String {
    let mut out = String::new();
    for o in &i.seen {
        out.push_str(&format!("- {}: {}\n", time::show(o.at), o.mail));
    }
    if i.more {
        out.push_str("- and more\n");
    }
    out
}

/// The opening mail. Its subject claims only what was seen: the receiver's
/// own report of degraded health, or an answer that could not be verified as
/// kvakk's at all (a refused token, a proxy's error, no answer), which may be
/// the watcher's side as much as the receiver's.
fn down(i: &Incident, reported: bool, who: &Who) -> Draft {
    let subject = if reported {
        "kvakk watcher: the receiver reports itself degraded"
    } else {
        "kvakk watcher: cannot verify the receiver"
    };
    Draft {
        subject: subject.to_owned(),
        body: format!(
            "The kvakk watcher on {} first failed to get a healthy answer at {} from the receiver \
             at {}.\n\nWhat it saw:\n{}\nWhile this lasts, alerts may not reach the \
             phone. Another mail follows when two consecutive probes answer ok.\n",
            who.host,
            time::show(i.first),
            who.url,
            lines(i)
        ),
    }
}

fn back(i: &Incident, wall: Ticks, who: &Who) -> Draft {
    Draft {
        subject: "kvakk watcher: the receiver answers ok again".to_owned(),
        body: format!(
            "The receiver at {} answered the watcher on {} with health ok on two \
             consecutive probes, confirmed at {}.\n\n\
             The incident began at {}. What the watcher saw:\n{}\n\
             This vouches for the receiver's own side; the daily digest is what proves \
             alerts reach the phone.\n",
            i.url,
            who.host,
            time::show(wall),
            time::show(i.first),
            lines(i)
        ),
    }
}

/// The proving mail: sent with nothing else owed, because a send failure is
/// held here or the receiver still holds its alert open, since only a send
/// that succeeds in this run can end that alert. Its claim is no more than
/// what SMTP showed.
pub(crate) fn proof(wall: Ticks, who: &Who) -> Draft {
    Draft {
        subject: "kvakk watcher: mail to you works".to_owned(),
        body: format!(
            "The watcher on {} sent this at {} to prove its mail path. A failed send \
             was recorded, here or by the receiver at {}, and only a send that \
             succeeds can clear that alert.\n\n\
             If you are reading this, the mail server accepted the message for your \
             address. Once the watcher records that, its heartbeats report the send \
             as working, which clears the alert.\n",
            who.host,
            time::show(wall),
            who.url,
        ),
    }
}

/// The closing mail for an incident about a receiver the config no longer
/// names: the new one's answers say nothing about the old one.
pub(crate) fn retarget(i: &Incident, wall: Ticks, who: &Who) -> Draft {
    Draft {
        subject: "kvakk watcher: watching a different receiver".to_owned(),
        body: format!(
            "The watcher on {} now watches {}; at {} it stopped watching {}, which had \
             had no healthy answer since {}. Whether that one recovered is unknown. \
             What the watcher saw:\n{}",
            who.host,
            who.url,
            time::show(wall),
            i.url,
            time::show(i.first),
            lines(i)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Ticks = time::TICKS_PER_MINUTE;

    fn who() -> Who {
        Who {
            host: "watch-01".to_owned(),
            url: "https://k.example/v1/".to_owned(),
        }
    }

    struct Run {
        judge: Judge,
        incident: Option<Incident>,
        start: Instant,
    }

    impl Run {
        fn new() -> Self {
            Self {
                judge: Judge::default(),
                incident: None,
                start: Instant::now(),
            }
        }

        fn at(&mut self, secs: u64, v: Verdict) -> Outcome {
            let mono = self.start + Duration::from_secs(secs);
            let wall = time::ticks_from_seconds(i64::try_from(secs).expect("secs"));
            self.judge
                .observe(&mut self.incident, v, mono, wall, &who())
        }
    }

    fn failed() -> Verdict {
        failed_with("timed out")
    }

    fn failed_with(text: &str) -> Verdict {
        Verdict::Failed {
            what: text.to_owned(),
            mail: text.to_owned(),
        }
    }

    fn degraded(text: &str) -> Verdict {
        let what = format!("the receiver reported itself degraded: {text}");
        Verdict::Degraded {
            mail: what.clone(),
            what,
        }
    }

    #[test]
    fn a_deploy_shorter_than_the_window_mails_nothing() {
        let mut r = Run::new();
        assert_eq!(r.at(0, failed()), Outcome::Nothing);
        assert_eq!(r.at(30, failed()), Outcome::Nothing);
        assert_eq!(r.at(90, failed_with("HTTP 502")), Outcome::Nothing);
        assert_eq!(r.at(110, Verdict::Healthy), Outcome::Nothing);
        assert!(r.incident.is_none());
        assert_eq!(r.judge.interval(false), tuning::DEFAULT.probe_healthy);
        // The window starts again after a healthy answer.
        assert_eq!(r.at(200, failed()), Outcome::Nothing);
        assert_eq!(r.at(310, failed()), Outcome::Nothing);
    }

    #[test]
    fn failures_lasting_the_window_open_one_incident_and_health_closes_it() {
        let mut r = Run::new();
        r.at(0, failed());
        assert_eq!(r.judge.interval(false), tuning::DEFAULT.probe_watchful);
        r.at(60, failed_with("HTTP 502"));
        let Outcome::Mail(down) = r.at(120, failed()) else {
            panic!("no down mail");
        };
        assert!(down.subject.contains("cannot verify"));
        assert!(
            down.body
                .contains("first failed to get a healthy answer at 1970-01-01 00:00 UTC")
        );
        assert!(down.body.contains("HTTP 502"));
        let i = r.incident.clone().expect("open");
        assert_eq!(i.first, 0);
        assert_eq!(i.seen.len(), 2);
        assert_eq!(r.at(150, failed()), Outcome::Nothing);
        assert_eq!(r.at(180, degraded("store")), Outcome::Changed);
        assert_eq!(r.at(570, Verdict::Healthy), Outcome::Nothing);
        let Outcome::Mail(back) = r.at(600, Verdict::Healthy) else {
            panic!("no back mail");
        };
        assert!(back.subject.contains("ok again"));
        assert!(back.body.contains("degraded: store"));
        assert!(back.body.contains(&time::show(10 * MIN)));
        assert!(r.incident.is_none());
    }

    #[test]
    fn degraded_opens_at_once_and_keeps_an_earlier_failure_as_the_start() {
        let mut r = Run::new();
        let Outcome::Mail(d) = r.at(0, degraded("no subscriber")) else {
            panic!("degraded must mail at once");
        };
        assert!(d.body.contains("no subscriber"));
        assert!(d.subject.contains("degraded"));
        let mut r = Run::new();
        r.at(0, failed());
        assert!(matches!(r.at(30, degraded("x")), Outcome::Mail(_)));
        let i = r.incident.expect("open");
        assert_eq!(i.first, 0);
        assert_eq!(i.seen[0].what, "timed out");
        assert_eq!(i.seen[1].at, time::ticks_from_seconds(30));
    }

    #[test]
    fn an_incident_open_at_start_needs_two_consecutive_healthy_answers() {
        let mut r = Run::new();
        r.incident = Some(Incident::new(who().url, -5 * MIN));
        assert_eq!(r.judge.interval(true), tuning::DEFAULT.probe_watchful);
        assert_eq!(r.at(0, Verdict::Healthy), Outcome::Nothing);
        assert_eq!(r.at(30, failed()), Outcome::Changed);
        assert_eq!(r.at(60, Verdict::Healthy), Outcome::Nothing);
        assert_eq!(r.at(90, degraded("store")), Outcome::Changed);
        assert_eq!(r.at(120, Verdict::Healthy), Outcome::Nothing);
        assert!(matches!(r.at(150, Verdict::Healthy), Outcome::Mail(_)));
        assert!(r.incident.is_none());
    }
}
