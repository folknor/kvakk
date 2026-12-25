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
//! One thing mails within an open incident: a message of priority 4 or 5
//! that no stream has taken in time. An incident is often open already then,
//! since the phone's absence opens one, and the owner must hear that an alert
//! waits too. It mails once for each priority higher than those before, and
//! starts anew when two verified answers in a row name no such message,
//! whatever else is wrong. A failed probe is no evidence and breaks the pair.
//!
//! "Healthy" is what the receiver says of its own side. A `degraded` from
//! an absent subscriber clears when the receiver restarts, since the receiver
//! gives the phone time to reconnect after a start; the close
//! mail therefore says only that the receiver answers ok, never that alerts
//! reach the phone. Nothing the watcher sees can prove that.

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
    /// `waiting` is the highest priority of which a message is overdue.
    Degraded {
        what: String,
        mail: String,
        waiting: Option<u8>,
    },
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
    /// An incident opened or closed, or a message waits in an open one; save
    /// it and send this.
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
    // The same for the messages an open incident mailed about: the last
    // verified answer named none.
    none_waiting: bool,
}

impl Judge {
    pub(super) const fn new(tuning: Tuning) -> Self {
        Self {
            tuning,
            suspect: None,
            recovery_seen: false,
            none_waiting: false,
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
        let calm = match &verdict {
            Verdict::Healthy => true,
            Verdict::Degraded { waiting, .. } => waiting.is_none(),
            Verdict::Failed { .. } => false,
        };
        let confirmed = std::mem::replace(&mut self.none_waiting, calm) && calm;
        let rearmed = confirmed
            && incident
                .as_mut()
                .is_some_and(|i| i.waiting.take().is_some());
        let unless_rearmed = if rearmed {
            Outcome::Changed
        } else {
            Outcome::Nothing
        };
        let (what, mail, waiting, authoritative) = match verdict {
            Verdict::Healthy => {
                self.suspect = None;
                if !self.recovery_seen {
                    self.recovery_seen = incident.is_some();
                    return unless_rearmed;
                }
                self.recovery_seen = false;
                return incident
                    .take()
                    .map_or(Outcome::Nothing, |i| Outcome::Mail(back(&i, wall, who)));
            }
            Verdict::Degraded {
                what,
                mail,
                waiting,
            } => (what, mail, waiting, true),
            Verdict::Failed { what, mail } => (what, mail, None, false),
        };
        self.recovery_seen = false;
        let o = Observation {
            at: wall,
            what,
            mail,
        };
        if let Some(i) = incident {
            let noted = i.note(o, self.tuning);
            if let Some(priority) = waiting
                && waiting > i.waiting
            {
                i.waiting = waiting;
                return Outcome::Mail(undelivered(i, priority, wall, who));
            }
            return if noted {
                Outcome::Changed
            } else {
                unless_rearmed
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
        let Some(mut s) = self.suspect.take() else {
            return Outcome::Nothing;
        };
        s.incident.waiting = waiting;
        let draft = down(&s.incident, authoritative, wall, who);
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
/// the watcher's side as much as the receiver's. A message that waits comes
/// first: it is what the owner can act on.
fn down(i: &Incident, reported: bool, wall: Ticks, who: &Who) -> Draft {
    let subject = match i.waiting {
        Some(priority) => waits(priority),
        None if reported => "kvakk watcher: the receiver reports itself degraded".to_owned(),
        None => "kvakk watcher: cannot verify the receiver".to_owned(),
    };
    let advice = i.waiting.map_or_else(String::new, |priority| {
        format!("\n{}", overdue(priority, wall))
    });
    Draft {
        subject,
        body: format!(
            "The kvakk watcher on {} first failed to get a healthy answer at {} from the receiver \
             at {}.\n\nWhat it saw:\n{}\nWhile this lasts, alerts may not reach the \
             phone. Another mail follows when two consecutive probes answer ok.\n{advice}",
            who.host,
            time::show(i.first),
            who.url,
            lines(i)
        ),
    }
}

fn waits(priority: u8) -> String {
    format!("kvakk watcher: a priority {priority} message may not have reached the phone")
}

/// What the receiver said at `wall` of a message overdue, and what to do. The
/// app shows nothing wrong while it is without a stream, and can take an hour
/// or more to come back.
fn overdue(priority: u8, wall: Ticks) -> String {
    format!(
        "At {} the receiver said that no ntfy stream had taken a priority {priority} message \
         in time. This mail cannot say what the message is.\n\n\
         Open the ntfy app: that can be enough for the phone to connect again and get it. If \
         nothing comes, restart the subscription there. kvakk --history, on the receiver, \
         prints it in any case.\n\n\
         Until the receiver has twice in a row named no such message, only one of a higher \
         priority sends another mail like this.\n",
        time::show(wall)
    )
}

/// The mail of a message overdue while an incident is open.
fn undelivered(i: &Incident, priority: u8, wall: Ticks, who: &Who) -> Draft {
    Draft {
        subject: waits(priority),
        body: format!(
            "{}\nThe kvakk watcher on {} saw this at the receiver at {}, in the incident that \
             began at {}. Another mail follows when it ends.\n",
            overdue(priority, wall),
            who.host,
            who.url,
            time::show(i.first),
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
             This vouches for the receiver's own side, not that alerts reach the \
             phone.\n",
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

/// The mail when the watcher's state cannot be written, since `since`. It can
/// be read long after, so it dates the failure and claims nothing of now.
pub(crate) fn unsaved(since: Ticks, wall: Ticks, who: &Who) -> Draft {
    Draft {
        subject: "kvakk watcher: it cannot write its state to disk".to_owned(),
        body: format!(
            "The watcher on {} could not write its state at {}, and still could not at {}. \
             Check that host's disk: it may be full or failing.\n\n\
             The watcher goes on watching the receiver at {} and mailing you, from memory. If \
             it is restarted before it can write again, it forgets what it has seen since then: \
             mail it still owes you may never come, and mail you already have may come again.\n\n\
             Its journal says when writing works again. While it does not, a mail like this \
             comes at most once a day, and anew after a restart.\n",
            who.host,
            time::show(since),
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
        degraded_by(text, None)
    }

    fn degraded_by(text: &str, waiting: Option<u8>) -> Verdict {
        let what = format!("the receiver reported itself degraded: {text}");
        Verdict::Degraded {
            mail: what.clone(),
            what,
            waiting,
        }
    }

    /// The subjects mailed for one verdict every 30 seconds.
    fn subjects(verdicts: impl IntoIterator<Item = Verdict>) -> Vec<String> {
        let mut r = Run::new();
        let mut out = Vec::new();
        for (n, v) in (0..).zip(verdicts) {
            if let Outcome::Mail(d) = r.at(30 * n, v) {
                out.push(d.subject);
            }
        }
        out
    }

    #[test]
    fn a_waiting_message_mails_once_per_higher_priority_until_none_waits() {
        let w = |p| degraded_by("x", Some(p));
        let none = || degraded("storage");
        let (four, five) = (waits(4), waits(5));
        let (four, five) = (four.as_str(), five.as_str());
        let opened = "kvakk watcher: the receiver reports itself degraded";
        // An absence opened the incident; the alerts after it still mail.
        assert_eq!(
            subjects([none(), w(4), w(4), w(5), w(4), w(4), w(5)]),
            [opened, four, five]
        );
        // Opened by the message itself: one mail for both.
        assert_eq!(subjects([w(5), w(5), w(4)]), [five]);
        // Two verified answers without one start anew, whatever is wrong.
        assert_eq!(subjects([w(5), none(), none(), w(4)]), [five, four]);
        assert_eq!(
            subjects([w(5), none(), Verdict::Healthy, w(5)]),
            [five, five]
        );
        // One is not enough, and a failed probe between is no evidence.
        assert_eq!(subjects([w(5), none(), w(5)]), [five]);
        assert_eq!(subjects([w(5), none(), failed(), none(), w(5)]), [five]);
        // More distinct trouble than an incident keeps hides no message.
        let many = (0..20).map(|n| degraded(&n.to_string()));
        assert_eq!(subjects(many.chain([w(5)])), [opened, five]);
    }

    #[test]
    fn a_waiting_message_says_what_to_do_and_a_restart_does_not_repeat_it() {
        let mut r = Run::new();
        r.at(0, degraded("absent"));
        let Outcome::Mail(d) = r.at(60, degraded_by("p4", Some(4))) else {
            panic!("no mail");
        };
        assert!(d.body.contains("At 1970-01-01 00:01 UTC"), "{}", d.body);
        assert!(d.body.contains("taken a priority 4 message"), "{}", d.body);
        // The state file holds the incident; the judge starts afresh.
        r.judge = Judge::default();
        assert_eq!(r.at(90, degraded_by("p4", Some(4))), Outcome::Nothing);
        assert_eq!(r.at(120, degraded("absent")), Outcome::Nothing);
        assert_eq!(r.at(150, degraded("absent")), Outcome::Changed);
        assert!(matches!(
            r.at(180, degraded_by("p4", Some(4))),
            Outcome::Mail(_)
        ));
        // An opening mail dates the message by its own answer.
        let mut r = Run::new();
        r.at(0, failed());
        let Outcome::Mail(d) = r.at(60, degraded_by("other", Some(5))) else {
            panic!("no mail");
        };
        assert_eq!(d.subject, waits(5));
        assert!(
            d.body.contains("At 1970-01-01 00:01 UTC the receiver"),
            "{}",
            d.body
        );
        assert!(d.body.contains("taken a priority 5 message"), "{}", d.body);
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
