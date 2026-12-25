//! Which session reconnects a configured known logon quiets (kvakk#51).
//!
//! A Security 4778's `ClientAddress` cannot be trusted alone: Windows
//! documents the Remote Desktop client address as reported by the client.
//! The 4624 of type 7 Windows writes for the same reconnect carries the
//! address the authenticating service gave LSASS, so a 4778 claiming a known
//! source is counted only when such an unlock from that source is near it.
//! No field joins the two records, so the match is inferred, and every doubt
//! leaves the 4778 a notice (`reference/protocol.md`, "Logons").

use std::collections::VecDeque;

use crate::{
    logins::{self, Token},
    record::Verdict,
    rules::{Fields, Kind, RECONNECT},
    time::{Ticks, ticks_from_seconds},
};

/// The most unlocks kept per host. Dropping one leaves the time around it
/// unprovable, so no reconnect there is counted ([`Unlocks::lost`]).
const KEPT_MAX: usize = 128;

/// How far apart, by the events' own times, a reconnect and its unlock may
/// be, both ways.
const NEAR_SECONDS: i64 = 2;

/// One stored 4624 of type 7.
#[derive(Clone)]
struct Unlock {
    /// The account's comparison key; `None` if its fields cannot be read,
    /// which stands against every account.
    account: Option<String>,
    /// The known logon it matched when it was stored.
    label: Option<String>,
    time: Ticks,
    /// Its split token's evidence, if it has any.
    token: Option<Token>,
    /// A reconnect has been counted on it.
    spent: bool,
}

/// One host's latest unlocks, rebuilt by replay from stored events. Every
/// account's are kept, so one stored before an entry was added still stands
/// against a reconnect after it.
#[derive(Clone, Default)]
pub(crate) struct Unlocks {
    kept: VecDeque<Unlock>,
    /// The latest event time ever dropped.
    lost: Option<Ticks>,
}

impl Unlocks {
    /// Takes in an events post's new unlocks, then judges its reconnects in
    /// order: each candidate's index, and whether it is counted. A candidate
    /// is a 4778 whose own fields match a known logon, its label as threat.
    /// Run on a copy to decide and on the index once committed, it answers
    /// the same: a reconnect not counted changes nothing.
    pub(crate) fn take(&mut self, verdicts: &[Verdict], body: &[u8]) -> Vec<(usize, bool)> {
        let relevant = |v: &Verdict| {
            matches!(v, Verdict::New(f) if matches!(f.id, 4624 | RECONNECT) && matches!(
                f.kind,
                Kind::Logon | Kind::KnownLogon | Kind::KnownUnlock | Kind::Unlock
            ))
        };
        if !verdicts.iter().any(relevant) {
            return Vec::new();
        }
        let events = crate::rules::event_list(body);
        let mut candidates = Vec::new();
        for (i, v) in verdicts.iter().enumerate().filter(|(_, v)| relevant(v)) {
            let (Verdict::New(f), Some(event)) = (v, events.get(i)) else {
                continue;
            };
            let Some(time) = event
                .get("time")
                .and_then(serde_json::Value::as_str)
                .and_then(crate::time::parse)
            else {
                continue;
            };
            let pairs: Vec<_> = crate::rules::event_fields(event).collect();
            let fields = Fields(&pairs);
            if f.id == RECONNECT {
                let account = logins::identity(fields, "AccountDomain", "AccountName");
                if let (Some(account), Some(label)) = (account, &f.threat) {
                    candidates.push((i, account, label.clone(), time));
                }
            } else if fields.one("LogonType") == Ok(logins::UNLOCK) {
                self.add(Unlock {
                    account: logins::identity(fields, "TargetDomainName", "TargetUserName"),
                    label: f.threat.clone(),
                    time,
                    token: logins::token(fields, time, f.threat.as_deref()),
                    spent: false,
                });
            }
        }
        candidates
            .into_iter()
            .map(|(i, account, label, time)| (i, self.spend(&account, &label, time)))
            .collect()
    }

    /// The other half of a split token is the same unlock, spent or not.
    fn add(&mut self, unlock: Unlock) {
        if let Some(token) = &unlock.token
            && self
                .kept
                .iter()
                .any(|u| u.token.as_ref().is_some_and(|t| t.mates(token)))
        {
            return;
        }
        if self.kept.len() == KEPT_MAX
            && let Some(old) = self.kept.pop_front()
        {
            self.lost = Some(self.lost.map_or(old.time, |t| t.max(old.time)));
        }
        self.kept.push_back(unlock);
    }

    /// Whether an unspent unlock with this label is near `time` and nothing
    /// near it says the account came from anywhere else, another address
    /// listed for it included. Spends the unlock.
    fn spend(&mut self, account: &str, label: &str, time: Ticks) -> bool {
        let span = ticks_from_seconds(NEAR_SECONDS);
        if self.lost.is_some_and(|t| t >= time.saturating_sub(span)) {
            return false;
        }
        let near = |u: &Unlock| u.time.abs_diff(time) <= span.unsigned_abs();
        let ours = |u: &Unlock| u.label.as_deref() == Some(label);
        if self
            .kept
            .iter()
            .any(|u| near(u) && !ours(u) && u.account.as_deref().is_none_or(|a| a == account))
        {
            return false;
        }
        match self
            .kept
            .iter_mut()
            .find(|u| near(u) && ours(u) && !u.spent)
        {
            Some(u) => {
                u.spent = true;
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::content::EventFacts;

    fn unlock(label: Option<&str>, time: Ticks) -> Unlock {
        Unlock {
            account: Some("D\\A".to_owned()),
            label: label.map(str::to_owned),
            time,
            token: None,
            spent: false,
        }
    }

    #[test]
    fn each_unlock_counts_one_reconnect_near_it() {
        let s = ticks_from_seconds(1);
        let mut u = Unlocks::default();
        u.add(unlock(Some("y"), 0));
        assert!(!u.spend("D\\A", "y", 3 * s), "too late");
        assert!(!u.spend("D\\A", "z", 0), "another source");
        assert!(u.spend("D\\A", "y", 2 * s));
        assert!(!u.spend("D\\A", "y", 0), "spent");
        u.add(unlock(Some("y"), s));
        assert!(u.spend("D\\A", "y", s));
    }

    /// The events post these events make, and each event's verdict as the
    /// rules of an account listed at two addresses give it. An event is its
    /// ID, its address and its second.
    fn post(events: &[(u64, &str, u32)]) -> (Vec<Verdict>, Vec<u8>) {
        let logins = logins::tests::two_sources();
        let (verdicts, events): (Vec<_>, Vec<_>) = events
            .iter()
            .map(|&(id, ip, second)| {
                let pairs = if id == RECONNECT {
                    vec![
                        ("AccountDomain", "DOM"),
                        ("AccountName", "adm"),
                        ("ClientAddress", ip),
                    ]
                } else {
                    vec![
                        ("LogonType", logins::UNLOCK),
                        ("TargetDomainName", "DOM"),
                        ("TargetUserName", "adm"),
                        ("IpAddress", ip),
                    ]
                };
                let (kind, threat) = if id == RECONNECT {
                    logins.judge_reconnect(Fields(&pairs))
                } else {
                    logins.judge(Fields(&pairs))
                };
                let verdict = Verdict::New(EventFacts {
                    identity: [0; 32],
                    kind,
                    threat,
                    channel: "Security".to_owned(),
                    provider: "Microsoft-Windows-Security-Auditing".to_owned(),
                    id,
                });
                let time = format!("2026-01-01T00:00:{second:02}Z");
                (verdict, json!({ "time": time, "fields": pairs }))
            })
            .unzip();
        let body = json!({ "events": events }).to_string().into_bytes();
        (verdicts, body)
    }

    #[test]
    fn each_listed_address_backs_only_its_own_reconnects() {
        let [a, b] = logins::tests::SOURCES;
        let take = |u: &mut Unlocks, events: &[(u64, &str, u32)]| {
            let (verdicts, body) = post(events);
            u.take(&verdicts, &body)
        };
        // Apart in time, each is counted.
        let apart = [
            (4624, a, 0),
            (RECONNECT, a, 0),
            (4624, b, 10),
            (RECONNECT, b, 10),
        ];
        assert_eq!(
            take(&mut Unlocks::default(), &apart),
            [(1, true), (3, true)]
        );
        // An unlock from one is no evidence for the other.
        let crossed = [(4624, b, 0), (RECONNECT, a, 0)];
        assert_eq!(take(&mut Unlocks::default(), &crossed), [(1, false)]);
        // Both near each other in one post: each stands against the other,
        // whatever their order in it.
        let near = [
            (RECONNECT, a, 0),
            (4624, a, 0),
            (4624, b, 1),
            (RECONNECT, b, 1),
        ];
        assert_eq!(
            take(&mut Unlocks::default(), &near),
            [(0, false), (3, false)]
        );
        // One already counted on still does.
        let mut u = Unlocks::default();
        assert_eq!(
            take(&mut u, &[(4624, b, 0), (RECONNECT, b, 0)]),
            [(1, true)]
        );
        assert_eq!(
            take(&mut u, &[(4624, a, 1), (RECONNECT, a, 1)]),
            [(1, false)]
        );
    }

    #[test]
    fn an_unlock_from_elsewhere_or_unreadable_stands_against_it() {
        for (account, blocks) in [
            (Some("D\\A".to_owned()), true),
            (None, true),
            (Some("D\\B".to_owned()), false),
        ] {
            let mut u = Unlocks::default();
            u.add(unlock(Some("y"), 0));
            u.add(Unlock {
                account,
                ..unlock(None, 0)
            });
            assert_eq!(u.spend("D\\A", "y", 0), !blocks);
        }
    }

    #[test]
    fn a_dropped_unlock_leaves_its_window_unproven() {
        let s = ticks_from_seconds(1);
        let mut u = Unlocks::default();
        u.add(unlock(None, 0));
        for _ in 0..KEPT_MAX {
            u.add(Unlock {
                account: Some("D\\B".to_owned()),
                ..unlock(None, s)
            });
        }
        u.kept.push_back(unlock(Some("y"), s));
        u.kept.push_back(unlock(Some("y"), 3 * s));
        assert!(!u.spend("D\\A", "y", s));
        assert!(u.spend("D\\A", "y", 3 * s));
    }
}
