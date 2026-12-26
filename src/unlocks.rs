//! Which session reconnects a configured known logon quiets (kvakk#51).
//!
//! A Security 4778's `ClientAddress` cannot be trusted alone: Windows
//! documents the Remote Desktop client address as reported by the client.
//! The 4624 of type 7 Windows writes for the same reconnect carries the
//! address the authenticating service gave LSASS, so a 4778 claiming a known
//! source is counted only when such an unlock from that source is near it.
//! No field joins the two records, so the match is inferred, and every doubt
//! leaves the 4778 a notice (`reference/protocol.md`, "Logons").

use std::{collections::VecDeque, net::IpAddr};

use crate::{
    body::Body,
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

/// One unlock: a stored 4624 of type 7, or the two of one split token.
#[derive(Clone)]
struct Unlock {
    /// The account's comparison key; `None` if its fields cannot be read,
    /// which stands against every account.
    account: Option<String>,
    /// The address it came from, if that was listed for the account when it
    /// was stored. How the entry was spelled then does not matter.
    source: Option<IpAddr>,
    time: Ticks,
    /// The time of its split token's other half, once that is stored.
    other: Option<Ticks>,
    /// Its split token's evidence, until the other half is stored.
    token: Option<Token>,
    /// A reconnect has been counted on it.
    spent: bool,
}

impl Unlock {
    /// Whether a reconnect at `time` is near either half.
    fn near(&self, time: Ticks) -> bool {
        let span = ticks_from_seconds(NEAR_SECONDS).unsigned_abs();
        let near = |t: Ticks| t.abs_diff(time) <= span;
        near(self.time) || self.other.is_some_and(near)
    }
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

/// Whether a new event is an unlock or a reconnect, as decided or as stored.
fn relevant(v: &Verdict) -> bool {
    matches!(v, Verdict::New(f) if matches!(f.id, 4624 | RECONNECT) && matches!(
        f.kind,
        Kind::Logon
            | Kind::LinkedLogon
            | Kind::KnownLogon
            | Kind::KnownUnlock
            | Kind::Unlock
    ))
}

impl Unlocks {
    /// What [`Self::take`] answers for a post not stored yet.
    pub(crate) fn judge(&self, verdicts: &[Verdict], body: &Body) -> Vec<(usize, bool)> {
        if !verdicts.iter().any(relevant) {
            return Vec::new();
        }
        self.clone().take(verdicts, body)
    }

    /// Takes in an events post's new unlocks, then judges its reconnects in
    /// order: each candidate's index, and whether it is counted. A candidate
    /// is a 4778 whose own fields match a known logon, its label as threat.
    /// Run on a copy to decide and on the index once committed, it answers
    /// the same: a reconnect not counted changes nothing. The second half of
    /// an unlock that notifies is not linked yet on the copy and is
    /// ([`Kind::LinkedLogon`]) on the index, so both kinds are taken.
    ///
    /// A stored count that finds no unlock was matched otherwise by an older
    /// kvakk. Which unlock it used is not stored, so none kept by then, its
    /// whole post's included, backs another reconnect; each still stands
    /// against one.
    pub(crate) fn take(&mut self, verdicts: &[Verdict], body: &Body) -> Vec<(usize, bool)> {
        if !verdicts.iter().any(relevant) {
            return Vec::new();
        }
        let events = body.events();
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
                let source = logins::address(fields, "ClientAddress");
                if f.threat.is_some()
                    && let (Some(account), Some(source)) = (account, source)
                {
                    let stored = f.kind == Kind::KnownLogon;
                    candidates.push((i, account, source, time, stored));
                }
            } else if fields.one("LogonType") == Ok(logins::UNLOCK) {
                self.add(Unlock {
                    account: logins::account(fields),
                    source: f
                        .threat
                        .as_ref()
                        .and_then(|_| logins::address(fields, "IpAddress")),
                    time,
                    other: None,
                    token: logins::token(fields, time, f.threat.as_deref()),
                    spent: false,
                });
            }
        }
        candidates
            .into_iter()
            .map(|(i, account, source, time, stored)| {
                let counted = self.spend(&account, source, time);
                if stored && !counted {
                    for u in &mut self.kept {
                        u.spent = true;
                    }
                }
                (i, counted)
            })
            .collect()
    }

    /// The other half of a split token is the same unlock, spent or not, at
    /// a time of its own. Each half matches once.
    fn add(&mut self, unlock: Unlock) {
        if let Some(token) = &unlock.token
            && let Some(first) = self
                .kept
                .iter_mut()
                .find(|u| u.token.as_ref().is_some_and(|t| t.mates(token)))
        {
            first.other = Some(unlock.time);
            first.token = None;
            return;
        }
        if self.kept.len() == KEPT_MAX
            && let Some(old) = self.kept.pop_front()
        {
            self.lost = self.lost.max(Some(old.time)).max(old.other);
        }
        self.kept.push_back(unlock);
    }

    /// Whether an unspent unlock of this account from `source` is near `time`
    /// and nothing near it says the account came from anywhere else, another
    /// address listed for it included. Spends the unlock.
    fn spend(&mut self, account: &str, source: IpAddr, time: Ticks) -> bool {
        let span = ticks_from_seconds(NEAR_SECONDS);
        if self.lost.is_some_and(|t| t >= time.saturating_sub(span)) {
            return false;
        }
        let ours = |u: &Unlock| u.source == Some(source) && u.account.as_deref() == Some(account);
        if self
            .kept
            .iter()
            .any(|u| u.near(time) && !ours(u) && u.account.as_deref().is_none_or(|a| a == account))
        {
            return false;
        }
        match self
            .kept
            .iter_mut()
            .find(|u| u.near(time) && ours(u) && !u.spent)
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

    /// Two addresses.
    const Y: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 5));
    const Z: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 6));

    fn unlock(source: Option<IpAddr>, time: Ticks) -> Unlock {
        Unlock {
            account: Some("D\\A".to_owned()),
            source,
            time,
            other: None,
            token: None,
            spent: false,
        }
    }

    #[test]
    fn each_unlock_counts_one_reconnect_near_it() {
        let s = ticks_from_seconds(1);
        let mut u = Unlocks::default();
        u.add(unlock(Some(Y), 0));
        assert!(!u.spend("D\\A", Y, 3 * s), "too late");
        assert!(!u.spend("D\\A", Z, 0), "another source");
        assert!(u.spend("D\\A", Y, 2 * s));
        assert!(!u.spend("D\\A", Y, 0), "spent");
        u.add(unlock(Some(Y), s));
        assert!(u.spend("D\\A", Y, s));
    }

    /// One half of a split token, `own` 1 or 2, from `source`.
    fn half(own: u8, source: Option<IpAddr>, time: Ticks) -> Unlock {
        let (a, b) = if own == 1 {
            ("0x1", "0x2")
        } else {
            ("0x2", "0x1")
        };
        let fields = [
            ("LogonType", logins::UNLOCK),
            ("TargetDomainName", "D"),
            ("TargetUserName", "a"),
            ("TargetLogonId", a),
            ("TargetLinkedLogonId", b),
        ];
        Unlock {
            token: logins::token(Fields(&fields), time, None),
            ..unlock(source, time)
        }
    }

    #[test]
    fn a_split_token_is_one_unlock_at_both_its_times() {
        let s = ticks_from_seconds(1);
        // Near the second half alone, and once for both.
        let mut u = Unlocks::default();
        u.add(half(1, Some(Y), 0));
        u.add(half(2, Some(Y), s));
        assert!(u.spend("D\\A", Y, 3 * s));
        assert!(!u.spend("D\\A", Y, 0));
        // The second half from elsewhere stands against it where the first
        // no longer does.
        let mut u = Unlocks::default();
        u.add(half(1, None, 0));
        u.add(half(2, None, s));
        u.add(unlock(Some(Y), 3 * s));
        assert!(!u.spend("D\\A", Y, 3 * s));
        assert!(u.spend("D\\A", Y, 4 * s));
        // Each half matches once: a third is an unlock of its own.
        let mut u = Unlocks::default();
        for own in [1, 2, 2] {
            u.add(half(own, Some(Y), 0));
        }
        assert!(u.spend("D\\A", Y, 0));
        assert!(u.spend("D\\A", Y, 0));
        assert!(!u.spend("D\\A", Y, 0));
        // Dropped, it leaves the time around its later half unproven.
        let mut u = Unlocks::default();
        u.add(half(1, None, 0));
        u.add(half(2, None, s));
        for _ in 0..KEPT_MAX {
            u.add(unlock(Some(Y), 3 * s));
        }
        assert!(!u.spend("D\\A", Y, 3 * s));
        assert!(u.spend("D\\A", Y, 4 * s));
    }

    /// The events post these events make, and each event's verdict as the
    /// rules of an account listed at two addresses give it. An event is its
    /// ID, its address and its second.
    fn post(events: &[(u64, &str, u32)]) -> (Vec<Verdict>, Body) {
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
        (verdicts, body.into())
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

    /// Its first half may have been dropped here while still a candidate
    /// for linking.
    #[test]
    fn a_linked_unlock_is_taken_as_it_was_before_linking() {
        let [a, _] = logins::tests::SOURCES;
        for kind in [Kind::Logon, Kind::LinkedLogon] {
            let (mut verdicts, body) =
                post(&[(4624, "192.0.2.6", 0), (4624, a, 1), (RECONNECT, a, 1)]);
            let Verdict::New(f) = &mut verdicts[0] else {
                panic!("new")
            };
            f.kind = kind;
            assert_eq!(
                Unlocks::default().take(&verdicts, &body),
                [(2, false)],
                "{kind:?}"
            );
        }
    }

    /// An older kvakk may have counted a reconnect these rules find no
    /// unlock for. The rest then back none either, but a later one does.
    #[test]
    fn a_stored_count_without_an_unlock_spends_all_kept() {
        let [a, _] = logins::tests::SOURCES;
        let mut u = Unlocks::default();
        let (mut verdicts, body) = post(&[(4624, a, 0), (RECONNECT, a, 10)]);
        // Judged now, it is not counted and changes nothing.
        let mut live = u.clone();
        assert_eq!(live.take(&verdicts, &body), [(1, false)]);
        let (near, near_body) = post(&[(RECONNECT, a, 0)]);
        assert_eq!(live.take(&near, &near_body), [(0, true)]);
        let Verdict::New(f) = &mut verdicts[1] else {
            panic!("new")
        };
        f.kind = Kind::KnownLogon;
        u.take(&verdicts, &body);
        let mut next = |events: &[(u64, &str, u32)]| {
            let (verdicts, body) = post(events);
            u.take(&verdicts, &body)
        };
        assert_eq!(next(&[(RECONNECT, a, 0)]), [(0, false)]);
        assert_eq!(next(&[(4624, a, 20), (RECONNECT, a, 20)]), [(1, true)]);
    }

    #[test]
    fn an_unlock_from_elsewhere_or_unreadable_stands_against_it() {
        for (account, blocks) in [
            (Some("D\\A".to_owned()), true),
            (None, true),
            (Some("D\\B".to_owned()), false),
        ] {
            let mut u = Unlocks::default();
            u.add(unlock(Some(Y), 0));
            u.add(Unlock {
                account,
                ..unlock(None, 0)
            });
            assert_eq!(u.spend("D\\A", Y, 0), !blocks);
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
        u.kept.push_back(unlock(Some(Y), s));
        u.kept.push_back(unlock(Some(Y), 3 * s));
        assert!(!u.spend("D\\A", Y, s));
        assert!(u.spend("D\\A", Y, 3 * s));
    }
}
