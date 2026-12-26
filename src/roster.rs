//! The store's roster: which hosts it watches and how each one stands
//! ([`Deadman`]), and every tailnet node it has bound ([`Identities`]).
//! One fold builds it, called by [`crate::ledger::Index`] at every commit
//! and replay and by `kvakk --hosts` ([`crate::hosts`]) over a snapshot of
//! the store, so the listing folds what it reads exactly as the receiver
//! does and cannot drift from it. It holds a few entries per host and node, never
//! the index's per-post state, so reading it needs nothing of the size of
//! the receiver's replay.

use crate::{
    deadman::{Beat, Deadman},
    identity::Identities,
    record::{Detail, Effect, Frame, Outcome, Record},
    rules::Class,
    time::Ticks,
};

/// The watched hosts' liveness and the store's node bindings.
pub(crate) struct Roster {
    pub(crate) deadman: Deadman,
    pub(crate) nodes: Identities,
}

/// A host's standing in the roster (`reference/delivery.md`, "Watched
/// hosts").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Watched, with no silence or absence open.
    Watched,
    /// Watched, with a server's silence open.
    Silent,
    /// Watched, with a client's long absence open.
    Absent,
    /// A node that owns its name and is not watched. The writer leaves such
    /// a node out of a watch only when `[tailnet] forget` lists it, so it
    /// was forgotten and has not enrolled again since. Whether today's
    /// config still lists it is not the store's to say.
    Forgotten,
    /// A node not watched whose last name a pin gave to another node.
    Displaced,
}

/// One row of the listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    /// The stored host key: a node's last name when it is not watched.
    pub(crate) host: String,
    /// The node bound to a watched host now, or the row's own node when it
    /// is not watched.
    pub(crate) node: Option<String>,
    /// The class the host is judged by; none when it is not watched.
    pub(crate) class: Option<Class>,
    pub(crate) state: State,
    /// The arrival of the host's last fresh heartbeat in its current watch
    /// period; none if it has sent none since its watch began, and for a
    /// host not watched.
    pub(crate) last_fresh: Option<Ticks>,
}

impl Roster {
    pub(crate) fn new(deadman: Deadman) -> Self {
        Self {
            deadman,
            nodes: Identities::default(),
        }
    }

    /// Folds one committed frame in, and returns the keys a watch gave to
    /// another node: their liveness is dropped here, and the caller drops
    /// whatever else it keeps under them.
    pub(crate) fn fold(&mut self, frame: &Frame) -> Vec<String> {
        match &frame.record {
            Record::Watch(hosts) => {
                // Judged against the bindings before this watch: a host
                // it gives to another node starts afresh.
                let replaced = self.nodes.replaced(hosts);
                // The nodes first, while the dead-man still holds every
                // host's class until now, those it is to forget included.
                let deadman = &self.deadman;
                self.nodes.fold_watch(hosts, |key| deadman.class(key));
                for key in &replaced {
                    self.deadman.forget(key);
                }
                self.deadman.watch(hosts, frame.arrival);
                return replaced;
            }
            Record::Observed(o) => {
                self.nodes.fold_observed(o);
                if o.effect == Effect::Rise
                    && let Some(class) = o.seen.resolved
                {
                    self.deadman.rise(&o.host, class);
                }
            }
            Record::Silence(s) => self.deadman.silence(&s.host, s.class),
            Record::Post(p) => {
                // Enrolled first, so the enrolling heartbeat is its first
                // liveness.
                if let Some(e) = &p.enrolled {
                    self.nodes.fold_enroll(&p.host, e);
                    self.deadman.enroll(&p.host, e.class, frame.arrival);
                }
                if let Outcome::Accepted {
                    detail,
                    reused,
                    findings,
                    ..
                } = &p.outcome
                    && let Detail::Heartbeat { fresh, sent, .. } = &**detail
                {
                    let beat = Beat {
                        fresh: *fresh,
                        sent: *sent,
                        faulty: *reused || !findings.is_empty(),
                    };
                    self.deadman.heartbeat(&p.host, frame.arrival, &beat);
                }
            }
            _ => {}
        }
        Vec::new()
    }

    /// Every watched host, then every bound node not watched under its own
    /// name, sorted by host key and then node.
    pub(crate) fn rows(&self) -> Vec<Row> {
        let ids = &self.nodes;
        // The node a key is bound to: its owner, if that node's name is it.
        let bound = |key: &str| {
            ids.owner(key)
                .filter(|id| ids.node(id).is_some_and(|n| n.key == key))
        };
        let mut rows: Vec<Row> = self
            .deadman
            .hosts()
            .map(|(key, l)| Row {
                host: key.to_owned(),
                node: bound(key).map(str::to_owned),
                class: Some(l.class),
                state: match l.silent {
                    None => State::Watched,
                    Some(Class::Server) => State::Silent,
                    Some(Class::Client) => State::Absent,
                },
                last_fresh: l.last_fresh,
            })
            .collect();
        for (id, n) in ids.nodes() {
            let owns = ids.owner(&n.key) == Some(id);
            if owns && self.deadman.class(&n.key).is_some() {
                continue;
            }
            rows.push(Row {
                host: n.key.clone(),
                node: Some(id.to_owned()),
                class: None,
                state: if owns {
                    State::Forgotten
                } else {
                    State::Displaced
                },
                last_fresh: None,
            });
        }
        rows.sort_by(|a, b| (&a.host, &a.node).cmp(&(&b.host, &b.node)));
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Defender, record::Watched};

    fn watch(hosts: &[(&str, Option<&str>)]) -> Record {
        Record::Watch(
            hosts
                .iter()
                .map(|(key, node)| Watched {
                    key: (*key).to_owned(),
                    class: Class::Server,
                    node: node.map(str::to_owned),
                    defender: Some(Defender::Absent),
                })
                .collect(),
        )
    }

    fn frame(seq: u64, arrival: Ticks, record: Record) -> Frame {
        Frame {
            seq,
            arrival,
            record,
            dedup: crate::record::Dedup::default(),
        }
    }

    #[test]
    fn a_node_whose_name_a_pin_takes_is_displaced_and_one_left_out_is_forgotten() {
        let mut r = Roster::new(Deadman::default());
        let replaced = r.fold(&frame(
            0,
            0,
            watch(&[("nas", Some("nA")), ("lap", Some("nL")), ("qa", None)]),
        ));
        assert!(replaced.is_empty());
        let fresh = Beat {
            fresh: true,
            sent: 5,
            faulty: false,
        };
        r.deadman.heartbeat("nas", 5, &fresh);
        r.deadman.heartbeat("qa", 5, &fresh);
        // nas pinned to another node, lap left out of the watch: the new
        // node's watch starts afresh, qa's carries on.
        let replaced = r.fold(&frame(1, 10, watch(&[("nas", Some("nB")), ("qa", None)])));
        assert_eq!(replaced, vec!["nas".to_owned()]);
        let row = |host: &str, node: Option<&str>, state, class, last_fresh| Row {
            host: host.to_owned(),
            node: node.map(str::to_owned),
            class,
            state,
            last_fresh,
        };
        let server = Some(Class::Server);
        assert_eq!(
            r.rows(),
            vec![
                row("lap", Some("nL"), State::Forgotten, None, None),
                row("nas", Some("nA"), State::Displaced, None, None),
                row("nas", Some("nB"), State::Watched, server, None),
                row("qa", None, State::Watched, server, Some(5)),
            ]
        );
    }

    #[test]
    fn silence_and_absence_are_read_from_the_episode_not_the_class() {
        let mut r = Roster::new(Deadman::default());
        r.fold(&frame(0, 0, watch(&[("qa", None)])));
        r.deadman.silence("qa", Class::Client);
        assert_eq!(r.rows()[0].state, State::Absent);
        assert_eq!(r.rows()[0].class, Some(Class::Server));
        r.deadman.silence("qa", Class::Server);
        assert_eq!(r.rows()[0].state, State::Silent);
        // A client with a server's silence open: an escalation stored
        // before the watch that promotes it.
        let mut r = Roster::new(Deadman::default());
        r.fold(&frame(
            0,
            0,
            Record::Watch(vec![Watched::legacy("lap", Class::Client)]),
        ));
        r.deadman.silence("lap", Class::Server);
        assert_eq!(
            (r.rows()[0].state, r.rows()[0].class),
            (State::Silent, Some(Class::Client))
        );
    }
}
