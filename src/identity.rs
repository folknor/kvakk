//! Who a tailnet node is to kvakk (`reference/requirements.md`, points 14
//! to 16; `reference/protocol.md`, "The tailnet listener"): the class its
//! WhoIs answer gives it, and the store's memory of every node it has
//! bound, rebuilt by replay.
//!
//! A node is known by its stable ID. It is bound to a host key by a pin
//! (`[[host]]` with `node`, stored with the watch kvakk writes at start) or
//! by its first accepted post, which enrolls it ([`Enrollment`]). A binding
//! is never undone: a forgotten node keeps its name reserved, a node a pin
//! moves to another name keeps its earlier names, and each name has one
//! owner, the node bound to it last. Every key a watch ever held or a node
//! was ever bound to is known here, so a new node never enrolls under a
//! name that has a past, and so never inherits one; an owner gives such a
//! name to a node only by an explicit pin.
//!
//! The class: a pin fixes it. Otherwise the node's mapped tags give it
//! (the highest wins), and an untagged node owned by `[tailnet] owner` takes
//! the class its OS has in `[tailnet.owner_classes]`. The class a watched
//! host is judged by is the highest it has held since it was enrolled,
//! until the owner pins it lower or forgets it: a drop alerts once and
//! changes nothing else, a rise takes effect at once. Each observation that
//! differs from the last one stored for its node is stored with what it
//! decided ([`Observation`]).

use std::collections::{HashMap, HashSet};

use crate::{
    config::{Defender, Tailnet},
    record::{Effect, Enrollment, Observation, Seen, Watched},
    rules::Class,
};

/// What a node's WhoIs answer says of its class, without its pin. `tags`
/// are its tailnet tags, `os` its `Hostinfo.OS`, `login` its user's
/// `LoginName`.
pub(crate) fn resolve(
    tailnet: &Tailnet,
    tags: &[String],
    os: Option<&str>,
    login: Option<&str>,
) -> Seen {
    let mut seen = Seen::default();
    for tag in tags {
        match tailnet.classes.get(tag) {
            Some(Class::Server) => seen.server = true,
            Some(Class::Client) => seen.client = true,
            None => {}
        }
    }
    seen.resolved = if seen.server {
        Some(Class::Server)
    } else if seen.client {
        Some(Class::Client)
    } else if tags.is_empty()
        && let (Some(owner), Some(login)) = (&tailnet.owner, login)
        && owner.eq_ignore_ascii_case(login)
    {
        // A tagged node has no owner in Tailscale: only an untagged one is
        // the owner's device.
        os.and_then(|os| tailnet.owner_classes.get(&os.to_ascii_lowercase()))
            .copied()
    } else {
        None
    };
    seen
}

/// Whether a pinned node's tags give it another class than `pin`.
pub(crate) const fn disagrees(seen: Seen, pin: Class) -> bool {
    match pin {
        Class::Server => seen.client,
        Class::Client => seen.server,
    }
}

/// The name a node enrolls under: the first label of its tailnet name,
/// lowercased, if that is a host name.
pub(crate) fn candidate(name: Option<&str>) -> Option<String> {
    let label = name?.split('.').next()?.to_ascii_lowercase();
    crate::contract::is_host_name(&label).then_some(label)
}

/// The Defender expectation an unpinned node is enrolled with, from the OS
/// WhoIs reports: Windows has Defender with Tamper Protection required,
/// anything else has none.
pub(crate) fn defender_for(os: Option<&str>) -> Defender {
    if os.is_some_and(|os| os.eq_ignore_ascii_case("windows")) {
        Defender::Present { tamper: true }
    } else {
        Defender::Absent
    }
}

/// Order of classes for rises and drops: none below client below server.
const fn rank(class: Option<Class>) -> u8 {
    match class {
        None => 0,
        Some(Class::Client) => 1,
        Some(Class::Server) => 2,
    }
}

/// What a new observation of a node decides against the last one stored
/// (`stored`: its pin and what it saw) and the class its host is watched
/// at. A pinned node only alerts when its tags start disagreeing with the
/// pin in force; an unpinned one rises above its class, or drops below
/// both its class and what was last seen, which alerts once per drop.
pub(crate) fn effect(
    stored: Option<(Option<Class>, Seen)>,
    pin: Option<Class>,
    seen: Seen,
    watched: Class,
) -> Effect {
    if let Some(p) = pin {
        let was = matches!(stored, Some((Some(q), s)) if q == p && disagrees(s, p));
        return if disagrees(seen, p) && !was {
            Effect::Disagree
        } else {
            Effect::Nothing
        };
    }
    let now = rank(seen.resolved);
    let class = rank(Some(watched));
    let before = match stored {
        Some((None, s)) => rank(s.resolved),
        _ => class,
    };
    if now > class {
        Effect::Rise
    } else if now < class && now < before {
        if seen.resolved.is_none() {
            Effect::DropNone
        } else {
            Effect::Drop
        }
    } else {
        Effect::Nothing
    }
}

/// One node the store has bound.
#[derive(Debug, Clone)]
pub(crate) struct Node {
    /// The host key it is bound to now.
    pub(crate) key: String,
    /// Keys it was bound to before, still accepted in `host` from it.
    pub(crate) earlier: Vec<String>,
    /// Its last stored observation: its pin then, and what it saw.
    pub(crate) seen: Option<(Option<Class>, Seen)>,
}

/// The store's memory of nodes and names.
#[derive(Default)]
pub(crate) struct Identities {
    nodes: HashMap<String, Node>,
    /// Each name's owner: the node bound to it last.
    owners: HashMap<String, String>,
    /// Every key a watch ever held or a node was ever bound to.
    ever: HashSet<String>,
    /// Each watched key's Defender expectation, as stored.
    defenders: HashMap<String, Defender>,
    /// The last committed watch.
    watch: Vec<Watched>,
}

impl Identities {
    pub(crate) fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.get(id)
    }

    /// Every node bound, by stable ID, in no particular order.
    pub(crate) fn nodes(&self) -> impl Iterator<Item = (&str, &Node)> {
        self.nodes.iter().map(|(id, n)| (id.as_str(), n))
    }

    /// The node that owns `key`, if any.
    pub(crate) fn owner(&self, key: &str) -> Option<&str> {
        self.owners.get(key).map(String::as_str)
    }

    /// Whether `key` has a past: watched or bound at some time.
    pub(crate) fn known(&self, key: &str) -> bool {
        self.ever.contains(key)
    }

    /// The Defender expectation stored for `key`.
    pub(crate) fn defender(&self, key: &str) -> Option<Defender> {
        self.defenders.get(key).copied()
    }

    /// The last committed watch.
    pub(crate) fn watch(&self) -> &[Watched] {
        &self.watch
    }

    /// Every name `id` is accepted under: its key, then its earlier ones.
    pub(crate) fn names(&self, id: &str) -> Vec<String> {
        self.nodes
            .get(id)
            .map(|n| {
                let mut names = vec![n.key.clone()];
                names.extend(n.earlier.iter().cloned());
                names
            })
            .unwrap_or_default()
    }

    /// The keys a watch would start afresh: a host whose node it changes
    /// from one stable ID to another.
    pub(crate) fn replaced(&self, hosts: &[Watched]) -> Vec<String> {
        hosts
            .iter()
            .filter(|h| {
                let before = self
                    .watch
                    .iter()
                    .find(|w| w.key == h.key)
                    .and_then(|w| w.node.as_deref())
                    .or_else(|| self.owner(&h.key));
                matches!((before, h.node.as_deref()), (Some(a), Some(b)) if a != b)
            })
            .map(|h| h.key.clone())
            .collect()
    }

    /// Folds in a committed watch: every node it names bound to its key
    /// (an earlier key kept as a name of the node), every key known, and
    /// the Defender expectations it stores.
    pub(crate) fn fold_watch(&mut self, hosts: &[Watched]) {
        for h in hosts {
            self.ever.insert(h.key.clone());
            if let Some(d) = h.defender {
                self.defenders.insert(h.key.clone(), d);
            }
            if let Some(id) = &h.node {
                self.bind(id, &h.key);
                // A pin changed to another class ends a disagreement
                // observed under the old one: the next observation is
                // judged afresh.
                if let Some(n) = self.nodes.get_mut(id)
                    && matches!(n.seen, Some((Some(pin), _)) if pin != h.class)
                {
                    n.seen = None;
                }
            }
        }
        self.defenders
            .retain(|key, _| hosts.iter().any(|h| &h.key == key));
        self.watch = hosts.to_vec();
    }

    /// Folds in an enrollment of `key`.
    pub(crate) fn fold_enroll(&mut self, key: &str, e: &Enrollment) {
        self.ever.insert(key.to_owned());
        self.defenders.insert(key.to_owned(), e.defender);
        self.bind(&e.node, key);
        if let Some(n) = self.nodes.get_mut(&e.node) {
            n.seen = Some((None, e.seen));
        }
    }

    /// Folds in a stored observation.
    pub(crate) fn fold_observed(&mut self, o: &Observation) {
        if let Some(n) = self.nodes.get_mut(&o.node) {
            n.seen = Some((o.pin, o.seen));
        }
    }

    fn bind(&mut self, id: &str, key: &str) {
        self.ever.insert(key.to_owned());
        self.owners.insert(key.to_owned(), id.to_owned());
        let node = self.nodes.entry(id.to_owned()).or_insert_with(|| Node {
            key: key.to_owned(),
            earlier: Vec::new(),
            seen: None,
        });
        if node.key != key {
            let old = std::mem::replace(&mut node.key, key.to_owned());
            if !node.earlier.contains(&old) {
                node.earlier.push(old);
            }
            node.earlier.retain(|k| k != key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tailnet() -> Tailnet {
        Tailnet {
            listen: "100.64.0.1:8443".parse().expect("addr"),
            socket: "/run/ts.sock".into(),
            owner: Some("owner@example.com".to_owned()),
            forget: HashSet::new(),
            classes: [
                ("tag:kvakk-server".to_owned(), Class::Server),
                ("tag:kvakk-client".to_owned(), Class::Client),
            ]
            .into_iter()
            .collect(),
            owner_classes: [("windows".to_owned(), Class::Client)]
                .into_iter()
                .collect(),
        }
    }

    fn tags(t: &[&str]) -> Vec<String> {
        t.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_node_with_only_unmapped_tags_owned_by_the_owner_gets_no_owner_class() {
        let t = tailnet();
        let seen = resolve(
            &t,
            &tags(&["tag:other"]),
            Some("windows"),
            Some("owner@example.com"),
        );
        assert_eq!(seen, Seen::default());
        // Untagged, the same device takes its OS's class.
        let seen = resolve(&t, &[], Some("Windows"), Some("OWNER@example.com"));
        assert_eq!(seen.resolved, Some(Class::Client));
        // Another user's untagged device has none.
        assert_eq!(
            resolve(&t, &[], Some("windows"), Some("other@example.com")).resolved,
            None
        );
    }

    #[test]
    fn a_pinned_server_with_both_tags_still_alerts() {
        let t = tailnet();
        let seen = resolve(
            &t,
            &tags(&["tag:kvakk-server", "tag:kvakk-client"]),
            None,
            None,
        );
        assert_eq!(seen.resolved, Some(Class::Server));
        assert!(disagrees(seen, Class::Server));
        assert_eq!(
            effect(None, Some(Class::Server), seen, Class::Server),
            Effect::Disagree
        );
        // Once per disagreement under the same pin.
        assert_eq!(
            effect(
                Some((Some(Class::Server), seen)),
                Some(Class::Server),
                seen,
                Class::Server
            ),
            Effect::Nothing
        );
        // A new pin is a new disagreement.
        let server_only = resolve(&t, &tags(&["tag:kvakk-server"]), None, None);
        assert_eq!(
            effect(
                Some((Some(Class::Server), seen)),
                Some(Class::Client),
                server_only,
                Class::Client
            ),
            Effect::Disagree
        );
    }

    fn saw(resolved: Option<Class>) -> Seen {
        Seen {
            server: resolved == Some(Class::Server),
            client: resolved == Some(Class::Client),
            resolved,
        }
    }

    #[test]
    fn drops_alert_once_each_and_rises_take_effect() {
        let server = Class::Server;
        let s = |r| Some((None, saw(r)));
        // server -> client -> none: two drops.
        assert_eq!(
            effect(s(Some(server)), None, saw(Some(Class::Client)), server),
            Effect::Drop
        );
        assert_eq!(
            effect(s(Some(Class::Client)), None, saw(None), server),
            Effect::DropNone
        );
        // none -> client: no new drop.
        assert_eq!(
            effect(s(None), None, saw(Some(Class::Client)), server),
            Effect::Nothing
        );
        // client again after server: a new drop.
        assert_eq!(
            effect(s(Some(server)), None, saw(Some(Class::Client)), server),
            Effect::Drop
        );
        // A client seen as server rises.
        assert_eq!(
            effect(
                s(Some(Class::Client)),
                None,
                saw(Some(server)),
                Class::Client
            ),
            Effect::Rise
        );
        // Unpinned after a pin: the baseline is the watched class.
        assert_eq!(
            effect(
                Some((Some(server), saw(Some(server)))),
                None,
                saw(Some(Class::Client)),
                server
            ),
            Effect::Drop
        );
    }

    #[test]
    fn candidates_are_first_labels_that_are_host_names() {
        assert_eq!(
            candidate(Some("Laptop-7.tail-net.ts.net")),
            Some("laptop-7".to_owned())
        );
        assert_eq!(candidate(Some("-bad.ts.net")), None);
        assert_eq!(candidate(None), None);
    }

    #[test]
    fn a_pin_moving_a_node_keeps_its_earlier_name_and_ownership_follows_the_last_binding() {
        let mut ids = Identities::default();
        let w = |key: &str, node: &str| Watched {
            key: key.to_owned(),
            class: Class::Server,
            node: Some(node.to_owned()),
            defender: Some(Defender::Absent),
        };
        ids.fold_watch(&[w("k1", "a")]);
        assert_eq!(ids.replaced(&[w("k2", "a")]), Vec::<String>::new());
        ids.fold_watch(&[w("k2", "a")]);
        assert_eq!(ids.names("a"), vec!["k2".to_owned(), "k1".to_owned()]);
        assert_eq!(ids.owner("k1"), Some("a"));
        // Another node pinned at k2 replaces a there.
        assert_eq!(ids.replaced(&[w("k2", "b")]), vec!["k2".to_owned()]);
        ids.fold_watch(&[w("k2", "b")]);
        assert_eq!(ids.owner("k2"), Some("b"));
        assert!(ids.known("k1"));
    }
}
