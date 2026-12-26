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
    /// Its last stored observation: its pin then, and what it saw. None
    /// once a watch changed the class it was decided against
    /// ([`Identities::fold_watch`]).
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

    /// The node bound to `key` now, if any: its owner, unless that goes by
    /// another name since.
    pub(crate) fn bound(&self, key: &str) -> Option<&str> {
        self.owner(key)
            .filter(|id| self.nodes.get(*id).is_some_and(|n| n.key == key))
    }

    /// Whether kvakk can start with a config that has `hosts`, each its name
    /// as written, its key and the node it pins, and pins `machines`, with
    /// `forget` its `[tailnet] forget`; if not, why, naming the host and the
    /// node alone. The names in the store decide: a host without a node must
    /// not have one that a node owns, an earlier name or a forgotten node's
    /// included, since only an explicit pin gives a node's name to another. And
    /// a node is one principal: a machine pin on a node bound to a host needs
    /// that host forgotten first. The writer asks it at start, `kvakk --check`
    /// before that ([`crate::check`]).
    pub(crate) fn admits<'a>(
        &self,
        hosts: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>)>,
        machines: impl Iterator<Item = &'a str>,
        forget: &HashSet<String>,
    ) -> Result<(), String> {
        for id in machines {
            if let Some(n) = self.node(id)
                && !forget.contains(id)
            {
                return Err(format!(
                    "node {id}, pinned as a machine, is bound to host {}; list it in [tailnet] forget or remove the pin",
                    n.key
                ));
            }
        }
        for (name, key, node) in hosts {
            if node.is_none()
                && let Some(owner) = self.owner(key)
            {
                return Err(format!(
                    "host {name}: its name belongs to tailnet node {owner}; pin it with node, remove the entry or rename it"
                ));
            }
        }
        Ok(())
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

    /// Every name `id` is accepted under: its key, then its earlier ones,
    /// one a pin has since given to another node included, on purpose. The
    /// node is known by its stable ID, so what it posts is judged and stored
    /// under its own key whichever of them it names, never as the other
    /// node's. Refusing would strand what is queued under the name, since a
    /// sender never rebuilds a queued post, and silence for good a sender
    /// whose automatic name it is, confirmed and so never changed. An old
    /// machine renamed so that its replacement gets the name is the usual
    /// way to come here. For what may already be
    /// stored under such a name, see [`Self::stored_under`].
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

    /// The keys a post of host `key` may be stored under already: `key`,
    /// then the earlier names its node still owns, oldest first. One a pin
    /// gave to another node since is that node's, and so is what is stored
    /// under it, though the first node may still name it in `host`
    /// ([`Self::names`]).
    pub(crate) fn stored_under<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        let node = self
            .owner(key)
            .and_then(|id| self.nodes.get_key_value(id))
            .filter(|(_, n)| n.key == key);
        std::iter::once(key).chain(node.into_iter().flat_map(move |(id, n)| {
            n.earlier
                .iter()
                .map(String::as_str)
                .filter(move |e| self.owner(e) == Some(id.as_str()))
        }))
    }

    /// The node a pin would replace, for both the writer and `--check`.
    /// A name absent from the last watch can still belong to a node.
    pub(crate) fn replaces(&self, key: &str, node: &str) -> Option<&str> {
        self.watch
            .iter()
            .find(|w| w.key == key)
            .and_then(|w| w.node.as_deref())
            .or_else(|| self.owner(key))
            .filter(|&before| before != node)
    }

    /// The keys a watch would start afresh: a host whose node it changes
    /// from one stable ID to another.
    pub(crate) fn replaced(&self, hosts: &[Watched]) -> Vec<String> {
        hosts
            .iter()
            .filter(|h| {
                h.node
                    .as_deref()
                    .is_some_and(|id| self.replaces(&h.key, id).is_some())
            })
            .map(|h| h.key.clone())
            .collect()
    }

    /// Folds in a committed watch: every node it names bound to its key
    /// (an earlier key kept as a name of the node), every key known, and
    /// the Defender expectations it stores. `live` gives the class each key
    /// was judged by until now, rises included; none if it was not watched.
    ///
    /// A node this watch judges by another class than before, or starts to
    /// watch, loses its last observation, which was decided against what no
    /// longer holds: kept, an equal one would be passed over
    /// ([`effect`] never asked), and a server whose client pin came and went
    /// unseen would stay a client for good. A node that keeps its class keeps
    /// the observation, so no other change of the watch repeats an alert.
    pub(crate) fn fold_watch(&mut self, hosts: &[Watched], live: impl Fn(&str) -> Option<Class>) {
        // Before any binding below: names may change hands within one watch.
        for h in hosts {
            let Some(id) = &h.node else { continue };
            let before = self
                .nodes
                .get(id)
                .filter(|n| self.owner(&n.key) == Some(id.as_str()))
                .and_then(|n| live(&n.key));
            if before != Some(h.class)
                && let Some(n) = self.nodes.get_mut(id)
            {
                n.seen = None;
            }
        }
        for h in hosts {
            self.ever.insert(h.key.clone());
            if let Some(d) = h.defender {
                self.defenders.insert(h.key.clone(), d);
            }
            if let Some(id) = &h.node {
                self.bind(id, &h.key);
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

    /// Makes `id` the owner of `key`. Another node that had the name keeps it
    /// among its earlier ones: it may still name it ([`Self::names`]), though
    /// it owns it no more.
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
        let live = |_: &str| Some(Class::Server);
        ids.fold_watch(&[w("k1", "a")], live);
        assert_eq!(ids.replaced(&[w("k2", "a")]), Vec::<String>::new());
        ids.fold_watch(&[w("k2", "a")], live);
        assert_eq!(ids.names("a"), vec!["k2".to_owned(), "k1".to_owned()]);
        assert_eq!(ids.owner("k1"), Some("a"));
        // Another node pinned at k2 replaces a there.
        assert_eq!(ids.replaced(&[w("k2", "b")]), vec!["k2".to_owned()]);
        ids.fold_watch(&[w("k2", "b")], live);
        assert_eq!(ids.owner("k2"), Some("b"));
        assert!(ids.known("k1"));
    }

    #[test]
    fn a_post_is_looked_for_under_the_names_its_node_still_owns() {
        let mut ids = Identities::default();
        let w = |key: &str, node: &str| Watched {
            key: key.to_owned(),
            class: Class::Server,
            node: Some(node.to_owned()),
            defender: Some(Defender::Absent),
        };
        let live = |_: &str| Some(Class::Server);
        let under = |ids: &Identities, key: &str| -> Vec<String> {
            ids.stored_under(key).map(str::to_owned).collect()
        };
        // A host no node is bound to is looked for under its own name.
        assert_eq!(under(&ids, "qa"), ["qa"]);
        for key in ["k1", "k2", "k3"] {
            ids.fold_watch(&[w(key, "a")], live);
        }
        assert_eq!(under(&ids, "k3"), ["k3", "k1", "k2"]);
        // A name given to another node is that node's, and only it.
        ids.fold_watch(&[w("k3", "a"), w("k1", "b")], live);
        assert_eq!(under(&ids, "k3"), ["k3", "k2"]);
        assert_eq!(under(&ids, "k1"), ["k1"]);
        // Though `a` may go on naming it, and `b` no name of `a`.
        assert_eq!(ids.names("a"), ["k3", "k1", "k2"]);
        assert_eq!(ids.names("b"), ["k1"]);
        // Two nodes that swap names each keep only their own.
        ids.fold_watch(&[w("k1", "a"), w("k3", "b")], live);
        assert_eq!(under(&ids, "k1"), ["k1", "k2"]);
        assert_eq!(under(&ids, "k3"), ["k3"]);
    }

    #[test]
    fn an_observation_lasts_as_long_as_the_class_it_was_decided_against() {
        let (server, client) = (Class::Server, Class::Client);
        let w = |key: &str, node: &str, class| Watched {
            key: key.to_owned(),
            class,
            node: Some(node.to_owned()),
            defender: Some(Defender::Absent),
        };
        let seen = Some((None, saw(Some(server))));
        let start = || {
            let mut ids = Identities::default();
            ids.fold_watch(&[w("k1", "a", server), w("k2", "b", client)], |_| None);
            for n in ids.nodes.values_mut() {
                n.seen = seen;
            }
            ids
        };
        let live = |key: &str| match key {
            "k1" => Some(server),
            "k2" => Some(client),
            _ => None,
        };
        let of = |ids: &Identities, id: &str| ids.node(id).and_then(|n| n.seen);
        // The same class keeps it, under another name too, and so does a
        // rise since the last watch.
        let mut ids = start();
        ids.fold_watch(&[w("k9", "a", server), w("k2", "b", server)], |key| {
            live(key).map(|_| server)
        });
        assert_eq!((of(&ids, "a"), of(&ids, "b")), (seen, seen));
        // Another class drops it. Each node is compared with its own class,
        // not with that of the name it takes.
        let mut ids = start();
        ids.fold_watch(&[w("k2", "a", client), w("k1", "b", client)], live);
        assert_eq!((of(&ids, "a"), of(&ids, "b")), (None, seen));
        // Left out of a watch, then watched again at the same class: a new
        // watch, though another node held its name meanwhile.
        let mut ids = start();
        ids.fold_watch(&[w("k1", "b", server)], live);
        assert_eq!(of(&ids, "a"), seen);
        ids.fold_watch(&[w("k3", "a", server)], live);
        assert_eq!(of(&ids, "a"), None);
    }
}
