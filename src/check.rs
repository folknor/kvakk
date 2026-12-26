//! `kvakk --check [CONFIG]`: whether the store lets kvakk start with a
//! receiver config, asked before the restart that would find out
//! (`reference/delivery.md`, "Checking a config against the store"). The
//! config is the one in the receiver's root or any other file, such as an edit
//! not yet in place; the store is always the root's. Run like
//! `kvakk --hosts`, beside the running receiver or without it: it reads the
//! store without the writer lock and writes nothing.
//!
//! What it asks is what the writer asks at start, of the same roster
//! ([`crate::identity::Identities::admits`]): the names and pins of the config
//! against the nodes the store has bound. It does not promise the start
//! itself, which also checks the stored decisions and needs its port, its lock
//! and its disk. And a node can enroll under a name between the reading and
//! the restart.
//!
//! It is apart from `--status`, which deploy kills after a few seconds: this
//! reads the whole store. An error names a host and a node, a file or a place
//! in the config, never a token.

use std::{collections::HashSet, path::Path};

use crate::{
    Role,
    config::{Config, Mode},
    data::{DataFile, Root},
    hosts,
};

/// Checks `config`, or the root's own, and says what it was checked against.
pub(crate) fn run(config: Option<&str>) -> Result<(), String> {
    let root = Role::Receiver.root()?;
    let path = config.map_or_else(|| root.config(), Into::into);
    crate::commands::print(&format!("{}\n", check(&root, &path)?))
}

fn check(root: &Root, path: &Path) -> Result<String, String> {
    let Mode::Receiver(config) = Mode::load(path)? else {
        return Err(format!("{} is a watcher config", path.display()));
    };
    if !root.data().is_dir() {
        return Err(format!(
            "{} is missing or not a directory; run this in the receiver's directory",
            root.data().display()
        ));
    }
    let store = root.file(DataFile::Store);
    // Only a store that is not there is none yet: a link to nowhere is one
    // that cannot be read.
    if let Err(e) = std::fs::symlink_metadata(&store)
        && e.kind() == std::io::ErrorKind::NotFound
    {
        return Ok(format!(
            "no store at {} yet, so no name is taken there",
            store.display()
        ));
    }
    let (last_seq, roster) = hosts::roster(&store)?;
    admits(&config, &roster.nodes)?;
    let read = last_seq.map_or_else(
        || "which is empty".to_owned(),
        |seq| format!("read up to record {seq}"),
    );
    let mut report = vec![format!(
        "names and pins fit the store at {}, {read}",
        store.display()
    )];
    for host in config.hosts() {
        if let Some(node) = host.node()
            && let Some(before) = roster.nodes.replaces(host.key().as_str(), node)
        {
            report.push(format!(
                "warning: host {}: node {node} replaces node {before} at restart. The host starts afresh, losing its retry, alert and digest history.",
                host.name()
            ));
        }
    }
    Ok(report.join("\n"))
}

fn admits(config: &Config, nodes: &crate::identity::Identities) -> Result<(), String> {
    let none = HashSet::new();
    nodes.admits(
        config
            .hosts()
            .iter()
            .map(|h| (h.name(), h.key().as_str(), h.node())),
        config.machines().iter().map(|m| m.node.as_str()),
        config.tailnet().map_or(&none, |t| &t.forget),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::Journal,
        record::{Dedup, Frame, Record, Watched},
        rules::Class,
    };

    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn config(hosts: &str, tailnet: &str) -> String {
        format!(
            "{hosts}\n[ntfy]\ntoken = \"{}\"\n[tailnet]\nlisten = \"100.64.0.1:8443\"\n{tailnet}",
            "c".repeat(64)
        )
    }

    fn host(name: &str) -> String {
        format!("[[host]]\nname = \"{name}\"\ntoken = \"{TOKEN}\"\n")
    }

    /// A store in which node `nA` was renamed from `old` to `new`, and `nB`,
    /// once `gone`, is watched no more.
    fn bind(store: &Path) {
        let mut journal = Journal::open(store, |_: Frame| Ok(())).expect("open");
        let watched = |key: &str, node: &str| Watched {
            node: Some(node.to_owned()),
            ..Watched::legacy(key, Class::Server)
        };
        for hosts in [
            vec![watched("gone", "nB"), watched("old", "nA")],
            vec![watched("new", "nA")],
        ] {
            let frame = Frame {
                seq: journal.next_seq(),
                arrival: 1,
                record: Record::Watch(hosts),
                dedup: Dedup::default(),
            };
            journal.append(&frame).expect("append");
        }
    }

    #[test]
    fn a_config_is_checked_against_every_name_the_store_has_bound() {
        let dir = crate::journal::tests::dir("check");
        let root = Root::at(&dir).expect("root");
        let edit = dir.join("edit.toml");
        let free = config(&host("free"), "");
        std::fs::write(&edit, &free).expect("write");
        let refused = check(&root, &edit).expect_err("no data directory");
        assert!(refused.contains("data is missing"), "{refused}");
        std::fs::create_dir(dir.join("data")).expect("data");
        let root = Root::at(&dir).expect("root");
        let check = |text: &str| {
            std::fs::write(&edit, text).expect("write");
            super::check(&root, &edit)
        };
        assert!(check(&free).expect("no store").starts_with("no store at "));
        let store = root.file(DataFile::Store);
        std::os::unix::fs::symlink(dir.join("nowhere"), &store).expect("link");
        assert!(check(&free).expect_err("a link").contains("cannot open"));
        std::fs::remove_file(&store).expect("unlink");
        bind(&store);
        assert!(check(&free).expect("free").ends_with("read up to record 2"));
        // The name it goes by now, one before that, and a forgotten node's.
        for (name, node) in [("New", "nA"), ("OLD", "nA"), ("gone", "nB")] {
            let refused = check(&config(&host(name), "")).expect_err(name);
            assert_eq!(
                refused,
                format!(
                    "host {name}: its name belongs to tailnet node {node}; pin it with node, remove the entry or rename it"
                )
            );
        }
        // Report every replacement, but neither a node's own earlier
        // name nor a name being pinned for the first time.
        let pinned =
            |name: &str, node: &str| format!("[[host]]\nname = \"{name}\"\nnode = \"{node}\"\n");
        let hosts = pinned("OLD", "nC") + &pinned("gone", "nD");
        let report = check(&config(&hosts, "")).expect("pinned");
        assert_eq!(report.matches("warning:").count(), 2);
        assert!(report.contains("host OLD: node nC replaces node nA"));
        assert!(report.contains("host gone: node nD replaces node nB"));
        let hosts = pinned("OLD", "nA") + &pinned("free", "nD");
        assert!(
            !check(&config(&hosts, ""))
                .expect("same node")
                .contains("warning:")
        );
        let machine = format!(
            "{}[[machine]]\nname = \"ops\"\nnode = \"nA\"\n",
            host("free")
        );
        assert!(
            check(&config(&machine, ""))
                .expect_err("bound")
                .contains("node nA, pinned as a machine, is bound to host new")
        );
        check(&config(&machine, "forget = [\"nA\"]\n")).expect("forgotten");
        let broken = format!("{}name = 3\n", host("free"));
        let refused = check(&broken).expect_err("not a config");
        assert!(!refused.contains(TOKEN), "{refused}");
    }
}
