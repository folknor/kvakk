//! `kvakk --hosts`: the hosts the store watches and the tailnet nodes it
//! has bound, as one JSON document on stdout, for an operator's check from
//! outside that every device that should report does
//! (`reference/delivery.md`, "Watched hosts"). Run in the receiver's root
//! as its user, alongside the running receiver or without it, like
//! `--history`: it reads the store without the writer lock and never
//! writes it ([`crate::journal::Snapshot`]).
//!
//! It is the roster ([`crate::roster`]) of the whole frames the store shows
//! when read, folded as the receiver's index folds them, so it can be one
//! frame ahead of what a running receiver has synced. It is not a
//! projection of the config on disk, which it does not read: a host is
//! named by its stored key, and a config edit shows only once a started
//! receiver has stored the watch it makes. The document is printed only
//! after a complete read, so a failed probe or read prints nothing on
//! stdout and exits nonzero.

use serde_json::{Value, json};

use crate::{
    Role,
    data::{self, DataFile},
    deadman::Deadman,
    journal::Snapshot,
    roster::{Roster, Row, State},
    rules::Class,
    time::unix_seconds,
};

/// Prints the listing.
pub(crate) fn run() -> Result<(), String> {
    let root = Role::Receiver.root()?;
    let lock = match data::probe(&root) {
        data::Probe::Held => "held",
        data::Probe::Free | data::Probe::Missing => "free",
        data::Probe::MissingDirectory => {
            return Err(format!("{} is missing", root.data().display()));
        }
        data::Probe::Error(e) => return Err(format!("cannot probe the writer lock: {e}")),
    };
    let (last_seq, rows) = read(&root.file(DataFile::Store))?;
    crate::commands::print(&format!("{:#}\n", document(lock, last_seq, &rows)))
}

/// The rows of the store at `path` ([`roster`]).
pub(crate) fn read(path: &std::path::Path) -> Result<(Option<u64>, Vec<Row>), String> {
    let (last_seq, roster) = roster(path)?;
    Ok((last_seq, roster.rows()))
}

/// The roster of the store at `path`, folded from one complete read, with
/// the sequence number of the last frame read.
pub(crate) fn roster(path: &std::path::Path) -> Result<(Option<u64>, Roster), String> {
    // The first read can see frames more than once, if the store shrinks
    // under it; the roster is folded from the checked second one alone.
    let snapshot = Snapshot::open(path, |_: &crate::record::Frame| {})?;
    let mut roster = Roster::new(Deadman::default());
    let mut last_seq = None;
    snapshot.frames(|frame| {
        last_seq = Some(frame.seq);
        roster.fold(&frame);
    })?;
    Ok((last_seq, roster))
}

/// The document `kvakk --hosts` prints.
fn document(lock: &str, last_seq: Option<u64>, rows: &[Row]) -> Value {
    json!({
        "writer_lock": lock,
        "last_seq": last_seq,
        "hosts": rows.iter().map(row).collect::<Vec<_>>(),
    })
}

fn row(r: &Row) -> Value {
    json!({
        "host": r.host,
        "node": r.node,
        "class": r.class.map(|c| match c {
            Class::Server => "server",
            Class::Client => "client",
        }),
        "state": match r.state {
            State::Watched => "watched",
            State::Silent => "silent",
            State::Absent => "absent",
            State::Forgotten => "forgotten",
            State::Displaced => "displaced",
        },
        "last_fresh": r.last_fresh.map(unix_seconds),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_document_names_every_field_and_nulls_what_is_unknown() {
        let rows = [
            Row {
                host: "lap".to_owned(),
                node: Some("nL".to_owned()),
                class: None,
                state: State::Forgotten,
                last_fresh: None,
            },
            Row {
                host: "qa".to_owned(),
                node: None,
                class: Some(Class::Client),
                state: State::Absent,
                last_fresh: Some(crate::time::ticks_from_seconds(1_800_000_000)),
            },
        ];
        assert_eq!(
            document("held", Some(7), &rows),
            json!({
                "writer_lock": "held",
                "last_seq": 7,
                "hosts": [
                    {"host": "lap", "node": "nL", "class": null, "state": "forgotten", "last_fresh": null},
                    {"host": "qa", "node": null, "class": "client", "state": "absent", "last_fresh": 1_800_000_000},
                ],
            })
        );
        assert_eq!(
            document("free", None, &[]),
            json!({"writer_lock": "free", "last_seq": null, "hosts": []})
        );
    }
}
