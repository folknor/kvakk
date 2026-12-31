//! `kvakk --verdicts [SINCE] [--json]`: every resolution stored, with who
//! made it, when, of which alerts and what was said (`reference/delivery.md`,
//! "Verdicts"). Run in the receiver's root as its user, alongside the
//! running receiver or without it, like `--history` ([`crate::history`]):
//! it takes no lock and writes nothing.
//!
//! Two files make it: the claims' journal has the verdicts and names the
//! alerts, the store has the alerts. The journal is read first, so that in
//! ordinary traffic every alert it names is in the store read after it. An
//! alert is found by its whole name, made again from the bytes stored: a
//! restored store can lack it and have another under the same message id,
//! which is then not shown for it.
//!
//! It is printed only once both are read, so a failure prints nothing.

use std::{
    collections::{HashMap, HashSet},
    process::ExitCode,
};

use serde_json::{Value, json};

use super::{
    ClaimId, Kvakk, Kvakks, Label, Verdict,
    entry::{Entry, Event},
    service,
};
use crate::{
    Role, config,
    data::{self, DataFile},
    journal::Snapshot,
    publish::{self, Publication},
    record::{Frame, Record},
    text::visible,
    time::{Ticks, rfc3339, show, ticks_from_seconds, unix_seconds},
};

const USAGE: &str = "usage: kvakk --verdicts [SINCE] [--json]\nSINCE is Unix seconds, signed";

/// One resolution as stored.
struct Resolution {
    at: Ticks,
    /// The machine by its name when it claimed.
    machine: String,
    by: Option<Label>,
    kvakks: Kvakks,
    verdict: Verdict,
    message: String,
}

/// What the mode prints.
#[derive(Clone, Copy)]
pub(crate) enum Form {
    /// One line for each resolution.
    Json,
    /// For a person, in lines of that many columns.
    Text(usize),
}

/// Runs the mode with the arguments after `--verdicts`.
pub(crate) fn run(args: &[String]) -> ExitCode {
    let (json, rest): (Vec<&String>, Vec<&String>) = args.iter().partition(|a| *a == "--json");
    let since = match rest.as_slice() {
        [] => crate::history::since(None),
        [one] => crate::history::since(Some(one)),
        _ => None,
    };
    let Some(since) = since else {
        return crate::cli_error(&format!("kvakk --verdicts: {USAGE}"), ExitCode::from(2));
    };
    let form = if json.is_empty() {
        Form::Text(crate::commands::width())
    } else {
        Form::Json
    };
    let printed = Role::Receiver
        .root()
        .and_then(|root| read(&root, since, form, crate::commands::print_on));
    match printed {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => crate::cli_error(&format!("kvakk --verdicts: {e}"), ExitCode::FAILURE),
    }
}

/// What the mode prints of the receiver in `root`, of `since` in Unix
/// seconds and later.
pub(crate) fn read(
    root: &data::Root,
    since: i64,
    form: Form,
    mut print: impl FnMut(&str) -> Result<bool, String>,
) -> Result<(), String> {
    let config = match config::Mode::load(&root.config())? {
        config::Mode::Receiver(c) => c,
        config::Mode::Watcher(_) => return Err(Role::Receiver.mismatch(root)),
    };
    let journal = root.file(DataFile::Claims);
    if !journal.exists() {
        return Err(format!(
            "there is no {}: no ledger of claims has begun here, or it was moved away",
            journal.display()
        ));
    }
    let resolutions = resolutions(&journal, since)?;
    let names: HashMap<&str, &str> = config
        .hosts()
        .iter()
        .map(|h| (h.key().as_str(), h.name()))
        .collect();
    let name = |key: &str| names.get(key).copied().unwrap_or(key).to_owned();
    let wanted: HashSet<Kvakk> = resolutions
        .iter()
        .flat_map(|r| r.kvakks.iter().copied())
        .collect();
    let alerts = alerts(&root.file(DataFile::Store), &wanted, &name)?;
    drop(wanted);
    // Neither file is read again once output begins. Render only one
    // resolution at a time, and stop when the reader closes the pipe.
    if resolutions.is_empty() && matches!(form, Form::Text(_)) {
        print("No resolved alerts.\n")?;
    }
    for r in resolutions {
        let entry = match form {
            Form::Json => format!("{}\n", crate::text::json(&line(&r, &alerts))),
            Form::Text(width) => text(&r, &alerts, width),
        };
        if !print(&entry)? {
            break;
        }
    }
    Ok(())
}

/// The resolutions from `since` on, in the order they were stored: the
/// clock they are dated by can be set back.
fn resolutions(journal: &std::path::Path, since: i64) -> Result<Vec<Resolution>, String> {
    let snapshot = Snapshot::open(journal, |_: &Entry| {})?;
    // Whose a claim is stands only where it was granted, which can be long
    // before.
    let mut claims: HashMap<ClaimId, (String, Option<Label>)> = HashMap::new();
    let mut out = Vec::new();
    let mut nobodys = None;
    snapshot.frames(|e| match e.event {
        Event::Granted(g) => {
            claims.insert(g.claim, (g.actor.name, g.by));
        }
        Event::Resolved {
            claim,
            kvakks,
            verdict,
            message,
        } if unix_seconds(e.at) >= since => match claims.get(&claim) {
            Some((machine, by)) => out.push(Resolution {
                at: e.at,
                machine: machine.clone(),
                by: by.clone(),
                kvakks,
                verdict,
                message: message.0,
            }),
            None => nobodys = nobodys.or(Some(e.seq)),
        },
        _ => {}
    })?;
    match nobodys {
        Some(seq) => Err(format!(
            "{}: entry {seq} resolves alerts under a claim never granted",
            journal.display()
        )),
        None => Ok(out),
    }
}

/// The messages of the store at `path` that `wanted` names.
fn alerts(
    path: &std::path::Path,
    wanted: &HashSet<Kvakk>,
    name: &impl Fn(&str) -> String,
) -> Result<HashMap<Kvakk, Publication>, String> {
    let mut found = HashMap::new();
    if wanted.is_empty() {
        return Ok(found);
    }
    let mut identity = None;
    let snapshot = Snapshot::open(path, |f: &Frame| {
        if let Record::Identity(id) = &f.record {
            identity.get_or_insert(*id);
        }
    })?;
    let Some(identity) = identity else {
        return Ok(found);
    };
    snapshot.payloads(|payload| {
        let frame = Frame::decode(payload).ok_or("an unreadable store frame")?;
        let named: Vec<(usize, Kvakk)> = service::names(payload, &frame, &identity)
            .into_iter()
            .filter_map(|(at, k)| Some((at, k.filter(|k| wanted.contains(k))?)))
            .collect();
        if named.is_empty() {
            return Ok(());
        }
        let mut drafts: Vec<Option<publish::Draft>> = publish::drafts(&frame, name)
            .into_iter()
            .map(Some)
            .collect();
        for (at, kvakk) in named {
            if let Some(draft) = drafts.get_mut(at).and_then(Option::take) {
                found.insert(kvakk, draft.finish(&identity));
            }
        }
        Ok(())
    })?;
    Ok(found)
}

/// The alerts of a resolution, oldest first, with those the store lacks last.
fn told<'a>(
    r: &'a Resolution,
    alerts: &'a HashMap<Kvakk, Publication>,
) -> Vec<(&'a Kvakk, Option<&'a Publication>)> {
    let mut all: Vec<_> = r.kvakks.iter().map(|k| (k, alerts.get(k))).collect();
    all.sort_by_key(|(_, p)| p.map_or(i64::MAX, |p| p.time));
    all
}

fn line(r: &Resolution, alerts: &HashMap<Kvakk, Publication>) -> Value {
    let kvakks: Vec<Value> = told(r, alerts)
        .into_iter()
        .map(|(k, p)| {
            json!({
                "kvakk": k.to_string(),
                "about": p.map(|p| p.about.value()),
                "message": p.map(Publication::value),
            })
        })
        .collect();
    json!({
        "at": rfc3339(r.at),
        "verdict": r.verdict.wire(),
        "machine": r.machine,
        "by": r.by.as_ref().map(Label::as_str),
        "message": r.message,
        "kvakks": kvakks,
    })
}

/// A resolution for a person: what was said first, behind a bar like
/// everything someone else wrote, then the alerts.
fn text(r: &Resolution, alerts: &HashMap<Kvakk, Publication>, width: usize) -> String {
    let by = r.by.as_ref().map(Label::as_str);
    let mut out = heading((r.at, r.verdict.wire()), by, &r.machine, &r.message, width);
    for (k, p) in told(r, alerts) {
        let p = p.map(|p| (p.time, p.title.as_str(), p.message.as_str()));
        out.push_str(&resolved(&k.to_string(), p, width));
    }
    out.push('\n');
    out
}

/// What was said of a resolution's alerts, when, by whom and as what verdict.
pub(crate) fn heading(
    (at, verdict): (Ticks, &str),
    by: Option<&str>,
    machine: &str,
    said: &str,
    width: usize,
) -> String {
    let first = format!(
        "{}  {}, by {} on {}",
        show(at),
        visible(verdict),
        visible(by.unwrap_or("someone")),
        visible(machine)
    );
    let mut out = crate::commands::lines(&first, 6, width);
    out.push_str(&crate::commands::quoted(said, 2, width));
    out
}

/// One of its alerts: its message's time in Unix seconds, title and text, if
/// the store has it.
pub(crate) fn resolved(kvakk: &str, message: Option<(i64, &str, &str)>, width: usize) -> String {
    let Some((time, title, text)) = message else {
        return format!("  {kvakk}  (not in the store any more)\n");
    };
    let line = format!(
        "  {kvakk}  {}  {}",
        show(ticks_from_seconds(time)),
        visible(title)
    );
    let mut out = crate::commands::lines(&line, 6, width);
    out.push_str(&crate::commands::quoted(text, 6, width));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        claims::{Actor, Message, entry::Granted},
        journal::Framed,
        time::{TICKS_PER_DAY, now},
    };

    /// Who a claim was granted to counts, however long before `SINCE`.
    #[test]
    fn since_is_by_the_resolution_and_finds_its_claim() {
        let path = crate::journal::tests::dir("verdicts-since").join("claims");
        let mut journal = Framed::open(&path, |_: Entry| Ok(())).expect("open");
        let kvakk = |n: u64| Kvakk::parse(&format!("cDW7KRTryIis-{n:016x}")).expect("name");
        let of = |n| Kvakks::new(vec![kvakk(n)]).expect("list");
        let now = now();
        let mut append = |at, event| {
            let seq = journal.next_seq();
            let entry = Entry {
                seq,
                at,
                up: 0,
                event,
            };
            journal.append(&entry).expect("append");
        };
        for n in 1..=2u8 {
            let grant = Granted {
                actor: Actor::new("nTest1", "Ops").expect("actor"),
                claim: ClaimId([n; 16]),
                by: Label::parse(&format!("s{n}")),
                kvakks: of(n.into()),
                from: Vec::new(),
            };
            append(now - 9 * TICKS_PER_DAY, Event::Granted(Box::new(grant)));
        }
        let resolved = |n: u8| Event::Resolved {
            claim: ClaimId([n; 16]),
            kvakks: of(n.into()),
            verdict: Verdict::Fixed,
            message: Message::new("m").expect("message"),
        };
        append(now - 8 * TICKS_PER_DAY, resolved(1));
        append(now, resolved(2));
        let got = resolutions(&path, unix_seconds(now)).expect("read");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].machine, "Ops");
        assert_eq!(got[0].by, Label::parse("s2"));
        assert_eq!(resolutions(&path, i64::MIN).expect("read").len(), 2);
        // One under a claim nobody was granted is damage, and said to be.
        let mut journal = Framed::open(&path, |_: Entry| Ok(())).expect("open");
        let entry = Entry {
            seq: journal.next_seq(),
            at: now,
            up: 0,
            event: resolved(3),
        };
        journal.append(&entry).expect("append");
        assert!(resolutions(&path, i64::MIN).is_err());
    }
}
