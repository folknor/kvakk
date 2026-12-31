//! `kvakk --history [SINCE]`: every publication the store renders, as the
//! ntfy JSON lines the phone gets ([`crate::publish::Publication::line`]),
//! in store order, one per line on stdout. `SINCE` is Unix seconds: only
//! records that arrived at or after it are printed. Run in the receiver's
//! root as its user, alongside the running receiver or without it. The
//! daily digest is printed here too, though it is never pushed to the phone
//! ([`crate::publish::render`]). A machine that may claim reads the same over
//! the tailnet ([`crate::claims::past`]).
//!
//! The phone's replay keeps only the outbox's retention; the store keeps
//! every record for good (R7), and a record's publications are a function
//! of its stored decisions alone, so this reaches all of it. It needs no
//! token and serves nothing: reading the data directory is the access, the
//! same that already reads the store (`reference/delivery.md`, "Retained
//! history").
//!
//! It is a rendering, not a delivery receipt. The text is today's renderer
//! with today's configured host names, under the ids the phone got; it can
//! include records the phone never got (aged out before it read them, or
//! committed just before a crash), and a whole record whose append is still
//! in flight. The store is read without the writer lock and is never
//! written ([`crate::journal::Snapshot`]); its stored decisions are not
//! checked for consistency, which only the receiver's startup does. A
//! failed run can leave a valid prefix on stdout and exits nonzero.

use crate::{
    Role, config, data::DataFile, journal::Snapshot, publish, record::Record, time::unix_seconds,
};

/// `SINCE` as given: none prints everything.
pub(crate) fn since(arg: Option<&str>) -> Option<i64> {
    match arg {
        None => Some(i64::MIN),
        Some(text) => {
            let digits = text.strip_prefix('-').unwrap_or(text);
            let plain = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
            plain.then(|| text.parse::<i64>().ok()).flatten()
        }
    }
}

/// Prints the history from `since` on.
pub(crate) fn run(since: i64) -> Result<(), String> {
    let root = Role::Receiver.root()?;
    let config = match config::Mode::load(&root.config())? {
        config::Mode::Receiver(c) => c,
        config::Mode::Watcher(_) => return Err(Role::Receiver.mismatch(&root)),
    };
    let names: std::collections::HashMap<&str, &str> = config
        .hosts()
        .iter()
        .map(|h| (h.key().as_str(), h.name()))
        .collect();
    let name = |key: &str| names.get(key).copied().unwrap_or(key).to_owned();
    let mut identity = None;
    let snapshot = Snapshot::open(&root.file(DataFile::Store), |f: &crate::record::Frame| {
        if let Record::Identity(id) = &f.record {
            identity.get_or_insert(*id);
        }
    })?;
    let mut missing = false;
    let mut written = Ok(true);
    snapshot.frames_while(|frame| {
        if missing || unix_seconds(frame.arrival) < since {
            return true;
        }
        let drafts = publish::drafts(&frame, &name);
        // The receiver stores its identity before it serves, and startup
        // gives every record the first one stored, wherever it is.
        let Some(identity) = &identity else {
            missing = !drafts.is_empty();
            return true;
        };
        let lines: String = drafts
            .into_iter()
            .map(|d| d.finish(identity).line())
            .collect();
        written = crate::commands::print_on(&lines);
        // On to the end only for a reader who is still there.
        matches!(written, Ok(true))
    })?;
    written?;
    if missing {
        return Err(
            "the store has no publication identity, so nothing it holds was published".to_owned(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_is_unix_seconds_or_nothing() {
        assert_eq!(since(None), Some(i64::MIN));
        assert_eq!(since(Some("1800000000")), Some(1_800_000_000));
        assert_eq!(since(Some("-5")), Some(-5));
        for bad in ["", "-", "+5", "24h", "1e9", "99999999999999999999"] {
            assert_eq!(since(Some(bad)), None, "{bad}");
        }
    }
}
