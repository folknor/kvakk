//! sender.log: best effort, rotated at 1 MB to sender.log.1. Each line is
//! `<UTC time> [<mode> <pid>] <message>`; failures, what each read queued,
//! and every post's outcome.

use std::{io::Write, path::PathBuf, sync::OnceLock};

use crate::time;

const ROTATE_AT: u64 = 1 << 20;

#[cfg(windows)]
const NEWLINE: &str = "\r\n";
#[cfg(not(windows))]
const NEWLINE: &str = "\n";

struct Log {
    path: PathBuf,
    mode: &'static str,
}

static LOG: OnceLock<Log> = OnceLock::new();

/// Opens the log for this run. Lines written before it go nowhere.
pub(crate) fn start(path: PathBuf, mode: &'static str) {
    // A second start keeps the first: one run, one log.
    LOG.set(Log { path, mode }).ok();
}

/// Writes one line. Never fails the run: logging is best effort.
pub(crate) fn line(message: &str) {
    let Some(log) = LOG.get() else { return };
    if std::fs::metadata(&log.path).is_ok_and(|m| m.len() > ROTATE_AT) {
        let mut old = log.path.clone().into_os_string();
        old.push(".1");
        // Best effort, as the line itself.
        std::fs::rename(&log.path, old).ok();
    }
    let text = format!(
        "{} [{} {}] {message}{NEWLINE}",
        time::format_log(time::now()),
        log.mode,
        std::process::id()
    );
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log.path)
    {
        f.write_all(text.as_bytes()).ok();
    }
}

/// [`fn@line`] with `format!` arguments.
macro_rules! log {
    ($($arg:tt)*) => {
        $crate::log::line(&format!($($arg)*))
    };
}
pub(crate) use log;
