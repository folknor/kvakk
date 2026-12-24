//! The one owner of the daemon's stderr: every diagnostic the receiver and
//! the watcher write goes through [`emit`], by way of the [`error!`],
//! [`warning!`] and [`info!`] macros, each naming its subsystem (`kvakk` for the
//! process itself, `store`, `ingress`, `publish`, `shutdown`, `watcher`).
//! `print_stderr` and `print_stdout` are denied crate-wide; the only other
//! writers are the command-line modes, whose output is an interface of its
//! own (`--status` for deploy, `kvakk deploy` for the install hook, usage).
//!
//! Under systemd both units send stderr to the journal, and journald reads a
//! leading `<N>` as the line's priority (sd-daemon(3)): `<3>` error, `<4>`
//! warning, `<6>` info. The prefix is written only when stderr is the
//! journal stream systemd named in `JOURNAL_STREAM` (its `device:inode`
//! matched against stderr's own), so a run at a terminal, or a unit that
//! sends stderr elsewhere, gets plain lines with the level spelled out.
//! `journalctl -o cat` (deploy's failed-start output) shows the text without
//! the priority, so the subsystem and the words carry the meaning.
//!
//! One call is one record: control characters, newlines among them, are
//! escaped, the line is cut at [`MAX_BYTES`], and a failed write is
//! ignored, so a closed stderr never stops the caller.
//!
//! The write is synchronous, under the one stderr lock every caller shares.
//! A full or stalled stderr (journald not reading) therefore blocks the
//! caller, and every other caller behind the lock: a Tokio worker, which
//! runtime teardown then waits on, the store thread, and the shutdown path
//! itself. Nothing here bounds that wait. The fatal paths that end the
//! process attempt their line first, with no deadline on the attempt; past
//! that, only the service manager's stop timeout ends a stuck stop, by
//! force, with no promise that the store drained or the line was written.
//! A queued or time-limited writer was considered and refused: it cannot
//! cover the panic hook's own writes to stderr, and it trades the blocked
//! caller for a lost fatal line. The owner accepted that a stalled stderr
//! can hold shutdown until the service manager forces it to stop.

use std::{
    fmt,
    io::Write as _,
    os::unix::fs::MetadataExt,
    sync::{Mutex, OnceLock, PoisonError},
    time::Duration,
};

// std's clock in production; a paused test runtime's own clock on its threads.
use tokio::time::Instant;

/// The longest record, in bytes, prefix and cut mark included (the newline
/// aside): far under journald's line limit, so one call is one entry.
const MAX_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    Error,
    Warning,
    Info,
}

impl Level {
    /// journald's priority prefix: LOG_ERR, LOG_WARNING, LOG_INFO.
    const fn priority(self) -> &'static str {
        match self {
            Self::Error => "<3>",
            Self::Warning => "<4>",
            Self::Info => "<6>",
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::Error => "error: ",
            Self::Warning => "warning: ",
            Self::Info => "",
        }
    }
}

/// Writes one record. Use the macros.
#[allow(clippy::print_stderr)]
pub(crate) fn emit(level: Level, subsystem: &'static str, message: fmt::Arguments<'_>) {
    let line = render(level, subsystem, message, journal());
    // Best effort: a diagnostic that cannot be written is lost, never fatal.
    drop(writeln!(std::io::stderr().lock(), "{line}"));
}

/// What a command-line mode tells a person beside its output, as it is: no
/// record. As best effort as one, so that a command whose words cannot be
/// written still exits with the status of what it did.
pub(crate) fn tell(text: &str) {
    drop(writeln!(std::io::stderr().lock(), "{text}"));
}

/// An error with what is behind it, for those that leave that to their source.
pub(crate) fn causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut next = error.source();
    while let Some(cause) = next {
        let said = cause.to_string();
        if !text.ends_with(&said) {
            text = format!("{text}: {said}");
        }
        next = cause.source();
    }
    text
}

/// The record as written: priority prefix in journal mode, level word
/// otherwise, then subsystem and the escaped, bounded message.
fn render(level: Level, subsystem: &str, message: fmt::Arguments<'_>, journal: bool) -> String {
    let text = message.to_string();
    let mut line = String::with_capacity(text.len().min(MAX_BYTES) + 16);
    if journal {
        line.push_str(level.priority());
    }
    line.push_str(subsystem);
    line.push_str(": ");
    if !journal {
        line.push_str(level.word());
    }
    let mut piece = String::new();
    for c in text.chars() {
        piece.clear();
        if c.is_control() {
            piece.extend(c.escape_default());
        } else {
            piece.push(c);
        }
        // Whole characters and whole escapes only, room kept for the mark.
        if line.len() + piece.len() > MAX_BYTES - CUT.len() {
            line.push_str(CUT);
            break;
        }
        line.push_str(&piece);
    }
    line
}

/// What ends a record cut at [`MAX_BYTES`].
const CUT: &str = " [cut]";

/// Whether stderr is the journal stream systemd handed this process.
fn journal() -> bool {
    static JOURNAL: OnceLock<bool> = OnceLock::new();
    *JOURNAL.get_or_init(|| {
        let Some(named) = std::env::var_os("JOURNAL_STREAM") else {
            return false;
        };
        let Some((dev, ino)) = named.to_str().and_then(parse_stream) else {
            return false;
        };
        // /proc/self/fd/2 resolves to stderr's own file or socket.
        std::fs::metadata("/proc/self/fd/2").is_ok_and(|m| m.dev() == dev && m.ino() == ino)
    })
}

/// `JOURNAL_STREAM`'s `device:inode`, both decimal.
fn parse_stream(s: &str) -> Option<(u64, u64)> {
    let (dev, ino) = s.split_once(':')?;
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

/// Admits the first event immediately. After each report, accumulates
/// repeats for one interval. The caller periodically flushes pending
/// repeats and flushes once more on shutdown. Lifetime totals are kept
/// separately.
pub(crate) struct Throttle {
    every: Duration,
    state: Mutex<(Option<Instant>, u64)>,
}

impl Throttle {
    pub(crate) const fn new(every: Duration) -> Self {
        Self {
            every,
            state: Mutex::new((None, 0)),
        }
    }

    /// `Some(held back)` when this event may be logged, `None` when not.
    /// A poisoned lock is taken as it stands: losing the throttle's state
    /// must never silence what it throttles.
    pub(crate) fn admit(&self) -> Option<u64> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (last, held) = &mut *s;
        if !self.due(*last) {
            *held += 1;
            return None;
        }
        *last = Some(Instant::now());
        Some(std::mem::take(held))
    }

    /// Reports pending repeats once the interval has elapsed, or at shutdown.
    pub(crate) fn flush(&self, stopping: bool) -> Option<u64> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (last, held) = &mut *s;
        if *held == 0 || !(stopping || self.due(*last)) {
            return None;
        }
        *last = Some(Instant::now());
        Some(std::mem::take(held))
    }

    fn due(&self, last: Option<Instant>) -> bool {
        last.is_none_or(|t| t.elapsed() >= self.every)
    }
}

macro_rules! error {
    ($sub:literal, $($arg:tt)+) => {
        $crate::log::emit($crate::log::Level::Error, $sub, format_args!($($arg)+))
    };
}

macro_rules! warning {
    ($sub:literal, $($arg:tt)+) => {
        $crate::log::emit($crate::log::Level::Warning, $sub, format_args!($($arg)+))
    };
}

macro_rules! info {
    ($sub:literal, $($arg:tt)+) => {
        $crate::log::emit($crate::log::Level::Info, $sub, format_args!($($arg)+))
    };
}

pub(crate) use {error, info, warning};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_lines_carry_priority_and_plain_lines_the_word() {
        let j = |l| render(l, "store", format_args!("x"), true);
        assert_eq!(j(Level::Error), "<3>store: x");
        assert_eq!(j(Level::Warning), "<4>store: x");
        assert_eq!(j(Level::Info), "<6>store: x");
        let p = |l| render(l, "store", format_args!("x"), false);
        assert_eq!(p(Level::Error), "store: error: x");
        assert_eq!(p(Level::Warning), "store: warning: x");
        assert_eq!(p(Level::Info), "store: x");
    }

    #[test]
    fn one_call_is_one_bounded_record() {
        let l = render(Level::Info, "s", format_args!("a\nb\u{1b}c"), true);
        assert_eq!(l, "<6>s: a\\nb\\u{1b}c");
        let long = "y".repeat(MAX_BYTES + 5);
        let l = render(Level::Info, "s", format_args!("{long}"), true);
        assert!(l.ends_with(CUT));
        assert_eq!(l.len(), MAX_BYTES);
        // Escapes and wide characters are never split.
        let nul = "\0".repeat(MAX_BYTES);
        let l = render(Level::Error, "s", format_args!("{nul}"), true);
        assert!(l.len() <= MAX_BYTES);
        assert!(l.trim_end_matches(CUT).ends_with("\\u{0}"));
        let wide = "\u{e9}".repeat(MAX_BYTES);
        let l = render(Level::Error, "s", format_args!("{wide}"), false);
        assert!(l.len() <= MAX_BYTES);
        assert!(l.ends_with(CUT));
    }

    #[test]
    fn a_websocket_error_is_told_with_its_cause() {
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(
            causes(&straumr_ws::Error::from(reset)),
            "the stream of the WebSocket failed: connection reset"
        );
    }

    #[test]
    fn stream_parses_device_and_inode() {
        assert_eq!(parse_stream("8:1234"), Some((8, 1234)));
        assert_eq!(parse_stream("8"), None);
        assert_eq!(parse_stream("x:1"), None);
    }

    #[test]
    fn throttle_admits_first_and_counts_held_back() {
        let t = Throttle::new(Duration::from_secs(
            crate::time::SECONDS_PER_HOUR.unsigned_abs(),
        ));
        assert_eq!(t.admit(), Some(0));
        assert_eq!(t.admit(), None);
        assert_eq!(t.admit(), None);
        assert_eq!(t.flush(false), None);
        assert_eq!(t.flush(true), Some(2));
        assert_eq!(t.flush(true), None);
        let t = Throttle::new(Duration::ZERO);
        assert_eq!(t.admit(), Some(0));
        assert_eq!(t.admit(), Some(0));
    }

    #[tokio::test(start_paused = true)]
    async fn throttle_reports_again_once_the_interval_has_elapsed() {
        let every = Duration::from_secs(60);
        let t = Throttle::new(every);
        assert_eq!(t.admit(), Some(0));
        assert_eq!(t.admit(), None);
        tokio::time::advance(every - Duration::from_secs(1)).await;
        assert_eq!(t.flush(false), None);
        assert_eq!(t.admit(), None);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(t.flush(false), Some(2));
        assert_eq!(t.admit(), None);
        tokio::time::advance(every).await;
        assert_eq!(t.admit(), Some(1));
    }

    /// Where what a command tells cannot be written it still ends as what it
    /// did has it, not in a panic: this test runs itself with such a place.
    #[test]
    fn what_cannot_be_told_ends_nothing() {
        const INSIDE: &str = "KVAKK_TEST_TELL";
        if std::env::var_os(INSIDE).is_some() {
            tell("nobody reads this");
            return;
        }
        let full = std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .expect("full");
        let ran = std::process::Command::new(std::env::current_exe().expect("this"))
            .args(["log::tests::what_cannot_be_told_ends_nothing", "--exact"])
            .arg("--nocapture")
            .env(INSIDE, "1")
            .stdout(std::process::Stdio::null())
            .stderr(full)
            .status()
            .expect("run");
        assert!(ran.success(), "{ran}");
    }
}
