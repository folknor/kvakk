//! The sender's one error: words for sender.log and, for a failed read, the
//! `error` field of a collection gap (id 2), and whether it is a read that
//! ran out of time or whose results went stale, which capture never takes for
//! one bad record nor for an empty log.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Other,
    Timeout,
    Stale,
}

#[derive(Debug)]
pub(crate) struct Error {
    what: String,
    kind: Kind,
}

impl Error {
    pub(crate) fn new(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            kind: Kind::Other,
        }
    }

    /// An event log read that ran out of time. Only Windows' has a bound.
    pub(crate) fn timeout(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            kind: Kind::Timeout,
        }
    }

    /// An event log read whose results went stale before it gave a record:
    /// it says nothing of what the log holds.
    pub(crate) fn stale(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            kind: Kind::Stale,
        }
    }

    pub(crate) const fn is_stale(&self) -> bool {
        matches!(self.kind, Kind::Stale)
    }

    /// Whether the read said nothing of any record, so that it is always the
    /// channel's failure: out of time, or stale.
    pub(crate) const fn is_channels(&self) -> bool {
        matches!(self.kind, Kind::Timeout | Kind::Stale)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::new(e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::new(e.to_string())
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
