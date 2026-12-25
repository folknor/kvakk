//! The sender's one error: words for sender.log and, for a failed read, the
//! `error` field of a collection gap (id 2), and whether it is a read that
//! ran out of time, which capture never takes for one bad record.

use std::fmt;

#[derive(Debug)]
pub(crate) struct Error {
    what: String,
    timeout: bool,
}

impl Error {
    pub(crate) fn new(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            timeout: false,
        }
    }

    /// An event log read that ran out of time. Only Windows' has a bound.
    pub(crate) fn timeout(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            timeout: true,
        }
    }

    pub(crate) const fn is_timeout(&self) -> bool {
        self.timeout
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
