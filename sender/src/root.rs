//! The state folder, `%ProgramData%\kvakk` (ACL SYSTEM and Administrators,
//! the token SYSTEM only; the operator's tooling sets both):
//!
//! - `config.json`: [`crate::config`]
//! - `token`: the bearer token; none means queue only. Never read on the
//!   tailnet
//! - `tailnet-host.json`: the automatic tailnet name ([`crate::tailnet`])
//! - `state.json`: anchors, marks, starts, file activity and read times ([`crate::state`])
//! - `queue\`: `<counter>-<kind>-<id>.json`, sent byte for byte, events posts
//!   never tried first, then oldest first; beside an events post tried in vain
//!   an empty file of its name with `.tried` for `.json`
//! - `queue.counter`: the last queue number given out
//! - `rejected\`: posts kvakk refused with its own 400 or 413 refusal body,
//!   and single events too large even without their message
//! - `capture.lock`: held while reading channels and moving anchors, never
//!   across network I/O (contract "One reader")
//! - `queue.lock`: held while a queue file is numbered and published, and
//!   while the tailnet name is written or read for a post
//! - `sender.log`: [`mod@crate::log`]
//!
//! Every name here is the PowerShell sender's, so either sender runs on
//! what the other left.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

#[derive(Clone)]
pub(crate) struct Root {
    dir: PathBuf,
}

impl Root {
    /// `%ProgramData%\kvakk`.
    pub(crate) fn from_env() -> Result<Self> {
        let data = std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::new("ProgramData is not set"))?;
        Ok(Self {
            dir: Path::new(&data).join("kvakk"),
        })
    }

    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub(crate) fn queue(&self) -> PathBuf {
        self.dir.join("queue")
    }

    pub(crate) fn rejected(&self) -> PathBuf {
        self.dir.join("rejected")
    }

    pub(crate) fn state(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub(crate) fn capture_lock(&self) -> PathBuf {
        self.dir.join("capture.lock")
    }

    pub(crate) fn queue_lock(&self) -> PathBuf {
        self.dir.join("queue.lock")
    }
}
