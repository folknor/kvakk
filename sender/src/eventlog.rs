//! Reading a channel, the four queries capture makes, with records in the
//! channel's own numbering. A record's XML is rendered on each call of
//! [`Record::xml`], never kept, so every check sees the channel as it is.
//!
//! "Nothing matched" is an empty answer, never an error: the PowerShell
//! sender's `Get-WinEvent` wrote that case to PowerShellCore/Operational as
//! an error record on every run.

use crate::error::Result;

#[cfg(windows)]
use crate::evt as backend;
#[cfg(not(windows))]
use crate::stand_in as backend;

pub(crate) use backend::Event as Record;

/// The channel's newest record.
pub(crate) fn newest(channel: &str) -> Result<Option<Record>> {
    backend::newest(channel)
}

/// The channel's oldest record.
pub(crate) fn oldest(channel: &str) -> Result<Option<Record>> {
    backend::oldest(channel)
}

/// The record numbered `record`, if the channel has one.
pub(crate) fn mark(channel: &str, record: u64) -> Result<Option<Record>> {
    backend::mark(channel, record)
}

/// Up to `max` records numbered `from` and above, oldest first,
/// unfiltered. `None` when Windows reports the results went stale while
/// they were read (the channel was cleared or wrapped under the reader):
/// that read cannot stand, which is no read error.
pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Option<Vec<Record>>> {
    backend::range(channel, from, max)
}
