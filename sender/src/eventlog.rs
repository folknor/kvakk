//! Reading a channel, the queries capture makes, with records in the
//! channel's own numbering. A record's XML is rendered on each call of
//! [`Record::xml`], never kept, so every check sees the channel as it is.
//!
//! "Nothing matched" is an empty answer, never an error: the PowerShell
//! sender's `Get-WinEvent` wrote that case to PowerShellCore/Operational as
//! an error record on every run.
//!
//! One record that cannot be fetched breaks a read where it stands; what
//! came before it is kept ([`Read::broken`]). A fetched record's event ID or
//! number that cannot be read is `None`.

use crate::error::{Error, Result};

#[cfg(windows)]
use crate::evt as backend;
#[cfg(not(windows))]
use crate::stand_in as backend;

pub(crate) use backend::Event as Record;

/// What a [`range`] gave.
pub(crate) struct Read {
    pub(crate) records: Vec<Record>,
    /// The error the read broke at, after `records`.
    pub(crate) broken: Option<Error>,
}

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
/// unfiltered. `None` when Windows reports the results went stale before the
/// first of them was read (the channel was cleared or wrapped under the
/// reader), which is no read error; gone stale later, the read breaks there.
pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Option<Read>> {
    backend::range(channel, from, max)
}

/// The channel's oldest and newest record numbers as its log's own metadata
/// has them, which fetches no record; `None` when it is empty.
pub(crate) fn extent(channel: &str) -> Result<Option<(u64, u64)>> {
    backend::extent(channel)
}
