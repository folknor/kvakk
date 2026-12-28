//! Reading a channel, the queries capture makes, with records in the
//! channel's own numbering. A record's XML is rendered on each call of
//! [`Record::xml`], never kept, so every check sees the channel as it is.
//!
//! "Nothing matched" is an empty answer, never an error: the PowerShell
//! sender's `Get-WinEvent` wrote that case to PowerShellCore/Operational as
//! an error record on every run.
//!
//! Results that go stale under the reader before the first record are neither:
//! the query is made again ([`settled`]).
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

/// How a query's results ended.
pub(crate) enum Ended {
    /// No more records: all were read, or as many as were asked for.
    Done,
    /// The results went stale under the reader: the channel was cleared, or
    /// wrapped, while they were read.
    Stale,
    /// An error at the next record; those before it were read.
    Broken(Error),
}

/// What a backend's query gave. Turned into an answer here, for every
/// backend alike.
pub(crate) struct Results {
    pub(crate) records: Vec<Record>,
    pub(crate) ended: Ended,
}

/// What a [`range`] gave.
pub(crate) struct Read {
    pub(crate) records: Vec<Record>,
    /// The error the read broke at, after `records`.
    pub(crate) broken: Option<Error>,
}

/// How often a query is made whose results go stale before their first
/// record.
const TRIES: usize = 3;

fn stale() -> Error {
    Error::stale("the results went stale before a record was read")
}

/// The answer to a query, asked afresh when its results went stale. Stale
/// every time, it is an error ([`Error::is_stale`]) and never an empty answer.
fn settled<T>(ask: impl Fn() -> Result<T>) -> Result<T> {
    for _ in 1..TRIES {
        match ask() {
            Err(e) if e.is_stale() => {}
            answer => return answer,
        }
    }
    ask()
}

/// The one record of a query for one.
fn single(results: Results) -> Result<Option<Record>> {
    match (results.records.into_iter().next(), results.ended) {
        (Some(record), _) => Ok(Some(record)),
        (None, Ended::Done) => Ok(None),
        (None, Ended::Stale) => Err(stale()),
        (None, Ended::Broken(e)) => Err(e),
    }
}

/// The channel's newest record.
pub(crate) fn newest(channel: &str) -> Result<Option<Record>> {
    settled(|| single(backend::newest(channel)?))
}

/// The channel's oldest record.
pub(crate) fn oldest(channel: &str) -> Result<Option<Record>> {
    settled(|| single(backend::oldest(channel)?))
}

/// The record numbered `record`, if the channel has one.
pub(crate) fn mark(channel: &str, record: u64) -> Result<Option<Record>> {
    let found = settled(|| single(backend::mark(channel, record)?))?;
    Ok(found.filter(|r| r.record_id.is_none_or(|n| n == record)))
}

/// Which record a [`find`] is for: the oldest that fits, or the newest.
#[derive(Default)]
pub(crate) struct Find {
    /// Its provider and event ID; any where not given.
    pub(crate) source: Option<(&'static str, u32)>,
    /// Its number is above this one, and below the other where given.
    pub(crate) above: u64,
    pub(crate) below: Option<u64>,
    pub(crate) newest: bool,
}

impl Find {
    pub(crate) fn xpath(&self) -> String {
        let source = self.source.map_or_else(String::new, |(provider, id)| {
            format!("Provider[@Name='{provider}'] and EventID={id} and ")
        });
        let below = self
            .below
            .map_or_else(String::new, |n| format!(" and EventRecordID < {n}"));
        let above = self.above;
        format!("*[System[{source}EventRecordID > {above}{below}]]")
    }
}

/// The one record `find` asks for, if the channel has one.
pub(crate) fn find(channel: &str, find: &Find) -> Result<Option<Record>> {
    settled(|| single(backend::find(channel, find)?))
}

/// Up to `max` records numbered `from` and above, oldest first,
/// unfiltered. Results gone stale after some of them break the read there; a
/// log that wraps all the time may do that to every read.
pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Read> {
    settled(|| {
        let Results { records, ended } = backend::range(channel, from, max)?;
        let broken = match ended {
            Ended::Done => None,
            Ended::Stale if records.is_empty() => return Err(stale()),
            Ended::Stale => Some(Error::new("the results went stale")),
            Ended::Broken(e) => Some(e),
        };
        Ok(Read { records, broken })
    })
}

/// The channel's oldest and newest record numbers as its log's own metadata
/// has them, which fetches no record; `None` when it is empty. It counts its
/// records, so where numbers are missing among them the newest is above this.
pub(crate) fn extent(channel: &str) -> Result<Option<(u64, u64)>> {
    backend::extent(channel)
}
