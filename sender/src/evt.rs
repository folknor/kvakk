//! The event log through the Windows Event Log API (`wevtapi.dll`): the
//! queries the PowerShell sender made through `Get-WinEvent`, with the same
//! XPath, without PowerShell.
//!
//! The end of the results is told apart from a failure: `ERROR_NO_MORE_ITEMS`
//! ends a read, a timeout fails it, and results gone stale under the reader
//! (`ERROR_EVT_QUERY_RESULT_STALE`, the channel cleared or wrapped while it was
//! read) or any other error end it at the events before that ([`Ended`]).
//! What those mean is decided in `eventlog`, for the tests' stand-in too.

use std::{cell::RefCell, collections::HashMap, io, rc::Rc, sync::OnceLock};

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError},
    System::EventLog::{
        EVT_HANDLE, EVT_VARIANT, EvtClose, EvtCreateRenderContext, EvtFormatMessage,
        EvtFormatMessageEvent, EvtGetLogInfo, EvtLogNumberOfLogRecords, EvtNext,
        EvtOpenChannelPath, EvtOpenLog, EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath,
        EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender, EvtRenderContextSystem,
        EvtRenderEventValues, EvtRenderEventXml, EvtSystemEventID, EvtSystemEventRecordId,
        EvtSystemProviderName, EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt64,
    },
};

use crate::{
    error::{Error, Result},
    event::from_units,
    eventlog::{Ended, Find, Results},
};

/// `ERROR_EVT_QUERY_RESULT_STALE` and `ERROR_EVT_QUERY_RESULT_INVALID_POSITION`.
const STALE: [u32; 2] = [15011, 15012];
/// How long one `EvtNext` may take before the read fails.
const NEXT_TIMEOUT_MS: u32 = 120_000;
/// Handles fetched per `EvtNext`.
const BATCH: usize = 64;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> u32 {
    // SAFETY: reads the calling thread's last-error value.
    unsafe { GetLastError() }
}

fn os_error(what: &str, code: u32) -> Error {
    let e = i32::try_from(code).map_or_else(
        |_| io::Error::other(code.to_string()),
        io::Error::from_raw_os_error,
    );
    Error::new(format!("{what}: {e}"))
}

/// Why a query ended or could not be made, by its code.
fn query_error(what: &str, code: u32) -> Error {
    match code {
        ERROR_TIMEOUT => Error::timeout(format!(
            "{what} timed out after {} s",
            NEXT_TIMEOUT_MS / 1000
        )),
        code if STALE.contains(&code) => Error::stale(os_error(what, code).to_string()),
        code => os_error(what, code),
    }
}

/// An event log handle, closed when dropped.
struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from the API and is closed once.
        unsafe { EvtClose(self.0) };
    }
}

// SAFETY: only the render context is ever shared between threads; a query,
// which belongs to its thread, and its events are held through an Rc.
unsafe impl Send for Handle {}
// SAFETY: as above; the render context is only read.
unsafe impl Sync for Handle {}

/// The render context for the System values, made once per run.
fn system_context() -> Result<EVT_HANDLE> {
    static CONTEXT: OnceLock<Option<Handle>> = OnceLock::new();
    let h = CONTEXT.get_or_init(|| {
        // SAFETY: no value paths are passed with the System context.
        let h = unsafe { EvtCreateRenderContext(0, std::ptr::null(), EvtRenderContextSystem) };
        (h != 0).then_some(Handle(h))
    });
    h.as_ref()
        .map(|h| h.0)
        .ok_or_else(|| Error::new("the event log render context could not be made"))
}

pub(crate) struct Event {
    /// `None`, like the number, when Windows cannot give it.
    pub(crate) event_id: Option<u32>,
    pub(crate) record_id: Option<u64>,
    provider: Option<String>,
    // Before the query, since fields drop in this order.
    handle: Handle,
    /// The query that gave the event. Closing one closes its events' handles
    /// too, by `EvtClose`'s documentation, so it stays open until the last of
    /// them is gone.
    _query: Rc<Handle>,
}

/// What [`Event`] keeps of an event's System values.
#[derive(Default)]
struct SystemValues {
    event_id: Option<u32>,
    record_id: Option<u64>,
    provider: Option<String>,
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` is null or points to a NUL-terminated UTF-16 string.
unsafe fn from_wide(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: the caller's promise: the string ends at a NUL.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: `n` units were just read.
    String::from_utf16(unsafe { std::slice::from_raw_parts(p, n) }).ok()
}

impl SystemValues {
    fn new(handle: &Handle) -> Result<Self> {
        let ctx = system_context()?;
        let mut used = 0_u32;
        let mut count = 0_u32;
        // SAFETY: a size query: no buffer.
        unsafe {
            EvtRender(
                ctx,
                handle.0,
                EvtRenderEventValues,
                0,
                std::ptr::null_mut(),
                &raw mut used,
                &raw mut count,
            )
        };
        let need = last_error();
        if need != ERROR_INSUFFICIENT_BUFFER {
            return Err(os_error("an event's System values", need));
        }
        let slots = (used as usize).div_ceil(size_of::<EVT_VARIANT>());
        let mut values = vec![EVT_VARIANT::default(); slots];
        let size = u32::try_from(slots * size_of::<EVT_VARIANT>())
            .map_err(|_| Error::new("event values too large"))?;
        // SAFETY: the buffer holds `size` bytes, aligned for EVT_VARIANT.
        let ok = unsafe {
            EvtRender(
                ctx,
                handle.0,
                EvtRenderEventValues,
                size,
                values.as_mut_ptr().cast(),
                &raw mut used,
                &raw mut count,
            )
        };
        if ok == 0 {
            return Err(os_error("an event's System values", last_error()));
        }
        let value = |id: i32| {
            usize::try_from(id)
                .ok()
                .and_then(|i| values.get(i))
                .copied()
        };
        let typed =
            |id: i32, ty: i32| value(id).filter(|v| i32::try_from(v.Type).is_ok_and(|t| t == ty));
        // SAFETY: each union field is read only under its type tag.
        let event_id = typed(EvtSystemEventID, EvtVarTypeUInt16)
            .map(|v| u32::from(unsafe { v.Anonymous.UInt16Val }));
        // SAFETY: as above.
        let record_id = typed(EvtSystemEventRecordId, EvtVarTypeUInt64)
            .map(|v| unsafe { v.Anonymous.UInt64Val });
        // SAFETY: a string value points into `values`' buffer, alive here.
        let provider = typed(EvtSystemProviderName, EvtVarTypeString)
            .and_then(|v| unsafe { from_wide(v.Anonymous.StringVal) });
        Ok(Self {
            event_id,
            record_id,
            provider,
        })
    }
}

impl Event {
    /// Never fails: an event whose System values cannot be read is still
    /// one, and stops no read of the others.
    fn new(handle: Handle, query: Rc<Handle>) -> Self {
        let SystemValues {
            event_id,
            record_id,
            provider,
        } = SystemValues::new(&handle).unwrap_or_default();
        Self {
            event_id,
            record_id,
            provider,
            handle,
            _query: query,
        }
    }

    /// The event's XML, rendered afresh.
    pub(crate) fn xml(&self) -> Result<String> {
        let mut used = 0_u32;
        let mut count = 0_u32;
        // SAFETY: a size query: no buffer.
        unsafe {
            EvtRender(
                0,
                self.handle.0,
                EvtRenderEventXml,
                0,
                std::ptr::null_mut(),
                &raw mut used,
                &raw mut count,
            )
        };
        let need = last_error();
        if need != ERROR_INSUFFICIENT_BUFFER {
            return Err(os_error("an event's XML", need));
        }
        let mut buf = vec![0_u16; (used as usize).div_ceil(2)];
        let size = u32::try_from(buf.len() * 2).map_err(|_| Error::new("event XML too large"))?;
        // SAFETY: the buffer holds `size` bytes.
        let ok = unsafe {
            EvtRender(
                0,
                self.handle.0,
                EvtRenderEventXml,
                size,
                buf.as_mut_ptr().cast(),
                &raw mut used,
                &raw mut count,
            )
        };
        if ok == 0 {
            return Err(os_error("an event's XML", last_error()));
        }
        Ok(from_units(&buf))
    }

    /// The event's message, if Windows can render it: a failure leaves the
    /// event without one, never fails it.
    pub(crate) fn message(&self) -> Option<String> {
        let provider = self.provider.as_deref()?;
        PUBLISHERS.with(|cache| {
            let mut cache = cache.borrow_mut();
            let publisher = cache.entry(provider.to_owned()).or_insert_with(|| {
                let name = wide(provider);
                // SAFETY: a NUL-terminated name; the local computer's metadata.
                let h =
                    unsafe { EvtOpenPublisherMetadata(0, name.as_ptr(), std::ptr::null(), 0, 0) };
                (h != 0).then_some(Handle(h))
            });
            let publisher = publisher.as_ref()?;
            format_message(publisher.0, self.handle.0)
        })
    }
}

thread_local! {
    /// Publisher metadata by provider, opened once per run.
    static PUBLISHERS: RefCell<HashMap<String, Option<Handle>>> = RefCell::new(HashMap::new());
}

fn format_message(publisher: EVT_HANDLE, event: EVT_HANDLE) -> Option<String> {
    let mut used = 0_u32;
    // SAFETY: a size query: no buffer.
    unsafe {
        EvtFormatMessage(
            publisher,
            event,
            0,
            0,
            std::ptr::null(),
            EvtFormatMessageEvent,
            0,
            std::ptr::null_mut(),
            &raw mut used,
        )
    };
    if last_error() != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let mut buf = vec![0_u16; used as usize];
    // SAFETY: the buffer holds `used` UTF-16 units.
    let ok = unsafe {
        EvtFormatMessage(
            publisher,
            event,
            0,
            0,
            std::ptr::null(),
            EvtFormatMessageEvent,
            used,
            buf.as_mut_ptr(),
            &raw mut used,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(from_units(&buf))
}

/// Up to `max` events of `channel` matching `xpath`, in either direction.
fn query(channel: &str, xpath: &str, reverse: bool, max: usize) -> Result<Results> {
    let (path, q) = (wide(channel), wide(xpath));
    let direction = if reverse {
        EvtQueryReverseDirection
    } else {
        EvtQueryForwardDirection
    };
    // SAFETY: NUL-terminated channel and query; the local session.
    let results = unsafe {
        EvtQuery(
            0,
            path.as_ptr(),
            q.as_ptr(),
            EvtQueryChannelPath | direction,
        )
    };
    if results == 0 {
        return Err(query_error(&format!("query {channel}"), last_error()));
    }
    let results = Rc::new(Handle(results));
    let mut out = Vec::new();
    let ended = |records, ended| Ok(Results { records, ended });
    while out.len() < max {
        let want = BATCH.min(max - out.len());
        let mut handles = [0_isize; BATCH];
        let mut returned = 0_u32;
        let n = u32::try_from(want).map_err(|_| Error::new("batch size"))?;
        // SAFETY: room for `want` handles; each returned one is ours to close.
        let ok = unsafe {
            EvtNext(
                results.0,
                n,
                handles.as_mut_ptr(),
                NEXT_TIMEOUT_MS,
                0,
                &raw mut returned,
            )
        };
        if ok == 0 {
            return match last_error() {
                ERROR_NO_MORE_ITEMS => ended(out, Ended::Done),
                ERROR_TIMEOUT => Err(query_error(&format!("reading {channel}"), ERROR_TIMEOUT)),
                code if STALE.contains(&code) => ended(out, Ended::Stale),
                code => ended(
                    out,
                    Ended::Broken(os_error(&format!("read {channel}"), code)),
                ),
            };
        }
        out.extend(
            handles[..returned as usize]
                .iter()
                .map(|h| Event::new(Handle(*h), Rc::clone(&results))),
        );
    }
    ended(out, Ended::Done)
}

pub(crate) fn newest(channel: &str) -> Result<Results> {
    query(channel, "*", true, 1)
}

pub(crate) fn oldest(channel: &str) -> Result<Results> {
    query(channel, "*", false, 1)
}

pub(crate) fn mark(channel: &str, record: u64) -> Result<Results> {
    let xpath = format!("*[System[EventRecordID={record}]]");
    query(channel, &xpath, false, 1)
}

pub(crate) fn find(channel: &str, find: &Find) -> Result<Results> {
    query(channel, &find.xpath(), find.newest, 1)
}

pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Results> {
    let xpath = format!("*[System[EventRecordID >= {from}]]");
    query(channel, &xpath, false, max)
}

/// How many records the log holds, by its metadata. The metadata's oldest record
/// number is not asked for: it is no `EventRecordID`. Windows gave 1 for a log
/// whose records were numbered from 5755.
pub(crate) fn count(channel: &str) -> Result<u64> {
    let path = wide(channel);
    // SAFETY: a NUL-terminated channel name; the local session.
    let log = unsafe { EvtOpenLog(0, path.as_ptr(), EvtOpenChannelPath) };
    if log == 0 {
        return Err(os_error(&format!("open {channel}"), last_error()));
    }
    let log = Handle(log);
    let mut value = EVT_VARIANT::default();
    let mut used = 0_u32;
    let size = u32::try_from(size_of::<EVT_VARIANT>())
        .map_err(|_| Error::new("log property too large"))?;
    // SAFETY: the buffer is one EVT_VARIANT of `size` bytes.
    let ok = unsafe {
        EvtGetLogInfo(
            log.0,
            EvtLogNumberOfLogRecords,
            size,
            &raw mut value,
            &raw mut used,
        )
    };
    if ok == 0 {
        return Err(os_error("the log's metadata", last_error()));
    }
    if !i32::try_from(value.Type).is_ok_and(|t| t == EvtVarTypeUInt64) {
        return Err(Error::new("the log's metadata has no record count"));
    }
    // SAFETY: read under its type tag.
    Ok(unsafe { value.Anonymous.UInt64Val })
}

/// Against the host's own Application channel, which every Windows has and
/// which is never empty on a CI runner. These run on Windows alone, so a failure
/// has to say what Windows gave.
#[cfg(test)]
mod tests {
    use super::{Event, count};
    use crate::{
        capture::extent,
        error::{Error, Result},
        event::{Parsed, time_of},
        eventlog::{Find, find, mark, newest, oldest, range},
        wire::channels::SYSTEM,
    };

    const APPLICATION: &str = "Application";
    /// A number no log has come to.
    const ABSENT: u64 = u64::MAX >> 1;

    /// The record a query that must find one gave.
    fn found(record: Option<Event>) -> Result<Event> {
        record.ok_or_else(|| Error::new("the query found no record"))
    }

    fn number(record: &Event) -> Result<u64> {
        let number = record.record_id;
        number.ok_or_else(|| Error::new("the record gives no number"))
    }

    #[test]
    fn newest_oldest_and_a_slice_agree() -> Result<()> {
        let last = number(&found(newest(APPLICATION)?)?)?;
        let first = number(&found(oldest(APPLICATION)?)?)?;
        assert!(first <= last, "oldest {first}, newest {last}");
        let slice = range(APPLICATION, first, 5)?;
        if let Some(e) = slice.broken {
            return Err(e);
        }
        let ids = slice
            .records
            .iter()
            .map(number)
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(ids.first(), Some(&first), "oldest first: {ids:?}");
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
        assert!(ids.len() <= 5, "{ids:?}");
        Ok(())
    }

    #[test]
    fn a_record_renders_and_its_mark_finds_it() -> Result<()> {
        let newest = found(newest(APPLICATION)?)?;
        let xml = newest.xml()?;
        let parsed = Parsed::new(&xml)?;
        let number = number(&newest)?;
        assert_eq!(parsed.record, number, "{xml}");
        assert_eq!(
            Some(parsed.id),
            newest.event_id.map(i64::from),
            "the System values and the XML agree: {xml}"
        );
        assert!(time_of(&xml).is_some(), "{xml}");
        assert_eq!(
            parsed.time.as_deref(),
            time_of(&xml),
            "the time read without a parse is the parsed one"
        );
        let mark = |n| mark(APPLICATION, n).map(|r| r.map(|r| r.record_id));
        assert_eq!(mark(number)?, Some(Some(number)));
        assert_eq!(mark(ABSENT)?, None);
        Ok(())
    }

    #[test]
    fn the_logs_metadata_agrees_with_its_records() -> Result<()> {
        // Other programs write to the channel meanwhile, so each end, which
        // can only move up, is bounded from both sides.
        let ends = || -> Result<(u64, u64)> {
            let first = number(&found(oldest(APPLICATION)?)?)?;
            Ok((first, number(&found(newest(APPLICATION)?)?)?))
        };
        let before = ends()?;
        let count = count(APPLICATION)?;
        let extent = extent(APPLICATION)?;
        let after = ends()?;
        let seen = format!("count {count}, extent {extent:?}, ends {before:?} then {after:?}");
        let Some((start, end)) = extent else {
            panic!("the log is taken to be empty: {seen}");
        };
        assert!(start >= before.0 && start <= after.0, "{seen}");
        assert!(end >= before.1 && end <= after.1, "{seen}");
        // An end that cannot be read is told by the other and the count.
        assert!(before.1 < after.0 + count, "{seen}");
        assert!(count <= after.1 + 1 - before.0, "{seen}");
        Ok(())
    }

    /// The queries behind a lost tail's evidence, against the host's own System
    /// log, where every boot logs its start.
    #[test]
    fn system_records_are_found_by_source_and_number() -> Result<()> {
        let boot = |above, below, newest| {
            let source = Some(("Microsoft-Windows-Kernel-General", 12));
            let wanted = Find {
                source,
                above,
                below,
                newest,
            };
            find(SYSTEM, &wanted)
        };
        let latest = found(boot(0, None, true)?)?;
        assert_eq!(latest.event_id, Some(12));
        let n = number(&latest)?;
        assert_eq!(boot(n, None, false)?.map(|r| r.record_id), None);
        let again = found(boot(n - 1, Some(n + 1), false)?)?;
        assert_eq!(number(&again)?, n);
        let any = Find {
            below: Some(n),
            newest: true,
            ..Find::default()
        };
        if let Some(before) = find(SYSTEM, &any)? {
            let before = number(&before)?;
            assert!(before < n, "{before} is not below {n}");
        }
        Ok(())
    }

    #[test]
    fn nothing_matched_is_empty_and_a_missing_channel_is_an_error() -> Result<()> {
        let past_end = range(APPLICATION, ABSENT, 10)?;
        if let Some(e) = past_end.broken {
            return Err(e);
        }
        assert_eq!(past_end.records.len(), 0);
        assert!(newest("kvakk-no-such-channel/Operational").is_err());
        Ok(())
    }
}
