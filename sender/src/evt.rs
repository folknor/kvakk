//! The event log through the Windows Event Log API (`wevtapi.dll`): the
//! queries the PowerShell sender made through `Get-WinEvent`, with the same
//! XPath, without PowerShell.
//!
//! The end of the results is told apart from a failure: `ERROR_NO_MORE_ITEMS`
//! ends a read, a timeout or any other error fails it (a collection gap, id
//! 2), and results gone stale under the reader (`ERROR_EVT_QUERY_RESULT_STALE`,
//! the channel cleared or wrapped while it was read) end it at the events
//! before that, or discard it without an error if there are none: capture's
//! continuity check decides what that means.
//! An error part way keeps the events before it ([`Read::broken`]), except a
//! timeout, which fails the read.

use std::{cell::RefCell, collections::HashMap, io, rc::Rc, sync::OnceLock};

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError},
    System::EventLog::{
        EVT_HANDLE, EVT_LOG_PROPERTY_ID, EVT_VARIANT, EvtClose, EvtCreateRenderContext,
        EvtFormatMessage, EvtFormatMessageEvent, EvtGetLogInfo, EvtLogNumberOfLogRecords,
        EvtLogOldestRecordNumber, EvtNext, EvtOpenChannelPath, EvtOpenLog,
        EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
        EvtQueryReverseDirection, EvtRender, EvtRenderContextSystem, EvtRenderEventValues,
        EvtRenderEventXml, EvtSystemEventID, EvtSystemEventRecordId, EvtSystemProviderName,
        EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt64,
    },
};

use crate::{
    error::{Error, Result},
    event::from_units,
    eventlog::Read,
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

/// How a query's results ended.
enum Ended {
    /// No more items: all were read, or `max` was reached.
    Done,
    /// The results went stale under the reader.
    Stale,
    /// An error at the next event; those before it were read.
    Broken(Error),
}

/// Up to `max` events of `channel` matching `xpath`, in either direction.
fn query(channel: &str, xpath: &str, reverse: bool, max: usize) -> Result<(Vec<Event>, Ended)> {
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
        return Err(os_error(&format!("query {channel}"), last_error()));
    }
    let results = Rc::new(Handle(results));
    let mut out = Vec::new();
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
                ERROR_NO_MORE_ITEMS => Ok((out, Ended::Done)),
                ERROR_TIMEOUT => Err(Error::timeout(format!(
                    "reading {channel} timed out after {} s",
                    NEXT_TIMEOUT_MS / 1000
                ))),
                code if STALE.contains(&code) => Ok((out, Ended::Stale)),
                code => Ok((
                    out,
                    Ended::Broken(os_error(&format!("read {channel}"), code)),
                )),
            };
        }
        out.extend(
            handles[..returned as usize]
                .iter()
                .map(|h| Event::new(Handle(*h), Rc::clone(&results))),
        );
    }
    Ok((out, Ended::Done))
}

/// The one event of a query for one.
fn single(channel: &str, xpath: &str, reverse: bool) -> Result<Option<Event>> {
    let (events, ended) = query(channel, xpath, reverse, 1)?;
    match (events.into_iter().next(), ended) {
        (None, Ended::Broken(e)) => Err(e),
        (event, _) => Ok(event),
    }
}

pub(crate) fn newest(channel: &str) -> Result<Option<Event>> {
    single(channel, "*", true)
}

pub(crate) fn oldest(channel: &str) -> Result<Option<Event>> {
    single(channel, "*", false)
}

pub(crate) fn mark(channel: &str, record: u64) -> Result<Option<Event>> {
    let xpath = format!("*[System[EventRecordID={record}]]");
    Ok(single(channel, &xpath, false)?.filter(|e| e.record_id.is_none_or(|n| n == record)))
}

pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Option<Read>> {
    let xpath = format!("*[System[EventRecordID >= {from}]]");
    let (records, ended) = query(channel, &xpath, false, max)?;
    Ok(match ended {
        Ended::Done => Some(Read {
            records,
            broken: None,
        }),
        Ended::Broken(e) => Some(Read {
            records,
            broken: Some(e),
        }),
        // A log that wraps all the time may do this to every read.
        Ended::Stale if records.is_empty() => None,
        Ended::Stale => Some(Read {
            records,
            broken: Some(Error::new("the results went stale")),
        }),
    })
}

fn log_number(log: &Handle, property: EVT_LOG_PROPERTY_ID) -> Result<u64> {
    let mut value = EVT_VARIANT::default();
    let mut used = 0_u32;
    let size = u32::try_from(size_of::<EVT_VARIANT>())
        .map_err(|_| Error::new("log property too large"))?;
    // SAFETY: the buffer is one EVT_VARIANT of `size` bytes.
    let ok = unsafe { EvtGetLogInfo(log.0, property, size, &raw mut value, &raw mut used) };
    if ok == 0 {
        return Err(os_error("the log's metadata", last_error()));
    }
    if !i32::try_from(value.Type).is_ok_and(|t| t == EvtVarTypeUInt64) {
        return Err(Error::new("the log's metadata has no such number"));
    }
    // SAFETY: read under its type tag.
    Ok(unsafe { value.Anonymous.UInt64Val })
}

pub(crate) fn extent(channel: &str) -> Result<Option<(u64, u64)>> {
    let path = wide(channel);
    // SAFETY: a NUL-terminated channel name; the local session.
    let log = unsafe { EvtOpenLog(0, path.as_ptr(), EvtOpenChannelPath) };
    if log == 0 {
        return Err(os_error(&format!("open {channel}"), last_error()));
    }
    let log = Handle(log);
    let count = log_number(&log, EvtLogNumberOfLogRecords)?;
    if count == 0 {
        return Ok(None);
    }
    let oldest = log_number(&log, EvtLogOldestRecordNumber)?;
    Ok(Some((oldest, oldest.saturating_add(count - 1))))
}

/// Against the host's own Application channel, which every Windows has and
/// which is never empty on a CI runner.
#[cfg(test)]
mod tests {
    use super::*;

    const APPLICATION: &str = "Application";

    #[test]
    fn newest_oldest_and_a_slice_agree() {
        let newest = newest(APPLICATION).ok().flatten();
        let oldest = oldest(APPLICATION).ok().flatten();
        let (Some(newest), Some(oldest)) = (newest, oldest) else {
            panic!("the Application channel reads");
        };
        assert!(oldest.record_id <= newest.record_id);
        let first = oldest.record_id.unwrap_or_default();
        let slice = range(APPLICATION, first, 5).ok().flatten();
        let slice = slice.map(|r| r.records).unwrap_or_default();
        let ids: Vec<u64> = slice.iter().filter_map(|e| e.record_id).collect();
        assert_eq!(ids.first(), Some(&first), "oldest first");
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        assert!(ids.len() <= 5);
    }

    #[test]
    fn a_record_renders_and_its_mark_finds_it() {
        let Some(newest) = newest(APPLICATION).ok().flatten() else {
            panic!("the Application channel reads");
        };
        let xml = newest.xml().unwrap_or_default();
        let parsed = crate::event::Parsed::new(&xml).ok();
        let number = newest.record_id.unwrap_or_default();
        assert_eq!(parsed.as_ref().map(|p| p.record), Some(number));
        assert_eq!(
            parsed.as_ref().map(|p| p.id),
            newest.event_id.map(i64::from),
            "the System values and the XML agree"
        );
        assert!(crate::event::time_of(&xml).is_some());
        assert_eq!(
            parsed.and_then(|p| p.time).as_deref(),
            crate::event::time_of(&xml),
            "the time read without a parse is the parsed one"
        );
        let mark = mark(APPLICATION, number).ok().flatten();
        assert_eq!(mark.map(|m| m.record_id), Some(newest.record_id));
        assert!(matches!(mark_absent(), Ok(None)));
    }

    #[test]
    fn the_logs_metadata_agrees_with_its_records() {
        let number = |e: Result<Option<Event>>| e.ok().flatten().and_then(|e| e.record_id);
        // Other programs write to the channel meanwhile, so its end is
        // bounded from both sides, and its start may only move up.
        let (first, low) = (number(oldest(APPLICATION)), number(newest(APPLICATION)));
        let extent = extent(APPLICATION).ok().flatten();
        let high = number(newest(APPLICATION));
        assert!(first.is_some() && low.is_some());
        assert!(extent.map(|e| e.0) >= first);
        assert!(extent.map(|e| e.1) >= low && extent.map(|e| e.1) <= high);
    }

    fn mark_absent() -> Result<Option<Event>> {
        mark(APPLICATION, u64::MAX >> 1)
    }

    #[test]
    fn nothing_matched_is_empty_and_a_missing_channel_is_an_error() {
        let past_end = range(APPLICATION, u64::MAX >> 1, 10).ok().flatten();
        assert!(past_end.is_some_and(|r| r.records.is_empty() && r.broken.is_none()));
        assert!(newest("kvakk-no-such-channel/Operational").is_err());
    }
}
