//! The event log through the Windows Event Log API (`wevtapi.dll`): the
//! queries the PowerShell sender made through `Get-WinEvent`, with the same
//! XPath, without PowerShell.
//!
//! The end of the results is told apart from a failure: `ERROR_NO_MORE_ITEMS`
//! ends a read, a timeout or any other error fails it (a collection gap, id
//! 2), and results gone stale under the reader (`ERROR_EVT_QUERY_RESULT_STALE`,
//! the channel cleared or wrapped while it was read) discard the read
//! without an error: capture's continuity check decides what that means.

use std::{cell::RefCell, collections::HashMap, io, sync::OnceLock};

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError},
    System::EventLog::{
        EVT_HANDLE, EVT_VARIANT, EvtClose, EvtCreateRenderContext, EvtFormatMessage,
        EvtFormatMessageEvent, EvtNext, EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath,
        EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender, EvtRenderContextSystem,
        EvtRenderEventValues, EvtRenderEventXml, EvtSystemEventID, EvtSystemEventRecordId,
        EvtSystemProviderName, EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt64,
    },
};

use crate::error::{Error, Result};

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

// SAFETY: event log handles are not tied to the thread that opened them.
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
    pub(crate) event_id: u32,
    pub(crate) record_id: u64,
    provider: Option<String>,
    handle: Handle,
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

impl Event {
    fn new(handle: Handle) -> Result<Self> {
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
            .map_or(0, |v| u32::from(unsafe { v.Anonymous.UInt16Val }));
        // SAFETY: as above.
        let record_id = typed(EvtSystemEventRecordId, EvtVarTypeUInt64)
            .map_or(0, |v| unsafe { v.Anonymous.UInt64Val });
        // SAFETY: a string value points into `values`' buffer, alive here.
        let provider = typed(EvtSystemProviderName, EvtVarTypeString)
            .and_then(|v| unsafe { from_wide(v.Anonymous.StringVal) });
        Ok(Self {
            event_id,
            record_id,
            provider,
            handle,
        })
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
        let end = buf.iter().position(|u| *u == 0).unwrap_or(buf.len());
        String::from_utf16(&buf[..end]).map_err(|_| Error::new("an event's XML is not UTF-16"))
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
    let end = buf.iter().position(|u| *u == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..end]).ok()
}

/// How a query's results ended.
enum Ended {
    /// No more items: all were read, or `max` was reached.
    Done,
    /// The results went stale under the reader.
    Stale,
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
    let results = Handle(results);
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
                ERROR_TIMEOUT => Err(Error::new(format!(
                    "reading {channel} timed out after {} s",
                    NEXT_TIMEOUT_MS / 1000
                ))),
                code if STALE.contains(&code) => Ok((out, Ended::Stale)),
                code => Err(os_error(&format!("read {channel}"), code)),
            };
        }
        // Take ownership of every returned handle first, so an error on one
        // still closes the rest.
        let owned: Vec<Handle> = handles[..returned as usize]
            .iter()
            .map(|h| Handle(*h))
            .collect();
        for h in owned {
            out.push(Event::new(h)?);
        }
    }
    Ok((out, Ended::Done))
}

pub(crate) fn newest(channel: &str) -> Result<Option<Event>> {
    Ok(query(channel, "*", true, 1)?.0.into_iter().next())
}

pub(crate) fn oldest(channel: &str) -> Result<Option<Event>> {
    Ok(query(channel, "*", false, 1)?.0.into_iter().next())
}

pub(crate) fn mark(channel: &str, record: u64) -> Result<Option<Event>> {
    let xpath = format!("*[System[EventRecordID={record}]]");
    Ok(query(channel, &xpath, false, 1)?
        .0
        .into_iter()
        .find(|e| e.record_id == record))
}

pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Option<Vec<Event>>> {
    let xpath = format!("*[System[EventRecordID >= {from}]]");
    match query(channel, &xpath, false, max)? {
        (events, Ended::Done) => Ok(Some(events)),
        (_, Ended::Stale) => Ok(None),
    }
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
        let slice = range(APPLICATION, oldest.record_id, 5).ok().flatten();
        let ids: Vec<u64> = slice.iter().flatten().map(|e| e.record_id).collect();
        assert_eq!(ids.first(), Some(&oldest.record_id), "oldest first");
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
        assert_eq!(parsed.as_ref().map(|p| p.record), Some(newest.record_id));
        assert_eq!(
            parsed.map(|p| p.id),
            Some(i64::from(newest.event_id)),
            "the System values and the XML agree"
        );
        let mark = mark(APPLICATION, newest.record_id).ok().flatten();
        assert_eq!(mark.map(|m| m.record_id), Some(newest.record_id));
        assert!(matches!(mark_absent(), Ok(None)));
    }

    fn mark_absent() -> Result<Option<Event>> {
        mark(APPLICATION, u64::MAX >> 1)
    }

    #[test]
    fn nothing_matched_is_empty_and_a_missing_channel_is_an_error() {
        let past_end = range(APPLICATION, u64::MAX >> 1, 10).ok().flatten();
        assert!(past_end.is_some_and(|v| v.is_empty()));
        assert!(newest("kvakk-no-such-channel/Operational").is_err());
    }
}
