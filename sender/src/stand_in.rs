//! Stand-ins for the event log and Defender's WMI classes, for the tests
//! on a host without them; compiled only off Windows, so the shipped
//! executable never has them. They answer as the PowerShell sender's
//! stand-in module (`reporters/windows/stub/KvakkStub`) does, from the same
//! files, so `reporters/windows/test_kvakk_sender.py` drives either sender
//! with the same cases.
//!
//! Driven by the folder in `KVAKK_STUB`:
//!
//! - `scenario.json`, read afresh on every call, so a test can change the
//!   log between calls: `{"channels": {"<name>": {"records": [{"xml":
//!   "...", "message": "..."}], "error": "<on every query>"}}, "defender":
//!   {"status": {...}, "threats": [{...}], "error": "...", "sleep":
//!   seconds}, "holds": [{"kind": "...", "nth": n}], "boot": "<time>"}`;
//!   without a `boot` none is known. A record's number and
//!   event ID are found in its XML, or given beside it as `"record"` and
//!   `"id"` where the XML has none to find; `"xml16"`, the XML as hex of
//!   UTF-16LE, stands in for `"xml"` where that cannot be JSON. A record can
//!   fail in the ways Windows' can: `"fetch_error"` (a read breaks at it),
//!   `"fetch_timeout"` (the same, out of time; compiled sender only),
//!   `"system_error": true` (it has no number and event ID to read),
//!   `"render_error"` (no XML) and `"message_error"` (no message, which in
//!   `Get-WinEvent` breaks the read); a channel with `"no_metadata": true`
//!   gives no numbers of its own
//! - `calls.log`: one JSON line per call: pid, kind, nth, and log and
//!   xpath, record, or namespace and class
//! - `held-<kind>-<nth>-<pid>`: written when a call stops at a hold
//! - `release-<kind>-<nth>`: the call goes on once this exists
//!
//! Kinds: newest, oldest, mark (one record by number), range (from a
//! number on), extent (the log's metadata), toxml (an event's XML), cim (any
//! WMI query). A hold's nth counts calls of that kind in this process.

use std::{collections::HashMap, io::Write, path::PathBuf, sync::Mutex, time::Duration};

use serde_json::{Map, Value};

use crate::{
    defender::{Status, Threat},
    error::{Error, Result},
    event::from_units,
    eventlog::Read,
    time,
};

static COUNTS: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

fn dir() -> Result<PathBuf> {
    std::env::var_os("KVAKK_STUB")
        .map(PathBuf::from)
        .ok_or_else(|| Error::new("KVAKK_STUB is not set"))
}

fn scenario() -> Result<Value> {
    let text = std::fs::read_to_string(dir()?.join("scenario.json"))?;
    Ok(serde_json::from_str(&text)?)
}

/// Logs the call, then stops at a matching hold until the test releases it.
fn step(kind: &str, info: Map<String, Value>) -> Result<()> {
    let n = {
        let mut counts = COUNTS
            .lock()
            .map_err(|_| Error::new("stand-in counts poisoned"))?;
        let c = counts
            .get_or_insert_with(HashMap::new)
            .entry(kind.to_owned())
            .or_insert(0);
        *c += 1;
        *c
    };
    let dir = dir()?;
    let mut line = Map::new();
    line.insert("pid".into(), std::process::id().into());
    line.insert("kind".into(), kind.into());
    line.insert("nth".into(), n.into());
    line.extend(info);
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("calls.log"))?;
    f.write_all(format!("{}\n", Value::Object(line)).as_bytes())?;
    let holds = scenario()?;
    let held = holds["holds"].as_array().is_some_and(|hs| {
        hs.iter()
            .any(|h| h["kind"].as_str() == Some(kind) && h["nth"].as_u64() == Some(n))
    });
    if held {
        std::fs::write(
            dir.join(format!("held-{kind}-{n}-{}", std::process::id())),
            "",
        )?;
        let release = dir.join(format!("release-{kind}-{n}"));
        while !release.exists() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    Ok(())
}

/// The host's last boot, if the scenario has one.
pub(crate) fn boot() -> Option<i64> {
    time::parse_rfc3339(scenario().ok()?["boot"].as_str()?)
}

pub(crate) struct Event {
    pub(crate) event_id: Option<u32>,
    pub(crate) record_id: Option<u64>,
    xml: std::result::Result<String, String>,
    message: Option<String>,
}

impl Event {
    pub(crate) fn xml(&self) -> Result<String> {
        step("toxml", info([("record", self.record_id.into())]))?;
        self.xml.clone().map_err(Error::new)
    }

    pub(crate) fn message(&self) -> Option<String> {
        self.message.clone()
    }
}

fn info<const N: usize>(pairs: [(&str, Value); N]) -> Map<String, Value> {
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

/// A System number of a record: given beside its XML, else the element's
/// text, found without a parse, as Windows needs none.
fn system_number(r: &Value, given: &str, xml: &str, name: &str) -> Result<u64> {
    if let Some(n) = r[given].as_u64() {
        return Ok(n);
    }
    xml.split_once(&format!("<{name}>"))
        .and_then(|(_, rest)| rest.split_once('<'))
        .and_then(|(t, _)| t.trim().parse().ok())
        .ok_or_else(|| Error::new(format!("stand-in: no {name}")))
}

fn units(hex: &str) -> Result<Vec<u16>> {
    hex.as_bytes()
        .chunks(4)
        .map(|c| {
            std::str::from_utf8(c)
                .ok()
                .and_then(|c| u16::from_str_radix(c, 16).ok())
                .map(u16::swap_bytes)
                .ok_or_else(|| Error::new("stand-in: xml16 is not hex"))
        })
        .collect()
}

/// A record of the scenario: its place in the log, and what fetching it
/// gives.
struct Stored {
    number: u64,
    fetched: Result<Event>,
}

impl Stored {
    fn new(r: &Value) -> Result<Self> {
        let xml = match r["xml16"].as_str() {
            Some(hex) => from_units(&units(hex)?),
            None => r["xml"].as_str().unwrap_or_default().to_owned(),
        };
        let number = system_number(r, "record", &xml, "EventRecordID")?;
        let event_id = u32::try_from(system_number(r, "id", &xml, "EventID")?)
            .map_err(|_| Error::new("stand-in: EventID out of range"))?;
        let readable = r["system_error"].as_bool() != Some(true);
        let fetched = if let Some(e) = r["fetch_timeout"].as_str() {
            Err(Error::timeout(e))
        } else if let Some(e) = r["fetch_error"].as_str() {
            Err(Error::new(e))
        } else {
            Ok(Event {
                event_id: readable.then_some(event_id),
                record_id: readable.then_some(number),
                xml: r["render_error"]
                    .as_str()
                    .map_or(Ok(xml), |e| Err(e.to_owned())),
                message: r["message"]
                    .as_str()
                    .filter(|_| r["message_error"].is_null())
                    .map(str::to_owned),
            })
        };
        Ok(Self { number, fetched })
    }
}

/// The channel's records, after logging the call.
fn records(channel: &str, kind: &str, xpath: &str) -> Result<Vec<Stored>> {
    step(
        kind,
        info([("log", channel.into()), ("xpath", xpath.into())]),
    )?;
    let s = scenario()?;
    let Some(ch) = s["channels"].get(channel) else {
        return Err(Error::new(format!(
            "There is not an event log on the localhost computer that matches \"{channel}\"."
        )));
    };
    if let Some(e) = ch["error"].as_str().filter(|e| !e.is_empty()) {
        return Err(Error::new(e));
    }
    ch["records"]
        .as_array()
        .into_iter()
        .flatten()
        .map(Stored::new)
        .collect()
}

pub(crate) fn newest(channel: &str) -> Result<Option<Event>> {
    records(channel, "newest", "*")?
        .into_iter()
        .max_by_key(|e| e.number)
        .map(|e| e.fetched)
        .transpose()
}

pub(crate) fn oldest(channel: &str) -> Result<Option<Event>> {
    records(channel, "oldest", "*")?
        .into_iter()
        .min_by_key(|e| e.number)
        .map(|e| e.fetched)
        .transpose()
}

pub(crate) fn mark(channel: &str, record: u64) -> Result<Option<Event>> {
    let xpath = format!("*[System[EventRecordID={record}]]");
    records(channel, "mark", &xpath)?
        .into_iter()
        .find(|e| e.number == record)
        .map(|e| e.fetched)
        .transpose()
}

pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Option<Read>> {
    let xpath = format!("*[System[EventRecordID >= {from}]]");
    let mut hits: Vec<Stored> = records(channel, "range", &xpath)?
        .into_iter()
        .filter(|e| e.number >= from)
        .collect();
    hits.sort_by_key(|e| e.number);
    hits.truncate(max);
    let mut read = Read {
        records: Vec::new(),
        broken: None,
    };
    for e in hits {
        match e.fetched {
            Ok(e) => read.records.push(e),
            Err(e) if e.is_timeout() => return Err(e),
            Err(e) => {
                read.broken = Some(e);
                break;
            }
        }
    }
    Ok(Some(read))
}

pub(crate) fn extent(channel: &str) -> Result<Option<(u64, u64)>> {
    let numbers: Vec<u64> = records(channel, "extent", "")?
        .iter()
        .map(|e| e.number)
        .collect();
    if scenario()?["channels"][channel]["no_metadata"].as_bool() == Some(true) {
        return Err(Error::new("the log's metadata has no such number"));
    }
    Ok(numbers
        .iter()
        .min()
        .copied()
        .zip(numbers.iter().max().copied()))
}

/// One WMI class as the stand-in answers it.
fn cim(class: &str) -> Result<Value> {
    step(
        "cim",
        info([
            ("namespace", "root/Microsoft/Windows/Defender".into()),
            ("class", class.into()),
            ("timeout", 50.into()),
        ]),
    )?;
    let s = scenario()?;
    let d = &s["defender"];
    if let Some(secs) = d["sleep"].as_f64().filter(|s| *s > 0.0) {
        std::thread::sleep(Duration::from_secs_f64(secs));
    }
    if let Some(e) = d["error"].as_str().filter(|e| !e.is_empty()) {
        return Err(Error::new(e));
    }
    Ok(d.clone())
}

pub(crate) fn defender_status() -> Result<Status> {
    let d = cim("MSFT_MpComputerStatus")?;
    let s = &d["status"];
    Ok(Status {
        realtime: s["RealTimeProtectionEnabled"].as_bool(),
        behavior: s["BehaviorMonitorEnabled"].as_bool(),
        tamper: s["IsTamperProtected"].as_bool(),
        signatures: s["AntivirusSignatureLastUpdated"]
            .as_str()
            .and_then(time::parse_rfc3339),
    })
}

pub(crate) fn defender_threats() -> Result<Vec<Threat>> {
    let d = cim("MSFT_MpThreat")?;
    Ok(d["threats"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| !t.is_null())
        .map(|t| Threat {
            id: match &t["ThreatID"] {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                v => v.to_string(),
            },
            active: t["IsActive"].as_bool(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn info_keeps_its_pairs() {
        let m = super::info([("a", 1.into()), ("b", "x".into())]);
        assert_eq!(
            serde_json::Value::Object(m),
            serde_json::json!({"a": 1, "b": "x"})
        );
    }
}
