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
//!   gives no numbers of its own. The records are in the log's order, as
//!   listed. `"goes_stale": true` on a record: results go stale at it;
//!   `"stale": {"<kind>": [nth, ...]}` on a channel: those calls of that kind
//!   (below) go stale before their first record, all of them with `true`
//! - `calls.log`: one JSON line per call: pid, kind, nth, and log and
//!   xpath, record, or namespace and class
//! - `held-<kind>-<nth>-<pid>`: written when a call stops at a hold
//! - `release-<kind>-<nth>`: the call goes on once this exists
//!
//! Kinds: newest, oldest, mark (one record by number), range (from a
//! number on), find (one record by source and number bounds), extent (the
//! log's metadata), toxml (an event's XML), cim (any WMI query). A hold's nth
//! counts calls of that kind in this process.

use std::{collections::HashMap, io::Write, path::PathBuf, sync::Mutex, time::Duration};

use serde_json::{Map, Value};

use crate::{
    defender::{Status, Threat},
    error::{Error, Result},
    event::from_units,
    eventlog::{Ended, Find, Results},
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
/// Which call of its kind it is in this process.
fn step(kind: &str, info: Map<String, Value>) -> Result<u64> {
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
    Ok(n)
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
    id: u32,
    provider: String,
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
        let provider = xml
            .split_once("<Provider Name=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map_or_else(String::new, |(name, _)| name.to_owned());
        let readable = r["system_error"].as_bool() != Some(true);
        let fetched = if let Some(e) = r["fetch_timeout"].as_str() {
            Err(Error::timeout(e))
        } else if r["goes_stale"].as_bool() == Some(true) {
            Err(Error::stale("stand-in: stale"))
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
        Ok(Self {
            number,
            id: event_id,
            provider,
            fetched,
        })
    }
}

/// The channel's records in the log's order, after logging the call, and
/// whether its results are to be stale from the start.
fn records(channel: &str, kind: &str, xpath: &str) -> Result<(Vec<Stored>, bool)> {
    let nth = step(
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
    let stale = &ch["stale"][kind];
    let stale = stale.as_bool() == Some(true)
        || stale
            .as_array()
            .is_some_and(|calls| calls.iter().any(|c| c.as_u64() == Some(nth)));
    let records: Result<Vec<Stored>> = ch["records"]
        .as_array()
        .into_iter()
        .flatten()
        .map(Stored::new)
        .collect();
    Ok((records?, stale))
}

/// A query's results over the records it matches, as Windows gives them.
fn results(hits: impl Iterator<Item = Stored>, stale: bool) -> Result<Results> {
    let mut records = Vec::new();
    if stale {
        let ended = Ended::Stale;
        return Ok(Results { records, ended });
    }
    let mut ended = Ended::Done;
    for hit in hits {
        match hit.fetched {
            Ok(e) => records.push(e),
            Err(e) if e.is_stale() => {
                ended = Ended::Stale;
                break;
            }
            Err(e) if e.is_channels() => return Err(e),
            Err(e) => {
                ended = Ended::Broken(e);
                break;
            }
        }
    }
    Ok(Results { records, ended })
}

pub(crate) fn newest(channel: &str) -> Result<Results> {
    let (records, stale) = records(channel, "newest", "*")?;
    results(records.into_iter().rev().take(1), stale)
}

pub(crate) fn oldest(channel: &str) -> Result<Results> {
    let (records, stale) = records(channel, "oldest", "*")?;
    results(records.into_iter().take(1), stale)
}

pub(crate) fn mark(channel: &str, record: u64) -> Result<Results> {
    let xpath = format!("*[System[EventRecordID={record}]]");
    let (records, stale) = records(channel, "mark", &xpath)?;
    results(
        records.into_iter().filter(|e| e.number == record).take(1),
        stale,
    )
}

pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Results> {
    let xpath = format!("*[System[EventRecordID >= {from}]]");
    let (records, stale) = records(channel, "range", &xpath)?;
    results(
        records.into_iter().filter(|e| e.number >= from).take(max),
        stale,
    )
}

pub(crate) fn find(channel: &str, find: &Find) -> Result<Results> {
    let (mut records, stale) = records(channel, "find", &find.xpath())?;
    if find.newest {
        records.reverse();
    }
    let fits = |r: &Stored| {
        find.source
            .is_none_or(|(provider, id)| r.provider == provider && r.id == id)
            && r.number > find.above
            && find.below.is_none_or(|n| r.number < n)
    };
    results(records.into_iter().filter(fits).take(1), stale)
}

/// As Windows' metadata gives it: the oldest number and a count.
pub(crate) fn extent(channel: &str) -> Result<Option<(u64, u64)>> {
    let (records, _) = records(channel, "extent", "")?;
    if scenario()?["channels"][channel]["no_metadata"].as_bool() == Some(true) {
        return Err(Error::new("the log's metadata has no such number"));
    }
    let count = u64::try_from(records.len()).map_err(|_| Error::new("stand-in: count"))?;
    Ok(records
        .first()
        .map(|r| (r.number, r.number.saturating_add(count - 1))))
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
    let s = match &d["status"] {
        Value::Array(all) => {
            let [one] = all.as_slice() else {
                return Err(Error::new("expected one MSFT_MpComputerStatus instance"));
            };
            one
        }
        one => one,
    };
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
