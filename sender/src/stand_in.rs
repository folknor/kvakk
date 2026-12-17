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
//!   seconds}, "holds": [{"kind": "...", "nth": n}]}`
//! - `calls.log`: one JSON line per call: pid, kind, nth, and log and
//!   xpath, record, or namespace and class
//! - `held-<kind>-<nth>-<pid>`: written when a call stops at a hold
//! - `release-<kind>-<nth>`: the call goes on once this exists
//!
//! Kinds: newest, oldest, mark (one record by number), range (from a
//! number on), toxml (an event's XML), cim (any WMI query). A hold's nth
//! counts calls of that kind in this process.

use std::{collections::HashMap, io::Write, path::PathBuf, sync::Mutex, time::Duration};

use serde_json::{Map, Value};

use crate::{
    defender::{Status, Threat},
    error::{Error, Result},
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

pub(crate) struct Event {
    pub(crate) event_id: u32,
    pub(crate) record_id: u64,
    xml: String,
    message: Option<String>,
}

impl Event {
    pub(crate) fn xml(&self) -> Result<String> {
        step("toxml", info([("record", self.record_id.into())]))?;
        Ok(self.xml.clone())
    }

    pub(crate) fn message(&self) -> Option<String> {
        self.message.clone()
    }
}

fn info<const N: usize>(pairs: [(&str, Value); N]) -> Map<String, Value> {
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

fn system_number(doc: &roxmltree::Document<'_>, name: &str) -> Result<u64> {
    doc.descendants()
        .find(|n| n.has_tag_name(name))
        .and_then(|n| n.text())
        .and_then(|t| t.trim().parse().ok())
        .ok_or_else(|| Error::new(format!("stand-in: no {name}")))
}

/// The channel's records, after logging the call.
fn records(channel: &str, kind: &str, xpath: &str) -> Result<Vec<Event>> {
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
    let mut out = Vec::new();
    for r in ch["records"].as_array().into_iter().flatten() {
        let xml = r["xml"].as_str().unwrap_or_default().to_owned();
        let doc = roxmltree::Document::parse(&xml).map_err(|e| Error::new(e.to_string()))?;
        let event_id = u32::try_from(system_number(&doc, "EventID")?)
            .map_err(|_| Error::new("stand-in: EventID out of range"))?;
        let record_id = system_number(&doc, "EventRecordID")?;
        out.push(Event {
            event_id,
            record_id,
            message: r["message"].as_str().map(str::to_owned),
            xml,
        });
    }
    Ok(out)
}

pub(crate) fn newest(channel: &str) -> Result<Option<Event>> {
    Ok(records(channel, "newest", "*")?
        .into_iter()
        .max_by_key(|e| e.record_id))
}

pub(crate) fn oldest(channel: &str) -> Result<Option<Event>> {
    Ok(records(channel, "oldest", "*")?
        .into_iter()
        .min_by_key(|e| e.record_id))
}

pub(crate) fn mark(channel: &str, record: u64) -> Result<Option<Event>> {
    let xpath = format!("*[System[EventRecordID={record}]]");
    Ok(records(channel, "mark", &xpath)?
        .into_iter()
        .find(|e| e.record_id == record))
}

pub(crate) fn range(channel: &str, from: u64, max: usize) -> Result<Option<Vec<Event>>> {
    let xpath = format!("*[System[EventRecordID >= {from}]]");
    let mut hits: Vec<Event> = records(channel, "range", &xpath)?
        .into_iter()
        .filter(|e| e.record_id >= from)
        .collect();
    hits.sort_by_key(|e| e.record_id);
    hits.truncate(max);
    Ok(Some(hits))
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
