//! `POST linux` (`reference/protocol.md`): a Linux reporter's events, ZFS
//! events from a ZED hook and SMART failures from a `smartd -M exec` hook,
//! read into the same stored facts a Windows event gets
//! ([`crate::content::EventFacts`]) and classified once, at prepare time.
//!
//! The facts' generic R5 key carries a Linux event as: `channel` its
//! `source`, `provider` its ZED `class` or smartd `failtype`, `id` 0, and
//! threat its target (`vdev <path>`, else `pool <name>`, for ZED; the
//! device for smartd). Linux kinds are their own codes, so such a key
//! never meets a Windows event's.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    content::{EventFacts, Problem},
    rules::{Kind, bounded_threat},
    time,
};

pub(crate) const ZED: &str = "zed";
pub(crate) const SMARTD: &str = "smartd";

/// The ZED classes kvakk recognises (`ZEVENT_CLASS`).
const STATECHANGE: &str = "resource.fs.zfs.statechange";
const SCRUB_FINISH: &str = "sysevent.fs.zfs.scrub_finish";
const RESILVER_FINISH: &str = "sysevent.fs.zfs.resilver_finish";
const EREPORT: &str = "ereport.fs.zfs.";

/// smartd's documented fail types (smartd.conf(5), `SMARTD_FAILTYPE`)
/// below the two that are critical and its test message.
const SMART_WARNINGS: [&str; 10] = [
    "Usage",
    "SelfTest",
    "ErrorCount",
    "FailedReadSmartData",
    "FailedReadSmartErrorLog",
    "FailedReadSmartSelfTestLog",
    "FailedOpenDevice",
    "CurrentPendingSector",
    "OfflineUncorrectableSector",
    "Temperature",
];

/// An event's facts, or the problem that makes it not conform.
pub(crate) fn facts(entry: &Value) -> Result<EventFacts, Problem> {
    let e = entry.as_object().ok_or(Problem::EventNotObject)?;
    let source = e
        .get("source")
        .and_then(Value::as_str)
        .ok_or(Problem::EventSource)?;
    let time = e
        .get("time")
        .and_then(Value::as_str)
        .and_then(time::parse)
        .ok_or(Problem::EventTime)?;
    match source {
        ZED => zed(e, time),
        SMARTD => smartd(e, time),
        _ => Ok(unknown(e, source)),
    }
}

/// A field that must be a string where present; empty reads as absent.
fn optional<'a>(e: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, Problem> {
    match e.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok((!s.is_empty()).then_some(s.as_str())),
        Some(_) => Err(Problem::EventSourceFields),
    }
}

fn required<'a>(e: &'a Map<String, Value>, name: &str) -> Result<&'a str, Problem> {
    e.get(name)
        .and_then(Value::as_str)
        .ok_or(Problem::EventSourceFields)
}

fn put(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn put_optional(h: &mut Sha256, s: Option<&str>) {
    match s {
        Some(s) => {
            h.update([1u8]);
            put(h, s);
        }
        None => h.update([0u8]),
    }
}

fn zed(e: &Map<String, Value>, time: time::Ticks) -> Result<EventFacts, Problem> {
    let class = required(e, "class")?;
    if class.is_empty() {
        return Err(Problem::EventSourceFields);
    }
    let eid = e
        .get("eid")
        .and_then(Value::as_u64)
        .ok_or(Problem::EventSourceFields)?;
    let pool = optional(e, "pool")?;
    let guid = optional(e, "pool_guid")?;
    let vdev = optional(e, "vdev_path")?;
    let state = optional(e, "vdev_state")?;
    // Duplicate when pool_guid, eid and time are equal; the GUID compared
    // as a number where it reads as one (see `pool_guid`).
    let guid = guid.map(pool_guid);
    let mut h = Sha256::new();
    h.update([2u8]);
    put_optional(&mut h, guid.as_deref());
    h.update(eid.to_le_bytes());
    h.update(time.to_le_bytes());
    let kind = match class {
        STATECHANGE if state == Some("ONLINE") => Kind::ZfsRoutine,
        STATECHANGE => Kind::ZfsFault,
        SCRUB_FINISH | RESILVER_FINISH => Kind::ZfsRoutine,
        c if c.starts_with(EREPORT) => Kind::ZfsFault,
        _ => Kind::LinuxUnrecognised,
    };
    let threat = match (kind, vdev, pool) {
        (Kind::LinuxUnrecognised, _, _) => None,
        (_, Some(v), _) => Some(format!("vdev {v}")),
        (_, None, Some(p)) => Some(format!("pool {p}")),
        (_, None, None) => None,
    };
    Ok(EventFacts {
        identity: h.finalize().into(),
        kind,
        threat: threat.map(bounded_threat),
        channel: ZED.to_owned(),
        provider: class.to_owned(),
        id: 0,
    })
}

/// A ZED event's `pool_guid` as its identity hashes it. A GUID in plain
/// ASCII decimal (as `zpool list -Hp` prints it and reporters now send) or
/// in `0x` hex of any case (as ZED exports it and older reporters sent)
/// that fits 64 bits is spelled the way ZED spells it, `0x` and 16
/// uppercase hex digits. Every stored ZED event was hashed from ZED's own
/// spelling, so its identity is unchanged, and the same event posted in
/// either spelling is one event. Any other string is hashed as given.
fn pool_guid(s: &str) -> String {
    let number = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
            u64::from_str_radix(hex, 16).ok()
        }
        Some(_) => None,
        None if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse::<u64>().ok(),
        None => None,
    };
    number.map_or_else(|| s.to_owned(), |n| format!("0x{n:016X}"))
}

fn smartd(e: &Map<String, Value>, time: time::Ticks) -> Result<EventFacts, Problem> {
    let device = required(e, "device")?;
    let failtype = required(e, "failtype")?;
    let message = required(e, "message")?;
    // Duplicate when device, failtype, message and time are equal.
    let mut h = Sha256::new();
    h.update([3u8]);
    put(&mut h, device);
    put(&mut h, failtype);
    put(&mut h, message);
    h.update(time.to_le_bytes());
    let kind = match failtype {
        "EmailTest" => Kind::SmartTest,
        "Health" | "FailedHealthCheck" => Kind::SmartFailing,
        f if SMART_WARNINGS.contains(&f) => Kind::SmartWarning,
        _ => Kind::LinuxUnrecognised,
    };
    let threat = (kind != Kind::LinuxUnrecognised && !device.is_empty())
        .then(|| bounded_threat(device.to_owned()));
    Ok(EventFacts {
        identity: h.finalize().into(),
        kind,
        threat,
        channel: SMARTD.to_owned(),
        provider: failtype.to_owned(),
        id: 0,
    })
}

/// A source kvakk does not know: critical, keyed by its source. Its
/// identity is the whole entry as parsed (members in any order, numbers as
/// the parser reads them), so the same entry sent again is a repeat.
fn unknown(e: &Map<String, Value>, source: &str) -> EventFacts {
    let mut h = Sha256::new();
    h.update([4u8]);
    // Serializing a parsed map cannot fail: every key is a string.
    h.update(serde_json::to_vec(e).unwrap_or_default());
    EventFacts {
        identity: h.finalize().into(),
        kind: Kind::LinuxUnrecognised,
        threat: None,
        channel: bounded_threat(source.to_owned()),
        provider: String::new(),
        id: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(s: &str) -> Result<EventFacts, Problem> {
        // Bad JSON in a test reads as a non-object event.
        facts(&serde_json::from_str(s).unwrap_or(Value::Null))
    }

    fn kind(s: &str) -> Kind {
        read(s).expect("conforms").kind
    }

    const T: &str = r#""time":"2026-12-10T20:14:03Z""#;

    #[test]
    fn zed_classes_and_states() {
        let zed = |rest: &str| kind(&format!(r#"{{"source":"zed",{T},"eid":7,{rest}}}"#));
        for state in ["FAULTED", "DEGRADED", "REMOVED", "UNAVAIL", "OFFLINE"] {
            let k = zed(&format!(
                r#""class":"resource.fs.zfs.statechange","vdev_state":"{state}""#
            ));
            assert_eq!(k, Kind::ZfsFault, "{state}");
        }
        assert_eq!(
            zed(r#""class":"resource.fs.zfs.statechange""#),
            Kind::ZfsFault
        );
        assert_eq!(
            zed(r#""class":"resource.fs.zfs.statechange","vdev_state":"ONLINE""#),
            Kind::ZfsRoutine
        );
        assert_eq!(
            zed(r#""class":"sysevent.fs.zfs.scrub_finish""#),
            Kind::ZfsRoutine
        );
        assert_eq!(
            zed(r#""class":"sysevent.fs.zfs.resilver_finish""#),
            Kind::ZfsRoutine
        );
        assert_eq!(zed(r#""class":"ereport.fs.zfs.checksum""#), Kind::ZfsFault);
        assert_eq!(
            zed(r#""class":"sysevent.fs.zfs.scrub_start""#),
            Kind::LinuxUnrecognised
        );
    }

    #[test]
    fn smartd_fail_types() {
        let smart = |f: &str| {
            kind(&format!(
                r#"{{"source":"smartd",{T},"device":"/dev/sda","failtype":"{f}","message":"m"}}"#
            ))
        };
        assert_eq!(smart("Health"), Kind::SmartFailing);
        assert_eq!(smart("FailedHealthCheck"), Kind::SmartFailing);
        assert_eq!(smart("EmailTest"), Kind::SmartTest);
        for f in SMART_WARNINGS {
            assert_eq!(smart(f), Kind::SmartWarning, "{f}");
        }
        assert_eq!(smart("Something"), Kind::LinuxUnrecognised);
    }

    #[test]
    fn targets_and_identity() {
        let a = read(&format!(
            r#"{{"source":"zed",{T},"eid":7,"class":"ereport.fs.zfs.io","pool":"tank","pool_guid":"1","vdev_path":"/dev/sda"}}"#
        ))
        .expect("conforms");
        assert_eq!(a.threat.as_deref(), Some("vdev /dev/sda"));
        assert_eq!(a.provider, "ereport.fs.zfs.io");
        let b = read(&format!(
            r#"{{"source":"zed",{T},"eid":7,"class":"ereport.fs.zfs.data","pool":"tank","pool_guid":"1"}}"#
        ))
        .expect("conforms");
        assert_eq!(b.threat.as_deref(), Some("pool tank"));
        // pool_guid, eid and time make the identity.
        assert_eq!(a.identity, b.identity);
        let c = read(&format!(
            r#"{{"source":"zed",{T},"eid":7,"class":"ereport.fs.zfs.data","pool":"tank"}}"#
        ))
        .expect("conforms");
        assert_ne!(b.identity, c.identity);
        let u1 = read(&format!(r#"{{"source":"x",{T},"a":1,"b":2}}"#)).expect("conforms");
        let u2 = read(&format!(r#"{{"b":2,"source":"x",{T},"a":1}}"#)).expect("conforms");
        assert_eq!(u1.identity, u2.identity);
        assert_eq!(u1.kind, Kind::LinuxUnrecognised);
        assert_ne!(u1.identity, a.identity);
    }

    #[test]
    fn pool_guid_compared_as_a_number() {
        // A real scrub_finish (ZFS 2.4.5): ZED exports the GUID as
        // 0x%.16llX, zpool list -Hp prints it in decimal.
        let scrub = |guid: &str| {
            read(&format!(
                r#"{{"source":"zed","time":"2026-12-18T11:57:37.4670561Z","eid":23,"class":"sysevent.fs.zfs.scrub_finish","pool":"Apps","pool_guid":"{guid}"}}"#
            ))
            .expect("conforms")
        };
        let hex = scrub("0xA7BE321F4F603BAF");
        assert_eq!(hex.kind, Kind::ZfsRoutine);
        assert_eq!(hex.threat.as_deref(), Some("pool Apps"));
        // The identity a stored record made from ZED's spelling, hashed
        // verbatim before GUIDs were compared as numbers.
        let mut h = Sha256::new();
        h.update([2u8]);
        put_optional(&mut h, Some("0xA7BE321F4F603BAF"));
        h.update(23u64.to_le_bytes());
        let time = time::parse("2026-12-18T11:57:37.4670561Z").expect("time");
        h.update(time.to_le_bytes());
        let stored: [u8; 32] = h.finalize().into();
        assert_eq!(hex.identity, stored);
        for same in [
            "12087153559966071727",
            "0xa7be321f4f603baf",
            "0Xa7be321f4f603baf",
        ] {
            assert_eq!(scrub(same).identity, stored, "{same}");
        }
        assert_eq!(pool_guid("0x1"), "0x0000000000000001");
        // Not a 64-bit number: hashed as given.
        for odd in [
            "0x",
            "0x1g",
            "+1",
            " 1",
            "1_0",
            "18446744073709551616",
            "0x10000000000000000",
        ] {
            assert_eq!(pool_guid(odd), odd, "{odd}");
        }
        assert_ne!(scrub("0x1g").identity, scrub("0x1G").identity);
    }

    #[test]
    fn nonconforming_events_name_their_problem() {
        assert_eq!(read("1"), Err(Problem::EventNotObject));
        assert_eq!(read(&format!("{{{T}}}")), Err(Problem::EventSource));
        assert_eq!(read(r#"{"source":"zed"}"#), Err(Problem::EventTime));
        assert_eq!(
            read(&format!(r#"{{"source":"zed",{T},"class":"c"}}"#)),
            Err(Problem::EventSourceFields)
        );
        assert_eq!(
            read(&format!(
                r#"{{"source":"zed",{T},"class":"c","eid":1,"pool":3}}"#
            )),
            Err(Problem::EventSourceFields)
        );
        assert_eq!(
            read(&format!(
                r#"{{"source":"smartd",{T},"device":"d","failtype":"Health"}}"#
            )),
            Err(Problem::EventSourceFields)
        );
    }
}
