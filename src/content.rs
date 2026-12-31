//! What ingest reads out of a post body: the envelope, and the content as far
//! as the sender contract's "The answers" steps 6 and 7 need it. A pure
//! function of the body and the logon exclusions read at start
//! ([`crate::logins`]); the ordered decisions (retries, repeats, freshness)
//! are [`crate::ledger`]'s.
//!
//! Every problem found has a stable numeric code, because the code is written
//! into the store with the post (see [`crate::record`]) and must mean the
//! same thing to every later kvakk that reads it.

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    contract,
    rules::{self, Kind, MailFailed, Reading, Sample},
    site::HostRules,
    storage,
    time::{self, Ticks},
};

crate::record::stored_codes! {
/// The ingest paths, `POST /v1/<endpoint>`.
/// The discriminant is the stored code ([`crate::record`] pins it).
#[derive(Hash)]
enum Endpoint: u8, inventory ENDPOINTS {
    Events = 1,
    Heartbeat = 2,
    /// A Linux reporter's events ([`crate::linux`]).
    Linux = 3,
}
}

impl Endpoint {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::Heartbeat => "heartbeat",
            Self::Linux => "linux",
        }
    }

    pub(crate) fn path(self) -> String {
        format!("{}{}", contract::API_PREFIX, self.name())
    }
}

crate::record::stored_codes! {
/// A stored content violation. Codes are stable.
enum Problem: u16, inventory PROBLEMS {
    Id = 1,
    Sent = 2,
    Sender = 3,
    Events = 10,
    EventsEmpty = 11,
    TooManyEvents = 12,
    EventNotObject = 13,
    EventChannel = 14,
    EventProvider = 15,
    EventId = 16,
    EventRecord = 17,
    EventTime = 18,
    EventLevel = 19,
    EventMessage = 20,
    EventFields = 21,
    EventSource = 22,
    EventSourceFields = 23,
    Queue = 30,
    Rejected = 31,
    Defender = 32,
    Mail = 33,
    MailFailed = 34,
    Pools = 35,
    Filesystems = 36,
    PoolsError = 37,
}
}

impl Problem {
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Self::Id => "id is missing or not 1 to 64 of A-Z, a-z, 0-9, - and _",
            Self::Sent => "sent is missing or not an RFC 3339 UTC time",
            Self::Sender => "sender is missing or not a string",
            Self::Events => "events is missing or not an array",
            Self::EventsEmpty => "events is empty",
            Self::TooManyEvents => "events exceeds the per-post event limit",
            Self::EventNotObject => "an event is not an object",
            Self::EventChannel => "an event's channel is missing or not a string",
            Self::EventProvider => "an event's provider is missing or not a string",
            Self::EventId => "an event's id is missing or not a non-negative integer",
            Self::EventRecord => "an event's record is missing or not a non-negative integer",
            Self::EventTime => "an event's time is missing or not an RFC 3339 UTC time",
            Self::EventLevel => "an event's level is missing or not a non-negative integer",
            Self::EventMessage => "an event's message is not a string",
            Self::EventFields => "an event's fields is not an array of [name, value] strings",
            Self::EventSource => "an event's source is missing or not a string",
            Self::EventSourceFields => {
                "an event lacks a field its source requires, or has one of the wrong type"
            }
            Self::Queue => "queue is missing or not a non-negative integer",
            Self::Rejected => "rejected is missing or not a non-negative integer",
            Self::Defender => "defender is malformed",
            Self::Mail => "mail is not ok, check-ok, check-failed or send-failed",
            Self::MailFailed => {
                "mail_failed is not an array of check-failed and send-failed, each at most once"
            }
            Self::Pools => {
                "pools is not an array of at most 100 pools, each with its own name and guid, a health, and used 0 to 100 or an error"
            }
            Self::Filesystems => {
                "filesystems is not an array of at most 100 filesystems, each with its own mount, and used 0 to 100 or an error"
            }
            Self::PoolsError => "pools_error is not a non-empty string",
        }
    }
}

/// A problem and, for one inside an `events` entry, that entry's position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) problem: Problem,
    pub(crate) event: Option<u32>,
}

/// An event's identity for the contract's duplicate rule: a SHA-256 over
/// `channel`, `record`, `time` (as ticks), `provider`, `id`, `level` and
/// `fields` in order, every string length-prefixed. Version 1 of this
/// encoding; the digest is stored, so changing it needs a new version.
pub(crate) type Identity = [u8; 32];

/// A conforming event: its identity, what rules recognise it as, and the
/// rest of its R5 dedup key (channel, provider and event ID), stored so the
/// key never needs the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EventFacts {
    pub(crate) identity: Identity,
    pub(crate) kind: Kind,
    pub(crate) threat: Option<String>,
    pub(crate) channel: String,
    pub(crate) provider: String,
    pub(crate) id: u64,
}

/// A body read against the contract.
pub(crate) enum Prepared {
    /// Step 6 failed: these envelope fields are wrong.
    Refused(Vec<Problem>),
    Accepted(Box<Accepted>),
}

pub(crate) struct Accepted {
    pub(crate) id: String,
    pub(crate) sent: Ticks,
    /// Step 7: everything in the content that breaks the contract.
    pub(crate) findings: Vec<Finding>,
    /// For `events` and `linux`: each entry in order, its facts if it
    /// conforms.
    pub(crate) events: Vec<Option<EventFacts>>,
    /// The entries, by place, whose verdict the history of the host's firewall
    /// rules may still change ([`rules::Recognised::unmatched`]).
    pub(crate) unmatched: BTreeSet<usize>,
    /// For `heartbeat`: its values, each read on its own.
    pub(crate) sample: Option<Sample>,
    /// For `heartbeat`: its `read`, each channel (bounded as a collection
    /// gap's stored threat is, so it compares with one) and the time its
    /// last complete pass without a read error finished. Empty when absent
    /// or malformed: such a heartbeat ends no gap, and nothing else reads
    /// it, so a malformed one is no contract finding.
    pub(crate) read: Vec<(String, Ticks)>,
}

/// Reads the envelope and, if it holds, the content.
pub(crate) fn prepare(
    endpoint: Endpoint,
    body: &Map<String, Value>,
    rules: &HostRules,
) -> Prepared {
    let id = body
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| valid_id(s));
    let sent = body
        .get("sent")
        .and_then(Value::as_str)
        .and_then(time::parse);
    let sender_ok = body.get("sender").is_some_and(Value::is_string);
    let (Some(id), Some(sent), true) = (id, sent, sender_ok) else {
        let mut problems = Vec::new();
        if id.is_none() {
            problems.push(Problem::Id);
        }
        if sent.is_none() {
            problems.push(Problem::Sent);
        }
        if !sender_ok {
            problems.push(Problem::Sender);
        }
        return Prepared::Refused(problems);
    };
    let mut accepted = Accepted {
        id: id.to_owned(),
        sent,
        findings: Vec::new(),
        events: Vec::new(),
        unmatched: BTreeSet::new(),
        sample: None,
        read: Vec::new(),
    };
    match endpoint {
        Endpoint::Events => {
            let boot = crate::sqlstop::boot(Some(body));
            events(body, &mut accepted, |e| facts(e, rules, boot, sent));
        }
        Endpoint::Linux => events(body, &mut accepted, |e| {
            crate::linux::facts(e).map(|f| (f, false))
        }),
        Endpoint::Heartbeat => {
            accepted.sample = Some(heartbeat(body, &mut accepted.findings));
            accepted.read = body.get("read").and_then(read).unwrap_or_default();
        }
    }
    Prepared::Accepted(Box::new(accepted))
}

/// SHA-256 of a body, the retry key's stand-in for its bytes.
pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// protocol.md "The envelope": `id` is 1 to 64 base64url characters. Its
/// consumers are the envelope's readers, here and in [`crate::note`].
pub(crate) fn valid_id(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(contract::is_base64url_byte)
}

fn post_level(findings: &mut Vec<Finding>, problem: Problem) {
    findings.push(Finding {
        problem,
        event: None,
    });
}

/// Every entry is read on its own, past [`contract::EVENTS_MAX`] too: the contract has
/// the rest of a post used as far as it conforms.
fn events(
    body: &Map<String, Value>,
    out: &mut Accepted,
    facts: impl Fn(&Value) -> Result<(EventFacts, bool), Problem>,
) {
    let Some(list) = body.get("events").and_then(Value::as_array) else {
        post_level(&mut out.findings, Problem::Events);
        return;
    };
    if list.is_empty() {
        post_level(&mut out.findings, Problem::EventsEmpty);
    }
    if list.len() > contract::EVENTS_MAX {
        post_level(&mut out.findings, Problem::TooManyEvents);
    }
    for (i, entry) in list.iter().enumerate() {
        match facts(entry) {
            Ok((facts, unmatched)) => {
                out.events.push(Some(facts));
                if unmatched {
                    out.unmatched.insert(i);
                }
            }
            Err(problem) => {
                out.events.push(None);
                out.findings.push(Finding {
                    problem,
                    event: Some(u32::try_from(i).unwrap_or(u32::MAX)),
                });
            }
        }
    }
}

/// An entry's facts, and whether it is one of [`Accepted::unmatched`].
fn facts(
    entry: &Value,
    host: &HostRules,
    boot: Option<Ticks>,
    sent: Ticks,
) -> Result<(EventFacts, bool), Problem> {
    let e = entry.as_object().ok_or(Problem::EventNotObject)?;
    let text = |name, p| e.get(name).and_then(Value::as_str).ok_or(p);
    let int = |name, p| e.get(name).and_then(Value::as_u64).ok_or(p);
    let channel = text("channel", Problem::EventChannel)?;
    let provider = text("provider", Problem::EventProvider)?;
    let id = int("id", Problem::EventId)?;
    let record = int("record", Problem::EventRecord)?;
    let level = int("level", Problem::EventLevel)?;
    let time =
        text("time", Problem::EventTime).and_then(|t| time::parse(t).ok_or(Problem::EventTime))?;
    if e.get("message").is_some_and(|m| !m.is_string()) {
        return Err(Problem::EventMessage);
    }
    let fields = fields(e.get("fields")).ok_or(Problem::EventFields)?;
    let mut h = Sha256::new();
    h.update([1u8]);
    put(&mut h, channel);
    h.update(record.to_le_bytes());
    h.update(time.to_le_bytes());
    put(&mut h, provider);
    h.update(id.to_le_bytes());
    h.update(level.to_le_bytes());
    h.update((fields.len() as u64).to_le_bytes());
    for (name, value) in &fields {
        put(&mut h, name);
        put(&mut h, value);
    }
    // Up to `sent`: a later event would be from a clock that is ahead.
    let since_boot = boot
        .and_then(|b| time.checked_sub(b))
        .filter(|_| time <= sent);
    let rules::Recognised {
        kind,
        threat,
        unmatched,
    } = rules::recognise(channel, provider, id, &fields, host, since_boot);
    let facts = EventFacts {
        identity: h.finalize().into(),
        kind,
        threat,
        channel: channel.to_owned(),
        provider: provider.to_owned(),
        id,
    };
    Ok((facts, unmatched))
}

fn put(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn fields(v: Option<&Value>) -> Option<Vec<(&str, &str)>> {
    let list = v?.as_array()?;
    list.iter().map(rules::field_pair).collect()
}

fn heartbeat(body: &Map<String, Value>, findings: &mut Vec<Finding>) -> Sample {
    let queue = body.get("queue").and_then(Value::as_u64);
    if queue.is_none() {
        post_level(findings, Problem::Queue);
    }
    let rejected = body.get("rejected").and_then(Value::as_u64);
    if rejected.is_none() {
        post_level(findings, Problem::Rejected);
    }
    let defender = body.get("defender").map_or(Reading::Absent, reading);
    if defender == Reading::Malformed {
        post_level(findings, Problem::Defender);
    }
    // Absent is no reading; present, it must be one of the known values.
    let mail = body
        .get("mail")
        .map(|m| m.as_str().and_then(contract::Mail::parse));
    if mail == Some(None) {
        post_level(findings, Problem::Mail);
    }
    let mail_failed = match body.get("mail_failed").map(mail_failed) {
        None => MailFailed::default(),
        Some(Some(m)) => m,
        Some(None) => {
            post_level(findings, Problem::MailFailed);
            MailFailed::default()
        }
    };
    // A nonconforming array is a finding and is judged as absent.
    let pools = body.get("pools").and_then(|v| {
        let got = storage::pools(v);
        if got.is_none() {
            post_level(findings, Problem::Pools);
        }
        got
    });
    let pools_error = body.get("pools_error").and_then(|v| {
        let got = storage::error(v);
        if got.is_none() {
            post_level(findings, Problem::PoolsError);
        }
        got
    });
    let filesystems = body
        .get("filesystems")
        .map(|v| {
            let got = storage::filesystems(v);
            if got.is_none() {
                post_level(findings, Problem::Filesystems);
            }
            got.unwrap_or_default()
        })
        .unwrap_or_default();
    Sample {
        queue,
        rejected,
        defender,
        mail: mail.flatten(),
        mail_failed,
        pools,
        pools_error,
        filesystems,
    }
}

/// `mail_failed`: an array naming each failed kind at most once; anything
/// else is malformed as a whole and judged as absent.
fn mail_failed(v: &Value) -> Option<MailFailed> {
    let mut out = MailFailed::default();
    for kind in v.as_array()? {
        let seen = match kind.as_str().and_then(contract::Mail::parse)? {
            contract::Mail::CheckFailed => &mut out.check,
            contract::Mail::SendFailed => &mut out.send,
            contract::Mail::Ok | contract::Mail::CheckOk => return None,
        };
        if std::mem::replace(seen, true) {
            return None;
        }
    }
    Some(out)
}

/// `read`: an object from channel name to a `time`; anything else is
/// malformed as a whole and judged as absent. An empty name has no gap
/// episode to end and is skipped.
fn read(v: &Value) -> Option<Vec<(String, Ticks)>> {
    let mut reads = Vec::new();
    for (channel, value) in v.as_object()? {
        let at = time::parse(value.as_str()?)?;
        if !channel.is_empty() {
            reads.push((rules::bounded_threat(channel.clone()), at));
        }
    }
    Some(reads)
}

/// Either `error` alone (of the known fields) or all five state fields;
/// anything else is malformed as a whole.
fn reading(d: &Value) -> Reading {
    let Some(d) = d.as_object() else {
        return Reading::Malformed;
    };
    const STATE: [&str; 5] = ["realtime", "behavior", "tamper", "signatures", "threats"];
    if let Some(error) = d.get("error") {
        return if error.is_string() && STATE.iter().all(|k| !d.contains_key(*k)) {
            Reading::Error
        } else {
            Reading::Malformed
        };
    }
    let flag = |k| d.get(k).and_then(Value::as_bool);
    let signatures = d
        .get("signatures")
        .and_then(Value::as_str)
        .and_then(time::parse);
    let threats = d.get("threats").and_then(Value::as_u64);
    match (
        flag("realtime"),
        flag("behavior"),
        flag("tamper"),
        signatures,
        threats,
    ) {
        (Some(realtime), Some(behavior), Some(tamper), Some(signatures), Some(threats)) => {
            Reading::State {
                realtime,
                behavior,
                tamper,
                signatures,
                threats,
            }
        }
        _ => Reading::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_object;

    fn prep(endpoint: Endpoint, body: &str) -> Prepared {
        prepare(
            endpoint,
            &parse_object(body.as_bytes()).expect("object"),
            &HostRules::default(),
        )
    }

    const EVENT: &str = r#"{"channel":"Security","provider":"P","id":1102,"record":5,
        "time":"2026-12-10T20:14:03.1234567Z","level":4,"message":"m",
        "fields":[["SubjectUserName","x"],["a","b"]]}"#;

    fn events_body(events: &str) -> String {
        format!(
            r#"{{"id":"a-1","host":"qa","sent":"2026-12-10T20:14:05Z","sender":"s","events":[{events}]}}"#
        )
    }

    #[test]
    fn protocol_examples_echo_the_accepted_id() {
        let protocol = include_str!("../reference/protocol.md");
        for (endpoint, heading) in [
            (Endpoint::Events, "## `POST events`"),
            (Endpoint::Heartbeat, "## `POST heartbeat`"),
        ] {
            let section = protocol.split_once(heading).expect("section").1;
            let mut examples = section
                .split("```json\n")
                .skip(1)
                .map(|block| block.split_once("\n```").expect("end of example").0);
            let request = examples.next().expect("request");
            let Prepared::Accepted(post) = prep(endpoint, request) else {
                panic!("refused {request}");
            };
            assert!(post.findings.is_empty());
            let answer = parse_object(examples.next().expect("answer").as_bytes()).expect("JSON");
            assert_eq!(answer["ok"], true);
            assert_eq!(answer["id"], post.id);
            if endpoint == Endpoint::Events {
                assert_eq!(answer["new"], post.events.len());
                assert_eq!(answer["known"], 0);
            }
        }
    }

    #[test]
    fn a_bad_envelope_names_each_field() {
        let Prepared::Refused(p) = prep(Endpoint::Events, r#"{"host":"qa","id":"a b","sent":"x"}"#)
        else {
            panic!("refused expected");
        };
        assert_eq!(p, vec![Problem::Id, Problem::Sent, Problem::Sender]);
    }

    #[test]
    fn identity_ignores_message_and_unknown_fields() {
        let other = EVENT.replace(r#""message":"m""#, r#""message":"n","extra":1"#);
        let Prepared::Accepted(a) =
            prep(Endpoint::Events, &events_body(&format!("{EVENT},{other}")))
        else {
            panic!("accepted expected");
        };
        assert!(a.findings.is_empty());
        assert_eq!(a.events.len(), 2);
        assert_eq!(a.events[0], a.events[1]);
        assert!(a.events[0].is_some());
    }

    #[test]
    fn identity_sees_field_order_and_time() {
        let swapped = EVENT.replace(
            r#"[["SubjectUserName","x"],["a","b"]]"#,
            r#"[["a","b"],["SubjectUserName","x"]]"#,
        );
        let later = EVENT.replace("03.1234567Z", "03.1234568Z");
        let same_time = EVENT.replace("03.1234567Z", "03.123456700Z");
        let Prepared::Accepted(a) = prep(
            Endpoint::Events,
            &events_body(&format!("{EVENT},{swapped},{later},{same_time}")),
        ) else {
            panic!("accepted expected");
        };
        assert_ne!(a.events[0], a.events[1]);
        assert_ne!(a.events[0], a.events[2]);
        assert_eq!(a.events[0], a.events[3]);
    }

    /// Every boot of one server gives one such block (kvakk#61).
    #[test]
    fn a_block_after_the_stated_boot_is_known_where_the_config_says_so() {
        let user = "NT AUTHORITY\\SYSTEM";
        let svchost = "C:\\Windows\\System32\\svchost.exe";
        let line =
            "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p -s SysMain";
        let known = crate::asr::known(&[crate::asr::Listed {
            program: svchost.to_owned(),
            user: user.to_owned(),
            command_line: Some(line.to_owned()),
            after_boot_minutes: Some(5),
        }]);
        let rules = HostRules::default().with_lsass(known.expect("valid"));
        let judged = |boot: Option<&str>, time: &str, line: &str| {
            let mut body = serde_json::json!({
                "id": "a", "host": "qa", "sender": "s", "sent": "2026-12-25T15:00:00Z",
                "events": [{
                    "channel": crate::contract::channels::DEFENDER_CHANNEL,
                    "provider": crate::contract::channels::DEFENDER_PROVIDER,
                    "id": 1121, "record": 1, "level": 3, "time": time,
                    "fields": [
                        ["ID", "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"],
                        ["Path", svchost], ["Process Name", crate::asr::LSASS], ["User", user],
                        ["Target Commandline", line],
                    ],
                }],
            });
            if let Some(b) = boot {
                body["boot"] = b.into();
            }
            let Prepared::Accepted(a) =
                prepare(Endpoint::Events, body.as_object().expect("object"), &rules)
            else {
                panic!("accepted expected");
            };
            a.events[0].as_ref().expect("conforms").kind
        };
        let kind = |boot, time| judged(boot, time, line);
        let boot = Some("2026-12-25T14:32:09Z");
        // Another service as the same user, just as soon.
        assert_eq!(
            judged(boot, "2026-12-25T14:32:59Z", "svchost.exe -k netsvcs"),
            Kind::AsrBlock
        );
        assert_eq!(kind(boot, "2026-12-25T14:32:59Z"), Kind::KnownLsassAccess);
        for (boot, time) in [
            (None, "2026-12-25T14:32:59Z"),
            (Some("soon"), "2026-12-25T14:32:59Z"),
            (boot, "2026-12-25T14:32:08Z"),
            (boot, "2026-12-25T14:37:10Z"),
            (Some("2026-12-25T15:00:30Z"), "2026-12-25T15:00:40Z"),
        ] {
            assert_eq!(kind(boot, time), Kind::AsrBlock, "{boot:?} {time}");
        }
    }

    #[test]
    fn a_bad_event_is_found_and_the_rest_used() {
        let bad = EVENT.replace(r#""record":5"#, r#""record":-5"#);
        let Prepared::Accepted(a) = prep(Endpoint::Events, &events_body(&format!("{bad},{EVENT}")))
        else {
            panic!("accepted expected");
        };
        assert_eq!(
            a.findings,
            vec![Finding {
                problem: Problem::EventRecord,
                event: Some(0)
            }]
        );
        assert!(a.events[0].is_none());
        assert!(a.events[1].is_some());
    }

    #[test]
    fn heartbeat_defender_shapes() {
        let hb = |defender: &str| {
            let body = format!(
                r#"{{"id":"h","host":"qa","sent":"2026-12-10T20:15:00Z","sender":"s","queue":0,"rejected":0{defender}}}"#
            );
            match prep(Endpoint::Heartbeat, &body) {
                Prepared::Accepted(a) => a.findings,
                Prepared::Refused(_) => panic!("accepted expected"),
            }
        };
        assert!(hb("").is_empty());
        assert!(hb(r#","defender":{"error":"x"}"#).is_empty());
        let full = r#","defender":{"realtime":true,"behavior":true,"tamper":false,"signatures":"2026-12-10T04:02:11Z","threats":0}"#;
        assert!(hb(full).is_empty());
        assert_eq!(hb(r#","defender":{"error":"x","threats":0}"#).len(), 1);
        assert_eq!(hb(r#","defender":{"realtime":true}"#).len(), 1);
    }

    #[test]
    fn a_pools_error_is_a_non_empty_string() {
        let read = |value: &str| {
            let body = format!(
                r#"{{"id":"h","host":"qa","sent":"2026-12-10T20:15:00Z","sender":"s","queue":0,"rejected":0,"pools_error":{value}}}"#
            );
            let Prepared::Accepted(a) = prep(Endpoint::Heartbeat, &body) else {
                panic!("accepted expected");
            };
            let problems: Vec<Problem> = a.findings.iter().map(|f| f.problem).collect();
            (a.sample.expect("sample").pools_error, problems)
        };
        assert_eq!(
            read(r#""zpool exited 1""#),
            (Some("zpool exited 1".to_owned()), Vec::new())
        );
        for bad in [r#""""#, "null", "true"] {
            assert_eq!(read(bad), (None, vec![Problem::PoolsError]), "{bad}");
        }
    }
}
