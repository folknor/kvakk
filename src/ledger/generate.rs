//! Generates a store of simulated traffic for the startup measurements in
//! `reference/performance.md`, through the real writer: every frame is
//! decided, checked and appended by the one commit path, under a clock that
//! runs from `days` before now up to now, so the store replays like one the
//! receiver wrote and its last heartbeats are current when it is measured.
//!
//! Runs only when `KVAKK_GENERATE` is set, as
//! `<case> <hosts> <days> <batches per host per day> <events per batch> <message 0|1>`,
//! and writes `research/stores/<case>/` (gitignored): a `config.toml` naming
//! the hosts with placeholder tokens, and `data/` with the store. An
//! existing case directory is refused.
//!
//! Per host: a heartbeat every 5 minutes as a Windows sender builds it
//! (Defender state, channels read, versions); event batches spread over the
//! day, each a run of Defender 5007 bookkeeping changes (counted, never
//! alerted) with a rendered message when `message` is 1; once a week a
//! Defender detection, which alerts and opens an R5 window. One post in a
//! hundred is sent again byte for byte (an exact retry, answered from the
//! store), and one batch in fifty is sent again under a new `id` (a new
//! post whose events are all duplicates).

use std::{
    collections::HashMap,
    fmt::Write as _,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
};

use super::{Index, Links, Via, Writer};
use crate::{
    config::{HostKey, Mode},
    content::Endpoint,
    data::DataFile,
    journal::Journal,
    publish::Replayed,
    time::{TICKS_PER_DAY, TICKS_PER_HOUR, TICKS_PER_MINUTE, Ticks, rfc3339, ticks_from_seconds},
};

/// What one generated store holds.
struct Spec {
    case: String,
    hosts: usize,
    days: i64,
    batches: u32,
    events: u32,
    message: bool,
}

impl Spec {
    fn parse(text: &str) -> Self {
        let parts: Vec<&str> = text.split_whitespace().collect();
        let [case, hosts, days, batches, events, message] = parts.as_slice() else {
            panic!("KVAKK_GENERATE: <case> <hosts> <days> <batches> <events> <message 0|1>");
        };
        let number = |s: &str| s.parse::<u32>().expect("KVAKK_GENERATE: a number");
        Self {
            case: (*case).to_owned(),
            hosts: number(hosts) as usize,
            days: i64::from(number(days)),
            batches: number(batches),
            events: number(events),
            message: *message == "1",
        }
    }
}

/// A small deterministic generator, so a case is the same store every run
/// apart from its times and publication identity.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

const MESSAGE: &str = "Microsoft Defender Antivirus Configuration has changed. If this is an unexpected event you should review the settings as this may be the result of malware.%n \tOld value: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\EcsConfigs\\MpDisableEngineControlledResolveVid = 0x0%n \tNew value: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\EcsConfigs\\MpDisableEngineControlledResolveVid = 0x1";

const DEFENDER: &str = "Microsoft-Windows-Windows Defender/Operational";
const DEFENDER_PROVIDER: &str = "Microsoft-Windows-Windows Defender";
const KEY: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\EcsConfigs\\MpDisableEngineControlledResolveVid";

/// Per host, what its sender has counted so far.
struct Sender {
    name: String,
    record: u64,
    posts: u64,
}

impl Sender {
    fn id(&mut self) -> String {
        self.posts += 1;
        format!("{:016x}-{:08x}", fxhash(&self.name), self.posts)
    }
}

/// A time in `[0, span)`.
fn uniform(rng: &mut Rng, span: Ticks) -> Ticks {
    i64::try_from(rng.below(span.unsigned_abs())).expect("below span")
}

fn fxhash(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

fn heartbeat(s: &mut Sender, sent: Ticks) -> String {
    let at = rfc3339(sent);
    let signatures = rfc3339(sent - 3 * TICKS_PER_HOUR);
    let read = rfc3339(sent - ticks_from_seconds(20));
    format!(
        r#"{{"id":"{id}","host":"{host}","sender":"kvakk-sender 3.5.0","sent":"{at}","queue":0,"rejected":0,"defender":{{"realtime":true,"behavior":true,"tamper":true,"signatures":"{signatures}","threats":0}},"read":{{"Security":"{read}","System":"{read}","Microsoft-Windows-Windows Defender/Operational":"{read}","Microsoft-Windows-Sysmon/Operational":"{read}","Microsoft-Windows-Windows Firewall With Advanced Security/Firewall":"{read}"}},"version":{{"reporter":{{"name":"kvakk-sender","version":"3.5.0"}},"tailscale":"1.92.1"}}}}"#,
        id = s.id(),
        host = s.name,
    )
}

fn bookkeeping(s: &mut Sender, time: Ticks, message: bool, out: &mut String) {
    s.record += 1;
    let (old, new) = if s.record % 2 == 0 {
        ("0x0", "0x1")
    } else {
        ("0x1", "0x0")
    };
    let text = if message {
        format!(
            r#""message":"{}","#,
            MESSAGE.replace('\\', "\\\\").replace('\t', "\\t")
        )
    } else {
        String::new()
    };
    write!(
        out,
        r#"{{"channel":"{DEFENDER}","provider":"{DEFENDER_PROVIDER}","id":5007,"record":{record},"time":"{time}","level":4,{text}"fields":[["Product Name","Microsoft Defender Antivirus"],["Product Version","4.18.25110.5"],["Old Value","{key} = {old}"],["New Value","{key} = {new}"]]}}"#,
        record = s.record,
        time = rfc3339(time),
        key = KEY.replace('\\', "\\\\"),
    )
    .expect("write");
}

fn detection(s: &mut Sender, time: Ticks, out: &mut String) {
    s.record += 1;
    write!(
        out,
        r#"{{"channel":"{DEFENDER}","provider":"{DEFENDER_PROVIDER}","id":1116,"record":{record},"time":"{time}","level":3,"message":"Microsoft Defender Antivirus has detected malware or other potentially unwanted software.","fields":[["Threat ID","2147735505"],["Threat Name","Exploit:Win32/Generated.A"],["Path","file:_C:\\inetpub\\wwwroot\\upload\\{record}.aspx"],["Process Name","C:\\Windows\\System32\\inetsrv\\w3wp.exe"]]}}"#,
        record = s.record,
        time = rfc3339(time),
    )
    .expect("write");
}

fn batch(s: &mut Sender, sent: Ticks, events: &str) -> String {
    format!(
        r#"{{"id":"{id}","host":"{host}","sender":"kvakk-sender 3.5.0","sent":"{at}","events":[{events}]}}"#,
        id = s.id(),
        host = s.name,
        at = rfc3339(sent),
    )
}

/// One post the simulation sends at `at`.
struct Due {
    at: Ticks,
    host: usize,
    what: What,
}

enum What {
    Heartbeat,
    Batch { detect: bool },
}

/// The case's start and the first day this run generates. The first run
/// creates the case and fixes the start; every later one goes on from the
/// day after the last one finished.
fn resume(root: &Path, spec: &Spec) -> (Ticks, i64) {
    if !root.exists() {
        std::fs::create_dir_all(root.join("data")).expect("create the case directory");
        write_config(root, spec.hosts);
        return (crate::time::now() - spec.days * TICKS_PER_DAY, 0);
    }
    let text = std::fs::read_to_string(root.join("progress")).expect("read progress");
    let mut parts = text.split_whitespace();
    let mut next = || {
        parts
            .next()
            .and_then(|p| p.parse::<i64>().ok())
            .expect("progress")
    };
    (next(), next())
}

/// Replays the case's store and starts a writer on it reading `clock`.
fn open(root: &Path, config: &crate::config::Config, clock: &Arc<AtomicI64>) -> Writer {
    let mut index = Index::new(config.timing(), config.storage());
    let store = crate::data::in_dir(&root.join("data"), DataFile::Store);
    let journal = Journal::open(&store, |f| index.apply(&f)).expect("open the store");
    let read = Arc::clone(clock);
    let mut writer = Writer::with_clock(
        journal,
        index,
        Links {
            health: Arc::default(),
            outbox: Arc::new(crate::publish::Outbox::new(config.retention())),
            unauthorized: Arc::default(),
        },
        crate::host_views(config),
        Replayed::default(),
        Box::new(move || read.load(Ordering::Relaxed)),
    );
    writer.start(crate::entropy::bytes).expect("start");
    writer
}

/// Each host's sender for `day`. Record numbers and post ids are per day,
/// so a resumed run never repeats one the store already holds.
fn senders(config: &crate::config::Config, day: i64) -> Vec<Sender> {
    config
        .hosts()
        .iter()
        .map(|h| Sender {
            name: h.name().to_owned(),
            record: 1_000_000 + day.unsigned_abs() * 1_000_000,
            posts: day.unsigned_abs() * 1_000_000,
        })
        .collect()
}

/// Every post of one day, by every host, in the order they arrive.
fn schedule(spec: &Spec, day: i64, base: Ticks, rng: &mut Rng) -> Vec<Due> {
    let mut due = Vec::new();
    for host in 0..spec.hosts {
        let mut at = base + uniform(rng, 5 * TICKS_PER_MINUTE);
        while at < base + TICKS_PER_DAY {
            due.push(Due {
                at,
                host,
                what: What::Heartbeat,
            });
            at += 5 * TICKS_PER_MINUTE;
        }
        let detect_on = rng.below(spec.batches.into());
        for b in 0..u64::from(spec.batches) {
            let at = base + uniform(rng, TICKS_PER_DAY);
            let detect = (day + i64::try_from(host).expect("small")) % 7 == 0 && b == detect_on;
            due.push(Due {
                at,
                host,
                what: What::Batch { detect },
            });
        }
    }
    due.sort_by_key(|d| d.at);
    due
}

/// A new batch's events, read in the seconds before `at`: 1 to twice the
/// mean less one, a detection first when `detect`.
fn events(s: &mut Sender, at: Ticks, detect: bool, spec: &Spec, rng: &mut Rng) -> String {
    let mut events = String::new();
    let n = 1 + rng.below(u64::from(spec.events) * 2 - 1);
    for i in 0..n {
        if i > 0 {
            events.push(',');
        }
        let time = at - ticks_from_seconds(i64::try_from(n - i).expect("small"));
        if detect && i == 0 {
            detection(s, time, &mut events);
        } else {
            bookkeeping(s, time, spec.message, &mut events);
        }
    }
    events
}

#[test]
fn generate_store() {
    let Ok(text) = std::env::var("KVAKK_GENERATE") else {
        return;
    };
    let spec = Spec::parse(&text);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("research")
        .join("stores")
        .join(&spec.case);
    let progress = root.join("progress");
    let (start, first_day) = resume(&root, &spec);
    let Mode::Receiver(config) = Mode::load(&root.join("config.toml")).expect("load config") else {
        panic!("a receiver config");
    };
    // The store ends at the wall clock of its last run, so its last
    // heartbeats are current when it is measured.
    let end = crate::time::now();
    let clock = Arc::new(AtomicI64::new(start + first_day * TICKS_PER_DAY));
    let mut writer = open(&root, &config, &clock);

    let mut previous: HashMap<usize, String> = HashMap::new();
    let (mut posts, mut retries, mut resent) = (0u64, 0u64, 0u64);
    let began = std::time::Instant::now();
    let mut day = first_day;
    let done = loop {
        let base = start + day * TICKS_PER_DAY;
        if base > end {
            break true;
        }
        if began.elapsed() > RUN_BUDGET {
            break false;
        }
        let mut senders = senders(&config, day);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ day.unsigned_abs().wrapping_mul(0x2545_f491));
        for d in schedule(&spec, day, base, &mut rng) {
            if d.at > end {
                break;
            }
            clock.store(d.at, Ordering::Relaxed);
            writer.settle();
            let s = &mut senders[d.host];
            let (endpoint, body) = match d.what {
                What::Heartbeat => (Endpoint::Heartbeat, heartbeat(s, d.at)),
                What::Batch { detect } => {
                    if rng.below(50) == 0
                        && let Some(events) = previous.get(&d.host)
                    {
                        resent += 1;
                        (Endpoint::Events, batch(s, d.at, &events.clone()))
                    } else {
                        let events = events(s, d.at, detect, &spec, &mut rng);
                        previous.insert(d.host, events.clone());
                        (Endpoint::Events, batch(s, d.at, &events))
                    }
                }
            };
            let name = s.name.clone();
            let mut send = |body: &str| {
                let map = crate::json::parse_object(body.as_bytes()).expect("generated JSON");
                let rules = config.rules().for_host(&HostKey::from_name(&name));
                let prepared = crate::content::prepare(endpoint, &map, &rules);
                writer.post(
                    name.clone(),
                    endpoint,
                    body.as_bytes().to_vec(),
                    prepared,
                    &Via::Token,
                )
            };
            let answer = send(&body);
            assert!(
                matches!(answer, super::Answer::Stored { .. }),
                "{name} {endpoint:?} not stored: {answer:?}"
            );
            posts += 1;
            if rng.below(100) == 0 {
                retries += 1;
                assert_eq!(send(&body), answer, "a retry answers as the original");
            }
        }
        day += 1;
    };
    if done {
        clock.store(end, Ordering::Relaxed);
        writer.settle();
    }
    let bytes = writer.journal.end();
    drop(writer);
    std::fs::write(
        &progress,
        format!("{start} {day}{}\n", if done { " done" } else { "" }),
    )
    .expect("write progress");
    crate::log::info!(
        "generate",
        "{}: days {first_day} to {day} of {}, {posts} posts, {retries} exact retries, {resent} batches sent again, {bytes} bytes{}",
        spec.case,
        spec.days,
        if done { ", done" } else { "" }
    );
}

/// How long one run generates before it stops at a day's end, inside
/// brokkr's per-test cap with room for replaying the store at its start.
const RUN_BUDGET: std::time::Duration = std::time::Duration::from_secs(150);

/// The case's receiver config: its hosts, Defender with Tamper Protection,
/// and placeholder tokens that never leave the case directory.
fn write_config(root: &Path, hosts: usize) {
    let mut text = String::new();
    for i in 0..hosts {
        writeln!(
            text,
            "[[host]]\nname = \"server-{i:02}\"\ntoken = \"{:064x}\"\n",
            i + 1
        )
        .expect("write");
    }
    writeln!(
        text,
        "[ntfy]\ntoken = \"{:064x}\"\n\n[logins]\nexclude = []",
        0xffff
    )
    .expect("write");
    std::fs::write(root.join("config.toml"), text).expect("write config.toml");
}
