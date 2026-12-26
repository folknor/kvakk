//! What deciding, checking and folding one post costs the writer thread, and
//! what its settling costs, for `reference/performance.md`: everything the
//! one commit path does but the append and its sync. Runs only when
//! `KVAKK_COST` is set, whatever its value, and prints one line per case.

use std::{hint::black_box, time::Instant};

use serde_json::{Value, json};

use super::{Decision, Index};
use crate::{
    config::Defender,
    content::{self, Endpoint},
    contract::channels::{
        DEFENDER_CHANNEL, DEFENDER_PROVIDER, FIREWALL_CHANNEL, FIREWALL_PROVIDER, SCM_PROVIDER,
        SYSTEM,
    },
    record::{Dedup, Frame, Record},
    time::{TICKS_PER_HOUR, Ticks, rfc3339, ticks_from_seconds},
};

const HOST: &str = "qa";
const SECOND: Ticks = ticks_from_seconds(1);

/// The index of a store under one clock, fed as the writer feeds it but
/// with no journal behind it.
struct Bench {
    index: Index,
    at: Ticks,
    posts: u64,
    /// Seconds spent deciding, checking and folding, since last read.
    spent: [f64; 3],
}

impl Bench {
    fn new() -> Self {
        Self {
            index: Index::default(),
            at: crate::time::parse("2026-12-14T12:00:00Z").expect("a time"),
            posts: 0,
            spent: [0.0; 3],
        }
    }

    fn post(&mut self, endpoint: Endpoint, mut body: Value) {
        self.posts += 1;
        self.at += SECOND / 1000;
        body["id"] = format!("p{}", self.posts).into();
        body["host"] = HOST.into();
        body["sender"] = "s".into();
        body["sent"] = rfc3339(self.at).into();
        let body = body.to_string();
        let map = crate::json::parse_object(body.as_bytes()).expect("an object");
        let prepared = content::prepare(endpoint, &map, &crate::site::HostRules::default());
        let at = (self.at, Defender::Absent);
        let body = body.into_bytes();
        let began = Instant::now();
        let Decision {
            post,
            closing,
            gaps,
        } = self
            .index
            .decide(HOST.to_owned(), endpoint, body, prepared, at, None);
        let mut frame = Frame {
            seq: self.posts,
            arrival: self.at,
            record: Record::Post(*post),
            dedup: Dedup::default(),
        };
        let windows = &self.index.windows;
        frame.dedup.ended = windows.pages_of(&gaps.ended);
        let keys = frame.mark_keys();
        frame.dedup = Dedup {
            ended: std::mem::take(&mut frame.dedup.ended),
            ..windows.decide(&keys, &closing, self.at)
        };
        windows.decide_gaps(&mut frame.dedup, &gaps.held, &gaps.reads, self.at);
        self.spent[0] += began.elapsed().as_secs_f64();
        let began = Instant::now();
        let delta = self.index.check(&frame).expect("a frame replay takes");
        self.spent[1] += began.elapsed().as_secs_f64();
        let began = Instant::now();
        self.index.fold(&frame, delta);
        self.spent[2] += began.elapsed().as_secs_f64();
    }

    fn time(
        &mut self,
        case: &str,
        runs: u32,
        mut body: impl FnMut(&mut Self) -> (Endpoint, Value),
    ) {
        self.spent = [0.0; 3];
        for _ in 0..runs {
            let (endpoint, body) = body(self);
            self.post(endpoint, body);
        }
        let mut settling = 0.0;
        for _ in 0..runs {
            let began = Instant::now();
            black_box(self.index.roster.deadman.due_with(self.at, self.at, None));
            black_box(self.index.windows.pages_due(self.at, None));
            black_box(self.index.windows.due(self.at));
            settling += began.elapsed().as_secs_f64();
        }
        let us = |s: f64| s * 1e6 / f64::from(runs);
        let [decide, check, fold] = self.spent.map(us);
        crate::log::info!(
            "cost",
            "{case}: decide {decide:.1} us, check {check:.1} us, fold {fold:.1} us, settle {:.1} us",
            us(settling)
        );
    }

    /// An event of its own record, a second before the post.
    fn event(&self, i: usize, source: (&str, &str, u64), fields: &Value) -> Value {
        json!({
            "channel": source.0, "provider": source.1, "id": source.2,
            "record": self.posts * 1000 + 1000 + i as u64, "level": 4,
            "time": rfc3339(self.at - SECOND), "fields": fields,
            "message": "m".repeat(700),
        })
    }

    fn rules(&self, n: usize) -> Value {
        let added = |i: usize| {
            let id = format!("{{{:08}-{i:04}-4f3e-9a51-0123456789ab}}", self.posts);
            json!([
                ["RuleId", id],
                ["RuleName", format!("Agent {i}")],
                ["Origin", "1"],
                ["ApplicationPath", "C:\\Program Files\\Agent\\agent.exe"],
                ["Direction", "1"],
                ["LocalPorts", "41200"],
                ["Action", "3"],
                ["Flags", "5"],
                ["Active", "1"],
                ["ModifyingUser", "S-1-5-18"],
                ["ModifyingApplication", "C:\\Windows\\System32\\netsh.exe"],
            ])
        };
        let source = (FIREWALL_CHANNEL, FIREWALL_PROVIDER, 2097);
        json!({"events": (0..n).map(|i| self.event(i, source, &added(i))).collect::<Vec<_>>()})
    }

    /// Detections, each of its own threat and so of its own window.
    fn threats(&self, n: usize) -> Value {
        self.named(n, |i| format!("T{}-{i}", self.posts))
    }

    fn named(&self, n: usize, threat: impl Fn(usize) -> String) -> Value {
        let source = (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 1116);
        let one = |i| self.event(i, source, &json!([["Threat Name", threat(i)]]));
        json!({"events": (0..n).map(one).collect::<Vec<_>>()})
    }

    /// Events nothing keeps, of `source`.
    fn plain(&self, n: usize, source: (&str, &str, u64)) -> Value {
        json!({"events": (0..n).map(|i| self.event(i, source, &json!([]))).collect::<Vec<_>>()})
    }
}

fn heartbeat(_: &Bench) -> (Endpoint, Value) {
    (Endpoint::Heartbeat, json!({"queue": 0, "rejected": 0}))
}

fn events(body: Value) -> (Endpoint, Value) {
    (Endpoint::Events, body)
}

/// By how many firewall rules are remembered of the host, and what the post
/// holds.
fn by_rules() {
    let defender = (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 2000);
    // Of a log the histories read, and nothing to either.
    let system = (SYSTEM, SCM_PROVIDER, 7045);
    for rules in [0, 1_000, 10_000] {
        let mut b = Bench::new();
        for _ in 0..rules / 500 {
            let body = b.rules(500);
            b.post(Endpoint::Events, body);
        }
        // Past the windows of the rules' own alerts.
        b.at += 2 * TICKS_PER_HOUR;
        let mut time = |what: &str, runs, body: &dyn Fn(&Bench) -> (Endpoint, Value)| {
            b.time(&format!("{rules} rules known, {what}"), runs, |b| body(b));
        };
        time("a heartbeat", 200, &heartbeat);
        time("1 Defender event", 200, &|b| events(b.plain(1, defender)));
        time("1 System event", 200, &|b| events(b.plain(1, system)));
        time("500 System events", 20, &|b| events(b.plain(500, system)));
        time("1 rule added", 200, &|b| events(b.rules(1)));
    }
}

/// By how many windows are open.
fn by_windows() {
    for posts in [0, 2, 20, 200, 1_000] {
        let mut b = Bench::new();
        for _ in 0..posts {
            let body = b.threats(500);
            b.post(Endpoint::Events, body);
        }
        let name = format!("{} windows open, a heartbeat", posts * 500);
        b.time(&name, 200, |b| heartbeat(b));
    }
}

/// A sender that posts 500 new threats every so many seconds for hours: once
/// the first windows end, as many end with each post as it opens.
fn in_a_storm() {
    for seconds in [100, 10] {
        let every = seconds * SECOND;
        let mut b = Bench::new();
        let next = |b: &mut Bench| {
            b.at += every;
            b.threats(500)
        };
        for _ in 0..2 * TICKS_PER_HOUR / every {
            let body = next(&mut b);
            b.post(Endpoint::Events, body);
        }
        let name = format!("500 new threats every {seconds} s, one post");
        b.time(&name, 50, |b| events(next(b)));
    }
}

/// Windows that each counted a repeat, all ending at once: every batch of
/// summaries found, checked and folded.
fn at_a_common_end() {
    for posts in [20, 200] {
        let mut b = Bench::new();
        for _ in 0..2 {
            for i in 0..posts {
                let body = b.named(500, |n| format!("again {i}-{n}"));
                b.post(Endpoint::Events, body);
            }
        }
        b.at += 2 * TICKS_PER_HOUR;
        let (mut batches, mut finding, mut folding) = (0, 0.0, 0.0);
        loop {
            let began = Instant::now();
            let due = b.index.windows.due(b.at);
            finding += began.elapsed().as_secs_f64();
            if due.is_empty() {
                break;
            }
            batches += 1;
            b.posts += 1;
            let frame = Frame {
                seq: b.posts,
                arrival: b.at,
                record: Record::Summaries(due),
                dedup: Dedup::default(),
            };
            let began = Instant::now();
            b.index.apply(&frame).expect("a frame replay takes");
            folding += began.elapsed().as_secs_f64();
        }
        crate::log::info!(
            "cost",
            "{} counted windows ending at once: {batches} batches, {:.1} ms finding them, {:.1} ms checking and folding",
            posts * 500,
            finding * 1e3,
            folding * 1e3
        );
    }
}

#[test]
fn post_cost() {
    if std::env::var_os("KVAKK_COST").is_none() {
        return;
    }
    by_rules();
    by_windows();
    in_a_storm();
    at_a_common_end();
}
