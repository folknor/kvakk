//! What the claim commands ask a receiver and how its answers read
//! (`reference/protocol.md`, "The paths" and "What is answered").
//!
//! Each request is sent again, the same, while it is not known what became
//! of it. A 200 or a 409 counts only with the body the contract gives it:
//! anything else did not come from kvakk.

use std::{collections::HashSet, time::Duration};

use serde_json::{Map, Value};

use super::{
    kept::Standing,
    show::{left, who},
};
use crate::{
    claims::Kvakk,
    client::Client,
    contract::API_PREFIX,
    text::{shown, visible},
};

/// The most of an answer read: a page of open alerts is 1 MiB and what one
/// row can take over it.
const ANSWER_MAX: u64 = 4 << 20;

/// The longest a claim keeps others off, in seconds (`reference/protocol.md`,
/// "The ledger").
const TERM: i64 = 900;

/// One open alert.
#[derive(Debug)]
pub(super) struct Row {
    pub(super) kvakk: String,
    pub(super) title: String,
    pub(super) message: String,
    /// Unix seconds, by the receiver's clock.
    pub(super) time: i64,
    pub(super) holder: Option<Holder>,
    /// The row as the receiver gave it.
    pub(super) whole: Value,
}

#[derive(Debug)]
pub(super) struct Holder {
    pub(super) who: String,
    pub(super) lapses_in: i64,
    pub(super) lapsed: bool,
}

/// What reading the open alerts came to.
pub(super) enum Open {
    /// All of them, oldest first.
    All(Vec<Row>),
    Refused(String),
    Later(String),
}

/// What a request to change something came to.
pub(super) enum Asked {
    Done {
        answer: Value,
        /// How the claim stands, of one that is told so.
        standing: Option<Standing>,
    },
    /// For good, with kvakk's own body.
    Refused {
        status: u16,
        answer: Value,
        words: String,
        /// The contract's word for it in a 409; empty for another.
        why: String,
        /// Of a 409 that says that it is the alerts.
        blocked: Vec<Blocked>,
        /// When what it answers was sent.
        sent: crate::time::Ticks,
        /// Whether an attempt before that got no answer.
        unsure: bool,
    },
    /// Not known to be done, or not now.
    Later {
        status: Option<u16>,
        answer: Value,
        why: String,
        /// Whether an attempt was refused outright and none before it can
        /// have been stored.
        undone: bool,
    },
}

impl Asked {
    /// The last answer's status and body.
    pub(super) fn told(&self) -> (Option<u16>, &Value) {
        match self {
            Self::Done { answer, .. } => (Some(200), answer),
            Self::Refused { status, answer, .. } => (Some(*status), answer),
            Self::Later { status, answer, .. } => (*status, answer),
        }
    }
}

/// An alert in the way.
pub(super) struct Blocked {
    pub(super) kvakk: String,
    /// Whether another claim holds it.
    pub(super) held: bool,
    /// What stands in the way, for a person.
    pub(super) words: String,
}

/// One answer, before it is known what was asked.
enum Told {
    Yes(Map<String, Value>),
    /// 400, 409 or 413 with the refusal body.
    No(u16, Map<String, Value>),
    /// Not to be sent again at once.
    Later(u16, Option<Map<String, Value>>, String),
    /// To be sent again.
    Unsure(Option<u16>, String),
}

struct Sent {
    told: Told,
    /// When the attempt was sent that `told` answers.
    at: crate::time::Ticks,
    /// Whether an attempt before it can have been stored.
    unsure: bool,
}

pub(super) struct Receiver {
    client: Client,
    base: String,
    pauses: Vec<Duration>,
}

impl Receiver {
    pub(super) fn new(to: &str, pauses: &[Duration]) -> Self {
        Self {
            client: Client::new(),
            base: format!("{to}{API_PREFIX}"),
            pauses: pauses.to_vec(),
        }
    }

    /// Sends one request until something is known of it. `yes` is whether a
    /// 200's body is the one that was asked for.
    fn send(
        &self,
        path: &str,
        body: Option<&[u8]>,
        yes: impl Fn(&Map<String, Value>) -> bool,
        tell: &mut dyn FnMut(&str),
    ) -> Sent {
        let url = format!("{}{path}", self.base);
        let mut pauses = self.pauses.iter();
        let mut unsure = false;
        loop {
            let at = crate::time::now();
            let read = |status| matches!(status, 200 | 400 | 409 | 413 | 429);
            let told = match self.client.once(&url, body, ANSWER_MAX, read) {
                Err(why) => Told::Unsure(None, why),
                Ok((status, text)) => told(status, text.as_deref(), &yes),
            };
            let pause = match &told {
                Told::Unsure(..) => pauses.next(),
                _ => None,
            };
            let (Told::Unsure(_, why), Some(pause)) = (&told, pause) else {
                return Sent { told, at, unsure };
            };
            unsure = true;
            tell(&format!(
                "{why}; trying again in {} s",
                pause.as_secs().max(1)
            ));
            std::thread::sleep(*pause);
        }
    }

    /// Every open alert, page after page.
    pub(super) fn open(&self, tell: &mut dyn FnMut(&str)) -> Open {
        let mut rows: Vec<Row> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            let path = match rows.last() {
                None => "open".to_owned(),
                Some(last) => format!("open?before={}", last.kvakk),
            };
            let page = match self.send(&path, None, |m| page(m).is_some(), tell).told {
                Told::Yes(m) => page(&m),
                Told::No(status, m) => {
                    return Open::Refused(format!(
                        "the receiver refused this ({status}): {}",
                        words(&m)
                    ));
                }
                Told::Later(_, _, why) | Told::Unsure(_, why) => return Open::Later(why),
            };
            let (page, more) = page.unwrap_or_default();
            // It ends by the contract; one that came again would not.
            let fresh = page.iter().all(|r| seen.insert(r.kvakk.clone()));
            if !fresh || (more && page.is_empty()) {
                return Open::Later("the receiver's list does not end".to_owned());
            }
            rows.extend(page);
            if !more {
                rows.reverse();
                return Open::All(rows);
            }
        }
    }

    /// Asks for a change to a claim made with `names`. `stands` is whether it
    /// is one that is answered with how the claim stands. An answer that
    /// speaks of anything else is not kvakk's to this.
    pub(super) fn change(
        &self,
        path: &str,
        body: &Value,
        names: &[String],
        stands: bool,
        tell: &mut dyn FnMut(&str),
    ) -> Asked {
        let bytes = body.to_string().into_bytes();
        let yes = |m: &Map<String, Value>| {
            !stands || standing(m, 0).is_some_and(|s| of(&s.kvakks, names))
        };
        // A refusal can speak only of what was asked, all of it if not said.
        let asked: Vec<String> = match body.get("kvakks").and_then(Value::as_array) {
            Some(list) => list.iter().filter_map(kvakk).collect(),
            None => names.to_vec(),
        };
        let Sent { told, at, unsure } = self.send(path, Some(&bytes), yes, tell);
        match told {
            Told::Yes(m) => Asked::Done {
                standing: standing(&m, at),
                answer: Value::Object(m),
            },
            Told::No(409, m) if !refusal(&m, &asked) => Asked::Later {
                status: Some(409),
                answer: Value::Object(m),
                why: "something answered 409, but not as kvakk does".to_owned(),
                undone: false,
            },
            Told::No(status, m) => Asked::Refused {
                status,
                words: format!("the receiver refused this ({status}): {}", words(&m)),
                why: text(&m, "why")
                    .filter(|_| status == 409)
                    .unwrap_or_default(),
                blocked: if status == 409 && text(&m, "why").as_deref() == Some("kvakks") {
                    blocked(&m)
                } else {
                    Vec::new()
                },
                sent: at,
                unsure,
                answer: Value::Object(m),
            },
            Told::Later(status, m, why) => Asked::Later {
                status: Some(status),
                answer: m.map_or(Value::Null, Value::Object),
                why,
                undone: !unsure && matches!(status, 403 | 429),
            },
            Told::Unsure(status, why) => Asked::Later {
                status,
                answer: Value::Null,
                why,
                undone: false,
            },
        }
    }
}

/// Reads one answer.
fn told(status: u16, text: Option<&[u8]>, yes: &impl Fn(&Map<String, Value>) -> bool) -> Told {
    let body = text.and_then(|t| crate::json::parse_object(t).ok());
    let ok = |want: bool| {
        body.clone()
            .filter(|m| m.get("ok") == Some(&Value::Bool(want)))
    };
    let refusal = ok(false).filter(|m| m.get("refused").is_some_and(Value::is_string));
    match status {
        200 => match ok(true).filter(yes) {
            Some(m) => Told::Yes(m),
            None => Told::Unsure(
                Some(200),
                "something answered 200, but not as kvakk does".to_owned(),
            ),
        },
        400 | 409 | 413 => match refusal {
            Some(m) => Told::No(status, m),
            None => Told::Later(
                status,
                None,
                format!("something other than kvakk answered HTTP {status}"),
            ),
        },
        429 => {
            let why = refusal.as_ref().map_or_else(
                || "something before kvakk".to_owned(),
                words,
            );
            Told::Later(status, refusal, format!("not now (429): {why}"))
        }
        403 => Told::Later(
            status,
            None,
            "the receiver does not let this machine do that (403), and normally alerts its owner. A [[machine]] in its config must pin this one with claims = true, and --to be its tailnet listener".to_owned(),
        ),
        503 => Told::Unsure(
            Some(503),
            "the receiver cannot serve claims now (503)".to_owned(),
        ),
        _ => Told::Later(
            status,
            None,
            format!("the receiver answered HTTP {status}, which kvakk does not"),
        ),
    }
}

fn text(m: &Map<String, Value>, name: &str) -> Option<String> {
    m.get(name).and_then(Value::as_str).map(str::to_owned)
}

fn words(m: &Map<String, Value>) -> String {
    text(m, "refused").map_or_else(String::new, |t| {
        let quoted = shown(&t);
        // Its own quotes would only be in the way.
        quoted.trim_matches('"').to_owned()
    })
}

fn kvakk(v: &Value) -> Option<String> {
    let name = v.as_str()?;
    Kvakk::parse(name).map(|_| name.to_owned())
}

/// Whether `some` are names among `all`, and any.
fn of(some: &[String], all: &[String]) -> bool {
    !some.is_empty() && some.iter().all(|n| all.contains(n))
}

/// Whether a 409 says why, and of what where it says that it is the alerts.
fn refusal(m: &Map<String, Value>, names: &[String]) -> bool {
    match text(m, "why").as_deref() {
        None => false,
        Some("kvakks") => {
            let listed = m.get("kvakks").and_then(Value::as_array);
            let blocked: Vec<String> = blocked(m).into_iter().map(|b| b.kvakk).collect();
            listed.is_some_and(|l| l.len() == blocked.len()) && of(&blocked, names)
        }
        Some(_) => true,
    }
}

/// How a claim stands, from an answer to what was sent at `sent`.
fn standing(m: &Map<String, Value>, sent: crate::time::Ticks) -> Option<Standing> {
    Some(Standing {
        kvakks: m
            .get("kvakks")?
            .as_array()?
            .iter()
            .map(kvakk)
            .collect::<Option<_>>()?,
        renewals: u32::try_from(m.get("renewals")?.as_u64()?).ok()?,
        lapses_in: m
            .get("lapses_in")?
            .as_i64()
            .filter(|s| (0..=TERM).contains(s))?,
        sent,
    })
}

fn holder(m: &Map<String, Value>, lapsed: bool) -> Option<Holder> {
    Some(Holder {
        who: who(text(m, "by").as_deref(), &text(m, "machine")?),
        lapses_in: m.get("lapses_in")?.as_i64()?,
        lapsed,
    })
}

/// A page's rows, newest first, and whether more follow.
fn page(m: &Map<String, Value>) -> Option<(Vec<Row>, bool)> {
    let rows = m.get("kvakks")?.as_array()?.iter().map(|v| {
        let row = v.as_object()?;
        let message = row.get("message")?.as_object()?;
        Some(Row {
            kvakk: kvakk(row.get("kvakk")?)?,
            title: text(message, "title")?,
            message: text(message, "message")?,
            // What a date can be made of.
            time: message
                .get("time")?
                .as_i64()
                .filter(|t| t.unsigned_abs() < 1 << 38)?,
            holder: match text(row, "state")?.as_str() {
                "free" => None,
                "claimed" => Some(holder(row, false)?),
                "lapsed" => Some(holder(row, true)?),
                _ => return None,
            },
            whole: v.clone(),
        })
    });
    Some((rows.collect::<Option<_>>()?, m.get("more")?.as_bool()?))
}

/// The alerts a refusal lists. One it words in a way not known here is
/// still listed.
fn blocked(m: &Map<String, Value>) -> Vec<Blocked> {
    let list = m.get("kvakks").and_then(Value::as_array);
    let one = |v: &Value| {
        let b = v.as_object()?;
        let why = text(b, "why")?;
        let machine = text(b, "machine").unwrap_or_default();
        let words = match why.as_str() {
            "held" => {
                let h = holder(b, false)?;
                if h.lapses_in > 0 {
                    format!("claimed by {}, {} left", h.who, left(h.lapses_in))
                } else {
                    format!("claimed by {}, but lapsed", h.who)
                }
            }
            "resolved" => format!(
                "resolved already as {}, on {} at {}",
                visible(&text(b, "verdict")?),
                visible(&machine),
                when(&text(b, "at")?)
            ),
            "unknown" => "no alert the receiver has claims for".to_owned(),
            "free" => "nobody holds it, this claim included".to_owned(),
            other => visible(other),
        };
        Some(Blocked {
            kvakk: kvakk(b.get("kvakk")?)?,
            held: why == "held",
            words,
        })
    };
    list.into_iter().flatten().filter_map(one).collect()
}

fn when(at: &str) -> String {
    crate::time::parse(at).map_or_else(|| visible(at), crate::time::show)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const K: &str = "cDW7KRTryIis-0f3a9c51d27be486";

    #[test]
    fn a_refusal_is_of_what_was_asked() {
        let names = [K.to_owned()];
        let says = |v: Value| refusal(v.as_object().expect("object"), &names);
        assert!(says(json!({"why": "over"})));
        assert!(says(
            json!({"why": "kvakks", "kvakks": [{"kvakk": K, "why": "free"}]})
        ));
        for bad in [
            json!({}),
            json!({"why": "kvakks"}),
            json!({"why": "kvakks", "kvakks": []}),
            json!({"why": "kvakks", "kvakks": [
                {"kvakk": "9fQ2LmXw07Bd-51d27be4860f3a9c", "why": "free"}]}),
            json!({"why": "kvakks", "kvakks": [{"kvakk": K, "why": "free"}, {"kvakk": 1}]}),
        ] {
            assert!(!says(bad.clone()), "{bad}");
        }
        // Which refusals name alerts, and which alerts they may name.
        assert!(says(json!({"why": "over", "kvakks": [{"kvakk": "x"}]})));
        // Nor does a standing of something else, or of nothing.
        assert!(of(&names, &names));
        assert!(!of(&[], &names));
        assert!(!of(&["x".to_owned()], &names));
    }

    fn answered(status: u16, body: &str) -> Told {
        told(status, Some(body.as_bytes()), &|m| standing(m, 0).is_some())
    }

    #[test]
    fn answers_read_as_the_contract_gives_them() {
        let stands = json!({"ok": true, "kvakks": [K], "renewals": 2, "lapses_in": 900});
        assert!(matches!(answered(200, &stands.to_string()), Told::Yes(_)));
        // A 200 that is not the one asked for says nothing of what was done.
        for (field, bad) in [
            ("ok", json!(false)),
            ("kvakks", json!(["x"])),
            ("renewals", json!(-1)),
            ("lapses_in", json!(901)),
        ] {
            let mut body = stands.clone();
            body[field] = bad;
            assert!(matches!(
                answered(200, &body.to_string()),
                Told::Unsure(Some(200), _)
            ));
        }
        let refusal = r#"{"ok":false,"refused":"no\u001b[2J","why":"over"}"#;
        for status in [400, 409, 413] {
            let Told::No(got, m) = answered(status, refusal) else {
                panic!("{status}");
            };
            assert_eq!((got, words(&m).as_str()), (status, "no\\u{1b}[2J"));
            assert!(matches!(
                answered(status, "<html>"),
                Told::Later(_, None, _)
            ));
        }
        assert!(matches!(
            answered(429, refusal),
            Told::Later(429, Some(_), _)
        ));
        for status in [403, 404, 502] {
            assert!(matches!(told(status, None, &|_| true), Told::Later(..)));
        }
        assert!(matches!(told(503, None, &|_| true), Told::Unsure(..)));
    }

    #[test]
    fn what_is_in_the_way_is_in_words() {
        let body = json!({"kvakks": [
            {"kvakk": K, "why": "held", "machine": "ops", "by": "kim", "at": "x", "lapses_in": 540},
            {"kvakk": K, "why": "held", "machine": "ops", "at": "x", "lapses_in": 0},
            {"kvakk": K, "why": "resolved", "machine": "ops", "verdict": "fixed", "at": "2026-12-23T09:41:00Z"},
            {"kvakk": K, "why": "free"},
            {"kvakk": K, "why": "later\u{1b}"},
            {"kvakk": "\u{1b}", "why": "free"},
        ]});
        let blocked = blocked(body.as_object().expect("object"));
        let words: Vec<&str> = blocked.iter().map(|b| b.words.as_str()).collect();
        assert_eq!(
            words,
            [
                "claimed by kim on ops, 9 minutes left",
                "claimed by someone on ops, but lapsed",
                "resolved already as fixed, on ops at 2026-12-23 09:41 UTC",
                "nobody holds it, this claim included",
                "later\\u{1b}",
            ]
        );
    }
}
