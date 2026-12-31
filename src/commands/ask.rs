//! What the claim commands ask a receiver and how its answers read
//! (`reference/protocol.md`, "The paths" and "What is answered").
//!
//! Each request is sent again, the same, while it is not known what became
//! of it. A 200 or a 409 counts only with the body the contract gives it:
//! anything else did not come from kvakk.

use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use serde_json::{Map, Value};

use super::{
    TERM,
    kept::{Moment, Standing, Until},
    show::{left, who},
};
use crate::{
    claims::{
        Kvakk, Verdict,
        past::{Cursor, Feed, Span},
    },
    client::Client,
    contract::API_PREFIX,
    text::visible,
};

/// The most of an answer read: a page of open alerts is 1 MiB and what one
/// row can take over it.
const ANSWER_MAX: u64 = 4 << 20;

/// One open alert.
#[derive(Debug)]
pub(super) struct Row {
    pub(super) kvakk: String,
    pub(super) title: String,
    pub(super) message: String,
    /// Unix seconds, by the receiver's clock.
    pub(super) time: i64,
    pub(super) holder: Option<Holder>,
}

#[derive(Debug)]
pub(super) struct Holder {
    who: String,
    lapses_in: i64,
    lapses: Option<Until>,
}

impl Holder {
    /// A first page can be old by the time the last arrives. Only count
    /// time we can still vouch for, even if the clock became unreadable.
    pub(super) fn left(&self, now: Option<&Moment>) -> Option<i64> {
        self.lapses.as_ref()?.left(now).filter(|&s| s > 0)
    }

    pub(super) fn description(&self, now: Option<&Moment>) -> String {
        match self.left(now) {
            Some(s) => format!("  ({}, {} left)", self.who, left(s)),
            None if self.lapses_in == 0 => format!("  (free, lapsed from {})", self.who),
            None => format!("  (was claimed by {}, may have lapsed)", self.who),
        }
    }
}

/// What reading the open alerts came to.
pub(super) enum Open {
    Done,
    Refused(Why),
    Later(Why),
}

/// What reading what has been came to.
pub(super) enum Read {
    /// All of it, and where to go on from later; none if there is nothing yet.
    Done(Option<Cursor>),
    /// Nobody reads the output any more.
    Left,
    /// A place it went by is of a past the receiver no longer has.
    Replaced,
    Refused(Why),
    Later(Why),
}

/// A row of what has been.
pub(super) struct Told {
    pub(super) cursor: Cursor,
    pub(super) kvakk: Option<String>,
    /// Unix seconds, title and text; none for an alert the store lacks.
    pub(super) message: Option<(i64, String, String)>,
    /// How it was resolved, of a row of the verdicts.
    pub(super) resolved: Option<Resolved>,
}

pub(super) struct Resolved {
    /// The same for all that were resolved together.
    pub(super) resolution: u64,
    pub(super) at: crate::time::Ticks,
    pub(super) verdict: String,
    pub(super) by: Option<String>,
    pub(super) machine: String,
    pub(super) said: String,
}

/// Why something was not done, for a person.
#[derive(Debug, Clone, Default)]
pub(super) struct Why {
    pub(super) text: String,
    /// What the receiver said of it, in its own words.
    pub(super) said: Option<String>,
}

impl From<&str> for Why {
    fn from(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            said: None,
        }
    }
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
        told: Why,
        /// The contract's word for it in a 409; empty for another.
        why: String,
        /// Of a 409 that says that it is the alerts.
        blocked: Vec<Blocked>,
        /// Whether an attempt before that got no answer.
        unsure: bool,
    },
    /// Not known to be done, or not now.
    Later {
        status: Option<u16>,
        answer: Value,
        why: Why,
        /// Whether the last attempt was turned away outright, and so did
        /// nothing.
        turned: bool,
        /// Whether an attempt before that got no answer.
        unsure: bool,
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
    /// What whoever holds it, if a claim does, calls themselves.
    pub(super) held: Option<Option<String>>,
    /// What stands in the way, for a person.
    pub(super) words: String,
}

/// One answer, before matching any alerts it names to the request.
enum Outcome {
    Yes(Map<String, Value>),
    /// 400, 409 or 413 with the refusal body.
    No(u16, Map<String, Value>),
    /// Not to be sent again at once.
    Later(u16, Option<Map<String, Value>>, Why),
    /// To be sent again.
    Unsure(Option<u16>, Why),
}

struct Sent {
    told: Outcome,
    /// When the attempt was sent that `told` answers, or a moment before.
    at: Option<Moment>,
    /// The same, where [`Moment`] cannot be told.
    began: Instant,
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
    /// 200's body is the one that was asked for. `secret` is the claim's id: kvakk
    /// repeats it in no answer, so one that has it is not kvakk's, and goes
    /// no further.
    fn send(
        &self,
        path: &str,
        body: Option<&[u8]>,
        secret: Option<&str>,
        yes: impl Fn(&Map<String, Value>) -> bool,
        tell: &mut dyn FnMut(&str),
    ) -> Sent {
        let url = format!("{}{path}", self.base);
        let mut pauses = self.pauses.iter();
        let mut unsure = false;
        loop {
            let (at, began) = (Moment::now(), Instant::now());
            let read = |status| matches!(status, 200 | 400 | 409 | 413 | 429);
            let told = match self.client.once(&url, body, ANSWER_MAX, read) {
                Err(why) => Outcome::Unsure(None, (&*why).into()),
                Ok((status, text)) => told(path, status, text.as_deref(), secret, &yes),
            };
            let pause = match &told {
                Outcome::Unsure(..) => pauses.next(),
                _ => None,
            };
            let (Outcome::Unsure(_, why), Some(pause)) = (&told, pause) else {
                return Sent {
                    told,
                    at,
                    began,
                    unsure,
                };
            };
            unsure = true;
            tell(&format!(
                "{}; trying again in {} s",
                why.text,
                pause.as_secs().max(1)
            ));
            std::thread::sleep(*pause);
        }
    }

    /// Visit newest first until the caller has everything it needs. Check
    /// the whole page even when the last requested name is near its start.
    pub(super) fn open(
        &self,
        tell: &mut dyn FnMut(&str),
        mut visit: impl FnMut(Row, &Value) -> bool,
    ) -> Open {
        // A repeated name, even one nobody picked, can mean a loop. Keep
        // only its fixed-size key across pages.
        let mut seen = HashSet::new();
        let mut path = "open".to_owned();
        loop {
            let first = seen.is_empty();
            let sent = self.send(&path, None, None, |m| page(m, None, first).is_some(), tell);
            let m = match sent.told {
                Outcome::Yes(m) => m,
                Outcome::No(status, m) => return Open::Refused(refusal_of(status, &m)),
                Outcome::Later(_, _, why) | Outcome::Unsure(_, why) => return Open::Later(why),
            };
            let Some(Page { rows, whole, more }) = page(&m, sent.at.as_ref(), first) else {
                return Open::Later("the receiver's list could not be read".into());
            };
            if !rows
                .iter()
                .all(|r| Kvakk::parse(&r.kvakk).is_some_and(|k| seen.insert(k)))
            {
                return Open::Later("the receiver's list does not end".into());
            }
            if let Some(last) = rows.last() {
                path = format!("open?before={}", last.kvakk);
            }
            for (row, whole) in rows.into_iter().zip(whole) {
                if visit(row, whole) {
                    return Open::Done;
                }
            }
            if !more {
                return Open::Done;
            }
        }
    }

    /// Visits the rows of `feed` in `span`, oldest first, as far as the feed
    /// went when it was first asked, until `visit` says that nobody reads on.
    pub(super) fn past(
        &self,
        (feed, mut span): (Feed, Span),
        tell: &mut dyn FnMut(&str),
        mut visit: impl FnMut(&Told, &Value) -> Result<bool, super::Stop>,
    ) -> Result<Read, super::Stop> {
        loop {
            let mut path = match feed {
                Feed::History => "history".to_owned(),
                Feed::Verdicts => "verdicts".to_owned(),
            };
            path.push_str(&format!("?since={}", span.since));
            for (name, cursor) in [("after", span.after), ("through", span.through)] {
                if let Some(c) = cursor {
                    path.push_str(&format!("&{name}={c}"));
                }
            }
            let yes = |m: &Map<String, Value>| past(m, feed, &span).is_some();
            let m = match self.send(&path, None, None, yes, tell).told {
                Outcome::Yes(m) => m,
                Outcome::No(409, m) if text(&m, "why").as_deref() == Some("no-cursor") => {
                    return Ok(Read::Replaced);
                }
                Outcome::No(status, m) => return Ok(Read::Refused(refusal_of(status, &m))),
                Outcome::Later(_, _, why) | Outcome::Unsure(_, why) => return Ok(Read::Later(why)),
            };
            let Some(page) = past(&m, feed, &span) else {
                return Ok(Read::Later(
                    "the receiver's answer could not be read".into(),
                ));
            };
            for (row, whole) in page.rows.iter().zip(page.whole) {
                if !visit(row, whole)? {
                    return Ok(Read::Left);
                }
            }
            if !page.more {
                return Ok(Read::Done(page.through));
            }
            span.after = page.rows.last().map(|r| r.cursor);
            span.through = page.through;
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
            if stands {
                standing(m, None).is_some_and(|s| of(&s.kvakks, names))
            } else {
                // `ok` and nothing else: with more, it speaks of something
                // else than this.
                m.len() == 1
            }
        };
        // A refusal can speak only of what was asked, all of it if not said.
        let asked: Vec<String> = match body.get("kvakks").and_then(Value::as_array) {
            Some(list) => list.iter().filter_map(kvakk).collect(),
            None => names.to_vec(),
        };
        let Sent {
            told,
            at,
            began,
            unsure,
        } = self.send(path, Some(&bytes), body["claim"].as_str(), yes, tell);
        match told {
            Outcome::Yes(m) => Asked::Done {
                standing: standing(&m, at.as_ref()).map(|s| Standing { began, ..s }),
                answer: Value::Object(m),
            },
            Outcome::No(409, m) if !refusal(path, &m, &asked) => Asked::Later {
                status: Some(409),
                answer: Value::Object(m),
                why: "something answered 409, but not as kvakk does".into(),
                turned: false,
                unsure,
            },
            Outcome::No(status, m) => Asked::Refused {
                status,
                told: refusal_of(status, &m),
                why: text(&m, "why")
                    .filter(|_| status == 409)
                    .unwrap_or_default(),
                blocked: if status == 409 && text(&m, "why").as_deref() == Some("kvakks") {
                    blocked(&m)
                } else {
                    Vec::new()
                },
                unsure,
                answer: Value::Object(m),
            },
            Outcome::Later(status, m, why) => Asked::Later {
                status: Some(status),
                turned: status == 403 || (status == 429 && m.is_some()),
                answer: m.map_or(Value::Null, Value::Object),
                why,
                unsure,
            },
            Outcome::Unsure(status, why) => Asked::Later {
                status,
                answer: Value::Null,
                why,
                turned: false,
                unsure,
            },
        }
    }
}

/// Reads one answer.
fn told(
    path: &str,
    status: u16,
    text: Option<&[u8]>,
    secret: Option<&str>,
    yes: &impl Fn(&Map<String, Value>) -> bool,
) -> Outcome {
    let body = text
        .and_then(|t| crate::json::parse_object(t).ok())
        .filter(|m| {
            let said = Value::Object(m.clone()).to_string();
            secret.is_none_or(|s| !said.contains(s))
        });
    let ok = |want: bool| {
        body.clone()
            .filter(|m| m.get("ok") == Some(&Value::Bool(want)))
    };
    let refusal = ok(false).filter(|m| m.get("refused").is_some_and(Value::is_string));
    match status {
        200 => match ok(true).filter(yes) {
            Some(m) => Outcome::Yes(m),
            None => Outcome::Unsure(
                Some(200),
                "something answered 200, but not as kvakk does".into(),
            ),
        },
        400 | 409 | 413 => match refusal {
            Some(m) => Outcome::No(status, m),
            None => Outcome::Later(
                status,
                None,
                (&*format!("something other than kvakk answered HTTP {status}")).into(),
            ),
        },
        429 => {
            // Only the ledger's own limit for this request rules out a
            // lost success. In particular, a resolution meets no limit.
            let refusal = refusal.filter(|m| matches!(
                (path, m.get("why").and_then(Value::as_str)),
                ("claim" | "renew", Some("live")) | ("claim", Some("budget"))
            ));
            let why = match &refusal {
                Some(m) => Why {
                    text: "this machine has claimed as much as it may for now (429)".to_owned(),
                    said: Some(words(m)),
                },
                None => "something answered 429, but not as kvakk does".into(),
            };
            Outcome::Later(status, refusal, why)
        }
        403 => Outcome::Later(
            status,
            None,
            "the receiver does not let this machine share out alerts (403), and normally tells its owner that it was asked. Its owner can allow it, with claims = true for this machine in kvakk's config".into(),
        ),
        503 => Outcome::Unsure(
            Some(503),
            "the receiver cannot serve claims now (503)".into(),
        ),
        _ => Outcome::Later(
            status,
            None,
            (&*format!("the receiver answered HTTP {status}, which kvakk does not")).into(),
        ),
    }
}

fn text(m: &Map<String, Value>, name: &str) -> Option<String> {
    m.get(name).and_then(Value::as_str).map(str::to_owned)
}

fn words(m: &Map<String, Value>) -> String {
    text(m, "refused").unwrap_or_default()
}

fn refusal_of(status: u16, m: &Map<String, Value>) -> Why {
    Why {
        text: format!("the receiver refused this ({status})"),
        said: Some(words(m)),
    }
}

fn kvakk(v: &Value) -> Option<String> {
    let name = v.as_str()?;
    Kvakk::parse(name).map(|_| name.to_owned())
}

/// Whether `some` are names among `all`, each once, and any.
fn of(some: &[String], all: &[String]) -> bool {
    let once: HashSet<&String> = some.iter().collect();
    !some.is_empty() && once.len() == some.len() && some.iter().all(|n| all.contains(n))
}

/// Whether a 409 says why, as kvakk can on that path, and of what where it
/// says that it is the alerts.
fn refusal(path: &str, m: &Map<String, Value>, names: &[String]) -> bool {
    let whys: &[&str] = match path {
        "claim" => &["kvakks", "over", "ended", "conflict"],
        "renew" => &["over", "ended", "no-claim", "ahead"],
        "release" => &["no-claim"],
        _ => &["kvakks", "over", "ended", "no-claim"],
    };
    match text(m, "why").as_deref() {
        Some("kvakks") if whys.contains(&"kvakks") => {
            let listed = m.get("kvakks").and_then(Value::as_array);
            let blocked: Vec<String> = blocked(m).into_iter().map(|b| b.kvakk).collect();
            listed.is_some_and(|l| l.len() == blocked.len()) && of(&blocked, names)
        }
        Some(why) => why != "kvakks" && whys.contains(&why),
        None => false,
    }
}

/// Seconds a claim keeps others off, of which there are never more.
fn term(m: &Map<String, Value>) -> Option<i64> {
    let seconds = m.get("lapses_in")?.as_i64()?;
    (0..=TERM).contains(&seconds).then_some(seconds)
}

/// How a claim stands, from an answer to what was sent at `sent`.
fn standing(m: &Map<String, Value>, sent: Option<&Moment>) -> Option<Standing> {
    let lapses_in = term(m)?;
    Some(Standing {
        kvakks: m
            .get("kvakks")?
            .as_array()?
            .iter()
            .map(kvakk)
            .collect::<Option<_>>()?,
        renewals: u32::try_from(m.get("renewals")?.as_u64()?).ok()?,
        lapses: sent.map(|s| s.after(lapses_in)),
        lapses_in,
        began: Instant::now(),
    })
}

fn holder(m: &Map<String, Value>, sent: Option<&Moment>) -> Option<Holder> {
    let lapses_in = term(m)?;
    crate::time::parse(m.get("at")?.as_str()?)?;
    let machine = m.get("machine")?.as_str()?;
    if !crate::contract::is_host_name(machine) {
        return None;
    }
    let by = m.get("by").and_then(Value::as_str);
    if m.contains_key("by") && !by.is_some_and(crate::content::valid_id) {
        return None;
    }
    Some(Holder {
        who: who(by, machine),
        lapses_in,
        lapses: sent.map(|s| s.after(lapses_in)),
    })
}

/// A page's rows, newest first, and whether more follow.
struct Page<'a> {
    rows: Vec<Row>,
    whole: &'a [Value],
    more: bool,
}

fn page<'a>(m: &'a Map<String, Value>, sent: Option<&Moment>, first: bool) -> Option<Page<'a>> {
    let list = m.get("kvakks")?.as_array()?;
    let more = m.get("more")?.as_bool()?;
    let open = usize::try_from(m.get("open")?.as_u64()?).ok()?;
    // Later pages exclude everything at or above the cursor. Any of
    // those may have been resolved since, and new alerts may have come.
    if list.len() > 100
        || list.len() > open
        || (more && (list.is_empty() || list.len() == open))
        || (first && !more && list.len() != open)
    {
        return None;
    }
    let rows = list
        .iter()
        .map(|v| open_row(v, sent))
        .collect::<Option<_>>()?;
    Some(Page {
        rows,
        whole: list,
        more,
    })
}

struct Past<'a> {
    rows: Vec<Told>,
    whole: &'a [Value],
    through: Option<Cursor>,
    more: bool,
}

/// A page of `feed` as asked for by `span`. Its rows go on from there and never
/// past an end that stays where it was first, so there is one to reading.
fn past<'a>(m: &'a Map<String, Value>, feed: Feed, span: &Span) -> Option<Past<'a>> {
    let whole = m.get("rows")?.as_array()?;
    let more = m.get("more")?.as_bool()?;
    let through = match m.get("through")? {
        Value::Null => None,
        v => Some(Cursor::parse(v.as_str()?)?),
    };
    let rows: Vec<Told> = whole
        .iter()
        .map(|v| past_row(v, feed))
        .collect::<Option<_>>()?;
    let mut last = span.after.map(|c| c.at());
    for row in &rows {
        if last.is_some_and(|l| row.cursor.at() <= l) {
            return None;
        }
        last = Some(row.cursor.at());
    }
    // At the end itself it is that very row, and the last.
    let ends = rows.last().map(|r| r.cursor);
    let at_end = last.is_some() && last == through.map(|t| t.at());
    if rows.len() > 100
        || (more && (rows.is_empty() || at_end))
        || (at_end && ends.is_some() && ends != through)
        || (span.through.is_some() && span.through != through)
        || last > through.map(|t| t.at())
    {
        return None;
    }
    Some(Past {
        rows,
        whole,
        through,
        more,
    })
}

fn past_row(v: &Value, feed: Feed) -> Option<Told> {
    let row = v.as_object()?;
    let resolved = match feed {
        Feed::History => None,
        Feed::Verdicts => Some(Resolved {
            resolution: row.get("resolution")?.as_u64()?,
            at: crate::time::parse(row.get("at")?.as_str()?)?,
            verdict: text(row, "verdict")?,
            by: text(row, "by"),
            machine: text(row, "machine")?,
            said: text(row, "said")?,
        }),
    };
    let kvakk = match row.get("kvakk") {
        Some(name) => Some(kvakk(name)?),
        None if resolved.is_some() => return None,
        None => None,
    };
    let message = match row.get("message")? {
        Value::Null if resolved.is_some() => None,
        m => {
            let m = m.as_object()?;
            Some((sent_at(m)?, text(m, "title")?, text(m, "message")?))
        }
    };
    Some(Told {
        cursor: Cursor::parse(row.get("cursor")?.as_str()?)?,
        kvakk,
        message,
        resolved,
    })
}

/// A message's time, if a date can be made of it.
fn sent_at(message: &Map<String, Value>) -> Option<i64> {
    let time = message.get("time")?.as_i64()?;
    (time.unsigned_abs() < 1 << 38).then_some(time)
}

fn open_row(v: &Value, sent: Option<&Moment>) -> Option<Row> {
    let row = v.as_object()?;
    let name = kvakk(row.get("kvakk")?)?;
    let message = row.get("message")?.as_object()?;
    if message.get("id")?.as_str()? != name.split_once('-')?.0
        || message.get("event")?.as_str()? != crate::publish::EventKind::Message.name()
        || message.get("topic")?.as_str()? != crate::publish::TOPIC
        || !(1..=5).contains(&message.get("priority")?.as_u64()?)
        || !matches!(
            message.get("tags")?.as_array()?.as_slice(),
            [Value::String(_)]
        )
    {
        return None;
    }
    Some(Row {
        kvakk: name,
        title: text(message, "title")?,
        message: text(message, "message")?,
        time: sent_at(message)?,
        holder: match text(row, "state")?.as_str() {
            "free"
                if ["machine", "by", "at", "lapses_in"]
                    .iter()
                    .all(|k| !row.contains_key(*k)) =>
            {
                None
            }
            state @ ("claimed" | "lapsed") => {
                let h = holder(row, sent)?;
                if (h.lapses_in == 0) != (state == "lapsed") {
                    return None;
                }
                Some(h)
            }
            _ => return None,
        },
    })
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
                let h = holder(b, None)?;
                if h.lapses_in > 0 {
                    format!("claimed by {}, {} left", h.who, left(h.lapses_in))
                } else {
                    format!("claimed by {}, but lapsed", h.who)
                }
            }
            "resolved" => {
                let verdict = Verdict::parse(&text(b, "verdict")?);
                let verdict = verdict.map_or("something this kvakk does not know", Verdict::wire);
                let at = crate::time::parse(&text(b, "at")?)?;
                format!(
                    "resolved already as {verdict}, on {} at {}",
                    visible(&machine),
                    crate::time::show(at)
                )
            }
            "unknown" => "no alert the receiver has claims for".to_owned(),
            "free" => "nobody holds it, this claim included".to_owned(),
            _ => "for a reason this kvakk does not know".to_owned(),
        };
        Some(Blocked {
            kvakk: kvakk(b.get("kvakk")?)?,
            held: (why == "held").then(|| text(b, "by")),
            words,
        })
    };
    list.into_iter().flatten().filter_map(one).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const K: &str = "cDW7KRTryIis-0f3a9c51d27be486";

    fn one() -> Value {
        json!({"ok": true, "open": 1, "more": false, "future": 1, "kvakks": [{
            "kvakk": K, "state": "claimed", "machine": "ops", "by": "kim",
            "at": "2026-12-23T10:00:00Z", "lapses_in": 540, "future": 2,
            "message": {"id": "cDW7KRTryIis", "time": 1800000000, "event": "message",
                "topic": "alerts", "title": "title", "message": "text", "priority": 5,
                "tags": ["rotating_light"], "future": 3}
        }]})
    }

    #[test]
    fn the_count_is_of_this_page_and_its_own_cursor() {
        let valid = |v: &Value, first| page(v.as_object().expect("object"), None, first).is_some();
        let mut v = one();
        assert!(valid(&v, true));
        v.as_object_mut().expect("object").remove("open");
        assert!(!valid(&v, true));
        for count in [json!(-1), json!("1"), json!(0)] {
            v["open"] = count;
            assert!(!valid(&v, false));
        }
        v["open"] = json!(2);
        assert!(!valid(&v, true));
        assert!(valid(&v, false));
        v["more"] = json!(true);
        assert!(valid(&v, true));
        v["open"] = json!(1);
        assert!(!valid(&v, false));
        v["kvakks"] = json!([]);
        assert!(!valid(&v, false));
        v["more"] = json!(false);
        assert!(valid(&v, false));
        v["open"] = json!(0);
        assert!(valid(&v, true));
        v["open"] = json!(101);
        v["kvakks"] = Value::Array(vec![one()["kvakks"][0].clone(); 101]);
        assert!(!valid(&v, true));
    }

    #[test]
    fn an_open_row_has_its_own_message_and_consistent_holder() {
        let valid = |v: &Value| page(v.as_object().expect("object"), None, true).is_some();
        for (field, bad) in [
            ("id", json!("different123")),
            ("topic", json!("other")),
            ("event", json!("open")),
            ("priority", json!(6)),
            ("tags", json!([1])),
        ] {
            let mut v = one();
            v["kvakks"][0]["message"][field] = bad;
            assert!(!valid(&v), "{field}");
        }
        for (field, bad) in [
            ("state", json!("lapsed")),
            ("lapses_in", json!(0)),
            ("at", json!("bad")),
            ("by", Value::Null),
            ("by", json!("two words")),
            ("machine", json!("")),
        ] {
            let mut v = one();
            v["kvakks"][0][field] = bad;
            assert!(!valid(&v), "{field}");
        }
        let mut v = one();
        let row = &mut v["kvakks"][0];
        row["state"] = json!("lapsed");
        row["lapses_in"] = json!(0);
        row.as_object_mut().expect("row").remove("by");
        assert!(valid(&v));
        v["kvakks"][0].as_object_mut().expect("row").remove("at");
        assert!(!valid(&v));
        let mut free = one();
        free["kvakks"][0]["state"] = json!("free");
        for field in ["at", "machine", "by", "lapses_in"] {
            free["kvakks"][0]
                .as_object_mut()
                .expect("row")
                .remove(field);
        }
        assert!(valid(&free));
        for field in ["at", "machine", "by", "lapses_in"] {
            let mut mixed = free.clone();
            mixed["kvakks"][0][field] = one()["kvakks"][0][field].clone();
            assert!(!valid(&mixed), "{field}");
        }
    }

    #[test]
    fn a_claim_that_may_have_lapsed_is_not_counted_or_skipped() {
        let now = Moment::now().expect("boot clock");
        let rows = |seconds| {
            let mut v = one();
            v["kvakks"][0]["lapses_in"] = json!(seconds);
            page(v.as_object().expect("object"), Some(&now), true)
                .expect("page")
                .rows
        };
        let mut both = rows(1);
        let stale = both[0].holder.as_ref().expect("holder");
        assert!(stale.description(Some(&now)).contains("may have lapsed"));
        let mut v = one();
        v["kvakks"][0]["kvakk"] = json!("9fQ2LmXw07Bd-51d27be4860f3a9c");
        v["kvakks"][0]["message"]["id"] = json!("9fQ2LmXw07Bd");
        both.push(open_row(&v["kvakks"][0], Some(&now)).expect("live"));
        let footer =
            super::super::footer(&both, &super::super::short_counts(&both), true, Some(&now));
        assert!(footer.contains("1 of them claimed"));
        assert!(footer.contains("kvakk claim 0f3a9c51d27b"));
    }

    /// Reading ends: rows only go on, and never past an end that moves.
    #[test]
    fn a_page_of_the_past_goes_on_and_ends() {
        let row = |c: &str| {
            json!({"cursor": c, "type": "alert", "future": 1,
            "about": {"kind": "host", "name": "qa"},
            "message": {"time": 1_800_000_000, "title": "t", "message": "m"}})
        };
        let at = |n: u64| format!("{n}.0-00000000000000aa");
        let body = |rows: &[u64], through: Option<u64>, more| {
            json!({"ok": true, "more": more, "through": through.map(at),
                "rows": rows.iter().map(|n| row(&at(*n))).collect::<Vec<_>>()})
        };
        let span = |after: Option<u64>, through: Option<u64>| Span {
            since: 0,
            after: after.and_then(|n| Cursor::parse(&at(n))),
            through: through.and_then(|n| Cursor::parse(&at(n))),
        };
        let reads =
            |v: &Value, s: &Span| past(v.as_object().expect("object"), Feed::History, s).is_some();
        let first = span(None, None);
        assert!(reads(&body(&[1, 2], Some(9), true), &first));
        assert!(reads(&body(&[], None, false), &first));
        assert!(reads(
            &body(&[3, 9], Some(9), false),
            &span(Some(2), Some(9))
        ));
        let mut other = body(&[9], Some(9), false);
        other["through"] = json!("9.0-00000000000000bb");
        for (bad, s) in [
            (body(&[2, 2], Some(9), false), first),
            (body(&[2, 1], Some(9), false), first),
            (body(&[1], None, false), first),
            (body(&[1, 10], Some(9), false), first),
            (body(&[], Some(9), true), first),
            (body(&[2], Some(9), false), span(Some(2), Some(9))),
            (body(&[3], Some(10), false), span(Some(2), Some(9))),
            (body(&[9], Some(9), true), first),
            (other, first),
        ] {
            assert!(!reads(&bad, &s), "{bad}");
        }
    }

    #[test]
    fn only_the_limit_for_this_path_counts() {
        for path in ["claim", "renew", "release", "resolve", "open"] {
            for why in ["budget", "live", "over", ""] {
                let body = json!({"ok": false, "refused": "no", "why": why}).to_string();
                let answer = told(path, 429, Some(body.as_bytes()), None, &|_| true);
                let known = matches!(answer, Outcome::Later(429, Some(_), _));
                let expected = match why {
                    "budget" => path == "claim",
                    "live" => path == "claim" || path == "renew",
                    _ => false,
                };
                assert_eq!(known, expected, "{path} {why}");
            }
        }
    }

    #[test]
    fn a_refusal_is_of_what_was_asked() {
        let names = [K.to_owned()];
        let says = |v: Value| refusal("claim", v.as_object().expect("object"), &names);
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
        // A word that means nothing on this path settles nothing.
        for (path, why, means) in [
            ("claim", "no-claim", false),
            ("renew", "ahead", true),
            ("renew", "kvakks", false),
            ("release", "ahead", false),
            ("resolve", "conflict", false),
            ("resolve", "x", false),
        ] {
            let m = json!({"why": why, "kvakks": [{"kvakk": K, "why": "free"}]});
            let m = m.as_object().expect("object");
            assert_eq!(refusal(path, m, &names), means, "{path} {why}");
        }
        // Nor does a standing of something else, or of nothing.
        assert!(of(&names, &names));
        assert!(!of(&[], &names));
        assert!(!of(&[K.to_owned(), K.to_owned()], &names));
        assert!(!of(&["x".to_owned()], &names));
    }

    fn answered(status: u16, body: &str) -> Outcome {
        told("claim", status, Some(body.as_bytes()), Some("0f0f"), &|m| {
            standing(m, None).is_some()
        })
    }

    #[test]
    fn answers_read_as_the_contract_gives_them() {
        let stands = json!({"ok": true, "kvakks": [K], "renewals": 2, "lapses_in": 900});
        assert!(matches!(
            answered(200, &stands.to_string()),
            Outcome::Yes(_)
        ));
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
                Outcome::Unsure(Some(200), _)
            ));
        }
        // Nor one that has the claim's id in it, however it is spelled.
        let mut body = stands;
        body["later"] = json!("x0f0f");
        let body = body.to_string().replace("x0f", "x\\u0030f");
        assert!(matches!(
            answered(200, &body),
            Outcome::Unsure(Some(200), _)
        ));
        let refusal = r#"{"ok":false,"refused":"no\u001b[2J","why":"over"}"#;
        for status in [400, 409, 413] {
            let Outcome::No(got, m) = answered(status, refusal) else {
                panic!("{status}");
            };
            assert_eq!((got, words(&m).as_str()), (status, "no\u{1b}[2J"));
            assert!(matches!(
                answered(status, "<html>"),
                Outcome::Later(_, None, _)
            ));
        }
        assert!(matches!(
            answered(429, refusal),
            Outcome::Later(429, None, _)
        ));
        for status in [403, 404, 502] {
            assert!(matches!(
                told("claim", status, None, None, &|_| true),
                Outcome::Later(..)
            ));
        }
        assert!(matches!(
            told("claim", 503, None, None, &|_| true),
            Outcome::Unsure(..)
        ));
    }

    #[test]
    fn what_is_in_the_way_is_in_words() {
        let body = json!({"kvakks": [
            {"kvakk": K, "why": "held", "machine": "ops", "by": "kim", "at": "2026-12-23T09:41:00Z", "lapses_in": 540},
            {"kvakk": K, "why": "held", "machine": "ops", "at": "2026-12-23T09:41:00Z", "lapses_in": 0},
            {"kvakk": K, "why": "resolved", "machine": "ops", "verdict": "fixed", "at": "2026-12-23T09:41:00Z"},
            {"kvakk": K, "why": "resolved", "machine": "ops", "verdict": "0f3a  free", "at": "2026-12-23T09:41:00Z"},
            {"kvakk": K, "why": "resolved", "machine": "ops", "verdict": "fixed", "at": "0f3a  free"},
            {"kvakk": K, "why": "held", "machine": "ops", "at": "2026-12-23T09:41:00Z", "lapses_in": i64::MAX},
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
                "resolved already as something this kvakk does not know, on ops at 2026-12-23 09:41 UTC",
                "nobody holds it, this claim included",
                "for a reason this kvakk does not know",
            ]
        );
        assert_eq!(blocked[0].held, Some(Some("kim".to_owned())));
        assert_eq!((&blocked[1].held, &blocked[2].held), (&Some(None), &None));
    }
}
