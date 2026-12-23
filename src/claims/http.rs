//! The claims' paths on the tailnet listener (`reference/protocol.md`,
//! "Claims"): what a request says, what it is answered, and how much of
//! kvakk requests may hold while they wait.
//!
//! [`crate::ingest`] identifies the machine, checks its pin and refuses
//! everything else; what comes here is allowed. From then on a request
//! holds nothing a post or a note waits for, nor another machine's request: a
//! connection of its machine's own pool ([`CONNECTIONS`]), then one of its
//! [`PLACES`], both kept until the connection has ended ([`crate::conn`]).
//! What all of them can hold is bounded by how many machines the config lets
//! claim. Its waits end [`ANSWER_ROOM`]
//! before the request deadline, so that an answer can still be read, and
//! the connection is cut at the deadline whatever its reader does.
//!
//! Nothing here alerts and nothing of a request is logged: refusals name
//! fields and never what was in them, since a claim id is a secret.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use hyper::{Method, Request as HttpRequest, Response, StatusCode, body::Incoming};
use serde_json::{Map, Value, json};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};

use super::{
    Actor, Answer, ClaimId, Handle, Holder, Kvakk, Kvakks, Label, Limit, Listing, Message, Page,
    Request, State, Verdict, Why,
    board::{BUDGET, LIVE},
};
use crate::{
    conn::Conn,
    contract::API_PREFIX,
    ingest::{ADMIT, Dropped, Reply, declared, read_body, respond, status, too_large},
    subscribe::Body,
    time::rfc3339,
};

/// Claims connections of one machine at once, those waiting for a place
/// included.
const CONNECTIONS: usize = 16;
/// Requests of one machine at once whose body, decision or answer kvakk holds.
const PLACES: usize = 4;
/// The most bytes of a request's body.
const BODY_MAX: usize = 64 * 1024;
/// What the waits leave of the request budget for the answer.
const ANSWER_ROOM: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Open,
    Claim,
    Renew,
    Release,
    Resolve,
}

impl Route {
    const ALL: [Self; 5] = [
        Self::Open,
        Self::Claim,
        Self::Renew,
        Self::Release,
        Self::Resolve,
    ];

    /// The path's name under the API prefix.
    const fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Claim => "claim",
            Self::Renew => "renew",
            Self::Release => "release",
            Self::Resolve => "resolve",
        }
    }

    const fn method(self) -> Method {
        match self {
            Self::Open => Method::GET,
            Self::Claim | Self::Renew | Self::Release | Self::Resolve => Method::POST,
        }
    }
}

/// The claims path a request is for; the method is part of it.
pub(crate) fn route(method: &Method, path: &str) -> Option<Route> {
    named(path).filter(|r| r.method() == *method)
}

/// The claims path at `path`, whatever the method.
pub(crate) fn named(path: &str) -> Option<Route> {
    let name = path.strip_prefix(API_PREFIX)?;
    Route::ALL.into_iter().find(|r| r.name() == name)
}

/// What a request asks.
#[derive(Debug, PartialEq, Eq)]
enum Ask {
    List(Option<Kvakk>),
    Change(Box<Request>),
}

/// Reads a request, or says what is wrong with it: every problem, by field.
fn read(route: Route, query: Option<&str>, body: &[u8]) -> Result<Ask, String> {
    // An empty query says nothing, and so cannot be taken for a limit on
    // what is asked.
    let query = query.filter(|q| !q.is_empty());
    if route == Route::Open {
        if !body.is_empty() {
            return Err("GET open takes no body".to_owned());
        }
        return cursor(query).map(Ask::List);
    }
    if query.is_some() {
        return Err("this path takes no query, only a body".to_owned());
    }
    let map = crate::json::parse_object(body)?;
    let mut f = Fields {
        map: &map,
        problems: Vec::new(),
    };
    let claim = f.claim();
    let request = match route {
        Route::Open => None,
        Route::Claim => {
            let (kvakks, by) = (f.kvakks(), f.by());
            (|| {
                Some(Request::Claim {
                    claim: claim?,
                    by: by?,
                    kvakks: kvakks?,
                })
            })()
        }
        Route::Renew => {
            let renewals = f.renewals();
            (|| {
                Some(Request::Renew {
                    claim: claim?,
                    renewals: renewals?,
                })
            })()
        }
        Route::Release => {
            // Everything is said, never inferred from an absent list: a
            // misspelt `kvakks` is a field kvakk does not know and ignores.
            let kvakks = match map.get("all") {
                None => f.kvakks().map(Some),
                Some(Value::Bool(true)) if !map.contains_key("kvakks") => Some(None),
                Some(_) => {
                    f.problems.push("all is not true, or is beside kvakks");
                    if map.contains_key("kvakks") {
                        // Named too if it is wrong.
                        f.kvakks();
                    }
                    None
                }
            };
            (|| {
                Some(Request::Release {
                    claim: claim?,
                    kvakks: kvakks?,
                })
            })()
        }
        Route::Resolve => {
            let (kvakks, verdict, message) = (f.kvakks(), f.verdict(), f.message());
            (|| {
                Some(Request::Resolve {
                    claim: claim?,
                    kvakks: kvakks?,
                    verdict: verdict?,
                    message: message?,
                })
            })()
        }
    };
    request
        .map(|r| Ask::Change(Box::new(r)))
        .ok_or_else(|| format!("the request is invalid: {}", f.problems.join("; ")))
}

/// `before` from a query. A kvakk's name needs no percent-encoding, so an
/// encoded one is none.
fn cursor(query: Option<&str>) -> Result<Option<Kvakk>, String> {
    let Some(query) = query else {
        return Ok(None);
    };
    query
        .strip_prefix("before=")
        .and_then(Kvakk::parse)
        .map(Some)
        .ok_or_else(|| {
            "the query is not one before= with a kvakk's name, as GET open gave it".to_owned()
        })
}

/// A body's fields, and what was wrong with those asked for.
struct Fields<'a> {
    map: &'a Map<String, Value>,
    problems: Vec<&'static str>,
}

impl Fields<'_> {
    fn need<T>(
        &mut self,
        name: &str,
        problem: &'static str,
        read: impl FnOnce(&Value) -> Option<T>,
    ) -> Option<T> {
        let got = self.map.get(name).and_then(read);
        if got.is_none() {
            self.problems.push(problem);
        }
        got
    }

    fn claim(&mut self) -> Option<ClaimId> {
        self.need(
            "claim",
            "claim is not 32 lowercase hexadecimal digits",
            |v| ClaimId::parse(v.as_str()?),
        )
    }

    fn kvakks(&mut self) -> Option<Kvakks> {
        self.need(
            "kvakks",
            "kvakks is not a list of 1 to 100 kvakks' names, each once",
            |v| {
                let list = v.as_array()?;
                // Not one name read of a list that is too long.
                if list.len() > super::PER_CLAIM {
                    return None;
                }
                Kvakks::new(
                    list.iter()
                        .map(|k| Kvakk::parse(k.as_str()?))
                        .collect::<Option<_>>()?,
                )
            },
        )
    }

    /// The outer `None` is one that is no label.
    fn by(&mut self) -> Option<Option<Label>> {
        if !self.map.contains_key("by") {
            return Some(None);
        }
        self.need(
            "by",
            "by is not 1 to 64 letters, digits, hyphens and underscores",
            |v| Label::parse(v.as_str()?),
        )
        .map(Some)
    }

    fn renewals(&mut self) -> Option<u32> {
        self.need(
            "renewals",
            "renewals is not an integer 0 to 4294967295",
            |v| u32::try_from(v.as_u64()?).ok(),
        )
    }

    fn verdict(&mut self) -> Option<Verdict> {
        self.need(
            "verdict",
            "verdict is not harmless, fixed or escalated",
            |v| Verdict::parse(v.as_str()?),
        )
    }

    fn message(&mut self) -> Option<Message> {
        self.need(
            "message",
            "message is missing, blank, not a string, over 4096 bytes or holds a control character other than a newline or tab",
            |v| Message::new(v.as_str()?),
        )
    }
}

/// A refusal's body, with the contract's `why`.
fn refused(words: &str, why: &str) -> Value {
    json!({"ok": false, "refused": words, "why": why})
}

fn conflict(words: &str, why: &str) -> Response<Body> {
    respond(StatusCode::CONFLICT, &refused(words, why))
}

fn names(kvakks: &[Kvakk]) -> Vec<String> {
    kvakks.iter().map(Kvakk::to_string).collect()
}

/// What a request to change something is answered.
fn answer(a: &Answer) -> Response<Body> {
    match a {
        Answer::Holds(s) => respond(
            StatusCode::OK,
            &json!({
                "ok": true,
                "kvakks": names(&s.kvakks),
                "renewals": s.renewals,
                "lapses_in": s.lapses_in,
            }),
        ),
        Answer::Done => respond(StatusCode::OK, &json!({"ok": true})),
        Answer::Over => conflict("the claim holds nothing any more", "over"),
        Answer::Ended => conflict(
            "24 hours have passed since the claim was granted: it can only be released",
            "ended",
        ),
        Answer::NoClaim => conflict("this machine has no claim with this id", "no-claim"),
        Answer::Conflict => conflict("this claim id was used for another request", "conflict"),
        Answer::Ahead => conflict("the claim has not been renewed that many times", "ahead"),
        Answer::Refused(blocked) => {
            let mut body = refused(
                "nothing was done, because of the kvakks listed here",
                "kvakks",
            );
            body["kvakks"] = blocked.iter().map(|(k, why)| stands(k, why)).collect();
            respond(StatusCode::CONFLICT, &body)
        }
        Answer::Busy(limit) => {
            let (words, why) = match limit {
                Limit::Budget => (
                    format!(
                        "this would take the machine past the {BUDGET} kvakks it may be granted in 24 hours"
                    ),
                    "budget",
                ),
                Limit::Live => (
                    format!(
                        "the machine has {LIVE} claims that have not lapsed, as many as it may"
                    ),
                    "live",
                ),
            };
            respond(StatusCode::TOO_MANY_REQUESTS, &refused(&words, why))
        }
        Answer::Unavailable => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// One kvakk in the way.
fn stands(kvakk: &Kvakk, why: &Why) -> Value {
    let named = |why: &str| json!({"kvakk": kvakk.to_string(), "why": why});
    match why {
        Why::Unknown => named("unknown"),
        Why::Free => named("free"),
        Why::Held(h) => with_holder(named("held"), h),
        Why::Resolved {
            machine,
            verdict,
            at,
        } => {
            let mut v = named("resolved");
            v["machine"] = json!(machine);
            v["verdict"] = json!(verdict.wire());
            v["at"] = json!(rfc3339(*at));
            v
        }
    }
}

fn with_holder(mut v: Value, h: &Holder) -> Value {
    v["machine"] = json!(h.machine);
    if let Some(by) = &h.by {
        v["by"] = json!(by.as_str());
    }
    v["at"] = json!(rfc3339(h.at));
    v["lapses_in"] = json!(h.lapses_in);
    v
}

fn listing(l: Listing) -> Response<Body> {
    match l {
        Listing::Page(p) => respond(StatusCode::OK, &page(p)),
        Listing::NoCursor => conflict("before names no kvakk on the ledger", "no-cursor"),
        Listing::Unavailable => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn page(p: Page) -> Value {
    let rows: Vec<Value> = p
        .rows
        .into_iter()
        .map(|r| {
            let named = |state: &str| json!({"kvakk": r.kvakk.to_string(), "state": state});
            let mut v = match &r.state {
                State::Free => named("free"),
                State::Claimed(h) => with_holder(named("claimed"), h),
                State::Lapsed(h) => with_holder(named("lapsed"), h),
            };
            v["message"] = r.publication.value();
            v
        })
        .collect();
    json!({"ok": true, "open": p.open, "more": p.more, "kvakks": rows})
}

/// What the requests of one machine may hold.
struct Pool {
    connections: Arc<Semaphore>,
    places: Arc<Semaphore>,
}

/// Where the claims' requests come in: the ledger's thread, if it started,
/// and what they may hold.
pub(crate) struct Desk {
    handle: Option<Handle>,
    /// By the machine's node: every one the config lets claim.
    pools: HashMap<String, Pool>,
    /// Requests answered 503 for a wait that ran out, since the last report.
    late: AtomicU64,
}

impl Desk {
    pub(crate) fn new(handle: Option<Handle>, nodes: impl Iterator<Item = String>) -> Self {
        let pool = || Pool {
            connections: Arc::new(Semaphore::new(CONNECTIONS)),
            places: Arc::new(Semaphore::new(PLACES)),
        };
        Self {
            handle,
            pools: nodes.map(|n| (n, pool())).collect(),
            late: AtomicU64::new(0),
        }
    }

    /// Serves a request of `who`, a machine on `node` whose pin allows it.
    /// `deadline` is the request's; `stopping` whether shutdown has begun.
    pub(crate) async fn serve(
        &self,
        (route, node, who): (Route, &str, Option<Actor>),
        req: HttpRequest<Incoming>,
        conn: &Conn,
        deadline: Instant,
        stopping: bool,
    ) -> Reply {
        // Up to the first wait below, all in one poll: at no point does
        // nothing account for the connection, and shutdown, seen by the
        // same task, comes before or after.
        if stopping {
            return Err(Dropped::Shutdown);
        }
        // Without an answer: writing even a small one could wait on the
        // reader, and the connection still holds a general permit.
        let pool = self.pools.get(node).ok_or(Dropped::Crowded)?;
        let permit = Arc::clone(&pool.connections)
            .try_acquire_owned()
            .map_err(|_| Dropped::Crowded)?;
        conn.enter_claims(permit, deadline);

        let until = deadline
            .checked_sub(ANSWER_ROOM)
            .unwrap_or_else(Instant::now);
        if declared(&req).is_some_and(|n| n > BODY_MAX as u64) {
            return Ok(too_large(BODY_MAX));
        }
        let place = Arc::clone(&pool.places).acquire_owned();
        let admitted = until.min(Instant::now() + ADMIT);
        let Ok(Ok(place)) = timeout_at(admitted, place).await else {
            return Ok(self.late());
        };
        // A timeout still gives a place that comes as it ends.
        if Instant::now() >= admitted {
            return Ok(self.late());
        }
        conn.keep(place);
        let (head, body) = req.into_parts();
        let Some(body) = read_body(body, BODY_MAX, until).await? else {
            return Ok(too_large(BODY_MAX));
        };
        let ask = match read(route, head.uri.query(), &body) {
            Ok(ask) => ask,
            Err(why) => return Ok(crate::ingest::refusal(StatusCode::BAD_REQUEST, &why)),
        };
        // Neither absence is the asker's doing, so neither is a refusal.
        let (Some(handle), Some(who)) = (&self.handle, who) else {
            return Ok(status(StatusCode::SERVICE_UNAVAILABLE));
        };
        let answered = match ask {
            Ask::List(before) => handle.list(before, until).await.map(listing),
            Ask::Change(request) => handle.ask(who, *request, until).await.map(|a| answer(&a)),
        };
        Ok(answered.unwrap_or_else(|| self.late()))
    }

    /// 503 for a wait that ran out. Counted, not logged here: a write to
    /// stderr can block, and would take the time left to answer.
    fn late(&self) -> Response<Body> {
        self.late.fetch_add(1, Ordering::Relaxed);
        status(StatusCode::SERVICE_UNAVAILABLE)
    }

    #[cfg(test)]
    pub(crate) fn idle(&self) -> bool {
        self.pools.values().all(|p| {
            p.connections.available_permits() == CONNECTIONS
                && p.places.available_permits() == PLACES
        })
    }

    /// Logs what [`Self::late`] counted since the last report.
    pub(crate) fn report(&self) {
        let late = self.late.swap(0, Ordering::Relaxed);
        if late > 0 {
            crate::log::warning!(
                "claims",
                "{late} requests since the last report found no place or no answer in time; answered 503"
            );
        }
    }
}

#[cfg(test)]
mod tests;
