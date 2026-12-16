//! The ingest paths, `POST /v1/events` and `POST /v1/heartbeat`, answered in
//! the sender contract's order ("The answers"): token, path, size and JSON,
//! host, then the store and what follows it ([`crate::ledger`]).
//!
//! A body is read only after the token and the path pass, at most
//! [`crate::contract::BODY_MAX`] bytes whatever the framing (`Content-Length`
//! or chunked), and only while holding a per-host slot and one of [`BODIES`]
//! global permits. Both slots cover the accepted body's trip through the
//! writer. The method is part of the path:
//! anything but `POST` to an ingest path is a path a host token may not use.
//! `Content-Type` is not checked; the contract gives no answer for it, and
//! refusing would quarantine a post for a header. A body that stops
//! arriving or breaks off gets no answer: the connection is dropped, which leaves the post queued,
//! since only kvakk's own 400 and 413 move a post.
//!
//! From the time the handler starts, [`REQUEST_BUDGET`] bounds its waits:
//! body-buffer permits, the body read, writer queue space, and the store's
//! answer or a refusal's acknowledgement. Only waits are timed: parsing,
//! [`content::prepare`], composing the response and hyper's write of it can
//! run past the deadline, and so can a log line written after a timed-out
//! wait, since stderr writes are synchronous. protocol.md "Transport" states
//! the bound this way. The HTTP listener bounds header reads separately.
//!
//! Every request comes here first. The token is identified before the
//! path, so the ntfy subscription paths ([`crate::subscribe`]) are served
//! to the ntfy token only; a host token on them is a path it may not use,
//! like the ntfy token on the ingest paths: 403, and it alerts.
//!
//! The ntfy token on any path outside [`crate::subscribe`] alerts on
//! purpose, not as a side effect. For kvakk's single `alerts`
//! subscription the official Android app requests only `/alerts/auth`
//! (its credential check), `/alerts/json` (polling and streaming) and
//! `/alerts/ws` (WebSocket streaming); it makes no `/v1/` health,
//! account or config probes, so this refusal does not fire in normal
//! use. What does reach it is the read-only token used for something
//! else: a publish from the app, a second topic on this origin joined
//! into one stream (`/alerts,other/ws`), or an attachment or icon URL on
//! this origin, which kvakk's messages never carry. Each of those is
//! worth a page.
//!
//! Nothing here logs a header or a body.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{CONTENT_LENGTH, CONTENT_TYPE, WWW_AUTHENTICATE},
};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, Semaphore, mpsc, oneshot, watch},
    time::{Instant, timeout_at},
};

use crate::{
    auth::{Auth, Unauthorized},
    content::{self, Endpoint},
    contract::{API_PREFIX, Health, HeartbeatAnswer, health_problem},
    ledger::{Answer, Command, StoreHealth},
    publish::Outbox,
    record::{Claim, Principal, Record},
    site::SiteRules,
    subscribe::{self, Body, full},
};

// Ingress limits stay here beside the rules they bound, not in a shared
// limits module, and are not injected: the tests below drive Ingest over an
// in-memory duplex on paused tokio time, so they assert these production
// values directly. Only the listener's deadlines are injected
// (server::Timing), because its tests use real sockets.

/// How many bodies may be buffered across all hosts.
const BODIES: usize = 8;
/// How many in-flight bodies one configured host may occupy at once.
///
/// This bounds concurrency only. There is deliberately no per-host budget
/// on bytes or new events stored: a budget a flood exceeds is one a real
/// incident on that host can exceed too, exactly when its events matter,
/// and the sender's queue blocks behind the refusals. The cost is a shared
/// failure domain: one host's token holder can fill the disk (posts from
/// every host then get 503 until there is room) or grow the store's
/// in-memory indexes for everyone.
const BODIES_PER_HOST: usize = 2;
/// The writer's reply channel and the handler's answer channel. The writer
/// releases the global permit before replying. The host's slot is kept until
/// then, even if the HTTP handler is canceled or reaches its answer deadline.
fn hold_host_slot(
    host_permit: tokio::sync::OwnedSemaphorePermit,
) -> (oneshot::Sender<Answer>, oneshot::Receiver<Answer>) {
    let (writer_reply, writer_answer) = oneshot::channel();
    let (answer_tx, answer) = oneshot::channel();
    drop(tokio::spawn(async move {
        let answer = match writer_answer.await {
            Ok(answer) => answer,
            Err(_) => Answer::Unavailable,
        };
        drop(host_permit);
        drop(answer_tx.send(answer));
    }));
    (writer_reply, answer)
}

/// The maximum wait for a buffering permit or writer queue space, subject
/// to the request deadline.
const ADMIT: Duration = Duration::from_secs(10);
/// The shared time budget after Hyper delivers the request headers. The
/// server's shutdown drain includes it (see [`crate::server`]).
pub(crate) const REQUEST_BUDGET: Duration = Duration::from_secs(15);

/// The connection is to be dropped without an answer.
#[derive(Debug)]
pub(crate) enum Dropped {
    BodyTimeout,
    BodyRead(Box<dyn std::error::Error + Send + Sync>),
    /// The server declined to start a subscription during shutdown.
    Shutdown,
}

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BodyTimeout => f.write_str("request body timed out"),
            Self::BodyRead(_) => f.write_str("request body read failed"),
            Self::Shutdown => f.write_str("subscription closed during shutdown"),
        }
    }
}

impl std::error::Error for Dropped {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BodyRead(error) => Some(error.as_ref()),
            Self::BodyTimeout | Self::Shutdown => None,
        }
    }
}

pub(crate) type Reply = Result<Response<Body>, Dropped>;

pub(crate) struct Ingest {
    auth: Auth,
    unauthorized: Arc<Unauthorized>,
    writer: mpsc::Sender<Command>,
    bodies: Arc<Semaphore>,
    /// Lazily made gates. Only configured host principals can reach this
    /// map, so its size is bounded by the host configuration.
    host_bodies: Mutex<HashMap<String, Arc<Semaphore>>>,
    /// Live JSON subscription streams ([`subscribe::JSON_STREAMS`]).
    streams: Arc<Semaphore>,
    store: Arc<StoreHealth>,
    outbox: Arc<Outbox>,
    stop: watch::Receiver<bool>,
    /// The site's classification rules, per host, as read at start.
    rules: SiteRules,
    /// A refusal known to have gone unrecorded; until restart.
    lost_refusal: AtomicBool,
}

/// What [`Ingest`] shares with the rest of kvakk.
pub(crate) struct Shared {
    pub(crate) unauthorized: Arc<Unauthorized>,
    pub(crate) writer: mpsc::Sender<Command>,
    pub(crate) health: Arc<StoreHealth>,
    pub(crate) outbox: Arc<Outbox>,
    pub(crate) stop: watch::Receiver<bool>,
    pub(crate) rules: SiteRules,
}

impl Ingest {
    pub(crate) fn new(auth: Auth, shared: Shared) -> Self {
        Self {
            auth,
            unauthorized: shared.unauthorized,
            writer: shared.writer,
            bodies: Arc::new(Semaphore::new(BODIES)),
            host_bodies: Mutex::new(HashMap::new()),
            streams: Arc::new(Semaphore::new(subscribe::JSON_STREAMS)),
            store: shared.health,
            outbox: shared.outbox,
            stop: shared.stop,
            rules: shared.rules,
            lost_refusal: AtomicBool::new(false),
        }
    }

    /// Answers one request. `streaming` is set if it becomes a
    /// subscription stream ([`crate::subscribe`]).
    pub(crate) async fn handle(&self, req: Request<Incoming>, streaming: &AtomicBool) -> Reply {
        let deadline = Instant::now() + REQUEST_BUDGET;
        let Some(who) = self.auth.identify(req.headers()) else {
            self.unauthorized.note();
            let mut res = status(StatusCode::UNAUTHORIZED);
            res.headers_mut().insert(
                WWW_AUTHENTICATE,
                hyper::header::HeaderValue::from_static("Bearer"),
            );
            return Ok(res);
        };
        if let Some(r) = subscribe::route(req.method(), req.uri().path()) {
            if who == Principal::Ntfy {
                return Ok(subscribe::handle(
                    &self.outbox,
                    r,
                    req,
                    &self.stop,
                    streaming,
                    &self.streams,
                ));
            }
            return Ok(self.refuse_path(who, req.uri().path(), deadline).await);
        }
        let endpoint = route(req.method(), req.uri().path());
        let (host, endpoint) = match (who, endpoint) {
            (Principal::Host(h), Some(e)) => (h, e),
            (who, _) => {
                return Ok(self.refuse_path(who, req.uri().path(), deadline).await);
            }
        };
        let declared = req
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > crate::contract::BODY_MAX as u64) {
            return Ok(too_large());
        }
        let admission = deadline.min(Instant::now() + ADMIT);
        let host_bodies = self.host_body_gate(&host).await;
        let Some((host_permit, permit)) =
            acquire_body_slots(Arc::clone(&self.bodies), host_bodies, admission).await
        else {
            return Ok(status(StatusCode::SERVICE_UNAVAILABLE));
        };
        let Some(body) = read(req.into_body(), deadline).await? else {
            return Ok(too_large());
        };
        let map = match crate::json::parse_object(&body) {
            Ok(m) => m,
            Err(why) => return Ok(refusal(StatusCode::BAD_REQUEST, why)),
        };
        if let Err(claimed) = check_host(&host, map.get("host")) {
            drop(map);
            drop(body);
            drop(permit);
            drop(host_permit);
            self.record(
                Record::HostRefused {
                    host,
                    endpoint,
                    claimed,
                },
                deadline,
            )
            .await;
            return Ok(status(StatusCode::FORBIDDEN));
        }
        // The authenticated host decides which staff list and host-scoped
        // rules apply; the body's `host` was checked against it above.
        let rules = self
            .rules
            .for_host(&crate::config::HostKey::from_name(&host));
        let prepared = content::prepare(endpoint, &map, &rules);
        drop(map);
        let (writer_reply, answer) = hold_host_slot(host_permit);
        let cmd = Command::Post {
            host,
            endpoint,
            body,
            prepared,
            permit,
            reply: writer_reply,
        };
        if !matches!(
            timeout_at(deadline.min(Instant::now() + ADMIT), self.writer.send(cmd)).await,
            Ok(Ok(()))
        ) {
            return Ok(status(StatusCode::SERVICE_UNAVAILABLE));
        }
        // Once queued, the post may commit after the answer deadline.
        let answer = match timeout_at(deadline, answer).await {
            Ok(Ok(a)) => a,
            Ok(Err(_)) | Err(_) => Answer::Unavailable,
        };
        Ok(self.render(endpoint, answer))
    }

    /// One gate per authenticated host. An accepted post keeps it until the
    /// writer has finished with the body's bytes.
    async fn host_body_gate(&self, host: &str) -> Arc<Semaphore> {
        let mut by_host = self.host_bodies.lock().await;
        Arc::clone(
            by_host
                .entry(host.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(BODIES_PER_HOST))),
        )
    }

    async fn refuse_path(&self, who: Principal, path: &str, deadline: Instant) -> Response<Body> {
        self.record(Record::PathRefused(who, Some(path.to_owned())), deadline)
            .await;
        status(StatusCode::FORBIDDEN)
    }

    /// Records a refusal; the 403 stands whatever becomes of it.
    async fn record(&self, record: Record, deadline: Instant) {
        let (done, recorded) = oneshot::channel();
        let sent = timeout_at(
            deadline.min(Instant::now() + ADMIT),
            self.writer.send(Command::Refusal { record, done }),
        );
        if !matches!(sent.await, Ok(Ok(()))) {
            crate::log::error!(
                "ingress",
                "a refusal was not queued for the store; it is unrecorded"
            );
        } else {
            match timeout_at(deadline, recorded).await {
                Ok(Ok(())) => return,
                Ok(Err(_)) => {
                    crate::log::error!(
                        "ingress",
                        "the store closed the refusal acknowledgement without confirming a commit"
                    );
                }
                Err(_) => {
                    // The writer can still commit and publish after the HTTP
                    // deadline. A timeout alone cannot establish a lost alert.
                    crate::log::error!(
                        "ingress",
                        "the store did not confirm a queued refusal before the deadline"
                    );
                    return;
                }
            }
        }
        self.lost_refusal.store(true, Ordering::Relaxed);
    }

    fn render(&self, endpoint: Endpoint, answer: Answer) -> Response<Body> {
        match answer {
            Answer::Stored {
                id,
                counts,
                mail_open,
            } => {
                let body = match (endpoint, counts) {
                    (Endpoint::Events | Endpoint::Linux, Some((new, known))) => {
                        json!({"ok": true, "id": id, "new": new, "known": known})
                    }
                    _ => heartbeat_answer(id, self.problems(), mail_open),
                };
                respond(StatusCode::OK, &body)
            }
            Answer::Refused(problems) => refusal(
                StatusCode::BAD_REQUEST,
                &crate::text::envelope_refusal(&problems),
            ),
            // Nothing was stored and the store stays writable. The client
            // splits a post of several events, else quarantines it and
            // counts it in its heartbeats, which alerts.
            Answer::TooLarge => refusal(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the post is too large to store with its decisions",
            ),
            Answer::Unavailable => status(StatusCode::SERVICE_UNAVAILABLE),
        }
    }

    /// Store, refusal and delivery problems in the contract's heartbeat
    /// answer, evaluated now.
    /// Evaluation has no separate failure: alerts are decided and published
    /// inside the commit. If the writer stops answering, ingress returns
    /// 503 when its wait expires even if the client has already given up.
    fn problems(&self) -> Vec<&'static str> {
        let mut p = self.store.problems();
        if self.lost_refusal.load(Ordering::Relaxed) {
            p.push(health_problem::REFUSAL);
        }
        p.extend(self.outbox.problems());
        p
    }
}

pub(crate) fn heartbeat_answer(
    id: String,
    problems: Vec<&'static str>,
    mail_open: Vec<crate::contract::Mail>,
) -> Value {
    json!(HeartbeatAnswer {
        mail_open,
        ok: true,
        id,
        health: if problems.is_empty() {
            Health::Ok
        } else {
            Health::Degraded
        },
        problems,
    })
}

pub(crate) fn route(method: &Method, path: &str) -> Option<Endpoint> {
    if method != Method::POST {
        return None;
    }
    let name = path.strip_prefix(API_PREFIX)?;
    [Endpoint::Events, Endpoint::Heartbeat, Endpoint::Linux]
        .into_iter()
        .find(|endpoint| endpoint.name() == name)
}

/// The whole body, or `None` if it is over the limit. A body that breaks
/// off or takes too long drops the connection.
async fn read(body: Incoming, deadline: Instant) -> Result<Option<Vec<u8>>, Dropped> {
    let collected = timeout_at(
        deadline,
        Limited::new(body, crate::contract::BODY_MAX).collect(),
    )
    .await;
    match collected {
        // One copy, bounded by BODY_MAX, gives Command::Post and the stored
        // record the Vec they own. Avoiding it would thread Bytes through
        // both ownership paths.
        Ok(Ok(c)) => Ok(Some(c.to_bytes().to_vec())),
        Ok(Err(e)) if e.downcast_ref::<LengthLimitError>().is_some() => Ok(None),
        Ok(Err(error)) => Err(Dropped::BodyRead(error)),
        Err(_) => Err(Dropped::BodyTimeout),
    }
}

/// Acquires the per-host slot before the global slot. Keeping the host slot
/// while waiting for the global queue gives this request one place in each
/// FIFO queue instead of releasing a permit and rejoining at the back. The
/// cost, accepted (protocol.md step 3): while the global pool is full a host
/// holds one of its two slots as it waits, so its next post queues behind
/// it at the host gate though the global pool is what is short. Taking the
/// global slot first instead would let a host waiting on its own slots hold
/// a global one and starve every other host.
async fn acquire_body_slots(
    bodies: Arc<Semaphore>,
    host_bodies: Arc<Semaphore>,
    deadline: Instant,
) -> Option<(
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
)> {
    let host_permit = timeout_at(deadline, host_bodies.acquire_owned())
        .await
        .ok()?
        .ok()?;
    let body_permit = timeout_at(deadline, bodies.acquire_owned())
        .await
        .ok()?
        .ok()?;
    Some((host_permit, body_permit))
}

/// How much of a claimed host name a refusal keeps, in bytes. Display
/// policy, not an encoding rule: the record stores whatever prefix this
/// keeps, and the journal's frame cap is what bounds it on disk.
const CLAIM_MAX: usize = 64;

/// Step 4: `Err` holds what the body claimed instead (shown cut to
/// [`CLAIM_MAX`] bytes at a character boundary, keyed by a digest of the
/// whole name lowercased), or `None` if `host` is missing or not a string.
fn check_host(host_key: &str, claimed: Option<&Value>) -> Result<(), Option<Claim>> {
    let host_key = crate::config::HostKey::from_name(host_key);
    match claimed {
        Some(Value::String(s)) if host_key.matches(s) => Ok(()),
        Some(Value::String(s)) => {
            let mut end = s.len().min(CLAIM_MAX);
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            // Keep this bounded claim verbatim as evidence. text::shown
            // escapes it in alert text; publication titles use the configured
            // host, stderr escapes controls centrally, and watcher mail does
            // not render receiver claims.
            Err(Some(Claim {
                shown: s[..end].to_owned(),
                digest: content::digest(crate::config::HostKey::from_name(s).as_str().as_bytes()),
            }))
        }
        _ => Err(None),
    }
}

fn status(code: StatusCode) -> Response<Body> {
    let mut res = Response::new(full(Bytes::new()));
    *res.status_mut() = code;
    res
}

fn respond(code: StatusCode, body: &Value) -> Response<Body> {
    let mut res = Response::new(full(body.to_string()));
    *res.status_mut() = code;
    res.headers_mut().insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    res
}

/// kvakk's refusal body, sent with every 400 and 413 it answers.
fn refusal(code: StatusCode, why: &str) -> Response<Body> {
    respond(code, &json!({"ok": false, "refused": why}))
}

fn too_large() -> Response<Body> {
    let limit = crate::contract::BODY_MAX;
    let why = if limit.is_multiple_of(crate::contract::MIB) {
        let mebibytes = limit / crate::contract::MIB;
        format!("the body is over {mebibytes} MiB")
    } else {
        format!("the body is over {limit} bytes")
    };
    refusal(StatusCode::PAYLOAD_TOO_LARGE, &why)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hyper::server::conn::http1;
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

    /// The configured hosts' names; host `i` sends with [`token`]`(i)`.
    pub(crate) const HOSTS: [&str; 5] = ["h0", "h1", "h2", "h3", "h4"];

    pub(crate) fn token(i: usize) -> String {
        format!("{}{i}", "g".repeat(42))
    }

    pub(crate) fn ntfy_token() -> String {
        "n".repeat(43)
    }

    /// An ingest whose writer is the returned receiver, queue `queue` deep.
    pub(crate) fn fixture(
        name: &str,
        queue: usize,
    ) -> (Arc<Ingest>, mpsc::Receiver<Command>, watch::Sender<bool>) {
        let mut text = String::new();
        for (i, host) in HOSTS.iter().enumerate() {
            text.push_str(&format!(
                "[[host]]\nname = \"{host}\"\ntoken = \"{}\"\n",
                token(i)
            ));
        }
        text.push_str(&format!("[ntfy]\ntoken = \"{}\"\n", ntfy_token()));
        let path = crate::journal::tests::dir(name).join("config.toml");
        std::fs::write(&path, text).expect("write config");
        let Ok(crate::config::Mode::Receiver(config)) = crate::config::Mode::load(&path) else {
            panic!("not a receiver config");
        };
        let (writer, rx) = mpsc::channel(queue);
        let (stop_tx, stop) = watch::channel(false);
        let ingest = Ingest::new(
            Auth::new(&config),
            Shared {
                unauthorized: Arc::new(Unauthorized::default()),
                writer,
                health: Arc::new(StoreHealth::default()),
                outbox: Arc::new(Outbox::default()),
                stop,
                rules: SiteRules::default(),
            },
        );
        (Arc::new(ingest), rx, stop_tx)
    }

    /// A heartbeat post from host `i`, declaring its whole body and carrying
    /// the first `sent` bytes of it (all of it for `None`).
    pub(crate) fn post(i: usize, sent: Option<usize>) -> Vec<u8> {
        let body = format!(r#"{{"host":"{}"}}"#, HOSTS[i]);
        let sent = sent.unwrap_or(body.len());
        let mut raw = format!(
            "POST /v1/heartbeat HTTP/1.1\r\nHost: kvakk\r\nAuthorization: Bearer {}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            token(i),
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&body.as_bytes()[..sent]);
        raw
    }

    /// Serves one connection over an in-memory duplex and writes `raw` to
    /// it. The returned task reads to the end and gives the response bytes
    /// and the paused-clock instant they were complete; the client never
    /// closes its write half, so a short body stalls rather than ends.
    fn request(ingest: &Arc<Ingest>, raw: Vec<u8>) -> tokio::task::JoinHandle<(String, Instant)> {
        let (mut client, server): (DuplexStream, DuplexStream) = tokio::io::duplex(1 << 16);
        let ingest = Arc::clone(ingest);
        drop(tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req| {
                let ingest = Arc::clone(&ingest);
                async move { ingest.handle(req, &AtomicBool::new(false)).await }
            });
            drop(
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .serve_connection(TokioIo::new(server), service)
                    .await,
            );
        }));
        tokio::spawn(async move {
            client.write_all(&raw).await.expect("write request");
            let mut out = Vec::new();
            drop(client.read_to_end(&mut out).await);
            (String::from_utf8_lossy(&out).into_owned(), Instant::now())
        })
    }

    fn status_of(response: &str) -> &str {
        response.get(9..12).unwrap_or("")
    }

    async fn next(rx: &mut mpsc::Receiver<Command>) -> Command {
        rx.recv().await.expect("writer command")
    }

    fn assert_pending(task: &tokio::task::JoinHandle<(String, Instant)>) {
        assert!(!task.is_finished(), "answered too early");
    }

    #[tokio::test(start_paused = true)]
    async fn full_writer_queue_answers_503_at_admit() {
        let (ingest, rx, _stop) = fixture("ingest-full-queue", 1);
        ingest
            .writer
            .try_send(Command::Tick)
            .expect("fill the queue");
        let start = Instant::now();
        let (response, at) = request(&ingest, post(0, None)).await.expect("task");
        assert_eq!(status_of(&response), "503");
        assert_eq!(at - start, ADMIT);
        // The timed-out post never entered the queue.
        assert_eq!(rx.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_post_answers_503_at_the_budget() {
        let (ingest, mut rx, _stop) = fixture("ingest-held-reply", 4);
        let start = Instant::now();
        let task = request(&ingest, post(0, None));
        // Held, with its reply sender and permit, through the deadline.
        let held = next(&mut rx).await;
        let (response, at) = task.await.expect("task");
        assert_eq!(status_of(&response), "503");
        assert_eq!(at - start, REQUEST_BUDGET);
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_body_is_dropped_at_the_budget() {
        let (ingest, rx, _stop) = fixture("ingest-stalled-body", 4);
        let start = Instant::now();
        let (response, at) = request(&ingest, post(0, Some(3))).await.expect("task");
        assert_eq!(response, "", "a stalled body gets no answer");
        assert_eq!(at - start, REQUEST_BUDGET);
        assert!(rx.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn stored_post_answers_200() {
        let (ingest, mut rx, _stop) = fixture("ingest-stored", 4);
        let task = request(&ingest, post(0, None));
        let Command::Post { reply, permit, .. } = next(&mut rx).await else {
            panic!("post expected");
        };
        drop(permit);
        drop(reply.send(Answer::Stored {
            id: "a".to_owned(),
            counts: None,
            mail_open: Vec::new(),
        }));
        let (response, _) = task.await.expect("task");
        assert_eq!(status_of(&response), "200");
        assert!(response.contains(r#""id":"a""#), "{response}");
    }

    /// A host's two slots outlive the HTTP requests that took them: a third
    /// post waits past their 503s until the writer finishes one.
    #[tokio::test(start_paused = true)]
    async fn host_slots_are_held_until_the_writer_is_done() {
        let (ingest, mut rx, _stop) = fixture("ingest-host-slots", 8);
        let start = Instant::now();
        let first = request(&ingest, post(0, None));
        let second = request(&ingest, post(0, None));
        let a = next(&mut rx).await;
        let b = next(&mut rx).await;
        tokio::time::sleep_until(start + REQUEST_BUDGET - ADMIT / 2).await;
        let third = request(&ingest, post(0, None));
        let (one, _) = first.await.expect("task");
        let (two, _) = second.await.expect("task");
        assert_eq!((status_of(&one), status_of(&two)), ("503", "503"));
        assert_eq!(Instant::now() - start, REQUEST_BUDGET);
        let release = start + REQUEST_BUDGET + ADMIT / 4;
        tokio::time::sleep_until(release).await;
        assert_pending(&third);
        assert!(rx.is_empty(), "the third post was admitted early");
        let Command::Post { reply, permit, .. } = a else {
            panic!("post expected");
        };
        drop(permit);
        drop(reply.send(Answer::Unavailable));
        let c = next(&mut rx).await;
        assert!(matches!(c, Command::Post { .. }));
        assert_eq!(Instant::now(), release);
        drop((b, c, third));
    }

    /// Eight bodies across hosts fill the global pool; a fifth host waits
    /// out its admission window.
    #[tokio::test(start_paused = true)]
    async fn global_body_pool_answers_503_at_admit() {
        let (ingest, mut rx, _stop) = fixture("ingest-global-pool", 16);
        let mut held = Vec::new();
        let mut tasks = Vec::new();
        for host in 0..4 {
            for _ in 0..BODIES_PER_HOST {
                tasks.push(request(&ingest, post(host, None)));
                held.push(next(&mut rx).await);
            }
        }
        assert_eq!(held.len(), BODIES);
        let start = Instant::now();
        let (response, at) = request(&ingest, post(4, None)).await.expect("task");
        assert_eq!(status_of(&response), "503");
        assert_eq!(at - start, ADMIT);
        drop((held, tasks));
    }

    fn refused(raw_token: &str) -> Vec<u8> {
        format!(
            "POST /v1/events?probe=1 HTTP/1.1\r\nHost: kvakk\r\nAuthorization: Bearer {raw_token}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    }

    /// A refusal whose commit is merely unconfirmed at the deadline may
    /// still commit: health stays ok.
    #[tokio::test(start_paused = true)]
    async fn unconfirmed_refusal_keeps_health() {
        let (ingest, mut rx, _stop) = fixture("ingest-refusal-pending", 4);
        let start = Instant::now();
        let task = request(&ingest, refused(&ntfy_token()));
        let held = next(&mut rx).await;
        assert!(matches!(
            &held,
            Command::Refusal {
                record: Record::PathRefused(Principal::Ntfy, Some(path)),
                ..
            } if path == "/v1/events"
        ));
        let (response, at) = task.await.expect("task");
        assert_eq!(status_of(&response), "403");
        assert_eq!(at - start, REQUEST_BUDGET);
        assert!(!ingest.lost_refusal.load(Ordering::Relaxed));
        drop(held);
    }

    /// A refusal the store closed without confirming is lost: health says so.
    #[tokio::test(start_paused = true)]
    async fn closed_refusal_degrades_health() {
        let (ingest, mut rx, _stop) = fixture("ingest-refusal-closed", 4);
        let task = request(&ingest, refused(&ntfy_token()));
        let Command::Refusal { done, .. } = next(&mut rx).await else {
            panic!("refusal expected");
        };
        drop(done);
        let (response, _) = task.await.expect("task");
        assert_eq!(status_of(&response), "403");
        assert!(ingest.lost_refusal.load(Ordering::Relaxed));
        assert!(ingest.problems().contains(&health_problem::REFUSAL));
    }

    /// A refusal that never entered the queue is lost at the admission bound.
    #[tokio::test(start_paused = true)]
    async fn unqueued_refusal_degrades_health() {
        let (ingest, _rx, _stop) = fixture("ingest-refusal-unqueued", 1);
        ingest
            .writer
            .try_send(Command::Tick)
            .expect("fill the queue");
        let start = Instant::now();
        let (response, at) = request(&ingest, refused(&ntfy_token()))
            .await
            .expect("task");
        assert_eq!(status_of(&response), "403");
        assert_eq!(at - start, ADMIT);
        assert!(ingest.lost_refusal.load(Ordering::Relaxed));
    }

    #[test]
    fn routes() {
        assert_eq!(route(&Method::POST, "/v1/events"), Some(Endpoint::Events));
        assert_eq!(
            route(&Method::POST, "/v1/heartbeat"),
            Some(Endpoint::Heartbeat)
        );
        assert_eq!(route(&Method::POST, "/v1/linux"), Some(Endpoint::Linux));
        assert_eq!(route(&Method::GET, "/v1/events"), None);
        assert_eq!(route(&Method::POST, "/v1/events/"), None);
        assert_eq!(route(&Method::POST, "/v2/events"), None);
    }

    #[test]
    fn host_check() {
        assert_eq!(check_host("lab-02", Some(&json!("LAB-02"))), Ok(()));
        assert_eq!(check_host("qa", Some(&json!(5))), Err(None));
        assert_eq!(check_host("qa", None), Err(None));
        let long = "\u{e9}".repeat(40);
        let Err(Some(cut)) = check_host("qa", Some(&json!(long))) else {
            panic!("refusal expected");
        };
        assert!(cut.shown.len() <= CLAIM_MAX);
        // Two names sharing the kept prefix are still told apart.
        let other = format!("{long}x");
        let Err(Some(longer)) = check_host("qa", Some(&json!(other))) else {
            panic!("refusal expected");
        };
        assert_eq!(cut.shown, longer.shown);
        assert_ne!(cut.digest, longer.digest);
    }
}
