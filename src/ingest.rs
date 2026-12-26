//! Host posts to `events`, `heartbeat` and `linux` under `/v1/` are answered in
//! the sender contract's order ("The answers"): token, path, size and JSON,
//! host, then the store and what follows it ([`crate::ledger`]).
//!
//! Machine notes share the host posts' body limit and admission gates,
//! with slots per machine instead of per host. Claims have separate,
//! smaller bodies and their own limits ([`crate::claims::http`]).
//! A post body is read only after authentication and the path pass, at most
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
//! [`content::prepare`], composing the response and the write of it can
//! run past the deadline, and so can a log line written after a timed-out
//! wait, since stderr writes are synchronous. protocol.md "Transport" states
//! the bound this way. The HTTP listener bounds header reads separately.
//!
//! On the tailnet listener step 1 is the peer instead of a token
//! ([`Ingest::peer`]): the writer says which host a node is, pinned or
//! enrolled ([`crate::identity`]), and from then on it goes through the
//! same path, host check, body slots and retry namespace as a token, so a
//! post resent on the other listener is a retry. A node admitted to
//! enroll holds body slots by its stable ID and is refused by it.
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

use std::{collections::HashMap, sync::Arc, time::Duration};

use http::{
    HeaderValue, Method, StatusCode,
    header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, WWW_AUTHENTICATE},
};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, Semaphore, mpsc, oneshot, watch},
    time::{Instant, timeout_at},
};

use crate::{
    auth::{Auth, Unauthorized},
    claims::{self, http::Desk},
    conn::Conn,
    content::{self, Endpoint},
    contract::{API_PREFIX, BODY_MAX, Health, HeartbeatAnswer},
    exchange::{Incoming, Request, Response, full},
    ledger::{Admission, Admitted, Answer, BodySlots, Command, StoreHealth, Via},
    publish::Outbox,
    record::{Claim, PeerRefusal, Principal, Record},
    site::SiteRules,
    subscribe, tailnet,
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
/// The body gate key prefix of a node admitted to enroll; no host name
/// holds a space.
const PROVISIONAL: &str = "node ";

/// The body gate key prefix of a machine, which may share a host's name.
const MACHINE: &str = "machine ";

/// The note path, `POST /v1/note`: every machine's, and its only one unless
/// its pin allows the claims ([`crate::claims::http`]).
pub(crate) fn is_note(method: &Method, path: &str) -> bool {
    method == Method::POST && path.strip_prefix(API_PREFIX) == Some(NOTE)
}

/// The note path's name under the API prefix.
pub(crate) const NOTE: &str = "note";

/// The maximum wait for a buffering permit or writer queue space, subject
/// to the request deadline.
pub(crate) const ADMIT: Duration = Duration::from_secs(10);
/// The shared time budget once the request headers are there. The
/// server's shutdown drain includes it (see [`crate::server`]).
pub(crate) const REQUEST_BUDGET: Duration = Duration::from_secs(15);

/// The connection is to be dropped without an answer.
#[derive(Debug)]
pub(crate) enum Dropped {
    BodyTimeout,
    BodyRead(Box<dyn std::error::Error + Send + Sync>),
    /// The server declined to start a subscription or a claims request
    /// during shutdown.
    Shutdown,
    /// As many claims requests as kvakk takes of the machine have a
    /// connection.
    Crowded,
}

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BodyTimeout => f.write_str("request body timed out"),
            Self::BodyRead(_) => f.write_str("request body read failed"),
            Self::Shutdown => f.write_str("closed during shutdown"),
            Self::Crowded => f.write_str("too many claims requests"),
        }
    }
}

impl std::error::Error for Dropped {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BodyRead(error) => Some(error.as_ref()),
            Self::BodyTimeout | Self::Shutdown | Self::Crowded => None,
        }
    }
}

pub(crate) type Reply = Result<Response, Dropped>;

pub(crate) struct Ingest {
    auth: Auth,
    unauthorized: Arc<Unauthorized>,
    writer: mpsc::Sender<Command>,
    bodies: Arc<Semaphore>,
    /// Lazily made gates, one per host whichever listener it posts on, and
    /// one per node admitted to enroll. Only configured, pinned, enrolled
    /// or admitted nodes reach it, so it grows with the fleet, never with
    /// unauthenticated traffic.
    host_bodies: Mutex<HashMap<String, Arc<Semaphore>>>,
    /// Live JSON subscription streams ([`subscribe::JSON_STREAMS`]).
    streams: Arc<Semaphore>,
    store: Arc<StoreHealth>,
    outbox: Arc<Outbox>,
    stop: watch::Receiver<bool>,
    /// The site's classification rules, per host, as read at start.
    rules: SiteRules,
    /// The tailnet listener's lookups, if the config has one.
    tailnet: Option<Tailnet>,
    claims: Desk,
}

/// What the tailnet listener's step 1 needs.
pub(crate) struct Tailnet {
    /// The `[tailnet]` table: socket, forget, classes and owner.
    pub(crate) config: crate::config::Tailnet,
    /// Pinned nodes: stable ID to the pinning host's key and class.
    pub(crate) pins: HashMap<String, (String, crate::rules::Class)>,
    /// Machines by the stable ID of their node.
    pub(crate) machines: HashMap<String, crate::config::Machine>,
    pub(crate) health: Arc<tailnet::Health>,
    /// At most one failed-lookup line a minute.
    pub(crate) failing: crate::log::Throttle,
}

/// Who step 1 found: the principal, the identity a post carries to the
/// writer, and, for a node, every host name it may claim.
struct Caller {
    who: Principal,
    via: Via,
    names: Vec<String>,
}

/// Which listener a request arrived on.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Listener {
    /// The loopback listener behind the TLS proxy: tokens.
    Public,
    /// The tailnet listener, with the accepted connection's remote
    /// address: tailscaled says who it is.
    Tailnet(std::net::SocketAddr),
}

/// What [`Ingest`] shares with the rest of kvakk.
pub(crate) struct Shared {
    pub(crate) unauthorized: Arc<Unauthorized>,
    pub(crate) writer: mpsc::Sender<Command>,
    pub(crate) health: Arc<StoreHealth>,
    pub(crate) outbox: Arc<Outbox>,
    pub(crate) stop: watch::Receiver<bool>,
    pub(crate) rules: SiteRules,
    pub(crate) tailnet: Option<Tailnet>,
    /// The ledger's, if a machine may use it and it started.
    pub(crate) claims: Option<claims::Handle>,
}

impl Ingest {
    pub(crate) fn new(auth: Auth, shared: Shared) -> Self {
        let claiming = shared
            .tailnet
            .iter()
            .flat_map(|t| t.machines.values())
            .filter(|m| m.claims)
            .map(|m| m.node.clone());
        Self {
            claims: Desk::new(shared.claims, claiming),
            tailnet: shared.tailnet,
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
        }
    }

    /// The claims' desk, for its report.
    pub(crate) const fn claims(&self) -> &Desk {
        &self.claims
    }

    #[cfg(test)]
    pub(crate) fn bodies_free(&self) -> usize {
        self.bodies.available_permits()
    }

    /// Whether no request holds anything of the claims' own.
    #[cfg(test)]
    pub(crate) fn claims_idle(&self) -> bool {
        self.claims.idle()
    }

    /// Answers one request. `conn` learns what it becomes: a subscription
    /// stream ([`crate::subscribe`]) or a claims request.
    pub(crate) async fn handle(&self, req: Request, conn: &Conn, listener: Listener) -> Reply {
        let deadline = Instant::now() + REQUEST_BUDGET;
        let Caller { who, via, names } = match self.caller(&req, conn, listener, deadline).await {
            Ok(caller) => caller,
            Err(res) => return Ok(res),
        };
        if let Some(r) = subscribe::route(req.method(), req.uri().path()) {
            if who == Principal::Ntfy {
                return Ok(subscribe::handle(
                    &self.outbox,
                    r,
                    &req,
                    &self.stop,
                    conn.streaming(),
                    &self.streams,
                ));
            }
            return Ok(self
                .refuse_path(who, req.uri().path(), conn, deadline)
                .await);
        }
        // A machine has paths of its own, and only a machine has them.
        if let Principal::Machine(_) = &who {
            return self.machine(who, &via, req, conn, deadline).await;
        }
        let endpoint = route(req.method(), req.uri().path());
        let (host, endpoint) = match (who, endpoint) {
            (Principal::Host(h), Some(e)) => (h, e),
            (who, _) => {
                return Ok(self
                    .refuse_path(who, req.uri().path(), conn, deadline)
                    .await);
            }
        };
        if declared(&req).is_some_and(|n| n > BODY_MAX as u64) {
            return Ok(too_large(BODY_MAX));
        }
        let admission = deadline.min(Instant::now() + ADMIT);
        // A node admitted to enroll holds its slots by its stable ID.
        let gate = match &via {
            Via::Provisional(id) => format!("{PROVISIONAL}{id}"),
            Via::Token | Via::Node(_) => host.clone(),
        };
        let host_bodies = self.host_body_gate(&gate).await;
        let Some(permits) =
            acquire_body_slots(Arc::clone(&self.bodies), host_bodies, admission).await
        else {
            return Ok(status(StatusCode::SERVICE_UNAVAILABLE));
        };
        let Some(body) = read_body(req.into_body(), BODY_MAX, deadline).await? else {
            return Ok(too_large(BODY_MAX));
        };
        let map = match crate::json::parse_object(&body) {
            Ok(m) => m,
            Err(why) => return Ok(refusal(StatusCode::BAD_REQUEST, why)),
        };
        if let Some(record) = claim_refusal(&via, &host, endpoint, &names, map.get("host")) {
            drop(map);
            drop(body);
            drop(permits);
            self.record(record, conn, deadline).await;
            return Ok(status(StatusCode::FORBIDDEN));
        }
        // The authenticated host decides which staff list and host-scoped
        // rules apply; the body's `host` was checked against it above.
        let rules = self
            .rules
            .for_host(&crate::config::HostKey::from_name(&host));
        let prepared = content::prepare(endpoint, &map, &rules);
        drop(map);
        let (writer_reply, answer) = oneshot::channel();
        let cmd = Command::Post {
            host,
            endpoint,
            body,
            prepared,
            via,
            permits,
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

    /// A request of a machine: a note, or one of the claims' if its pin
    /// allows them. Anything else is a path refusal, which alerts; nothing
    /// the claims answer does.
    async fn machine(
        &self,
        who: Principal,
        via: &Via,
        req: Request,
        conn: &Conn,
        deadline: Instant,
    ) -> Reply {
        let path = req.uri().path();
        if let Via::Node(node) = via
            && let Some(machine) = self.tailnet.as_ref().and_then(|t| t.machines.get(node))
        {
            if is_note(req.method(), path) {
                return self.note(machine.clone(), req, deadline).await;
            }
            if let Some(route) = claims::http::route(req.method(), path)
                && machine.claims
            {
                let who = claims::Actor::new(&machine.node, &machine.name);
                let stopping = *self.stop.borrow();
                let asked =
                    self.claims
                        .serve((route, &machine.node, who), req, conn, deadline, stopping);
                return asked.await;
            }
        }
        Ok(self.refuse_path(who, path, conn, deadline).await)
    }

    /// `POST /v1/note` from a machine (`reference/protocol.md`, "Machines and
    /// notes"): the body is admitted and read as a post's is, then checked
    /// whole; one that does not conform is refused with a 400 and stored
    /// nowhere. A conforming note goes to the writer, which stores and
    /// publishes it, or answers a retry, a conflict or a spent budget.
    async fn note(
        &self,
        machine: crate::config::Machine,
        req: Request,
        deadline: Instant,
    ) -> Reply {
        if declared(&req).is_some_and(|n| n > BODY_MAX as u64) {
            return Ok(too_large(BODY_MAX));
        }
        let admission = deadline.min(Instant::now() + ADMIT);
        let gate = self
            .host_body_gate(&format!("{MACHINE}{}", machine.key))
            .await;
        let Some(permits) = acquire_body_slots(Arc::clone(&self.bodies), gate, admission).await
        else {
            return Ok(status(StatusCode::SERVICE_UNAVAILABLE));
        };
        let Some(body) = read_body(req.into_body(), BODY_MAX, deadline).await? else {
            return Ok(too_large(BODY_MAX));
        };
        let map = match crate::json::parse_object(&body) {
            Ok(m) => m,
            Err(why) => return Ok(refusal(StatusCode::BAD_REQUEST, why)),
        };
        let note = match crate::note::read(&map) {
            Ok(note) => note,
            Err(why) => return Ok(refusal(StatusCode::BAD_REQUEST, &why)),
        };
        drop(map);
        let (writer_reply, answer) = oneshot::channel();
        let cmd = Command::Note {
            machine,
            body,
            note,
            permits,
            reply: writer_reply,
        };
        if !matches!(
            timeout_at(deadline.min(Instant::now() + ADMIT), self.writer.send(cmd)).await,
            Ok(Ok(()))
        ) {
            return Ok(status(StatusCode::SERVICE_UNAVAILABLE));
        }
        let answer = match timeout_at(deadline, answer).await {
            Ok(Ok(a)) => a,
            Ok(Err(_)) | Err(_) => Answer::Unavailable,
        };
        Ok(match answer {
            Answer::Stored { id, .. } => respond(StatusCode::OK, &json!({"ok": true, "id": id})),
            Answer::Conflict => refusal(
                StatusCode::CONFLICT,
                "this id was stored with a different note",
            ),
            Answer::Busy => refusal(
                StatusCode::TOO_MANY_REQUESTS,
                // Older than the word machine; a deployed answer, so kept.
                "the agent has published its 100 notes for the last 24 hours",
            ),
            Answer::TooLarge => refusal(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the note is too large to store",
            ),
            Answer::Refused(_) | Answer::Forbidden(_) | Answer::Unavailable => {
                status(StatusCode::SERVICE_UNAVAILABLE)
            }
        })
    }

    /// Step 1 on either listener. A node admitted to enroll is no host
    /// yet: on a path it may not use it is refused by its stable ID.
    async fn caller(
        &self,
        req: &Request,
        conn: &Conn,
        listener: Listener,
        deadline: Instant,
    ) -> Result<Caller, Response> {
        let caller = match listener {
            Listener::Public => self.token(req).map(|who| Caller {
                who,
                via: Via::Token,
                names: Vec::new(),
            }),
            Listener::Tailnet(peer) => {
                let authorization = req.headers().contains_key(AUTHORIZATION);
                self.peer(peer, authorization, conn, deadline).await
            }
        }?;
        if let Via::Provisional(id) = &caller.via
            && route(req.method(), req.uri().path()).is_none()
        {
            self.record(
                Record::PeerRefused {
                    peer: Principal::Node(id.clone()),
                    why: PeerRefusal::Path,
                    name: None,
                },
                conn,
                deadline,
            )
            .await;
            return Err(status(StatusCode::FORBIDDEN));
        }
        Ok(caller)
    }

    /// One gate per authenticated host. An accepted post keeps it until the
    /// writer has finished with the body's bytes.
    async fn host_body_gate(&self, host: &str) -> Arc<Semaphore> {
        let mut by_host = self.host_bodies.lock().await;
        // A node admitted to enroll keeps its gate only while a request
        // of its holds it, so distinct node IDs never pile up here.
        by_host.retain(|k, gate| !k.starts_with(PROVISIONAL) || Arc::strong_count(gate) > 1);
        Arc::clone(
            by_host
                .entry(host.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(BODIES_PER_HOST))),
        )
    }

    /// Step 1 on the public listener: the principal whose token the
    /// request carries, else 401, counted, not alerted.
    fn token(&self, req: &Request) -> Result<Principal, Response> {
        self.auth.identify(req.headers()).ok_or_else(|| {
            self.unauthorized
                .note(req.method(), req.uri().path(), req.headers());
            let mut res = status(StatusCode::UNAUTHORIZED);
            res.headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            res
        })
    }

    /// Step 1 on the tailnet listener: who tailscaled says `peer` is. The
    /// config alone refuses a request carrying `Authorization` and a
    /// forgotten node; the writer then stores the node's class observation
    /// if it changed and says who it is: a pinned or enrolled host, a node
    /// admitted to enroll, or a refusal it stored (403, alerted, keyed by
    /// stable ID, or by address where there is no node). A lookup with no
    /// usable answer is 503 with nothing stored. The lookup comes first even
    /// for a request carrying `Authorization`, so that refusal is keyed by
    /// the node too.
    async fn peer(
        &self,
        peer: std::net::SocketAddr,
        authorization: bool,
        conn: &Conn,
        deadline: Instant,
    ) -> Result<Caller, Response> {
        // Only a server that bound a tailnet listener calls this, and it
        // binds one only from a [tailnet] table.
        let Some(t) = &self.tailnet else {
            return Err(status(StatusCode::SERVICE_UNAVAILABLE));
        };
        let lookup = tailnet::whois(&t.config.socket, peer).await;
        t.health.looked_up(&lookup);
        let (peer, why, name) = match lookup {
            tailnet::Lookup::Failed(why) => {
                if let Some(held) = t.failing.admit() {
                    let count = held + 1;
                    crate::log::warning!(
                        "ingress",
                        "{count} tailnet peer lookups failed (latest: {why}); answered 503"
                    );
                }
                return Err(status(StatusCode::SERVICE_UNAVAILABLE));
            }
            tailnet::Lookup::NotNode => (
                Principal::Address(tailnet::canonical(peer.ip())),
                PeerRefusal::NotNode,
                None,
            ),
            tailnet::Lookup::Node(node) => {
                let tailnet::Node {
                    stable_id,
                    name,
                    tags,
                    os,
                    login,
                } = *node;
                if authorization {
                    (Principal::Node(stable_id), PeerRefusal::Authorization, name)
                } else if let Some(machine) = t.machines.get(&stable_id) {
                    // A machine before any host rule: `forget` retires a
                    // node as a host, and a machine is never one.
                    return Ok(Caller {
                        who: Principal::Machine(machine.key.clone()),
                        via: Via::Node(stable_id),
                        names: Vec::new(),
                    });
                } else if t.config.forget.contains(&stable_id) {
                    (Principal::Node(stable_id), PeerRefusal::Forgotten, name)
                } else {
                    let seen =
                        crate::identity::resolve(&t.config, &tags, os.as_deref(), login.as_deref());
                    let admission = Admission {
                        pin: t.pins.get(&stable_id).cloned(),
                        node: stable_id,
                        name,
                        seen,
                        os,
                    };
                    return self.admit(admission, deadline).await;
                }
            }
        };
        self.record(Record::PeerRefused { peer, why, name }, conn, deadline)
            .await;
        Err(status(StatusCode::FORBIDDEN))
    }

    /// Asks the writer who an identified node is.
    async fn admit(&self, admission: Admission, deadline: Instant) -> Result<Caller, Response> {
        let node = admission.node.clone();
        let (reply, answer) = oneshot::channel();
        let sent = timeout_at(
            deadline.min(Instant::now() + ADMIT),
            self.writer.send(Command::Admit { admission, reply }),
        );
        if !matches!(sent.await, Ok(Ok(()))) {
            return Err(status(StatusCode::SERVICE_UNAVAILABLE));
        }
        let admitted = match timeout_at(deadline, answer).await {
            Ok(Ok(a)) => a,
            Ok(Err(_)) | Err(_) => Admitted::Unavailable,
        };
        match admitted {
            Admitted::Host { key, names } => Ok(Caller {
                who: Principal::Host(key),
                via: Via::Node(node),
                names,
            }),
            Admitted::Provisional { key } => Ok(Caller {
                who: Principal::Host(key.clone()),
                via: Via::Provisional(node),
                names: vec![key],
            }),
            Admitted::Refused(recorded) => {
                if !recorded {
                    crate::log::error!("ingress", "a tailnet refusal went unrecorded");
                    self.store.lose_refusal();
                }
                Err(status(StatusCode::FORBIDDEN))
            }
            Admitted::Unavailable => Err(status(StatusCode::SERVICE_UNAVAILABLE)),
        }
    }

    async fn refuse_path(
        &self,
        who: Principal,
        path: &str,
        conn: &Conn,
        deadline: Instant,
    ) -> Response {
        self.record(
            Record::PathRefused(who, Some(path.to_owned())),
            conn,
            deadline,
        )
        .await;
        status(StatusCode::FORBIDDEN)
    }

    /// Records a refusal; the 403 stands whatever becomes of it. In a task
    /// of its own: a client that leaves ends its request, and must neither
    /// stop the refusal from being stored nor hide that it was not. The task
    /// has a share of the connection's general permit from before it is
    /// spawned until the outcome is known and told. So shutdown drains it like
    /// the request it came from, before it stops the writer, and refusals
    /// under way are bounded by the connection pool even if no client stays.
    async fn record(&self, record: Record, conn: &Conn, deadline: Instant) {
        let general = conn.general();
        if general.is_none() {
            // Nothing that leaves the pool is refused afterwards.
            crate::log::error!(
                "ingress",
                "a refusal came after its connection left the general pool; a shutdown may lose it"
            );
        }
        let writer = self.writer.clone();
        let store = Arc::clone(&self.store);
        let recording = tokio::spawn(async move {
            record_refusal(writer, store, record, deadline).await;
            drop(general);
        });
        // An error is the runtime ending, or a panic that was told.
        drop(recording.await);
    }

    fn render(&self, endpoint: Endpoint, answer: Answer) -> Response {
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
            // A note's answers; a post never gets one.
            Answer::Unavailable | Answer::Conflict | Answer::Busy => {
                status(StatusCode::SERVICE_UNAVAILABLE)
            }
            Answer::Forbidden(recorded) => {
                if !recorded {
                    self.store.lose_refusal();
                }
                status(StatusCode::FORBIDDEN)
            }
        }
    }

    /// Store, refusal and delivery problems in the contract's heartbeat
    /// answer, evaluated now.
    /// Evaluation has no separate failure: alerts are decided and published
    /// inside the commit. If the writer stops answering, ingress returns
    /// 503 when its wait expires even if the client has already given up.
    fn problems(&self) -> Vec<&'static str> {
        let mut p = self.store.problems();
        p.extend(self.outbox.problems());
        if let Some(t) = &self.tailnet {
            p.extend(t.health.problems());
        }
        p
    }
}

/// [`Ingest::record`]'s work; `store` is told if the refusal went unrecorded.
async fn record_refusal(
    writer: mpsc::Sender<Command>,
    store: Arc<StoreHealth>,
    record: Record,
    deadline: Instant,
) {
    let (done, recorded) = oneshot::channel();
    let sent = timeout_at(
        deadline.min(Instant::now() + ADMIT),
        writer.send(Command::Refusal { record, done }),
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
    store.lose_refusal();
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

/// The length a request's headers give its body.
pub(crate) fn declared(req: &Request) -> Option<u64> {
    req.headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

/// The whole body, or `None` if it is over `limit` bytes. A body that breaks
/// off or takes too long drops the connection.
pub(crate) async fn read_body(
    body: Incoming,
    limit: usize,
    deadline: Instant,
) -> Result<Option<Vec<u8>>, Dropped> {
    match timeout_at(deadline, body.collect(limit)).await {
        Ok(Ok(body)) => Ok(body),
        Ok(Err(error)) => Err(Dropped::BodyRead(Box::new(error))),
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
) -> Option<BodySlots> {
    let host_permit = timeout_at(deadline, host_bodies.acquire_owned())
        .await
        .ok()?
        .ok()?;
    // timeout_at can return a permit when both it and the timer are
    // ready. Check each grant against the same admission deadline.
    if Instant::now() >= deadline {
        return None;
    }
    let body_permit = timeout_at(deadline, bodies.acquire_owned())
        .await
        .ok()?
        .ok()?;
    (Instant::now() < deadline).then_some((host_permit, body_permit))
}

/// Step 4's refusal, if the body's `host` is not the caller's: a node may
/// name its host by any name it is accepted under, and a node admitted to
/// enroll that names another is refused by its stable ID. A node's earlier
/// name is no other host's here even once a pin gave it to another node
/// ([`crate::identity::Identities::names`]): the post is filed under `host`,
/// the node's own, whatever it names.
fn claim_refusal(
    via: &Via,
    host: &str,
    endpoint: Endpoint,
    names: &[String],
    claimed: Option<&Value>,
) -> Option<Record> {
    if names.iter().any(|n| check_host(n, claimed).is_ok()) {
        return None;
    }
    let claimed = check_host(host, claimed).err()?;
    Some(match via {
        Via::Provisional(id) => Record::PeerRefused {
            peer: Principal::Node(id.clone()),
            why: PeerRefusal::OtherName,
            name: None,
        },
        Via::Token | Via::Node(_) => Record::HostRefused {
            host: host.to_owned(),
            endpoint,
            claimed,
        },
    })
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

pub(crate) fn status(code: StatusCode) -> Response {
    let mut res = Response::new(full(Vec::new()));
    *res.status_mut() = code;
    res
}

pub(crate) fn respond(code: StatusCode, body: &Value) -> Response {
    let mut res = Response::new(full(body.to_string()));
    *res.status_mut() = code;
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

/// kvakk's refusal body, sent with every 400 and 413 it answers.
pub(crate) fn refusal(code: StatusCode, why: &str) -> Response {
    respond(code, &json!({"ok": false, "refused": why}))
}

pub(crate) fn too_large(limit: usize) -> Response {
    let why = if limit.is_multiple_of(crate::contract::MIB) {
        format!("the body is over {} MiB", limit / crate::contract::MIB)
    } else {
        format!("the body is over {limit} bytes")
    };
    refusal(StatusCode::PAYLOAD_TOO_LARGE, &why)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{contract::health_problem, rules::Class};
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
                tailnet: None,
                claims: None,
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
        request_on(ingest, raw, Listener::Public)
    }

    fn request_on(
        ingest: &Arc<Ingest>,
        raw: Vec<u8>,
        listener: Listener,
    ) -> tokio::task::JoinHandle<(String, Instant)> {
        let (mut client, server): (DuplexStream, DuplexStream) = tokio::io::duplex(1 << 16);
        let ingest = Arc::clone(ingest);
        drop(tokio::spawn(async move {
            let handler = move |req| {
                let ingest = Arc::clone(&ingest);
                async move { ingest.handle(req, &Conn::alone(), listener).await }
            };
            let (_stop, stopping) = watch::channel(false);
            let headers = Duration::from_secs(30);
            drop(crate::exchange::serve(server, headers, stopping, handler).await);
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
    async fn late_body_permits_never_reach_the_writer() {
        let (ingest, rx, _stop) = fixture("ingest-late-permits", 1);
        let host = ingest.host_body_gate(HOSTS[0]).await;
        for gate in [&host, &ingest.bodies] {
            let (mut client, server) = tokio::io::duplex(4096);
            client.write_all(&post(0, None)).await.expect("post");
            let receiver = Arc::clone(&ingest);
            let pool = Arc::clone(gate);
            let handler = move |req| {
                let receiver = Arc::clone(&receiver);
                let count = u32::try_from(pool.available_permits()).expect("pool size");
                let held = Arc::clone(&pool)
                    .try_acquire_many_owned(count)
                    .expect("fill pool");
                async move {
                    let conn = Conn::alone();
                    let request = receiver.handle(req, &conn, Listener::Public);
                    tokio::pin!(request);
                    tokio::select! {
                        biased;
                        _ = &mut request => panic!("admitted while full"),
                        () = std::future::ready(()) => {}
                    }
                    tokio::time::advance(ADMIT + Duration::from_secs(1)).await;
                    drop(held);
                    request.await
                }
            };
            let (_stop, stopping) = watch::channel(false);
            drop(crate::exchange::serve(server, REQUEST_BUDGET, stopping, handler).await);
            let mut response = String::new();
            client.read_to_string(&mut response).await.expect("answer");
            assert_eq!(status_of(&response), "503");
            assert!(rx.is_empty());
            assert_eq!(host.available_permits(), BODIES_PER_HOST);
            assert_eq!(ingest.bodies.available_permits(), BODIES);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn full_writer_queue_answers_503_at_admit() {
        let (ingest, rx, _stop) = fixture("ingest-full-queue", 1);
        fill(&ingest);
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
        // Held, with its reply sender and permits, through the deadline.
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
        let Command::Post { reply, permits, .. } = next(&mut rx).await else {
            panic!("post expected");
        };
        drop(permits);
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
        let Command::Post { reply, permits, .. } = a else {
            panic!("post expected");
        };
        drop(permits);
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

    /// Leaves no room in a writer queue one deep.
    pub(crate) fn fill(ingest: &Ingest) {
        ingest
            .writer
            .try_send(Command::Tick)
            .expect("fill the queue");
    }

    pub(crate) fn refusal_is_lost(ingest: &Ingest) -> bool {
        ingest.store.refusal_is_lost()
    }

    /// A request `raw_token` may not make: a path refusal for the ntfy token.
    pub(crate) fn refused(raw_token: &str) -> Vec<u8> {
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
        assert!(!ingest.store.refusal_is_lost());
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
        assert!(ingest.store.refusal_is_lost());
        assert!(ingest.problems().contains(&health_problem::REFUSAL));
    }

    /// A refusal that never entered the queue is lost at the admission bound.
    #[tokio::test(start_paused = true)]
    async fn unqueued_refusal_degrades_health() {
        let (ingest, _rx, _stop) = fixture("ingest-refusal-unqueued", 1);
        fill(&ingest);
        let start = Instant::now();
        let (response, at) = request(&ingest, refused(&ntfy_token()))
            .await
            .expect("task");
        assert_eq!(status_of(&response), "403");
        assert_eq!(at - start, ADMIT);
        assert!(ingest.store.refusal_is_lost());
    }

    /// A fake tailscaled at `socket` answering every lookup with `status`
    /// and `body`, and the requests it saw.
    fn tailscaled(
        socket: &std::path::Path,
        status: &'static str,
        body: String,
    ) -> Arc<std::sync::Mutex<Vec<String>>> {
        let listener = tokio::net::UnixListener::bind(socket).expect("bind socket");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        drop(tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                log.lock()
                    .expect("log")
                    .push(String::from_utf8_lossy(&request).into_owned());
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(stream.write_all(response.as_bytes()).await);
            }
        }));
        seen
    }

    const PINNED: &str = "nPinned1CNTRL";

    /// An ingest with a tailnet listener whose socket is `dir/ts.sock`:
    /// host `h0` has a token, `h1` is pinned to [`PINNED`] with none.
    fn tailnet_fixture(
        name: &str,
    ) -> (
        Arc<Ingest>,
        mpsc::Receiver<Command>,
        std::path::PathBuf,
        Arc<tailnet::Health>,
    ) {
        let dir = crate::journal::tests::dir(name);
        let socket = dir.join("ts.sock");
        let text = format!(
            "[tailnet]\nlisten = \"100.64.0.1:8443\"\nsocket = \"{}\"\n\
             [[host]]\nname = \"h0\"\ntoken = \"{}\"\n\
             [[host]]\nname = \"h1\"\nnode = \"{PINNED}\"\n\
             [ntfy]\ntoken = \"{}\"\n",
            socket.display(),
            token(0),
            ntfy_token()
        );
        let path = dir.join("config.toml");
        std::fs::write(&path, text).expect("write config");
        let Ok(crate::config::Mode::Receiver(config)) = crate::config::Mode::load(&path) else {
            panic!("not a receiver config");
        };
        let (writer, rx) = mpsc::channel(4);
        let (_stop_tx, stop) = watch::channel(false);
        let health = Arc::new(tailnet::Health::new());
        health.bound(true);
        let ingest = Ingest::new(
            Auth::new(&config),
            Shared {
                unauthorized: Arc::new(Unauthorized::default()),
                writer,
                health: Arc::new(StoreHealth::default()),
                outbox: Arc::new(Outbox::default()),
                stop,
                rules: SiteRules::default(),
                tailnet: Some(Tailnet {
                    config: config.tailnet().expect("tailnet").clone(),
                    pins: [(
                        PINNED.to_owned(),
                        ("h1".to_owned(), crate::rules::Class::Server),
                    )]
                    .into_iter()
                    .collect(),
                    machines: HashMap::new(),
                    health: Arc::clone(&health),
                    failing: crate::log::Throttle::new(Duration::from_secs(60)),
                }),
                claims: None,
            },
        );
        (Arc::new(ingest), rx, socket, health)
    }

    fn whois_answer(id: &str) -> String {
        format!(
            r#"{{"Node":{{"StableID":"{id}","Name":"box.tail-net.ts.net.","Addresses":["100.64.0.7/32"]}},"UserProfile":{{}}}}"#
        )
    }

    /// A heartbeat for `host` with no Authorization, or with one.
    fn tailnet_post(host: &str, authorization: bool) -> Vec<u8> {
        let body = format!(r#"{{"host":"{host}"}}"#);
        let auth = if authorization {
            "Authorization: Bearer x\r\n"
        } else {
            ""
        };
        format!(
            "POST /v1/heartbeat HTTP/1.1\r\nHost: kvakk\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn peer() -> Listener {
        Listener::Tailnet("100.64.0.7:41641".parse().expect("addr"))
    }

    /// A pinned node posts as its host, with no token, and its lookup asked
    /// tailscaled about the connection's own address.
    #[tokio::test]
    async fn a_pinned_node_posts_as_its_host() {
        let (ingest, mut rx, socket, _health) = tailnet_fixture("ingest-tailnet-pinned");
        let seen = tailscaled(&socket, "200 OK", whois_answer(PINNED));
        let task = request_on(&ingest, tailnet_post("H1", false), peer());
        let admission = admit(&mut rx, pinned_host()).await;
        assert_eq!(admission.pin, Some(("h1".to_owned(), Class::Server)));
        let Command::Post {
            host,
            via,
            reply,
            permits,
            ..
        } = next(&mut rx).await
        else {
            panic!("post expected");
        };
        assert_eq!(host, "h1");
        assert!(matches!(via, Via::Node(ref id) if id == PINNED));
        drop(permits);
        drop(reply.send(Answer::Stored {
            id: "a".to_owned(),
            counts: None,
            mail_open: Vec::new(),
        }));
        let (response, _) = task.await.expect("task");
        assert_eq!(status_of(&response), "200");
        let seen = seen.lock().expect("seen");
        assert!(
            seen[0].starts_with("GET /localapi/v0/whois?addr=100.64.0.7%3A41641 "),
            "{seen:?}"
        );
    }

    /// The pinned node's post naming another host is refused at step 4,
    /// as a token's is.
    #[tokio::test]
    async fn a_pinned_node_claiming_another_host_is_refused() {
        let (ingest, mut rx, socket, _health) = tailnet_fixture("ingest-tailnet-claim");
        drop(tailscaled(&socket, "200 OK", whois_answer(PINNED)));
        let task = request_on(&ingest, tailnet_post("h0", false), peer());
        admit(&mut rx, pinned_host()).await;
        let Command::Refusal { record, done } = next(&mut rx).await else {
            panic!("refusal expected");
        };
        assert!(matches!(record, Record::HostRefused { ref host, .. } if host == "h1"));
        done.send(()).ok();
        let (response, _) = task.await.expect("task");
        assert_eq!(status_of(&response), "403");
    }

    /// A node may name its host by any name the writer accepts it under, one
    /// another node has now included, and the post is its own host's.
    #[tokio::test]
    async fn a_node_naming_an_earlier_name_posts_as_its_host() {
        let (ingest, mut rx, socket, _health) = tailnet_fixture("ingest-tailnet-earlier");
        drop(tailscaled(&socket, "200 OK", whois_answer(PINNED)));
        let task = request_on(&ingest, tailnet_post("h0", false), peer());
        let renamed = Admitted::Host {
            key: "h1".to_owned(),
            names: vec!["h1".to_owned(), "h0".to_owned()],
        };
        admit(&mut rx, renamed).await;
        let Command::Post {
            host, via, reply, ..
        } = next(&mut rx).await
        else {
            panic!("post expected");
        };
        assert_eq!(host, "h1");
        assert!(matches!(via, Via::Node(ref id) if id == PINNED));
        drop(reply.send(Answer::Unavailable));
        let (response, _) = task.await.expect("task");
        assert_eq!(status_of(&response), "503");
    }

    fn pinned_host() -> Admitted {
        Admitted::Host {
            key: "h1".to_owned(),
            names: vec!["h1".to_owned()],
        }
    }

    /// Answers the writer's admission of a node with `answer`, giving
    /// back what ingest asked.
    async fn admit(rx: &mut mpsc::Receiver<Command>, answer: Admitted) -> Admission {
        let Command::Admit { admission, reply } = next(rx).await else {
            panic!("admission expected");
        };
        drop(reply.send(answer));
        admission
    }

    /// An unpinned node is admitted by the writer: refused there, or let
    /// through to enroll under its name, which its post must claim.
    #[tokio::test]
    async fn an_unpinned_node_is_admitted_by_the_writer() {
        let (ingest, mut rx, socket, _health) = tailnet_fixture("ingest-tailnet-unpinned");
        drop(tailscaled(&socket, "200 OK", whois_answer("nOther1CNTRL")));
        let task = request_on(&ingest, tailnet_post("box", false), peer());
        let a = admit(&mut rx, Admitted::Refused(true)).await;
        assert_eq!(
            (a.pin, a.name.as_deref()),
            (None, Some("box.tail-net.ts.net"))
        );
        let (response, _) = task.await.expect("task");
        assert_eq!(status_of(&response), "403");
        assert!(!ingest.problems().contains(&health_problem::REFUSAL));

        std::fs::remove_file(&socket).expect("remove socket");
        drop(tailscaled(&socket, "200 OK", whois_answer("nOther1CNTRL")));
        let task = request_on(&ingest, tailnet_post("box", false), peer());
        let provisional = Admitted::Provisional {
            key: "box".to_owned(),
        };
        admit(&mut rx, provisional).await;
        let Command::Post {
            host, via, reply, ..
        } = next(&mut rx).await
        else {
            panic!("post expected");
        };
        assert_eq!(host, "box");
        assert!(matches!(via, Via::Provisional(ref id) if id == "nOther1CNTRL"));
        drop(reply.send(Answer::Forbidden(false)));
        let (response, _) = task.await.expect("task");
        assert_eq!(status_of(&response), "403");
        assert!(ingest.problems().contains(&health_problem::REFUSAL));

        // Claiming another host, it is refused by its stable ID.
        std::fs::remove_file(&socket).expect("remove socket");
        drop(tailscaled(&socket, "200 OK", whois_answer("nOther1CNTRL")));
        let task = request_on(&ingest, tailnet_post("h1", false), peer());
        admit(
            &mut rx,
            Admitted::Provisional {
                key: "box".to_owned(),
            },
        )
        .await;
        let Command::Refusal { record, done } = next(&mut rx).await else {
            panic!("refusal expected");
        };
        assert!(matches!(
            record,
            Record::PeerRefused {
                why: PeerRefusal::OtherName,
                ..
            }
        ));
        done.send(()).ok();
        let (response, _) = task.await.expect("task");
        assert_eq!(status_of(&response), "403");
    }

    /// Refusals at step 1 the config alone decides: a request carrying
    /// Authorization by stable ID, a peer that is no node by address.
    #[tokio::test]
    async fn refused_peers_are_stored_by_node_or_address() {
        let cases = [
            ("200 OK", PINNED, true, PeerRefusal::Authorization),
            ("404 Not Found", PINNED, false, PeerRefusal::NotNode),
        ];
        for (i, (status, id, authorization, expected)) in cases.into_iter().enumerate() {
            let (ingest, mut rx, socket, health) =
                tailnet_fixture(&format!("ingest-tailnet-refused-{i}"));
            drop(tailscaled(&socket, status, whois_answer(id)));
            let task = request_on(&ingest, tailnet_post("h1", authorization), peer());
            let Command::Refusal { record, done } = next(&mut rx).await else {
                panic!("refusal expected");
            };
            let Record::PeerRefused { peer, why, .. } = record else {
                panic!("peer refusal expected");
            };
            assert_eq!(why, expected);
            let expected_peer = if expected == PeerRefusal::NotNode {
                Principal::Address("100.64.0.7".parse().expect("ip"))
            } else {
                Principal::Node(id.to_owned())
            };
            assert_eq!(peer, expected_peer);
            done.send(()).ok();
            let (response, _) = task.await.expect("task");
            assert_eq!(status_of(&response), "403");
            // A definitive answer, not-found included, keeps health.
            assert!(health.problems().is_empty());
        }
    }

    /// No tailscaled, or one refusing kvakk: 503, nothing stored, and
    /// health says peers cannot be identified until a lookup answers.
    #[tokio::test]
    async fn a_failed_lookup_answers_503_and_degrades_health() {
        let (ingest, rx, socket, health) = tailnet_fixture("ingest-tailnet-down");
        let (response, _) = request_on(&ingest, tailnet_post("h1", false), peer())
            .await
            .expect("task");
        assert_eq!(status_of(&response), "503");
        assert!(rx.is_empty());
        assert!(ingest.problems().contains(&health_problem::TAILNET_LOOKUP));
        drop(tailscaled(&socket, "403 Forbidden", String::new()));
        let (response, _) = request_on(&ingest, tailnet_post("h1", false), peer())
            .await
            .expect("task");
        assert_eq!(status_of(&response), "503");
        assert!(rx.is_empty());
        assert_eq!(health.problems(), vec![health_problem::TAILNET_LOOKUP]);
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
