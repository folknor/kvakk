//! The part of ntfy's subscription API the official Android app uses
//! (R1, R6), on the one topic [`TOPIC`], for the ntfy token only:
//!
//! - `GET /alerts/json`: a stream of newline-delimited JSON, an `open`
//!   event first, then messages, a `keepalive` after [`KEEPALIVE`] idle; with `poll=1`,
//!   the retained messages at once.
//! - `GET /alerts/ws`: the same as WebSocket text frames (the app's
//!   default connection).
//! - `GET /alerts/auth`: `{"success":true}`, the app's credential check.
//!
//! `since` is a message id, `all`, `none` or Unix seconds. Unlike ntfy,
//! `none` (and no `since`) replays everything retained: the app sends
//! `none` on a live reconnect when it has saved no id yet, and the app drops
//! ids it already has. A known id replays from a margin before it
//! ([`crate::publish`]).
//!
//! Each subscriber reads the shared log at its own position through a
//! handoff queue of [`HANDOFF`] lines. A WebSocket whose pong is late gives
//! back its slot, a JSON stream ends after [`LIFETIME`], and the app
//! reconnects either way. A missed [`WRITE`] or handoff deadline and lag
//! behind the log show in kvakk's health. On shutdown the JSON feed
//! ends and the server drops connections still carrying a live JSON body
//! ([`crate::server`]).
//!
//! kvakk never sends a WebSocket Close and ends no WebSocket it can keep.
//! The app does not answer a Close and does not notice it: it stays
//! "connected", without a stream, until a ping of its own fails, minutes of
//! waking time later. It does notice a dropped connection, but sets the alarm
//! that reconnects it with Android's `setExact`, which a dozing phone can
//! hold back for an hour or more, whatever its battery setting, and it shows
//! nothing meanwhile. So every end kvakk causes risks a long silence.

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{
    Method, StatusCode,
    header::{CONTENT_TYPE, HeaderValue, SEC_WEBSOCKET_ACCEPT},
};
use serde_json::json;
use straumr_ws::{
    AcceptPolicy, Connection, Message, ServerHandshake, frame::ControlPayload, tokio::WebSocket,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::{self, Instant};

use crate::{
    exchange::{Body, Lines, Request, Response, full},
    publish::{EventKind, Outbox, Since, Subscriber, TOPIC},
    shutdown,
};

/// How long a stream goes without handing off a line before a keepalive.
/// It relies on Caddy and NAT idle timeouts being longer. The receiver host must
/// stay awake to maintain this interval, since its monotonic clock excludes suspend.
const KEEPALIVE: Duration = Duration::from_secs(45);
/// WebSocket ping interval.
const PROBE: Duration = Duration::from_secs(30);
/// How long a WebSocket's oldest unanswered ping may wait for a pong, to it
/// or to a later one. A path that would carry the end of the stream to the
/// phone would usually carry the pong, so ending it sooner gains little and
/// turns a short radio gap into a reconnect the phone may hold back for long
/// (above).
const PONG: Duration = Duration::from_secs(2 * crate::time::SECONDS_PER_MINUTE.unsigned_abs());
/// How long one line may take to be taken off the handoff queue, and one
/// WebSocket send or flush to finish.
pub(crate) const WRITE: Duration = Duration::from_secs(60);
/// How long a JSON stream lasts before kvakk ends it.
const LIFETIME: Duration = Duration::from_secs(10 * crate::time::SECONDS_PER_MINUTE.unsigned_abs());
/// The capacity of the queue between a subscription's feed and its
/// connection. It bounds only the queue: the feed can hold the next line
/// while this is full, and the connection can hold one it has taken.
const HANDOFF: usize = 1;

/// One line on its way to a connection.
pub(crate) struct Line {
    pub(crate) bytes: Bytes,
    /// The publication's position in the log; none for an event of the
    /// stream's own.
    at: Option<u64>,
}

impl Line {
    /// A line that is no publication.
    pub(crate) const fn event(bytes: Bytes) -> Self {
        Self { bytes, at: None }
    }
}

/// What shows that a stream handed a publication on ([`Outbox::handed`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Receipt {
    /// Its line went to the connection: all a JSON stream can show.
    Handoff,
    /// A pong to a ping sent after its line, which [`relay`] waits for. The
    /// app reads frames in order and passes each message on before it reads
    /// the next, so it has read the line.
    Pong,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Json,
    Ws,
    Auth,
}

/// A subscription path. The method is part of the path, as on the ingest
/// paths: anything but `GET` is a path the ntfy token may not use.
/// These three are every request the official Android app makes for the
/// single `alerts` subscription; it probes no `/v1/` path, so nothing
/// else needs serving to keep its use of the token from alerting.
pub(crate) fn route(method: &Method, path: &str) -> Option<Route> {
    if method != Method::GET {
        return None;
    }
    let rest = path.strip_prefix('/')?.strip_prefix(TOPIC)?;
    match rest {
        "/json" => Some(Route::Json),
        "/ws" => Some(Route::Ws),
        "/auth" => Some(Route::Auth),
        _ => None,
    }
}

/// Live JSON streams open at once, each holding one permit of the semaphore
/// [`handle`] is given. Live JSON responses keep their HTTP connection open,
/// so they are capped apart from the server's general connection pool:
/// every subscription slot can hold one, with room for as many replaced
/// ones still closing. Past it a new stream is answered 503 before it enters
/// a slot. WebSockets leave the HTTP connection at upgrade and are bounded
/// by the slots alone.
pub(crate) const JSON_STREAMS: usize = 2 * crate::publish::SUBSCRIBERS;

/// Serves a subscription request from the ntfy principal. A live JSON
/// response sets `streaming`; the server clears it when that body drops.
/// `streams` holds [`JSON_STREAMS`] permits.
pub(crate) fn handle(
    outbox: &Arc<Outbox>,
    route: Route,
    req: &Request,
    stop: &watch::Receiver<bool>,
    streaming: &AtomicBool,
    streams: &Arc<Semaphore>,
) -> Response {
    let (since, poll) = query(req.uri().query().unwrap_or(""));
    match route {
        Route::Auth => json_response(json!({"success": true}).to_string()),
        Route::Json if poll => {
            let mut body = Vec::new();
            for line in outbox.poll_lines(&since) {
                body.extend_from_slice(&line);
            }
            ndjson(full(body))
        }
        Route::Json => {
            // Checked before entering a slot, so a refused stream cannot
            // evict a live subscriber.
            let Ok(permit) = Arc::clone(streams).try_acquire_owned() else {
                return status(StatusCode::SERVICE_UNAVAILABLE);
            };
            let slot = outbox.enter();
            streaming.store(true, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel(HANDOFF);
            let start = outbox.start(&since);
            let id = outbox.next_subscription_id();
            let lines = feed(
                Arc::clone(outbox),
                id,
                start,
                Receipt::Handoff,
                tx,
                stop.clone(),
            );
            // A JSON stream cannot be probed through Caddy, which may keep
            // taking writes after the phone is gone. Ending it after
            // LIFETIME bounds how long a vanished phone holds a slot and
            // counts as subscribed; the app reconnects with its saved id.
            tokio::spawn(run_stream(slot, "JSON", id, start, async move {
                match time::timeout(LIFETIME, lines).await {
                    Ok(Err(reason)) => reason,
                    Ok(Ok(())) => "feed ended",
                    Err(_) => "lifetime ended",
                }
            }));
            ndjson(Body::Lines(Lines::new(rx, permit)))
        }
        Route::Ws => upgrade(outbox, req, &since, stop),
    }
}

/// `since` and `poll` from a query string.
fn query(q: &str) -> (Since, bool) {
    // Values are not percent-decoded. Supported `since` values are base62
    // ids, decimal Unix seconds, or literal keywords, which need no decoding;
    // an encoded value that is not recognized falls back to all retained
    // messages rather than skipping any.
    let mut since = Since::All;
    let mut poll = false;
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "poll" => poll = matches!(v, "1" | "true" | "yes"),
            "since" => {
                since = Since::parse(v);
            }
            _ => {}
        }
    }
    (since, poll)
}

/// The 101 for a WebSocket request, or a 400. No origin is checked: the
/// request carries the ntfy token, which no page can make a browser send.
fn upgrade(
    outbox: &Arc<Outbox>,
    req: &Request,
    since: &Since,
    stop: &watch::Receiver<bool>,
) -> Response {
    let target = req.uri().path_and_query().map_or("/", |t| t.as_str());
    let fields = req.headers().iter();
    let fields = fields.map(|(name, value)| (name.as_str(), value.as_bytes()));
    let Ok(handshake) = ServerHandshake::from_request(&straumr_ws::Method::GET, target, fields)
    else {
        return status(StatusCode::BAD_REQUEST);
    };
    let accept = match HeaderValue::from_str(handshake.accept_key().as_str()) {
        Ok(accept) => accept,
        Err(e) => {
            crate::log::error!("publish", "derived WebSocket accept key was invalid: {e}");
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let socket = Socket {
        start: outbox.start(since),
        id: outbox.next_subscription_id(),
        outbox: Arc::clone(outbox),
        stop: stop.clone(),
        connection: AcceptPolicy::new().connection(),
    };
    let mut res = Response::new(Body::Socket(Box::new(socket)));
    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    res.headers_mut().insert(SEC_WEBSOCKET_ACCEPT, accept);
    res
}

/// A WebSocket subscription whose 101 is on its way.
pub(crate) struct Socket {
    outbox: Arc<Outbox>,
    id: u64,
    start: u64,
    stop: watch::Receiver<bool>,
    connection: Connection,
}

impl Socket {
    /// Serves the subscription on `stream`, of which `read` came with the
    /// request.
    pub(crate) async fn run<S: AsyncRead + AsyncWrite + Unpin>(self, stream: S, read: Vec<u8>) {
        let Self {
            outbox,
            id,
            start,
            stop,
            connection,
        } = self;
        let ws = WebSocket::from_upgraded(stream, &read, connection);
        let (tx, rx) = mpsc::channel(HANDOFF);
        let slot = outbox.enter();
        let lines = feed(
            Arc::clone(&outbox),
            id,
            start,
            Receipt::Pong,
            tx,
            stop.clone(),
        );
        let socket = relay(ws, &outbox, id, start, rx, stop);
        run_stream(slot, "WebSocket", id, start, async move {
            tokio::pin!(socket, lines);
            tokio::select! {
                reason = &mut socket => reason,
                result = &mut lines => {
                    if let Err(reason) = result {
                        crate::log::info!("publish", "WebSocket stream {id} feed ended: {reason}");
                    }
                    // The relay can still have a line to send.
                    socket.await
                }
            }
        })
        .await;
    }
}

fn handed(outbox: &Outbox, route: &str, id: u64, start: u64, next: u64) {
    if next > start {
        outbox.handed(start..next);
        let last = next - 1;
        crate::log::info!(
            "publish",
            "{route} stream {id} handed on through position {last}"
        );
    }
}

/// Logs the lifetime of a live slot, even if eviction cancels its stream.
async fn run_stream(
    slot: Subscriber,
    route: &str,
    id: u64,
    start: u64,
    stream: impl Future<Output = &'static str>,
) {
    crate::log::info!("publish", "{route} stream {id} started at position {start}");
    let reason = slot.until_replaced(stream).await.unwrap_or("evicted");
    crate::log::info!("publish", "{route} stream {id} ended: {reason}");
}

/// Copies lines to the WebSocket and reads what the app sends (pings are
/// answered as they are read). Ends on stop, even mid-write, on a
/// close or error from the app, on a missed write or pong deadline, or
/// when the feed ends. A matching pong tests the WebSocket path through
/// the proxy even when the proxy still accepts buffered writes, and shows
/// that the app has read every line written before its ping: only then are
/// they handed on, from `start`, where this stream began.
async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    ws: WebSocket<S>,
    outbox: &Outbox,
    id: u64,
    mut start: u64,
    mut rx: mpsc::Receiver<Line>,
    mut stop: watch::Receiver<bool>,
) -> &'static str {
    let (mut stream, mut sink) = ws.split();
    let mut probe_at = Instant::now() + PROBE;
    // The position after the last publication written.
    let mut written = start;
    let mut pings: VecDeque<Ping> = VecDeque::new();
    loop {
        let pong_by = pings.front().map(|ping| ping.sent + PONG);
        let mut at = None;
        let write = tokio::select! {
            line = rx.recv() => match line {
                Some(line) => {
                    at = line.at;
                    let text = String::from_utf8_lossy(line.bytes.trim_ascii_end()).into_owned();
                    Some(Message::text(text))
                }
                None => return "feed ended",
            },
            msg = stream.recv() => match msg {
                Some(Ok(Message::Close(_))) | None => return "connection closed",
                Some(Err(e)) => {
                    let why = crate::log::causes(&e);
                    crate::log::warning!("publish", "WebSocket stream {id} receive failed: {why}");
                    return "receive failed";
                }
                Some(Ok(Message::Pong(pong))) => {
                    if pong_by.is_some_and(|by| Instant::now() >= by) {
                        return "missed pong";
                    }
                    // Also one to a later ping answers those before it.
                    if let Some(n) = pings.iter().position(|ping| ping.payload == pong)
                        && let Some(ping) = pings.drain(..=n).next_back()
                    {
                        handed(outbox, "WebSocket", id, start, ping.written);
                        start = ping.written;
                    }
                    continue;
                }
                Some(Ok(_)) => None,
            },
            () = time::sleep_until(pong_by.map_or(probe_at, |by| by.min(probe_at))) => {
                let nonce = outbox.next_subscription_id();
                let Ok(ping) = ControlPayload::new(&nonce.to_be_bytes()) else {
                    return "ping could not be made";
                };
                Some(Message::Ping(ping))
            }
            () = shutdown::stopped(&mut stop) => return "shutdown",
        };
        // Whatever was ready: an overdue stream writes nothing more. A missed
        // pong is a phone that went away, routine on a mobile network: the
        // stream ends and gives its slot back, and only a lasting absence, or
        // a message left waiting, shows in health.
        if pong_by.is_some_and(|by| Instant::now() >= by) {
            return "missed pong";
        }
        let sending_ping = match &write {
            Some(Message::Ping(payload)) => Some(payload.clone()),
            _ => None,
        };
        let operation = if write.is_some() { "send" } else { "flush" };
        let write_deadline = Instant::now() + WRITE;
        let deadline = pong_by.map_or(write_deadline, |by| by.min(write_deadline));
        let done = async {
            match write {
                Some(message) => sink.send(message).await,
                None => sink.flush().await,
            }
        };
        tokio::select! {
            r = time::timeout_at(deadline, done) => match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    let why = crate::log::causes(&e);
                    crate::log::warning!("publish", "WebSocket stream {id} {operation} failed: {why}");
                    return "transport write failed";
                }
                Err(_) => {
                    // Cut short by the pong deadline: the phone went away,
                    // as above. Only a full write deadline shows in health.
                    if deadline == write_deadline {
                        outbox.failing();
                        return "write timed out";
                    }
                    return "missed pong";
                }
            },
            () = shutdown::stopped(&mut stop) => return "shutdown",
        }
        if let Some(at) = at {
            written = at + 1;
        }
        if let Some(payload) = sending_ping {
            let sent = Instant::now();
            probe_at = sent + PROBE;
            pings.push_back(Ping {
                payload,
                sent,
                written,
            });
        }
    }
}

/// A ping no pong has answered yet.
struct Ping {
    payload: ControlPayload,
    sent: Instant,
    /// The position after the last publication written before it.
    written: u64,
}

/// An `open` or `keepalive` event; its id only has to differ from others.
/// Its time is the ambient wall clock: kvakk decides nothing on it and no
/// test needs it fixed, so it is not injected.
fn event(outbox: &Outbox, kind: EventKind) -> Bytes {
    let n = outbox.next_subscription_id();
    let time = crate::time::unix_seconds(crate::time::now());
    let mut s = json!({
        "id": format!("e{n:011}"),
        "time": time,
        "event": kind.name(),
        "topic": TOPIC
    })
    .to_string();
    s.push('\n');
    Bytes::from(s)
}

/// Feeds one subscription from `start`: the open event, the log, then
/// whatever is pushed, with keepalives while idle.
async fn feed(
    outbox: Arc<Outbox>,
    id: u64,
    start: u64,
    receipt: Receipt,
    tx: mpsc::Sender<Line>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), &'static str> {
    // Taken before reading, so a push between a read and the wait wakes it.
    let mut changes = outbox.changes();
    let open = Line::event(event(&outbox, EventKind::Open));
    send(&outbox, &tx, &mut stop, open).await?;
    let mut pos = start;
    let keepalive = time::sleep(KEEPALIVE);
    tokio::pin!(keepalive);
    loop {
        changes.borrow_and_update();
        let (batch, next, skipped) = outbox.read(pos, 1);
        if skipped != 0 {
            outbox.failing();
            let resumed = pos + skipped;
            crate::log::warning!(
                "publish",
                "stream {id} fell behind at position {pos}, skipped {skipped}, resumed at {resumed}"
            );
            pos = resumed;
        }
        if batch.is_empty() {
            let idle = tokio::select! {
                () = shutdown::stopped(&mut stop) => return Err("shutdown"),
                // A proxy may hide a downstream disconnect while it buffers writes.
                () = tx.closed() => return Err("connection closed"),
                r = changes.changed() => {
                    r.map_err(|_| "publication log closed")?;
                    false
                }
                () = &mut keepalive => true,
            };
            if idle {
                let line = Line::event(event(&outbox, EventKind::Keepalive));
                send(&outbox, &tx, &mut stop, line).await?;
                keepalive.as_mut().reset(Instant::now() + KEEPALIVE);
            }
            continue;
        }
        for (at, e) in (next - batch.len() as u64..).zip(batch) {
            let line = Line {
                bytes: e.line,
                at: Some(at),
            };
            send(&outbox, &tx, &mut stop, line).await?;
            if receipt == Receipt::Handoff {
                handed(&outbox, "JSON", id, at, at + 1);
            }
        }
        pos = next;
        keepalive.as_mut().reset(Instant::now() + KEEPALIVE);
    }
}

/// Hands one line to the connection, or returns why the feed ended.
async fn send(
    outbox: &Outbox,
    tx: &mpsc::Sender<Line>,
    stop: &mut watch::Receiver<bool>,
    line: Line,
) -> Result<(), &'static str> {
    tokio::select! {
        r = time::timeout(WRITE, tx.send(line)) => match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("connection closed"),
            Err(_) => {
                outbox.failing();
                Err("handoff timed out")
            }
        },
        () = shutdown::stopped(stop) => Err("shutdown"),
    }
}

fn status(code: StatusCode) -> Response {
    let mut res = Response::new(full(Vec::new()));
    *res.status_mut() = code;
    res
}

fn ndjson(body: Body) -> Response {
    let mut res = Response::new(body);
    res.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    res
}

fn json_response(body: String) -> Response {
    let mut res = Response::new(full(body));
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let get = |p| route(&Method::GET, p);
        assert_eq!(get("/alerts/json"), Some(Route::Json));
        assert_eq!(get("/alerts/ws"), Some(Route::Ws));
        assert_eq!(get("/alerts/auth"), Some(Route::Auth));
        assert_eq!(get("/alerts/sse"), None);
        assert_eq!(get("/other/json"), None);
        assert_eq!(get("/alertsx/json"), None);
        assert_eq!(route(&Method::POST, "/alerts/json"), None);
    }

    fn msg(id: &str) -> crate::publish::Publication {
        crate::publish::Publication {
            id: id.to_owned(),
            time: crate::time::unix_seconds(crate::time::now()),
            title: "t".to_owned(),
            message: "m".to_owned(),
            presentation: crate::publish::Presentation::alert(
                crate::rules::Severity::Critical,
                false,
            ),
            origin: crate::publish::Origin::default(),
        }
    }

    fn text(line: Option<Line>) -> String {
        String::from_utf8(line.expect("line").bytes.to_vec()).expect("utf8")
    }

    /// A feed from the start of the log, its connection end, and its task.
    fn start_feed(
        outbox: &Arc<Outbox>,
    ) -> (
        mpsc::Receiver<Line>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<Result<(), &'static str>>,
    ) {
        let (stop_tx, stop) = watch::channel(false);
        let (tx, rx) = mpsc::channel(HANDOFF);
        let task = tokio::spawn(feed(
            Arc::clone(outbox),
            outbox.next_subscription_id(),
            outbox.start(&Since::All),
            Receipt::Handoff,
            tx,
            stop,
        ));
        (rx, stop_tx, task)
    }

    #[tokio::test(start_paused = true)]
    async fn a_keepalive_follows_the_last_handoff_after_the_idle_interval() {
        let outbox = Arc::new(Outbox::default());
        let (mut rx, _stop, _task) = start_feed(&outbox);
        assert!(text(rx.recv().await).contains("\"event\":\"open\""));
        // A line partway through the interval restarts it.
        time::sleep(KEEPALIVE / 2).await;
        outbox.push(vec![msg("a")]);
        assert!(text(rx.recv().await).contains("\"id\":\"a\""));
        let second = Duration::from_secs(1);
        assert!(time::timeout(KEEPALIVE - second, rx.recv()).await.is_err());
        let line = time::timeout(2 * second, rx.recv())
            .await
            .expect("keepalive");
        assert!(text(line).contains("\"event\":\"keepalive\""));
    }

    #[tokio::test(start_paused = true)]
    async fn a_handoff_not_taken_within_the_deadline_ends_the_feed_and_shows_in_health() {
        let outbox = Arc::new(Outbox::default());
        outbox.push(vec![msg("old")]);
        // Never read: open fills the queue and the retained line waits.
        let (_rx, _stop, task) = start_feed(&outbox);
        tokio::task::yield_now().await;
        let second = Duration::from_secs(1);
        time::sleep(WRITE - second).await;
        assert!(!task.is_finished());
        assert!(outbox.problems().is_empty());
        time::sleep(2 * second).await;
        assert_eq!(task.await.expect("feed"), Err("handoff timed out"));
        assert_eq!(outbox.problems(), vec![crate::publish::FAILED_PROBLEM]);
    }

    #[tokio::test]
    async fn a_stream_replays_follows_and_ends_on_stop() {
        let outbox = Arc::new(Outbox::default());
        outbox.push(vec![msg("old")]);
        let (stop_tx, stop) = watch::channel(false);
        let (tx, mut rx) = mpsc::channel(HANDOFF);
        let task = tokio::spawn(outbox.enter().until_replaced(feed(
            Arc::clone(&outbox),
            outbox.next_subscription_id(),
            outbox.start(&Since::All),
            Receipt::Handoff,
            tx,
            stop,
        )));
        assert!(text(rx.recv().await).contains("\"event\":\"open\""));
        assert!(text(rx.recv().await).contains("\"id\":\"old\""));
        outbox.push(vec![msg("new")]);
        assert!(text(rx.recv().await).contains("\"id\":\"new\""));
        stop_tx.send_replace(true);
        assert!(rx.recv().await.is_none());
        assert_eq!(task.await.expect("feed"), Some(Err("shutdown")));
        // The slot was given back.
        assert!(outbox.problems().is_empty());
    }

    /// An unfragmented frame of the server's: its first byte and payload.
    async fn frame(client: &mut tokio::io::DuplexStream) -> Option<(u8, Vec<u8>)> {
        use tokio::io::AsyncReadExt as _;
        let first = client.read_u8().await.ok()?;
        let len = match client.read_u8().await.expect("length") {
            126 => usize::from(client.read_u16().await.expect("length")),
            len => usize::from(len),
        };
        let mut payload = vec![0; len];
        client.read_exact(&mut payload).await.expect("payload");
        Some((first, payload))
    }

    /// Frame by frame, with bytes no WebSocket library has made on this
    /// side: what the phone gets, that a ping of its own is answered, that a
    /// pong in time keeps the stream and a missing one ends it.
    #[tokio::test(start_paused = true)]
    async fn a_websocket_lives_by_its_pongs() {
        use tokio::io::AsyncWriteExt as _;
        let outbox = Arc::new(Outbox::default());
        outbox.push(vec![msg("old")]);
        let (_stop, stop) = watch::channel(false);
        let socket = Socket {
            start: outbox.start(&Since::All),
            id: outbox.next_subscription_id(),
            outbox: Arc::clone(&outbox),
            stop,
            connection: AcceptPolicy::new().connection(),
        };
        let (mut client, server) = tokio::io::duplex(1 << 16);
        // A masked ping that came with the request, under a mask of zeros.
        let early = b"\x89\x82\0\0\0\0hi".to_vec();
        let task = tokio::spawn(socket.run(server, early));
        let began = Instant::now();
        let mut texts = Vec::new();
        let mut ponged = false;
        for _ in 0..3 {
            match frame(&mut client).await.expect("a frame") {
                (0x81, text) => texts.push(String::from_utf8(text).expect("utf8")),
                (0x8a, payload) => ponged = payload == b"hi",
                (first, _) => panic!("frame {first:#x}"),
            }
        }
        assert!(ponged, "the ping was not answered");
        assert!(texts[0].contains("\"event\":\"open\""), "{texts:?}");
        assert!(texts[1].contains("\"id\":\"old\""), "{texts:?}");

        let next_ping = async |client: &mut tokio::io::DuplexStream| loop {
            match frame(client).await.expect("a frame") {
                (0x89, nonce) => return nonce,
                (0x81, text) => assert!(String::from_utf8_lossy(&text).contains("keepalive")),
                (first, _) => panic!("frame {first:#x}"),
            }
        };
        let nonce = next_ping(&mut client).await;
        assert_eq!(began.elapsed().as_secs(), PROBE.as_secs());
        let mut pong = vec![0x8a, 0x80 | 8, 0, 0, 0, 0];
        pong.extend_from_slice(&nonce);
        client.write_all(&pong).await.expect("pong");
        // Answered, so there is another; that one is left unanswered.
        next_ping(&mut client).await;
        assert_eq!(began.elapsed().as_secs(), 2 * PROBE.as_secs());
        // More pings go out meanwhile; none of them renews its deadline.
        let mut pings = 0;
        while let Some((first, _)) = frame(&mut client).await {
            match first {
                0x89 => pings += 1,
                0x81 => {}
                _ => panic!("frame {first:#x}"),
            }
        }
        assert_eq!(pings, PONG.as_secs() / PROBE.as_secs() - 1);
        assert_eq!(began.elapsed().as_secs(), (2 * PROBE + PONG).as_secs());
        task.await.expect("socket");
        // A phone that went away is no failure of kvakk's.
        assert!(outbox.problems().is_empty());
    }

    /// A masked pong, under a mask of zeros.
    fn pong(nonce: &[u8]) -> Vec<u8> {
        let mut pong = vec![0x8a, 0x80 | 8, 0, 0, 0, 0];
        pong.extend_from_slice(nonce);
        pong
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_pong_to_a_ping_sent_after_a_line_shows_it_read() {
        use crate::publish::UNSENT_PROBLEM;
        use tokio::io::AsyncWriteExt as _;
        let outbox = Arc::new(Outbox::default());
        // This stream starts after it, and so never settles it.
        outbox.push(vec![msg("before")]);
        let start = outbox.end();
        let (_stop, stop) = watch::channel(false);
        let socket = Socket {
            start,
            id: outbox.next_subscription_id(),
            outbox: Arc::clone(&outbox),
            stop,
            connection: AcceptPolicy::new().connection(),
        };
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let began = Instant::now();
        let at = |seconds| time::sleep_until(began + Duration::from_secs(seconds));
        let task = tokio::spawn(socket.run(server, Vec::new()));
        let ping = async |client: &mut tokio::io::DuplexStream| loop {
            if let (0x89, nonce) = frame(client).await.expect("a frame") {
                return nonce;
            }
        };
        let early = ping(&mut client).await;
        outbox.push(vec![msg("a")]);
        let first = ping(&mut client).await;
        outbox.push(vec![msg("b")]);
        let later = ping(&mut client).await;
        assert_eq!(began.elapsed(), 3 * PROBE);
        // To a ping from before "a", to none, and to the one between the two.
        for nonce in [&early, &b"unknown!".to_vec(), &first] {
            client.write_all(&pong(nonce)).await.expect("pong");
        }
        at(125).await;
        assert_eq!(outbox.problems(), [UNSENT_PROBLEM]);
        outbox.handed(0..start);
        assert!(outbox.problems().is_empty());
        // "a", pushed at 30, is settled; "b", pushed at 60, still waits.
        at(155).await;
        assert!(outbox.problems().is_empty());
        at(182).await;
        assert_eq!(outbox.problems(), [UNSENT_PROBLEM]);
        client.write_all(&pong(&later)).await.expect("pong");
        at(183).await;
        assert!(outbox.problems().is_empty());

        // Written to a stream that then dies: it still waits.
        outbox.push(vec![msg("c")]);
        at(184).await;
        drop(client);
        task.await.expect("socket");
        at(304).await;
        assert_eq!(outbox.problems(), [UNSENT_PROBLEM]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_overdue_stream_writes_nothing_more_whatever_is_ready() {
        use tokio::io::AsyncWriteExt as _;
        // Which of the ready ones is looked at first is random.
        for _ in 0..32 {
            let outbox = Outbox::default();
            let (_stop, stop) = watch::channel(false);
            let (tx, rx) = mpsc::channel(HANDOFF);
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let ws = WebSocket::from_upgraded(server, &[], AcceptPolicy::new().connection());
            let mut relay = Box::pin(relay(ws, &outbox, 0, 0, rx, stop));
            // To the last moment before the first ping is overdue.
            let first = PROBE + PONG;
            let early = first - Duration::from_secs(1);
            assert!(time::timeout(early, &mut relay).await.is_err());
            let nonce = loop {
                if let (0x89, nonce) = frame(&mut client).await.expect("a frame") {
                    break nonce;
                }
            };
            // The relay does not run while a line and a late pong come in.
            time::advance(Duration::from_secs(2)).await;
            let line = Line {
                bytes: Bytes::from_static(b"late"),
                at: Some(0),
            };
            assert!(tx.try_send(line).is_ok());
            client.write_all(&pong(&nonce)).await.expect("pong");
            assert_eq!(relay.await, "missed pong");
            while let Some((first, _)) = frame(&mut client).await {
                assert_eq!(first, 0x89, "only the pings from before");
            }
        }
    }

    #[test]
    fn delivery_md_states_the_subscription_numbers() {
        use crate::publish::{
            SUBSCRIBERS,
            doc::{minutes, seconds, states, word},
        };
        let d = crate::publish::doc::delivery();
        let keepalive = seconds(KEEPALIVE);
        states(
            &d,
            &format!("a `keepalive` after {keepalive} seconds without handing off a line"),
        );
        let lifetime = minutes(LIFETIME);
        states(&d, &format!("ending after {lifetime} minutes"));
        states(
            &d,
            &format!("ends every JSON stream after {lifetime} minutes"),
        );
        states(&d, &format!("for at most {lifetime} minutes"));
        assert_eq!(HANDOFF, 1, "the document names a capacity-one handoff");
        states(&d, "through a capacity-one handoff");
        let slots = word(SUBSCRIBERS);
        states(
            &d,
            &format!(
                "capped at {} open at once, apart from the server's general \
                 connection limit: {slots} in slots, with room for {slots} replaced ones",
                word(JSON_STREAMS)
            ),
        );
        let probe = seconds(PROBE);
        states(
            &d,
            &format!(
                "send a ping every {probe} seconds and end when the oldest one \
                 unanswered has waited {} minutes",
                minutes(PONG)
            ),
        );
        states(
            &d,
            &format!(
                "missed a {}-second handoff or WebSocket write deadline",
                seconds(WRITE)
            ),
        );
    }

    #[test]
    fn since_forms() {
        assert_eq!(query(""), (Since::All, false));
        assert_eq!(query("since=none"), (Since::All, false));
        assert_eq!(query("poll=1&since=all"), (Since::All, true));
        assert_eq!(
            query("since=1700000000"),
            (Since::Time(1_700_000_000), false)
        );
        assert_eq!(
            query("since=AbC123xyz789&poll=1"),
            (Since::Id("AbC123xyz789".to_owned()), true)
        );
    }
}
