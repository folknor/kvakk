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
//! Each subscriber reads the shared log at its own position ([`Feed`]): a
//! WebSocket directly, a JSON stream through a handoff queue of [`HANDOFF`]
//! lines. A WebSocket whose pong is late gives
//! back its slot, a JSON stream ends after [`LIFETIME`], and the app
//! reconnects either way. A JSON handoff or a WebSocket write that misses
//! [`WRITE`] and lag behind the log show in kvakk's health. On shutdown the
//! JSON feed ends and the server drops connections still carrying a live
//! JSON body ([`crate::server`]).
//!
//! kvakk ends no WebSocket it can keep, and drops one it must end without a
//! Close. straumr-ws does try to answer a Close it gets, and to send one to a
//! peer that breaks the protocol or leaves a frame unfinished.
//! The app does not answer a Close and does not notice it: it stays
//! "connected", without a stream, until a ping of its own fails, minutes of
//! waking time later. It does notice a dropped connection, but sets the alarm
//! that reconnects it with Android's `setExact`, which a dozing phone can
//! hold back for an hour or more, whatever its battery setting, and it shows
//! nothing meanwhile. So every end kvakk causes risks a long silence.

use std::{
    collections::VecDeque,
    convert::Infallible,
    ops::Range,
    pin::Pin,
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
    AcceptPolicy, Connection, Error, Message, ServerHandshake, WsError,
    frame::ControlPayload,
    tokio::{SendHalf, WebSocket},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::{self, Instant, error::Elapsed};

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
/// How long a JSON stream's line may wait for room in the handoff queue, and
/// one WebSocket message or ping may take to be sent.
pub(crate) const WRITE: Duration = Duration::from_secs(60);
/// How long a JSON stream lasts before kvakk ends it.
const LIFETIME: Duration = Duration::from_secs(10 * crate::time::SECONDS_PER_MINUTE.unsigned_abs());
/// The capacity of the queue between a JSON stream's feed and its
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
            let feed = Feed::new(Arc::clone(outbox), id, start);
            let lines = hand_off(feed, tx, stop.clone());
            // A JSON stream cannot be probed through Caddy, which may keep
            // taking writes after the phone is gone. Ending it after
            // LIFETIME bounds how long a vanished phone holds a slot and
            // counts as subscribed; the app reconnects with its saved id.
            tokio::spawn(run_stream(slot, "JSON", id, start, async move {
                match time::timeout(LIFETIME, lines).await {
                    Ok(Err(reason)) => reason,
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
        connection: AcceptPolicy::new().connection(&handshake),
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
        let slot = outbox.enter();
        let feed = Feed::new(outbox, id, start);
        run_stream(slot, "WebSocket", id, start, relay(ws, feed, stop)).await;
    }
}

/// A stream handed on the publications of `range` ([`Outbox::handed`]).
fn handed(outbox: &Outbox, route: &str, id: u64, range: Range<u64>) {
    if !range.is_empty() {
        let last = range.end - 1;
        outbox.handed(range);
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

/// Copies lines to the WebSocket and reads what the app sends, also while a
/// write is on its way: a slow write must not hide a pong that has come, nor
/// a Close. Ends on stop, even mid-write, on a close or error from the app,
/// or on a missed write or pong deadline.
///
/// The select only waits, and takes whatever is ready in random order, so
/// that neither an app that keeps sending nor a log that keeps growing can
/// hold up the other. What has an order is decided after it: first what the
/// clock says of the deadlines, then what came, then what is written next,
/// and there a due ping goes before a line.
async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    ws: WebSocket<S>,
    mut feed: Feed,
    mut stop: watch::Receiver<bool>,
) -> &'static str {
    let id = feed.id;
    let (mut stream, sink) = ws.split();
    // None during a write, and for good once the connection is closing.
    let mut sink = Some(sink);
    let mut writing = None;
    // Taken from the feed; waits only for a ping that goes before it.
    let mut line: Option<Line> = None;
    let mut probes = Probes::new(feed.pos);
    loop {
        let mut written = None;
        let mut received = None;
        tokio::select! {
            () = shutdown::stopped(&mut stop) => return "shutdown",
            done = finished(&mut writing) => written = Some(done),
            message = stream.recv() => received = Some(message),
            next = feed.next(), if sink.is_some() => match next {
                Ok(next) => line = Some(next),
                Err(reason) => return reason,
            },
            () = until(probes.wake(sink.is_some())) => {}
        }
        let now = Instant::now();
        // Whatever else was ready: a write past its deadline is judged first,
        // so that the end of the connection does not hide it.
        if written.is_none() && writing.as_ref().is_some_and(|w| w.by <= now) {
            written = Some(finished(&mut writing).await);
        }
        if let Some(done) = written {
            match settle(done, now, &mut probes, &mut feed) {
                Ok(half) => sink = half,
                Err(reason) => return reason,
            }
        }
        // Whatever was ready: an overdue stream takes no pong and starts no write.
        // A missed pong is a phone that went away, routine on a mobile
        // network: the stream ends and gives its slot back, and only a lasting
        // absence, or a message left waiting, shows in health.
        if probes.pong_by().is_some_and(|by| by <= now) {
            return "missed pong";
        }
        match received.map(|message| pong(id, message)) {
            Some(Ok(Some(pong))) => {
                handed(&feed.outbox, "WebSocket", id, probes.answered(&pong));
            }
            Some(Err(reason)) => return reason,
            Some(Ok(None)) | None => {}
        }
        if let Some(half) = sink.take() {
            let (what, message) = if probes.due(now) {
                let nonce = feed.outbox.next_subscription_id();
                let Ok(ping) = ControlPayload::new(&nonce.to_be_bytes()) else {
                    return "ping could not be made";
                };
                probes.begin(ping.clone());
                (Frame::Ping, Message::Ping(ping))
            } else if let Some(line) = line.take() {
                let text = String::from_utf8_lossy(line.bytes.trim_ascii_end()).into_owned();
                (Frame::Line(line.at), Message::text(text))
            } else {
                sink = Some(half);
                continue;
            };
            let by = now + WRITE;
            writing = Some(Writing {
                by,
                done: Box::pin(write(half, what, message, by)),
            });
        }
    }
}

/// The pong in what the app sent, if it is one, or why the stream ended.
/// straumr-ws answers a ping, and tries to answer a Close before it gives it.
fn pong(
    id: u64,
    message: Option<Result<Message, Error>>,
) -> Result<Option<ControlPayload>, &'static str> {
    match message {
        Some(Ok(Message::Close(_))) | None => Err("connection closed"),
        Some(Err(e)) => {
            let why = crate::log::causes(&e);
            crate::log::warning!("publish", "WebSocket stream {id} receive failed: {why}");
            Err("receive failed")
        }
        Some(Ok(Message::Pong(pong))) => Ok(Some(pong)),
        Some(Ok(_)) => Ok(None),
    }
}

/// What [`relay`] writes.
#[derive(Clone, Copy)]
enum Frame {
    /// With the publication's position, as in [`Line`].
    Line(Option<u64>),
    Ping,
}

/// A write on its way. It holds the sending half, and is kept until it is done
/// or the stream ends: a message dropped halfway may be sent all the same, so
/// it cannot be put off for something else.
struct Writing<F> {
    by: Instant,
    done: Pin<Box<F>>,
}

/// How a write ended.
struct Written<S> {
    sink: SendHalf<S>,
    what: Frame,
    by: Instant,
    result: Result<Result<(), Error>, Elapsed>,
}

async fn write<S: AsyncRead + AsyncWrite + Unpin>(
    mut sink: SendHalf<S>,
    what: Frame,
    message: Message,
    by: Instant,
) -> Written<S> {
    let result = time::timeout_at(by, sink.send(message)).await;
    Written {
        sink,
        what,
        by,
        result,
    }
}

/// Waits for the write on its way, for ever if there is none.
async fn finished<F: Future>(writing: &mut Option<Writing<F>>) -> F::Output {
    let Some(w) = writing else {
        return std::future::pending().await;
    };
    let done = w.done.as_mut().await;
    *writing = None;
    done
}

/// Waits until `at`, for ever if there is none.
async fn until(at: Option<Instant>) {
    match at {
        Some(at) => time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Takes in how a write ended: the sending half for the next one, none if the
/// connection is closing, or why the stream ends.
fn settle<S>(
    written: Written<S>,
    now: Instant,
    probes: &mut Probes,
    feed: &mut Feed,
) -> Result<Option<SendHalf<S>>, &'static str> {
    match written.result {
        Ok(Ok(())) => {
            probes.wrote(written.what);
            if matches!(written.what, Frame::Line(_)) {
                feed.handed_off();
            }
            Ok(Some(written.sink))
        }
        // The app's Close or its breach of the protocol is in, and the
        // receiving half tells which within straumr-ws's close timeout. No
        // pong is to be had any more, so none is waited for.
        Ok(Err(Error::Closed | Error::Protocol(WsError::CloseTimeout))) if now < written.by => {
            probes.pings.clear();
            Ok(None)
        }
        // Late, also if a Close ended it before anyone looked.
        Err(_) | Ok(Err(Error::Closed | Error::Protocol(WsError::CloseTimeout))) => {
            // The deadline that came first is the reason, however late both
            // are seen. Only that of the write shows in health.
            if probes.pong_by().is_some_and(|by| by <= written.by) {
                return Err("missed pong");
            }
            feed.outbox.failing();
            Err("write timed out")
        }
        Ok(Err(e)) => {
            let id = feed.id;
            let why = crate::log::causes(&e);
            crate::log::warning!("publish", "WebSocket stream {id} send failed: {why}");
            Err("transport write failed")
        }
    }
}

/// The pings of a WebSocket and what their pongs show. A matching pong tests
/// the path through the proxy even when the proxy still accepts buffered
/// writes, and shows that the app has read every line written before its
/// ping: it reads frames in order and passes each message on before it reads
/// the next. Only then are they handed on.
struct Probes {
    /// The position after the last publication handed on.
    start: u64,
    /// The position after the last publication written.
    written: u64,
    /// Those no pong has answered yet, the oldest first.
    pings: VecDeque<Ping>,
    /// When the next is due.
    next: Instant,
}

/// A ping no pong has answered yet.
struct Ping {
    payload: ControlPayload,
    /// When its write was done; none during it. The app can answer before
    /// kvakk sees the write done, so it is here from the start.
    sent: Option<Instant>,
    /// The position after the last publication written before it.
    written: u64,
}

impl Probes {
    fn new(start: u64) -> Self {
        Self {
            start,
            written: start,
            pings: VecDeque::new(),
            next: Instant::now() + PROBE,
        }
    }

    /// When the oldest ping has waited too long.
    fn pong_by(&self) -> Option<Instant> {
        Some(self.pings.front()?.sent? + PONG)
    }

    /// When there is something to do. A ping cannot be sent during a write
    /// (`idle` is false), so then none is due.
    fn wake(&self, idle: bool) -> Option<Instant> {
        let next = idle.then_some(self.next);
        self.pong_by().into_iter().chain(next).min()
    }

    fn due(&self, now: Instant) -> bool {
        self.next <= now
    }

    /// The write of a ping begins.
    fn begin(&mut self, payload: ControlPayload) {
        self.pings.push_back(Ping {
            payload,
            sent: None,
            written: self.written,
        });
    }

    fn wrote(&mut self, what: Frame) {
        match what {
            Frame::Line(at) => self.written = at.map_or(self.written, |at| at + 1),
            Frame::Ping => {
                let now = Instant::now();
                self.next = now + PROBE;
                // Gone if it is answered already.
                if let Some(ping) = self.pings.back_mut() {
                    ping.sent.get_or_insert(now);
                }
            }
        }
    }

    /// The publications a pong shows read. One to a later ping answers those
    /// before it as well.
    fn answered(&mut self, pong: &ControlPayload) -> Range<u64> {
        let from = self.start;
        if let Some(n) = self.pings.iter().position(|ping| ping.payload == *pong)
            && let Some(ping) = self.pings.drain(..=n).next_back()
        {
            self.start = ping.written;
        }
        from..self.start
    }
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

/// One subscription's lines: the open event, the log from a position on, then
/// whatever is pushed, with keepalives while idle.
struct Feed {
    outbox: Arc<Outbox>,
    id: u64,
    /// The position of the next publication.
    pos: u64,
    changes: watch::Receiver<u64>,
    opened: bool,
    keepalive_at: Instant,
}

impl Feed {
    fn new(outbox: Arc<Outbox>, id: u64, start: u64) -> Self {
        Self {
            changes: outbox.changes(),
            outbox,
            id,
            pos: start,
            opened: false,
            keepalive_at: Instant::now() + KEEPALIVE,
        }
    }

    /// The last line went to the connection, so a keepalive is due only
    /// [`KEEPALIVE`] from now.
    fn handed_off(&mut self) {
        self.keepalive_at = Instant::now() + KEEPALIVE;
    }

    /// The next line. Dropped while it waits it has lost none, since the next
    /// call reads the log again before it waits.
    async fn next(&mut self) -> Result<Line, &'static str> {
        if !self.opened {
            self.opened = true;
            return Ok(Line::event(event(&self.outbox, EventKind::Open)));
        }
        loop {
            // Before reading, so a push between a read and the wait wakes it.
            self.changes.borrow_and_update();
            let (batch, next, skipped) = self.outbox.read(self.pos, 1);
            if skipped != 0 {
                self.outbox.failing();
                let (id, pos) = (self.id, self.pos);
                let resumed = pos + skipped;
                crate::log::warning!(
                    "publish",
                    "stream {id} fell behind at position {pos}, skipped {skipped}, resumed at {resumed}"
                );
            }
            self.pos = next;
            if let Some(entry) = batch.into_iter().next() {
                return Ok(Line {
                    bytes: entry.line,
                    at: Some(next - 1),
                });
            }
            tokio::select! {
                changed = self.changes.changed() => changed.map_err(|_| "publication log closed")?,
                () = time::sleep_until(self.keepalive_at) => {
                    return Ok(Line::event(event(&self.outbox, EventKind::Keepalive)));
                }
            }
        }
    }
}

/// Drives a JSON stream's feed through its handoff queue until it ends. A
/// publication counts as handed on once its line went to the connection: that
/// is all a JSON stream can show.
async fn hand_off(
    mut feed: Feed,
    tx: mpsc::Sender<Line>,
    mut stop: watch::Receiver<bool>,
) -> Result<Infallible, &'static str> {
    loop {
        let line = tokio::select! {
            () = shutdown::stopped(&mut stop) => return Err("shutdown"),
            // A proxy may hide a downstream disconnect while it buffers writes.
            () = tx.closed() => return Err("connection closed"),
            line = feed.next() => line?,
        };
        let at = line.at;
        send(&feed.outbox, &tx, &mut stop, line).await?;
        feed.handed_off();
        if let Some(at) = at {
            handed(&feed.outbox, "JSON", feed.id, at..at + 1);
        }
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
    use std::task::{Context, Poll, Waker};

    use futures_util::FutureExt as _;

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
            about: crate::publish::About::default(),
            origin: crate::publish::Origin::default(),
        }
    }

    fn text(line: Option<Line>) -> String {
        String::from_utf8(line.expect("line").bytes.to_vec()).expect("utf8")
    }

    fn whole_log(outbox: &Arc<Outbox>) -> Feed {
        let id = outbox.next_subscription_id();
        Feed::new(Arc::clone(outbox), id, outbox.start(&Since::All))
    }

    /// A JSON feed of the whole log, its connection end, and its task.
    fn start_feed(
        outbox: &Arc<Outbox>,
    ) -> (
        mpsc::Receiver<Line>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<Result<Infallible, &'static str>>,
    ) {
        let (stop_tx, stop) = watch::channel(false);
        let (tx, rx) = mpsc::channel(HANDOFF);
        let task = tokio::spawn(hand_off(whole_log(outbox), tx, stop));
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
        let feed = hand_off(whole_log(&outbox), tx, stop);
        let task = tokio::spawn(outbox.enter().until_replaced(feed));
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

    /// The connection of an upgrade as the app asks for it.
    fn accepted() -> Connection {
        let fields = [
            ("Host", &b"kvakk"[..]),
            ("Upgrade", b"websocket"),
            ("Connection", b"Upgrade"),
            ("Sec-WebSocket-Version", b"13"),
            ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
        ];
        let handshake =
            ServerHandshake::from_request(&straumr_ws::Method::GET, "/alerts/ws", fields);
        AcceptPolicy::new().connection(&handshake.expect("handshake"))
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
            connection: accepted(),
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
            connection: accepted(),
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
        // Which of the ready ones is looked at first is random.
        for _ in 0..32 {
            let mut phone = Phone::new(1 << 16);
            let mut relay = phone.relay();
            // To the last moment before the first ping is overdue.
            let first = PROBE + PONG;
            let early = first - Duration::from_secs(1);
            assert!(time::timeout(early, &mut relay).await.is_err());
            let nonce = phone.ping().await;
            // The relay does not run while a line and a late pong come in.
            time::advance(Duration::from_secs(2)).await;
            phone.outbox.push(vec![msg("late")]);
            phone.send(&pong(&nonce)).await;
            assert_eq!(relay.await, "missed pong");
            while let Some((_, payload)) = frame(&mut phone.down).await {
                assert!(!String::from_utf8_lossy(&payload).contains("late"));
            }
            assert!(!phone.failed());
        }
    }

    /// Whether flushes are held back, and who waits for one.
    #[derive(Clone, Default)]
    struct Flushes(Arc<std::sync::Mutex<(bool, Option<Waker>)>>);

    impl Flushes {
        fn hold(&self, held: bool) {
            let mut state = self.0.lock().expect("flushes");
            state.0 = held;
            if let (false, Some(waker)) = (held, state.1.take()) {
                waker.wake();
            }
        }
    }

    /// The way down, whose bytes can be out while its flush is not done.
    struct Down(tokio::io::DuplexStream, Flushes);

    impl AsyncWrite for Down {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, bytes)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let mut state = self.1.0.lock().expect("flushes");
            if state.0 {
                state.1 = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    /// The app's end of a relay whose two directions fill up apart from each
    /// other.
    struct Phone {
        outbox: Arc<Outbox>,
        up: tokio::io::DuplexStream,
        down: tokio::io::DuplexStream,
        flushes: Flushes,
        server: Option<tokio::io::Join<tokio::io::DuplexStream, Down>>,
        stop: watch::Sender<bool>,
        began: Instant,
    }

    impl Phone {
        /// `room` is how much goes down before the app reads it.
        fn new(room: usize) -> Self {
            let (up, read) = tokio::io::duplex(1 << 16);
            let (down, write) = tokio::io::duplex(room);
            let flushes = Flushes::default();
            let write = Down(write, flushes.clone());
            Self {
                flushes,
                outbox: Arc::new(Outbox::default()),
                up,
                down,
                server: Some(tokio::io::join(read, write)),
                stop: watch::Sender::new(false),
                began: Instant::now(),
            }
        }

        /// Of the whole log.
        fn relay(&mut self) -> Pin<Box<impl Future<Output = &'static str> + Send + use<>>> {
            let server = self.server.take().expect("one relay");
            let ws = WebSocket::from_upgraded(server, &[], accepted());
            let feed = whole_log(&self.outbox);
            Box::pin(relay(ws, feed, self.stop.subscribe()))
        }

        async fn at(&self, seconds: u64) {
            time::sleep_until(self.began + Duration::from_secs(seconds)).await;
        }

        async fn send(&mut self, frame: &[u8]) {
            use tokio::io::AsyncWriteExt as _;
            self.up.write_all(frame).await.expect("send");
        }

        /// Reads up to the next ping.
        async fn ping(&mut self) -> Vec<u8> {
            loop {
                if let (0x89, nonce) = frame(&mut self.down).await.expect("a frame") {
                    return nonce;
                }
            }
        }

        /// Reads up to the message `id`.
        async fn message(&mut self, id: &str) {
            let id = format!("\"id\":\"{id}\"");
            loop {
                let (first, payload) = frame(&mut self.down).await.expect("a frame");
                if first == 0x81 && String::from_utf8_lossy(&payload).contains(&id) {
                    return;
                }
            }
        }

        fn failed(&self) -> bool {
            let problems = self.outbox.problems();
            problems.contains(&crate::publish::FAILED_PROBLEM)
        }

        fn unsent(&self) -> bool {
            let problems = self.outbox.problems();
            problems.contains(&crate::publish::UNSENT_PROBLEM)
        }
    }

    /// A masked Close without a code, under a mask of zeros.
    const CLOSE: &[u8] = &[0x88, 0x80, 0, 0, 0, 0];

    #[tokio::test(start_paused = true)]
    async fn a_pong_that_comes_during_a_slow_write_counts() {
        for answered in [true, false] {
            let mut phone = Phone::new(16);
            phone.outbox.push(vec![msg("a")]);
            let task = tokio::spawn(phone.relay());
            let first = phone.ping().await;
            assert_eq!(phone.began.elapsed(), PROBE);
            for _ in 0..2 {
                phone.ping().await;
            }
            let fourth = phone.ping().await;
            assert_eq!(phone.began.elapsed(), 4 * PROBE);
            // The app takes nothing for a while, so this one is stuck.
            phone.at(130).await;
            phone.outbox.push(vec![msg("b")]);
            phone.at(135).await;
            assert!(phone.unsent());
            if !answered {
                assert_eq!(task.await.expect("relay"), "missed pong");
                assert_eq!(phone.began.elapsed(), PROBE + PONG);
                assert!(!phone.failed());
                continue;
            }
            phone.send(&pong(&first)).await;
            // Past the deadline of the first ping.
            phone.at(151).await;
            assert!(!phone.unsent());
            phone.message("b").await;
            // This ping was due during the write, and is the first after it.
            let last = phone.ping().await;
            assert_eq!(phone.began.elapsed().as_secs(), 151);
            phone.send(&pong(&fourth)).await;
            // "b" was written after the ping that is answered now.
            phone.at(251).await;
            assert!(phone.unsent());
            phone.send(&pong(&last)).await;
            phone.at(252).await;
            assert!(phone.outbox.problems().is_empty());
            assert!(!task.is_finished());
        }
    }

    /// Every write takes 45 seconds, the pings' too, and there is always a
    /// next line.
    #[tokio::test(start_paused = true)]
    async fn a_due_ping_goes_before_the_next_line_and_slow_writes_are_no_failure() {
        let mut phone = Phone::new(8);
        let lines = ["0", "1", "2", "3", "4", "5"];
        phone.outbox.push(lines.map(msg).into());
        let task = tokio::spawn(phone.relay());
        for (n, expected) in ["open"].iter().chain(&lines).enumerate() {
            let n = n as u64;
            phone.at(90 * n + 45).await;
            let (first, payload) = frame(&mut phone.down).await.expect("a frame");
            let text = String::from_utf8_lossy(&payload);
            assert_eq!(first, 0x81);
            assert!(text.contains(&format!("\"{expected}\"")), "{text}");
            phone.at(90 * n + 90).await;
            let (first, nonce) = frame(&mut phone.down).await.expect("a frame");
            assert_eq!(first, 0x89, "after line {n}");
            phone.send(&pong(&nonce)).await;
        }
        phone.at(631).await;
        assert!(phone.outbox.problems().is_empty());
        assert!(!task.is_finished());
    }

    /// A line and a due ping seen at once: the ping goes first, and so does
    /// not stand for the line, also when the line was taken from the log.
    #[tokio::test(start_paused = true)]
    async fn a_line_that_waits_for_a_ping_is_not_shown_read_by_it() {
        let small: crate::publish::RawOutbox = toml::from_str("cap = 1000").expect("outbox");
        let small = small.validate().expect("valid");
        let mut taken_first = false;
        for evict in [false, true] {
            for _ in 0..32 {
                let mut phone = Phone::new(8);
                phone.outbox = Arc::new(Outbox::new(small));
                let mut relay = phone.relay();
                let (first, _) = tokio::select! {
                    reason = &mut relay => panic!("{reason}"),
                    open = frame(&mut phone.down) => open.expect("open"),
                };
                assert_eq!(first, 0x81);
                let early = phone.began + PROBE - Duration::from_secs(1);
                assert!(time::timeout_at(early, &mut relay).await.is_err());
                time::advance(Duration::from_secs(2)).await;
                phone.outbox.push(vec![msg("a")]);
                assert!((&mut relay).now_or_never().is_none());
                if evict {
                    // The ping is stuck. Only a line taken before it is still
                    // written once the log has lost it.
                    let quiet = (0..1000).map(|n| msg(&format!("q{n}")));
                    phone.outbox.push(quiet.collect());
                }
                let task = tokio::spawn(relay);
                let (first, nonce) = frame(&mut phone.down).await.expect("ping");
                assert_eq!(first, 0x89);
                let (_, line) = frame(&mut phone.down).await.expect("line");
                let is_a = String::from_utf8_lossy(&line).contains("\"id\":\"a\"");
                if evict {
                    taken_first |= is_a;
                    continue;
                }
                assert!(is_a);
                phone.send(&pong(&nonce)).await;
                // The app reads on, and answers no more.
                let mut rest = Vec::new();
                let reading = tokio::io::AsyncReadExt::read_to_end(&mut phone.down, &mut rest);
                let end = phone.began + Duration::from_secs(152);
                assert!(time::timeout_at(end, reading).await.is_err());
                assert!(phone.unsent());
                assert!(!task.is_finished());
            }
        }
        assert!(taken_first);
    }

    /// An app that never stops sending: there is always one more pong to read,
    /// until the turn's budget is spent as on a socket.
    struct Endless;

    impl AsyncRead for Endless {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let budget = std::task::ready!(tokio::task::coop::poll_proceed(cx));
            buf.put_slice(&pong(b"nonsense"));
            budget.made_progress();
            Poll::Ready(Ok(()))
        }
    }

    /// It holds up neither a line nor a ping. No time passes by itself here,
    /// so the turns are counted.
    #[tokio::test(start_paused = true)]
    async fn an_app_that_keeps_sending_holds_up_nothing() {
        use tokio::io::AsyncReadExt as _;
        let outbox = Arc::new(Outbox::default());
        let (_stop, stop) = watch::channel(false);
        let (mut down, write) = tokio::io::duplex(1 << 16);
        let server = tokio::io::join(Endless, write);
        let ws = WebSocket::from_upgraded(server, &[], accepted());
        let mut relay = Box::pin(relay(ws, whole_log(&outbox), stop));
        let mut got = Vec::new();
        let mut turns = async |wanted: Option<&[u8]>| {
            for _ in 0..200 {
                assert!((&mut relay).now_or_never().is_none());
                tokio::task::yield_now().await;
                drop(down.read_buf(&mut got).now_or_never());
                if wanted.is_some_and(|w| got.windows(w.len()).any(|got| got == w)) {
                    return true;
                }
            }
            false
        };
        assert!(!turns(None).await);
        outbox.push(vec![msg("a")]);
        assert!(turns(Some(b"\"id\":\"a\"")).await);
        time::advance(PROBE).await;
        assert!(turns(Some(&[0x89, 8])).await);
    }

    /// The app can have the ping, and its pong be in, before the ping's write
    /// is done on kvakk's side.
    #[tokio::test(start_paused = true)]
    async fn a_pong_before_the_end_of_its_pings_write_counts() {
        let mut phone = Phone::new(1 << 16);
        phone.outbox.push(vec![msg("a")]);
        let task = tokio::spawn(phone.relay());
        phone.message("a").await;
        phone.at(29).await;
        phone.flushes.hold(true);
        let nonce = phone.ping().await;
        assert_eq!(phone.began.elapsed(), PROBE);
        phone.send(&pong(&nonce)).await;
        phone.at(35).await;
        phone.flushes.hold(false);
        // The next is due from the end of that write, and waits its own time.
        phone.ping().await;
        assert_eq!(phone.began.elapsed().as_secs(), 65);
        while frame(&mut phone.down).await.is_some() {}
        assert_eq!(phone.began.elapsed(), Duration::from_secs(65) + PONG);
        assert_eq!(task.await.expect("relay"), "missed pong");
        assert!(phone.outbox.problems().is_empty());
    }

    /// The app's Close ends the stream during a write too. One that comes
    /// before the write's message was even queued makes that write end at
    /// once; it is no failure of the write.
    #[tokio::test(start_paused = true)]
    async fn a_close_during_a_write_ends_the_stream() {
        for (queued, close, reason, end) in [
            (true, 5, "connection closed", 10),
            (false, 5, "connection closed", 10),
            (false, 59, "connection closed", 64),
            // Stuck for all of its time, whatever came meanwhile.
            (true, 59, "write timed out", 60),
        ] {
            let mut phone = Phone::new(8);
            let mut long = msg("a");
            if !queued {
                long.message = "m".repeat(1 << 17);
            }
            let task = tokio::spawn(phone.relay());
            let (first, _) = frame(&mut phone.down).await.expect("open");
            assert_eq!(first, 0x81);
            if !queued {
                // The answer to this does not fit the way down, and a long
                // message waits for all that is queued before it.
                phone.send(b"\x89\x8a\0\0\0\0ten bytes.").await;
                time::sleep(Duration::from_millis(1)).await;
            }
            phone.outbox.push(vec![long]);
            phone.at(close).await;
            phone.send(CLOSE).await;
            let case = format!("{queued} {close}");
            assert_eq!(task.await.expect("relay"), reason, "{case}");
            assert_eq!(phone.began.elapsed().as_secs(), end, "{case}");
            assert_eq!(phone.failed(), reason == "write timed out", "{case}");
        }
    }

    /// The relay does not run while the deadlines of a ping and of a write
    /// pass: the reason is the one that passed first.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_that_passed_first_is_the_reason() {
        enum Then {
            Stuck,
            Closed,
            Taken,
        }
        // The first ping, unanswered, is overdue at 150.
        for (from, then, reason) in [
            (80, Then::Stuck, "write timed out"),
            (80, Then::Closed, "write timed out"),
            (80, Then::Taken, "missed pong"),
            // The ping due at 90 is stuck until 150 as well.
            (90, Then::Stuck, "missed pong"),
        ] {
            for _ in 0..32 {
                use tokio::io::AsyncReadExt as _;
                // The line below fits in two halves; the ping gets stuck in 8.
                let room = if from == 80 { 512 } else { 8 };
                let mut phone = Phone::new(room);
                let began = phone.began;
                let at = |seconds| began + Duration::from_secs(seconds);
                let mut relay = phone.relay();
                let mut read = Vec::new();
                tokio::select! {
                    () = time::sleep_until(at(from - 1)) => {}
                    reason = &mut relay => panic!("{reason}"),
                    _ = phone.down.read_to_end(&mut read) => panic!("ended"),
                }
                if from == 80 {
                    assert!(time::timeout_at(at(80), &mut relay).await.is_err());
                    let mut long = msg("a");
                    long.message = "m".repeat(700);
                    phone.outbox.push(vec![long]);
                }
                assert!(time::timeout_at(at(132), &mut relay).await.is_err());
                if matches!(then, Then::Closed) {
                    phone.send(CLOSE).await;
                }
                assert!(time::timeout_at(at(134), &mut relay).await.is_err());
                time::advance(Duration::from_secs(17)).await;
                if matches!(then, Then::Taken) {
                    // Room for the rest: the write is done once looked at.
                    phone.down.read_exact(&mut [0; 512]).await.expect("half");
                }
                assert_eq!(relay.await, reason, "from {from}");
                assert_eq!(phone.failed(), reason == "write timed out");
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
        states(
            &d,
            "A JSON stream takes them through a capacity-one handoff",
        );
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
                "missed a {}-second handoff (JSON) or write (WebSocket) deadline",
                seconds(WRITE)
            ),
        );
        states(
            &d,
            &format!("each with a deadline of {} seconds", seconds(WRITE)),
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
