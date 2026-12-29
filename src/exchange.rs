//! One HTTP/1.1 exchange on one connection, served with straumr-server.
//!
//! Only straumr's driver of a single stream is used. Accepting, the
//! connection pools, the deadlines of a request and the drain are kvakk's own
//! ([`crate::server`], [`crate::ingest`]), so every limit straumr would add
//! beside them is off here. What it does is parse, frame and write, and
//! notice a client that leaves. Requests and responses are the `http` crate's
//! types on kvakk's side; this is the one place that translates.
//!
//! One request per connection: keep-alive is off, so every ordinary answer
//! carries `Connection: close` and the connection ends with it. Caddy holds an
//! idle upstream connection longer than kvakk waits for headers, so with
//! keep-alive every quiet pooled connection would end as a header timeout. Now
//! one is only a connection whose request's headers never completed.

use std::{
    io,
    pin::Pin,
    sync::{
        Mutex, PoisonError,
        mpsc::{Receiver, sync_channel},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::Stream;
use http::{HeaderMap, Method, StatusCode, Uri, header::CONTENT_ENCODING};
use straumr_server::{
    BodyError, BodyLimit, Cancelled, EventSink, FailureCause, FinalStatus, HeadErrors,
    HeadTimeouts, ListenerEvent, PeerError, Phase, StopSource,
    web::{App, Config, ContextInfo, OnDisconnect, Reply, runtime},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, mpsc, watch},
};

use crate::{
    conn::Streaming,
    ingest::Dropped,
    shutdown,
    subscribe::{Line, Socket, WRITE},
};

pub(crate) type Request = http::Request<Incoming>;
pub(crate) type Response = http::Response<Body>;

/// A request's body, not read yet. The mutex is never locked: it lets a
/// request be borrowed across an await, which straumr's body alone does not.
pub(crate) struct Incoming {
    body: Mutex<straumr_server::web::Body>,
    /// It came with a Content-Encoding.
    coded: bool,
}

impl Incoming {
    /// The whole body, or `None` if it is over `limit` bytes.
    pub(crate) async fn collect(self, limit: usize) -> Result<Option<Vec<u8>>, BodyError> {
        if self.coded {
            // The contract has no Content-Encoding, and straumr leaves it to
            // whoever reads the body. It is read as a byte that is no JSON,
            // so it is refused like any other such body, also where none may
            // be, and whatever its bytes are.
            return Ok(Some(vec![0]));
        }
        let body = self
            .body
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        match body.collect(BodyLimit(limit as u64)).await {
            Ok(body) => Ok(Some(body)),
            Err(BodyError::TooLarge) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Every response body kvakk sends.
pub(crate) enum Body {
    Full(Vec<u8>),
    /// A live subscription stream.
    Lines(Lines),
    /// None: the connection becomes this WebSocket.
    Socket(Box<Socket>),
}

/// A complete body.
pub(crate) fn full(bytes: impl Into<Vec<u8>>) -> Body {
    Body::Full(bytes.into())
}

impl Body {
    /// Keeps `streaming` for as long as a live stream's body is there.
    pub(crate) fn holding(self, streaming: Streaming) -> Self {
        match self {
            Self::Lines(lines) => Self::Lines(Lines {
                _streaming: Some(streaming),
                ..lines
            }),
            other => other,
        }
    }

    #[cfg(test)]
    pub(crate) fn bytes(self) -> Vec<u8> {
        match self {
            Self::Full(bytes) => bytes,
            Self::Lines(_) | Self::Socket(_) => panic!("not a complete body"),
        }
    }
}

/// A streamed body fed one line at a time: the next is taken once the last is
/// written. It holds its stream permit until the connection lets go of it.
pub(crate) struct Lines {
    lines: mpsc::Receiver<Line>,
    _permit: OwnedSemaphorePermit,
    _streaming: Option<Streaming>,
}

impl Lines {
    pub(crate) const fn new(lines: mpsc::Receiver<Line>, permit: OwnedSemaphorePermit) -> Self {
        Self {
            lines,
            _permit: permit,
            _streaming: None,
        }
    }
}

impl Stream for Lines {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.lines
            .poll_recv(cx)
            .map(|line| line.map(|line| Ok(line.bytes)))
    }
}

/// How a connection ended.
pub(crate) enum End<S> {
    /// Answered, or closed by a client that asked nothing.
    Done,
    /// The handler wants it closed without an answer.
    Dropped(Dropped),
    Failed(Failure),
    /// It is a WebSocket now; the bytes were read past the request.
    Upgraded(S, Vec<u8>, Box<Socket>),
}

/// What went wrong on a connection, as [`crate::server`] counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    HeaderTimeout,
    Reset,
    /// The client left before its request or its answer was whole.
    Incomplete,
    BodyRead,
    Other,
}

impl Failure {
    /// `None` for what is no failure: a body over the limit was answered, and
    /// so was a request whose client is late to close or has just left.
    fn of(phase: Phase, cause: FailureCause, error: &io::Error) -> Option<Self> {
        if phase == Phase::Linger {
            return None;
        }
        Some(match cause {
            FailureCause::Limit => return None,
            FailureCause::Timeout if phase == Phase::Head => Self::HeaderTimeout,
            _ if matches!(phase, Phase::Body | Phase::Continue) => Self::BodyRead,
            _ if error.kind() == io::ErrorKind::ConnectionReset => Self::Reset,
            FailureCause::Malformed(PeerError::UnexpectedEof)
            | FailureCause::Cancelled(Cancelled::PeerDisconnected(_)) => Self::Incomplete,
            _ => Self::Other,
        })
    }

    /// The first among what the driver reported beside its result.
    fn reported(events: &Receiver<ListenerEvent>) -> Option<Self> {
        events.try_iter().find_map(|event| match event {
            ListenerEvent::Failure {
                phase,
                cause,
                error,
                ..
            } => Self::of(phase, cause, &error),
            _ => None,
        })
    }
}

fn config(header_read: Duration) -> Config {
    let mut config = Config::default();
    // For each block or line, not for the whole answer. Nothing else ends a
    // stream whose reader takes nothing: its feed ends, but the line being
    // written keeps the connection and its permit. Longer than the feed's own
    // deadline, so that a feed held up shows in health first.
    config.transport.write_timeout = 2 * WRITE;
    config.exchange.keep_alive = false;
    config.exchange.head_errors = HeadErrors::Empty;
    config.exchange.head_timeouts = HeadTimeouts {
        head: header_read,
        idle: None,
    };
    config.exchange.route_unknown_expectations = true;
    // The handler reads a body under its own deadline.
    config.upload_timeout = Duration::MAX;
    // A subscription sends its own keepalives.
    config.silence = Duration::MAX;
    config.on_disconnect = OnDisconnect::EndRequest;
    config
}

/// Serves the one request of `stream` with `handler`. Once `stop` is true a
/// connection still waiting for its request ends; one that has it goes on.
pub(crate) async fn serve<S, H, F>(
    stream: S,
    header_read: Duration,
    mut stop: watch::Receiver<bool>,
    handler: H,
) -> End<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Fn(Request) -> F + Send + Sync + 'static,
    F: Future<Output = Result<Response, Dropped>> + Send + 'static,
{
    let (dropped, mut drops) = mpsc::channel(1);
    let mut app = App::default();
    app.layer(move |req, _| {
        let handled = request(req).map(&handler);
        let dropped = dropped.clone();
        async move {
            match handled {
                Some(handled) => match handled.await {
                    Ok(response) => reply(response),
                    Err(why) => {
                        // The driver would answer whatever is returned, so
                        // nothing is: this future goes with the connection.
                        drop(dropped.try_send(why));
                        std::future::pending().await
                    }
                },
                None => straumr_server::Response::new(FinalStatus::BAD_REQUEST).into(),
            }
        }
    });
    // The layer answers everything. A request without a route would reach it
    // too, but with its body taken away.
    for method in [straumr_server::Method::GET, straumr_server::Method::POST] {
        app.route(method, "/*path", BodyLimit(u64::MAX), |_| async {
            straumr_server::Response::new(FinalStatus::NOT_FOUND)
        });
    }
    let (events, reported) = sync_channel(4);
    let stopping = StopSource::new();
    let info = ContextInfo {
        stop: stopping.token(),
        ..ContextInfo::default()
    };
    let served = runtime::serve_connection(
        stream,
        &app,
        config(header_read),
        info,
        EventSink::new(events).into(),
    );
    let served = async {
        tokio::pin!(served);
        tokio::select! {
            biased;
            () = shutdown::stopped(&mut stop) => stopping.stop(),
            served = served.as_mut() => return served,
        }
        served.await
    };
    let served = tokio::select! {
        biased;
        Some(why) = drops.recv() => return End::Dropped(why),
        served = served => served,
    };
    // Both can happen in one poll, and the handler knows why.
    if let Ok(why) = drops.try_recv() {
        return End::Dropped(why);
    }
    let failure = match served {
        Ok(Some((up, state))) => match state.downcast::<Socket>() {
            Ok(socket) => return End::Upgraded(up.stream, up.leftover, socket),
            Err(_) => Some(Failure::Other),
        },
        Ok(None) => Failure::reported(&reported),
        Err(ended) => Failure::of(ended.phase, ended.cause, &ended.error),
    };
    failure.map_or(End::Done, End::Failed)
}

/// `None` for a target or a field that kvakk's types do not take.
fn request(req: straumr_server::web::Request) -> Option<Request> {
    let head = req.head.view();
    let headers = HeaderMap::try_from(head.headers()).ok()?;
    let mut request = http::Request::new(Incoming {
        body: Mutex::new(req.body),
        coded: headers.contains_key(CONTENT_ENCODING),
    });
    *request.method_mut() = Method::from_bytes(head.method_str().as_bytes()).ok()?;
    *request.uri_mut() = Uri::try_from(head.target()).ok()?;
    *request.headers_mut() = headers;
    Some(request)
}

fn reply(response: Response) -> Reply {
    let (parts, body) = response.into_parts();
    let mut head = if parts.status == StatusCode::SWITCHING_PROTOCOLS {
        straumr_server::Response::switching_protocols("websocket")
    } else {
        let status = FinalStatus::new(parts.status.as_u16());
        straumr_server::Response::new(status.unwrap_or(FinalStatus::INTERNAL_SERVER_ERROR))
    };
    for (name, value) in &parts.headers {
        head = head.header(name.as_str(), value.as_bytes());
    }
    match body {
        Body::Full(bytes) => head.body(bytes).into(),
        Body::Lines(lines) => Reply::chunks(head, None, lines),
        Body::Socket(socket) => Reply::upgrade(head, *socket),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        sync::Semaphore,
    };

    use super::*;

    /// Serves `raw` and gives the whole answer and how it ended.
    async fn serving<F>(
        raw: &str,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) -> (String, End<tokio::io::DuplexStream>)
    where
        F: Future<Output = Result<Response, Dropped>> + Send + 'static,
    {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        client.write_all(raw.as_bytes()).await.expect("write");
        let (_stop, stopping) = watch::channel(false);
        let end = serve(server, Duration::from_secs(30), stopping, handler).await;
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.expect("read");
        (answer, end)
    }

    /// The body as the handler gets it, with 4 bytes allowed.
    async fn echo(req: Request) -> Result<Response, Dropped> {
        let body = req.into_body().collect(4).await;
        let body = body.map_err(|e| Dropped::BodyRead(Box::new(e)))?;
        let Some(body) = body else {
            let mut large = Response::new(full("too large"));
            *large.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
            return Ok(large);
        };
        Ok(Response::new(full(format!("<{}>", body.escape_ascii()))))
    }

    #[tokio::test(start_paused = true)]
    async fn bodies_reach_the_handler_whole_or_not_at_all() {
        let post = |rest: &str| format!("POST /v1/x HTTP/1.1\r\nHost: a\r\n{rest}");
        for (raw, code, body) in [
            (post("Content-Length: 4\r\n\r\nabcd"), "200", "<abcd>"),
            (
                post("Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"),
                "200",
                "<abcd>",
            ),
            (post("Content-Length: 5\r\n\r\nabcde"), "413", "too large"),
            (
                post("Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"),
                "413",
                "too large",
            ),
            (
                post("Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\nab"),
                "200",
                "<\\x00>",
            ),
            // Not even one that would pass for JSON, or is empty.
            (
                post("Content-Encoding: identity\r\nContent-Length: 2\r\n\r\n{}"),
                "200",
                "<\\x00>",
            ),
            (
                post("Content-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"),
                "200",
                "<\\x00>",
            ),
        ] {
            let (answer, end) = serving(&raw, echo).await;
            assert_eq!(answer.get(9..12), Some(code), "{raw}: {answer}");
            assert!(answer.ends_with(&format!("\r\n\r\n{body}")), "{answer}");
            assert!(matches!(end, End::Done), "{raw}");
        }
    }

    /// Any method and path is the handler's to judge.
    #[tokio::test(start_paused = true)]
    async fn every_request_reaches_the_handler() {
        for line in ["GET /", "PUT /v1/events?x=1", "DELETE /a/b", "FOO /c"] {
            let raw = format!("{line} HTTP/1.1\r\nHost: a\r\n\r\n");
            let (answer, _) = serving(&raw, |req| async move {
                let said = format!("{} {}", req.method(), req.uri());
                Ok(Response::new(full(said)))
            })
            .await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert!(answer.ends_with(line), "{answer}");
        }
    }

    /// A reader that takes nothing holds neither connection nor permit.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_stream_ends_and_gives_its_permit_back() {
        let streams = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&streams).try_acquire_owned().expect("permit");
        let (feed, lines) = mpsc::channel(1);
        feed.send(Line::event(Bytes::from(vec![b'x'; 1 << 10])))
            .await
            .expect("line");
        let lines = Mutex::new(Some(Lines::new(lines, permit)));
        let (mut client, server) = tokio::io::duplex(256);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .expect("write");
        let (_stop, stopping) = watch::channel(false);
        let began = tokio::time::Instant::now();
        let end = serve(server, Duration::from_secs(30), stopping, move |_| {
            let lines = lines.lock().expect("lines").take().expect("one request");
            async move { Ok(Response::new(Body::Lines(lines))) }
        })
        .await;
        assert!(matches!(end, End::Failed(Failure::Other)));
        assert_eq!(began.elapsed(), 2 * WRITE);
        assert_eq!(streams.available_permits(), 1);
        assert!(feed.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_request_gets_no_answer() {
        let raw = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let (answer, end) = serving(raw, |_| async { Err(Dropped::Crowded) }).await;
        assert_eq!(answer, "");
        assert!(matches!(end, End::Dropped(Dropped::Crowded)));
    }
}
