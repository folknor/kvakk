//! The HTTP listener behind Caddy.
//!
//! deploy's Caddy site proxies the whole domain to `localhost:$PORT`, and
//! Caddy may dial either loopback address for `localhost`, so kvakk listens
//! on both 127.0.0.1 and ::1. Both are bound before either serves: failing
//! to bind one fails the start. Every path Caddy forwards is public, so
//! kvakk serves nothing it does not mean to expose (requirements R1); there
//! is no status path, and every request goes to [`Ingest`], which answers
//! 401 to anything without a known token and serves the ntfy subscription
//! only to the ntfy token. HTTP/1.1 only, each connection driven by
//! [`crate::exchange`]: the owner ruled out a web framework.
//!
//! With a `[tailnet]` table kvakk also listens on the host's tailnet address,
//! plain HTTP, where ingest asks tailscaled who each connection's peer is
//! ([`crate::tailnet`]). That listener has a connection pool of its own, is
//! bound on its own schedule (retried until the address exists, reported in
//! health meanwhile), and drains under the same deadline as the public ones.
//!
//! Shutdown stops accepting, lets open connections finish their requests
//! (one still waiting for its request ends), and gives them the drain
//! ([`Timing`]) before the process exits anyway.
//! A connection carrying an ntfy subscription stream never finishes on its
//! own, so it is dropped at once instead; an upgraded WebSocket has a task of
//! its own and ends itself ([`crate::subscribe`]). A machine's claims request
//! leaves the general pool too, and is dropped as shutdown begins and, in
//! any case, at its request deadline ([`crate::claims::http`]).

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};

use crate::{
    auth::Unauthorized,
    conn::{Conn, Streaming},
    exchange::{self, End, Failure, Request},
    ingest::{Dropped, Ingest, Listener},
    log, shutdown, tailnet,
};

/// How long open connections get to finish after shutdown begins: the
/// ingest request budget ([`crate::ingest::REQUEST_BUDGET`]) plus
/// [`ANSWER_MARGIN`] to write the answer.
const DRAIN: Duration = crate::ingest::REQUEST_BUDGET.saturating_add(ANSWER_MARGIN);

/// What the drain leaves after a request that used its whole budget.
const ANSWER_MARGIN: Duration = Duration::from_secs(2);

/// Allow one restart flag poll and one second for exit bookkeeping.
const DRAIN_MARGIN: Duration = shutdown::FLAG_POLL.saturating_add(Duration::from_secs(1));
/// After the drain, clean or not, how long the process waits for the store
/// thread to finish the commands queued before its stop, runtime teardown
/// included.
pub(crate) const STOP_WAIT: Duration = Duration::from_secs(1);

// Require slack after the drain, writer stop, flag poll and exit allowance.
const _: () = assert!(
    DRAIN.as_nanos() + DRAIN_MARGIN.as_nanos() + STOP_WAIT.as_nanos()
        < shutdown::DEPLOY_WAIT.as_nanos()
);

/// Open connections at once; past it, accepting waits. A live JSON stream
/// gives its permit back and counts against [`crate::subscribe`]'s own
/// stream ceiling instead.
const CONNECTIONS: usize = 256;

/// How long one listener waits after a failed accept before the next.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// How long a request's headers may take to arrive. It runs before ingest's own 15 s budget, so the two together can outlast a client's
/// 30 s bound; protocol.md "Transport" states both. Caddy forwards headers
/// whole, so this guards against a stalled proxy connection, not a slow sender.
const HEADER_READ: Duration = Duration::from_secs(30);

/// The listener's deadlines and bind retry interval. Production serves with
/// [`Timing::PRODUCTION`], the values the assertions above check; tests on
/// real sockets pass short ones, since paused tokio time would fire them
/// while socket I/O is merely pending.
#[derive(Clone, Copy)]
struct Timing {
    drain: Duration,
    header_read: Duration,
    bind_retry: Duration,
}

impl Timing {
    const PRODUCTION: Self = Self {
        drain: DRAIN,
        header_read: HEADER_READ,
        bind_retry: BIND_RETRY,
    };
}

/// Binds both loopback listeners because Caddy's `localhost` may resolve to
/// either address family. Requiring both to bind keeps the listener set ready
/// for either address Caddy may choose.
pub(crate) async fn bind(port: u16) -> Result<[TcpListener; 2], String> {
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let a = TcpListener::bind(v4)
        .await
        .map_err(|e| format!("cannot listen on {v4}: {e}"))?;
    let b = TcpListener::bind(v6)
        .await
        .map_err(|e| format!("cannot listen on {v6}: {e}"))?;
    Ok([a, b])
}

/// Reports the addresses the kernel bound, including the port on each.
fn addresses(listeners: &[TcpListener; 2]) -> Result<[SocketAddr; 2], String> {
    let address = |listener: &TcpListener| {
        listener
            .local_addr()
            .map_err(|e| format!("cannot read the bound address: {e}"))
    };
    let [a, b] = listeners;
    Ok([address(a)?, address(b)?])
}

/// At most one accept-failure or HTTP-failure line per this interval.
const LOG_EVERY: Duration = Duration::from_secs(60);
/// How often held refusal and accept-failure counts are checked for logging.
const FLUSH_EVERY: Duration = Duration::from_secs(10);

/// Logs the bound addresses, serves until `stop` turns true, then drains.
/// Returns whether the general connection permits all came back within the
/// drain. A refusal being recorded has a share of its connection's, so after
/// a clean drain each one is with the writer or was reported lost, also
/// where the client left. Live JSON streams and admitted claims return
/// theirs early and may still be closing. An upgraded WebSocket handles the
/// stop in its own task ([`crate::subscribe`]).
pub(crate) async fn serve(
    listeners: [TcpListener; 2],
    hosts: usize,
    ingest: Arc<Ingest>,
    unauthorized: &Unauthorized,
    stop: watch::Receiver<bool>,
    tailnet: Option<TailnetListener>,
) -> Result<bool, String> {
    serve_with(
        listeners,
        hosts,
        ingest,
        unauthorized,
        stop,
        Timing::PRODUCTION,
        tailnet,
    )
    .await
}

/// The tailnet listener to serve beside the public ones: its address, and
/// the health it reports whether it is bound in.
pub(crate) struct TailnetListener {
    pub(crate) listen: SocketAddr,
    pub(crate) health: Arc<tailnet::Health>,
}

/// How often an unbound tailnet listener tries to bind again.
const BIND_RETRY: Duration = Duration::from_secs(10);

/// Open tailnet connections at once: a pool of its own, so tailnet peers
/// can never take the connections the public listener needs.
const TAILNET_CONNECTIONS: usize = 64;

/// [`serve`] with the listener's deadlines given.
async fn serve_with(
    listeners: [TcpListener; 2],
    hosts: usize,
    ingest: Arc<Ingest>,
    unauthorized: &Unauthorized,
    stop: watch::Receiver<bool>,
    timing: Timing,
    tailnet: Option<TailnetListener>,
) -> Result<bool, String> {
    let addresses = addresses(&listeners)?;
    let [a, b] = addresses;
    log::info!("kvakk", "listening on {a}, {b}, {hosts} configured hosts");
    let drops = Arc::new(DropCounts::default());
    let failing = addresses.map(|addr| (addr, log::Throttle::new(LOG_EVERY)));
    let mut every = tokio::time::interval(FLUSH_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let first_report = tokio::time::Instant::now() + LOG_EVERY;
    let mut drop_report = tokio::time::interval_at(first_report, LOG_EVERY);
    drop_report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let tailnet_failing = log::Throttle::new(LOG_EVERY);
    let desk = Arc::clone(&ingest);
    let serving = async {
        let public = accept_and_drain(
            listeners,
            Arc::clone(&ingest),
            stop.clone(),
            &failing,
            &drops,
            timing,
        );
        let tailnet = async {
            match tailnet {
                Some(t) => {
                    serve_tailnet(t, ingest, stop.clone(), &tailnet_failing, &drops, timing).await
                }
                None => true,
            }
        };
        let (public, tailnet) = tokio::join!(public, tailnet);
        public && tailnet
    };
    tokio::pin!(serving);
    let clean = loop {
        tokio::select! {
            clean = &mut serving => break clean,
            _ = every.tick() => {
                unauthorized.flush(false);
                flush_accepts(&failing, false);
            }
            _ = drop_report.tick() => {
                drops.flush();
                desk.claims().report();
            }
        }
    };
    unauthorized.flush(true);
    flush_accepts(&failing, true);
    drops.flush();
    desk.claims().report();
    Ok(clean)
}

async fn accept_and_drain(
    listeners: [TcpListener; 2],
    ingest: Arc<Ingest>,
    mut stop: watch::Receiver<bool>,
    failing: &[(SocketAddr, log::Throttle); 2],
    drops: &Arc<DropCounts>,
    timing: Timing,
) -> bool {
    let connections = Arc::new(Semaphore::new(CONNECTIONS));
    let [a, b] = listeners;
    let mut accept_a = Box::pin(accept(&a, failing[0].0, &failing[0].1));
    let mut accept_b = Box::pin(accept(&b, failing[1].0, &failing[1].1));
    let mut prefer_a = true;
    loop {
        // Prefer an already-ready stop over admitting or accepting more work.
        let permit = tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => break,
            p = Arc::clone(&connections).acquire_owned() => p,
        };
        let Ok(permit) = permit else { break };
        let accepted = if prefer_a {
            tokio::select! {
                biased;
                _ = shutdown::stopped(&mut stop) => None,
                stream = &mut accept_a => Some((0, stream)),
                stream = &mut accept_b => Some((1, stream)),
            }
        } else {
            tokio::select! {
                biased;
                _ = shutdown::stopped(&mut stop) => None,
                stream = &mut accept_b => Some((1, stream)),
                stream = &mut accept_a => Some((0, stream)),
            }
        };
        prefer_a = !prefer_a;
        match accepted {
            Some((which, (stream, _))) => {
                tokio::spawn(connection(
                    stream,
                    permit,
                    Arc::clone(&ingest),
                    stop.clone(),
                    Arc::clone(drops),
                    timing.header_read,
                    Listener::Public,
                ));
                if which == 0 {
                    accept_a = Box::pin(accept(&a, failing[0].0, &failing[0].1));
                } else {
                    accept_b = Box::pin(accept(&b, failing[1].0, &failing[1].1));
                }
            }
            None => break,
        }
    }
    // The pending accepts borrow the listeners; end them first so the
    // listeners can close before the drain.
    drop((accept_a, accept_b));
    drop((a, b));
    // This waits only for connections still in the general pool, and the
    // refusals of connections that ended ([`Conn::general`]). Live
    // JSON streams and admitted claims have already returned their permits.
    let all = u32::try_from(CONNECTIONS).unwrap_or(u32::MAX);
    tokio::time::timeout(timing.drain, connections.acquire_many(all))
        .await
        .is_ok()
}

/// Binds the tailnet listener, retrying every [`BIND_RETRY`] while it
/// cannot (the tailnet address is absent until tailscaled brings it up),
/// then serves it from its own connection pool until `stop`, and drains
/// that pool. Health reports it unbound until it binds; the public
/// listeners serve meanwhile. Gives whether the drain was clean.
async fn serve_tailnet(
    t: TailnetListener,
    ingest: Arc<Ingest>,
    mut stop: watch::Receiver<bool>,
    failing: &log::Throttle,
    drops: &Arc<DropCounts>,
    timing: Timing,
) -> bool {
    let binding = log::Throttle::new(LOG_EVERY);
    let listener = loop {
        match TcpListener::bind(t.listen).await {
            Ok(listener) => break listener,
            Err(error) => {
                t.health.bound(false);
                if let Some(held) = binding.admit() {
                    let count = held + 1;
                    let why = if error.kind() == io::ErrorKind::AddrNotAvailable {
                        "the address is not up yet"
                    } else {
                        "it cannot be bound"
                    };
                    log::warning!(
                        "ingress",
                        "tailnet listener {} not bound after {count} tries, {why}; retrying every {}s (latest error: {error})",
                        t.listen,
                        timing.bind_retry.as_secs()
                    );
                }
            }
        }
        tokio::select! {
            biased;
            () = shutdown::stopped(&mut stop) => return true,
            () = tokio::time::sleep(timing.bind_retry) => {}
        }
    };
    t.health.bound(true);
    log::info!("kvakk", "tailnet listener on {}", t.listen);
    let connections = Arc::new(Semaphore::new(TAILNET_CONNECTIONS));
    loop {
        let permit = tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => break,
            p = Arc::clone(&connections).acquire_owned() => p,
        };
        let Ok(permit) = permit else { break };
        let accepted = tokio::select! {
            biased;
            () = shutdown::stopped(&mut stop) => None,
            accepted = accept(&listener, t.listen, failing) => Some(accepted),
        };
        let Some((stream, peer)) = accepted else {
            break;
        };
        tokio::spawn(connection(
            stream,
            permit,
            Arc::clone(&ingest),
            stop.clone(),
            Arc::clone(drops),
            timing.header_read,
            Listener::Tailnet(peer),
        ));
    }
    drop(listener);
    if let Some(count) = failing.flush(true) {
        log::warning!(
            "ingress",
            "accept on {} failed {count} more times",
            t.listen
        );
    }
    let all = u32::try_from(TAILNET_CONNECTIONS).unwrap_or(u32::MAX);
    tokio::time::timeout(timing.drain, connections.acquire_many(all))
        .await
        .is_ok()
}

/// Retries one listener on its own timer, so an error on one address family
/// does not stop accepting from the other.
async fn accept(
    listener: &TcpListener,
    addr: SocketAddr,
    throttle: &log::Throttle,
) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            Err(error) => {
                if let Some(held) = throttle.admit() {
                    let count = held + 1;
                    log::warning!(
                        "ingress",
                        "accept on {addr} failed {count} times, retrying (latest error: {error})"
                    );
                }
                tokio::time::sleep(ACCEPT_RETRY).await;
            }
        }
    }
}

fn flush_accepts(failing: &[(SocketAddr, log::Throttle); 2], stopping: bool) {
    for (addr, throttle) in failing {
        if let Some(count) = throttle.flush(stopping) {
            log::warning!("ingress", "accept on {addr} failed {count} more times");
        }
    }
}

async fn connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    permit: OwnedSemaphorePermit,
    ingest: Arc<Ingest>,
    mut stop: watch::Receiver<bool>,
    drops: Arc<DropCounts>,
    header_read: Duration,
    listener: Listener,
) {
    // Declared before the exchange, so dropped after it: what it holds is
    // free only once the connection's buffers are.
    let link = Conn::new(permit);
    let handler_link = Arc::clone(&link);
    let handler_stop = stop.clone();
    let handler = move |req: Request| {
        let ingest = Arc::clone(&ingest);
        let link = Arc::clone(&handler_link);
        let stop = handler_stop.clone();
        // A live JSON response keeps this connection open for its lifetime.
        // Its body already holds one of subscribe's stream permits, taken
        // before the subscription slot, so the connection gives its general
        // permit back and closes when the stream ends.
        async move {
            let response = ingest.handle(req, &link, listener).await?;
            if !link.is_streaming() {
                return Ok(response);
            }
            let streaming = Streaming(Arc::clone(&link));
            let response = response.map(|body| body.holding(streaming));
            link.leave_general();
            // A request in flight goes on after shutdown began. Fail before
            // any part of a late stream is written.
            if *stop.borrow() {
                return Err(Dropped::Shutdown);
            }
            Ok(response)
        }
    };
    let conn = exchange::serve(stream, header_read, stop.clone(), handler);
    tokio::pin!(conn);
    let served = async {
        tokio::select! {
            biased;
            () = shutdown::stopped(&mut stop) => {
                // A subscription stream or a claims request is dropped as
                // shutdown begins, even one stalled writing; other requests
                // drain.
                if link.ends_at_stop() {
                    return End::Done;
                }
                conn.await
            }
            end = conn.as_mut() => end,
        }
    };
    tokio::select! {
        // First, or a reader that takes some just as the time is up would
        // be served past it.
        biased;
        // Whatever is still being written goes with the connection.
        () = link.expired() => drops.on(listener).cut(),
        end = served => match end {
            End::Done => {}
            End::Dropped(why) => drops.on(listener).dropped(&why),
            End::Failed(failure) => drops.on(listener).failed(failure),
            End::Upgraded(stream, read, socket) => {
                tokio::spawn(socket.run(stream, read));
            }
        },
    }
}

/// Connection failures are routine behind a public proxy. Report aggregate
/// counts to the daemon log without emitting a record per connection, per
/// listener: the public one's peer is always Caddy, so the listener is what
/// says where to look. They reach neither heartbeat health nor the digest
/// (protocol.md, "The answer carries kvakk's health"), and a dropped post
/// stays queued on its sender. Each line counts the failures since the
/// last one; counts are reset as they are logged.
#[derive(Default)]
struct DropCounts {
    public: Counts,
    tailnet: Counts,
}

impl DropCounts {
    const fn on(&self, listener: Listener) -> &Counts {
        match listener {
            Listener::Public => &self.public,
            Listener::Tailnet(_) => &self.tailnet,
        }
    }

    fn flush(&self) {
        self.public.flush("public");
        self.tailnet.flush("tailnet");
    }
}

#[derive(Default)]
struct Counts {
    header_timeout: AtomicU64,
    reset: AtomicU64,
    incomplete: AtomicU64,
    body_timeout: AtomicU64,
    body_read: AtomicU64,
    crowded: AtomicU64,
    cut: AtomicU64,
    other: AtomicU64,
}

impl Counts {
    /// A request the handler wanted no answer to.
    fn dropped(&self, why: &Dropped) {
        let count = match why {
            Dropped::BodyTimeout => &self.body_timeout,
            Dropped::BodyRead(_) => &self.body_read,
            Dropped::Crowded => &self.crowded,
            Dropped::Shutdown => return,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    /// A claims connection cut at its deadline.
    fn cut(&self) {
        self.cut.fetch_add(1, Ordering::Relaxed);
    }

    fn failed(&self, failure: Failure) {
        let count = match failure {
            Failure::HeaderTimeout => &self.header_timeout,
            Failure::Reset => &self.reset,
            Failure::Incomplete => &self.incomplete,
            Failure::BodyRead => &self.body_read,
            Failure::Other => &self.other,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    fn flush(&self, listener: &str) {
        let header_timeout = self.header_timeout.swap(0, Ordering::Relaxed);
        let reset = self.reset.swap(0, Ordering::Relaxed);
        let incomplete = self.incomplete.swap(0, Ordering::Relaxed);
        let body_timeout = self.body_timeout.swap(0, Ordering::Relaxed);
        let body_read = self.body_read.swap(0, Ordering::Relaxed);
        let crowded = self.crowded.swap(0, Ordering::Relaxed);
        let cut = self.cut.swap(0, Ordering::Relaxed);
        let other = self.other.swap(0, Ordering::Relaxed);
        if [
            header_timeout,
            reset,
            incomplete,
            body_timeout,
            body_read,
            crowded,
            cut,
            other,
        ] != [0; 8]
        {
            log::warning!(
                "ingress",
                "HTTP failures on the {listener} listener since the last report: {header_timeout} header timeouts, {reset} resets, {incomplete} incomplete messages, {body_timeout} body timeouts, {body_read} body read failures, {crowded} claims requests too many, {cut} claims requests cut at the deadline, {other} other"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    async fn empty(_: Request) -> crate::ingest::Reply {
        Ok(exchange::Response::new(exchange::full(Vec::new())))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_keep_alive_request_is_answered_and_closed() {
        let listener = match TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await {
            Ok(listener) => listener,
            Err(error) => panic!("cannot bind test listener: {error}"),
        };
        let address = match listener.local_addr() {
            Ok(address) => address,
            Err(error) => panic!("cannot read test listener address: {error}"),
        };
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => panic!("cannot accept test connection: {error}"),
            };
            let (_stop, stopping) = watch::channel(false);
            let headers = Duration::from_millis(25);
            exchange::serve(stream, headers, stopping, empty).await
        });
        let response =
            tokio::task::spawn_blocking(move || -> io::Result<(Vec<u8>, std::net::TcpStream)> {
                let mut client = std::net::TcpStream::connect(address)?;
                client.set_read_timeout(Some(Duration::from_secs(1)))?;
                client.write_all(
                    b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
                )?;
                let mut response = Vec::new();
                let mut byte = [0];
                loop {
                    client.read_exact(&mut byte)?;
                    response.push(byte[0]);
                    if response.ends_with(b"\r\n\r\n") {
                        return Ok((response, client));
                    }
                    if response.len() > 8192 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "response headers exceed 8192 bytes",
                        ));
                    }
                }
            })
            .await;
        let response = match response {
            Ok(Ok(pair)) => pair,
            Ok(Err(error)) => panic!("test client failed: {error}"),
            Err(error) => panic!("test client task failed: {error}"),
        };
        // The client stays connected and silent: under keep-alive the server
        // would wait for a next request until its header timer fired.
        let (response, mut client) = response;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let headers = String::from_utf8_lossy(&response).to_ascii_lowercase();
        assert!(headers.contains("connection: close"), "{headers}");

        match tokio::time::timeout(Duration::from_secs(1), server).await {
            Ok(Ok(End::Done)) => {}
            Ok(Ok(_)) => panic!("the connection did not end with its answer"),
            Ok(Err(error)) => panic!("test server task failed: {error}"),
            Err(_) => panic!("the answered connection was not closed"),
        }
        let eof = tokio::task::spawn_blocking(move || client.read(&mut [0; 1]))
            .await
            .expect("client task");
        assert!(matches!(eof, Ok(0)), "{eof:?}");
    }

    /// With keep-alive off, a WebSocket upgrade still hands the connection
    /// over: the 101 does not close it, and the first frame (the `open`
    /// event, unmasked text) arrives on the same socket.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_websocket_upgrade_survives_one_request_connections() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (ingest, _rx, stop) = fixture("server-websocket", 4);
        let (address, serving) = start(ingest, stop.subscribe(), DRAIN).await;
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let request = format!(
            "GET /alerts/ws HTTP/1.1\r\nHost: kvakk\r\nAuthorization: Bearer {}\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            crate::ingest::tests::ntfy_token()
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write upgrade");
        let frame = tokio::time::timeout(Duration::from_secs(5), async {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.expect("read answer"));
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            assert!(head.starts_with("http/1.1 101"), "{head}");
            assert!(!head.contains("connection: close"), "{head}");
            stream.read_u8().await.expect("first frame")
        })
        .await
        .expect("no frame after the upgrade");
        assert_eq!(frame, 0x81, "a final text frame");
        stop.send_replace(true);
        drop(stream);
        drop(tokio::time::timeout(Duration::from_secs(10), serving).await);
    }

    /// Headers that never complete on a fresh connection still end it as a
    /// header timeout, counted on its listener.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn incomplete_headers_count_as_a_header_timeout() {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let drops = Arc::new(DropCounts::default());
        let counted = Arc::clone(&drops);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (_stop, stopping) = watch::channel(false);
            let headers = Duration::from_millis(25);
            if let End::Failed(failure) = exchange::serve(stream, headers, stopping, empty).await {
                counted.on(Listener::Public).failed(failure);
            }
        });
        let client = tokio::task::spawn_blocking(move || -> io::Result<std::net::TcpStream> {
            let mut client = std::net::TcpStream::connect(address)?;
            client.write_all(b"POST /v1/heartbeat HTTP/1.1\r\nHost: localhost\r\n")?;
            Ok(client)
        })
        .await
        .expect("client task")
        .expect("client");
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("the stalled connection did not time out")
            .expect("server task");
        assert_eq!(drops.public.header_timeout.load(Ordering::Relaxed), 1);
        assert_eq!(drops.tailnet.header_timeout.load(Ordering::Relaxed), 0);
        drop(client);
    }

    use crate::{
        ingest::tests::{fill, fixture, ntfy_token, post, refusal_is_lost, refused},
        ledger::{Answer, Command},
    };

    /// Serves `ingest` on two fresh loopback listeners with `drain`. Gives
    /// the address to post to and the serve task.
    async fn start(
        ingest: Arc<Ingest>,
        stop: watch::Receiver<bool>,
        drain: Duration,
    ) -> (SocketAddr, tokio::task::JoinHandle<Result<bool, String>>) {
        let bind = || TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        let listeners = [bind().await.expect("bind"), bind().await.expect("bind")];
        let address = listeners[0].local_addr().expect("address");
        let timing = Timing {
            drain,
            ..Timing::PRODUCTION
        };
        let serving = tokio::spawn(async move {
            let unauthorized = Unauthorized::default();
            serve_with(listeners, 1, ingest, &unauthorized, stop, timing, None).await
        });
        (address, serving)
    }

    /// Posts on a blocking client; gives the whole response.
    fn send(address: SocketAddr) -> tokio::task::JoinHandle<io::Result<Vec<u8>>> {
        tokio::task::spawn_blocking(move || {
            let mut client = std::net::TcpStream::connect(address)?;
            client.set_read_timeout(Some(Duration::from_secs(10)))?;
            client.write_all(&post(0, None))?;
            let mut response = Vec::new();
            drop(client.read_to_end(&mut response));
            Ok(response)
        })
    }

    /// Waits, bounded, until the listener refuses new connections.
    async fn closed(address: SocketAddr) {
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(address).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the listener still accepts after stop");
    }

    async fn held_post(rx: &mut tokio::sync::mpsc::Receiver<Command>) -> Command {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
            Ok(Some(command)) => command,
            _ => panic!("the post never reached the writer"),
        }
    }

    /// A tailnet address the host does not have leaves the listener
    /// unbound in health while the public listeners serve, and a stop ends
    /// its retries cleanly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_absent_tailnet_address_is_unbound_and_retried() {
        let (ingest, _rx, stop) = fixture("server-tailnet-unbound", 4);
        let health = Arc::new(tailnet::Health::new());
        let t = TailnetListener {
            // TEST-NET-1: never one of this host's addresses.
            listen: "192.0.2.1:8443".parse().expect("addr"),
            health: Arc::clone(&health),
        };
        let drops = Arc::new(DropCounts::default());
        let failing = log::Throttle::new(LOG_EVERY);
        let timing = Timing {
            drain: Duration::from_secs(1),
            ..Timing::PRODUCTION
        };
        let serving = serve_tailnet(t, ingest, stop.subscribe(), &failing, &drops, timing);
        tokio::pin!(serving);
        let early = tokio::time::timeout(Duration::from_millis(200), &mut serving).await;
        assert!(early.is_err(), "it gave up instead of retrying");
        assert_eq!(
            health.problems(),
            vec![crate::contract::health_problem::TAILNET_UNBOUND]
        );
        stop.send_replace(true);
        let clean = tokio::time::timeout(Duration::from_secs(5), serving).await;
        assert!(matches!(clean, Ok(true)), "the stop did not end it cleanly");
    }

    /// An ingest on a config with a tailnet listener, and what a test holds
    /// the other ends of.
    struct Parts {
        ingest: Arc<Ingest>,
        health: Arc<tailnet::Health>,
        stop: watch::Sender<bool>,
        whois: Arc<tokio::net::UnixListener>,
    }

    /// The receiver config of host `H0`, with `pin` in its table, and
    /// `machines`, whose tailscaled is in `dir`.
    fn tailnet_config(dir: &std::path::Path, pin: &str, machines: &str) -> crate::config::Config {
        use crate::ingest::tests::{ntfy_token, token};
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            format!(
                "[tailnet]\nlisten = \"100.64.0.1:8443\"\nsocket = \"{}\"\n\
                 [[host]]\nname = \"H0\"\n{pin}defender = false\ntoken = \"{}\"\n\
                 {machines}[ntfy]\ntoken = \"{}\"\n",
                dir.join("whois.sock").display(),
                token(0),
                ntfy_token()
            ),
        )
        .expect("write config");
        let Ok(crate::config::Mode::Receiver(config)) = crate::config::Mode::load(&path) else {
            panic!("expected receiver");
        };
        config
    }

    fn parts(
        config: &crate::config::Config,
        writer: tokio::sync::mpsc::Sender<Command>,
        links: &crate::ledger::Links,
        claims: Option<crate::claims::Handle>,
    ) -> Parts {
        let socket = &config.tailnet().expect("tailnet").socket;
        let whois = Arc::new(tokio::net::UnixListener::bind(socket).expect("bind WhoIs"));
        let (stop, stopping) = watch::channel(false);
        let (tailnet, listener) = crate::tailnet_parts(config).expect("tailnet");
        let ingest = Arc::new(Ingest::new(
            crate::auth::Auth::new(config),
            crate::ingest::Shared {
                unauthorized: Arc::clone(&links.unauthorized),
                writer,
                health: Arc::clone(&links.health),
                outbox: Arc::clone(&links.outbox),
                stop: stopping,
                rules: crate::site::SiteRules::default(),
                tailnet: Some(tailnet),
                claims,
            },
        ));
        Parts {
            ingest,
            health: listener.health,
            stop,
            whois,
        }
    }

    fn links() -> crate::ledger::Links {
        crate::ledger::Links {
            health: Arc::new(crate::ledger::StoreHealth::default()),
            outbox: Arc::new(crate::publish::Outbox::default()),
            unauthorized: Arc::new(Unauthorized::default()),
        }
    }

    struct TailnetFixture {
        ingest: Arc<Ingest>,
        health: Arc<tailnet::Health>,
        stop: watch::Sender<bool>,
        whois: Arc<tokio::net::UnixListener>,
        writer: tokio::task::JoinHandle<()>,
        store: std::path::PathBuf,
        /// To the store's writer.
        tx: tokio::sync::mpsc::Sender<Command>,
        outbox: Arc<crate::publish::Outbox>,
    }

    impl TailnetFixture {
        async fn new(name: &str) -> Self {
            Self::with(name, false).await
        }

        /// With `machine`, node `nTest1` is pinned as machine `ops` and host `h0` posts
        /// only with its token.
        async fn with(name: &str, machine: bool) -> Self {
            if machine {
                Self::of(name, "", "[[machine]]\nname = \"Ops\"\nnode = \"nTest1\"\n").await
            } else {
                Self::of(name, "node = \"nTest1\"\n", "").await
            }
        }

        async fn of(name: &str, pin: &str, machines: &str) -> Self {
            let dir = crate::journal::tests::dir(name);
            std::fs::create_dir(dir.join("data")).expect("data directory");
            Self::open(&dir, pin, machines).await
        }

        /// With the store in `dir`, and claims if a machine may use them, all
        /// set up as the receiver does it.
        async fn open(dir: &std::path::Path, pin: &str, machines: &str) -> Self {
            use crate::{data, ledger};
            let config = tailnet_config(dir, pin, machines);
            let root = data::Root::at(dir).expect("root");
            let store = root.file(data::DataFile::Store);
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            let links = links();
            let outbox = Arc::clone(&links.outbox);
            let shared = ledger::Links {
                health: Arc::clone(&links.health),
                outbox: Arc::clone(&links.outbox),
                unauthorized: Arc::clone(&links.unauthorized),
            };
            let hosts = crate::host_views(&config);
            let judging = (config.timing(), config.storage());
            let (journal, index, retained) =
                crate::replay(&root, &hosts, judging, config.retention()).expect("open store");
            let setup = crate::claims_setup(&root, &config, &journal);
            let writer = ledger::Writer::new(journal, index, links, hosts, retained);
            let writer = crate::writer_nodes(writer, &config);
            let writer = tokio::task::spawn_blocking(move || {
                let mut writer = writer;
                writer.run(rx);
            });
            crate::start_watch(&tx).await.expect("start");
            let claims = setup.and_then(crate::start_claims);
            let Parts {
                ingest,
                health,
                stop,
                whois,
            } = parts(&config, tx.clone(), &shared, claims);
            Self {
                ingest,
                health,
                stop,
                whois,
                writer,
                store,
                tx,
                outbox,
            }
        }

        fn serve(&self, listen: SocketAddr, bind_retry: Duration) -> tokio::task::JoinHandle<bool> {
            let health = Arc::clone(&self.health);
            let ingest = Arc::clone(&self.ingest);
            let stop = self.stop.subscribe();
            tokio::spawn(async move {
                serve_tailnet(
                    TailnetListener { listen, health },
                    ingest,
                    stop,
                    &log::Throttle::new(LOG_EVERY),
                    &Arc::new(DropCounts::default()),
                    Timing {
                        bind_retry,
                        ..Timing::PRODUCTION
                    },
                )
                .await
            })
        }

        async fn finish(self, tail: tokio::task::JoinHandle<bool>) -> Vec<crate::record::Frame> {
            self.stop.send_replace(true);
            assert!(tail.await.expect("tailnet task"));
            drop((self.ingest, self.tx));
            self.writer.await.expect("writer task");
            let mut frames = Vec::new();
            crate::journal::Journal::open(&self.store, |frame| {
                frames.push(frame);
                Ok(())
            })
            .expect("reopen store");
            frames
        }
    }

    async fn test_socket() -> TcpListener {
        TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind")
    }

    async fn wait_for_unbound(health: &tailnet::Health, unbound: bool) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while health
                .problems()
                .contains(&crate::contract::health_problem::TAILNET_UNBOUND)
                != unbound
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("tailnet bind health did not change");
    }

    async fn whois_request(listener: &tokio::net::UnixListener) -> tokio::net::UnixStream {
        use tokio::io::AsyncReadExt as _;
        let (mut socket, _) = listener.accept().await.expect("accept WhoIs");
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.expect("read WhoIs"));
        }
        assert!(request.starts_with(b"GET /localapi/v0/whois?addr=127.0.0.1%3A"));
        socket
    }

    async fn answer_whois(listener: &tokio::net::UnixListener) {
        use tokio::io::AsyncWriteExt as _;
        let mut socket = whois_request(listener).await;
        let body = r#"{"Node":{"StableID":"nTest1","Addresses":["127.0.0.1/32"]}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket
            .write_all(response.as_bytes())
            .await
            .expect("answer WhoIs");
    }

    async fn send_heartbeat(
        address: SocketAddr,
        public: bool,
        body: &str,
    ) -> tokio::net::TcpStream {
        use tokio::io::AsyncWriteExt as _;
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let auth = if public {
            format!(
                "Authorization: Bearer {}\r\n",
                crate::ingest::tests::token(0)
            )
        } else {
            String::new()
        };
        let request = format!(
            "POST /v1/heartbeat HTTP/1.1\r\nHost: kvakk\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write post");
        stream
    }

    /// Posts `body` to `path` on the tailnet listener; the whole answer.
    async fn tailnet_post(address: SocketAddr, path: &str, body: &str) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: kvakk\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write post");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .await
            .expect("read answer");
        response
    }

    #[tokio::test]
    async fn a_malformed_read_leaves_held_and_paged_gaps_open() {
        use crate::record::{Detail, Outcome, Record};
        for (name, grace) in [("held", 10), ("paged", 0)] {
            let timing = format!("[timing]\ngap_grace_minutes = {grace}\n");
            let fixture = TailnetFixture::of(name, "node = \"nTest1\"\n", &timing).await;
            let socket = test_socket().await;
            let address = socket.local_addr().expect("address");
            drop(socket);
            let tail = fixture.serve(address, BIND_RETRY);
            wait_for_unbound(&fixture.health, false).await;
            let sent = crate::time::rfc3339(crate::time::now());
            let gap = serde_json::json!({
                "host":"H0", "sender":"s", "id":"gap", "sent":sent,
                "events":[{"channel":"kvakk-sender", "provider":"kvakk-sender",
                    "id":2, "record":0, "level":1, "time":"2026-12-10T20:14:00Z",
                    "fields":[["channel","System"],["error","denied"]]}]
            });
            let mut beat = serde_json::json!({
                "host":"H0", "sender":"s", "id":"bad", "sent":sent, "queue":0, "rejected":0,
                "read":{"":null, "System":"2026-12-10T20:15:00Z"}
            });
            let bad = beat.to_string();
            beat["id"] = "good".into();
            beat["read"].as_object_mut().expect("read map").remove("");
            for (path, body) in [
                ("/v1/events", gap.to_string()),
                ("/v1/heartbeat", bad),
                ("/v1/heartbeat", beat.to_string()),
            ] {
                let (answer, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(
                        tailnet_post(address, path, &body),
                        answer_whois(&fixture.whois)
                    )
                })
                .await
                .expect("answered");
                assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            }
            let frames = fixture.finish(tail).await;
            let posts: Vec<_> = frames
                .iter()
                .filter(|f| matches!(f.record, Record::Post(_)))
                .collect();
            let [failure, malformed, valid] = posts.as_slice() else {
                panic!("expected three posts");
            };
            assert_eq!(failure.dedup.holds.len(), usize::from(grace > 0));
            for frame in [malformed, valid] {
                let Record::Post(post) = &frame.record else {
                    panic!("expected post")
                };
                let Outcome::Accepted { findings, .. } = &post.outcome else {
                    panic!("refused")
                };
                assert!(findings.is_empty());
                assert!(matches!(
                    post.outcome.detail(),
                    Some(Detail::Heartbeat {
                        fresh: true,
                        current: true,
                        ..
                    })
                ));
            }
            assert!(malformed.dedup.resolved.is_empty());
            assert!(malformed.dedup.cleared.is_empty());
            assert_eq!(valid.dedup.resolved.len(), usize::from(grace > 0));
            assert_eq!(valid.dedup.cleared.len(), usize::from(grace == 0));
        }
    }

    #[tokio::test]
    async fn a_machine_publishes_notes_and_may_use_no_other_path() {
        let fixture = TailnetFixture::with("server-tailnet-machine", true).await;
        let socket = test_socket().await;
        let address = socket.local_addr().expect("address");
        drop(socket);
        let tail = fixture.serve(address, BIND_RETRY);
        wait_for_unbound(&fixture.health, false).await;
        let ask = |path: &'static str, body: String| {
            let whois = &fixture.whois;
            async move {
                let (answer, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(tailnet_post(address, path, &body), answer_whois(whois))
                })
                .await
                .expect("answered");
                answer
            }
        };
        let note = format!(
            r#"{{"id":"n1","sent":"{}","sender":"ops 1","message":"On it!"}}"#,
            crate::time::rfc3339(crate::time::now())
        );
        let answer = ask("/v1/note", note.clone()).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let (_, payload) = answer.split_once("\r\n\r\n").expect("HTTP body");
        let json: serde_json::Value = serde_json::from_str(payload).expect("note answer");
        assert_eq!(json, serde_json::json!({"ok": true, "id": "n1"}));
        let answer = ask("/v1/note", note).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let answer = ask("/v1/note", r#"{"id":"n2"}"#.to_owned()).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert!(answer.contains("the note is invalid"), "{answer}");
        let answer = ask("/v1/heartbeat", heartbeat_body()).await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        let frames = fixture.finish(tail).await;
        let notes = frames
            .iter()
            .filter(|f| matches!(f.record, crate::record::Record::Note(_)))
            .count();
        assert_eq!(notes, 1);
        assert!(frames.iter().any(|f| f.record
            == crate::record::Record::PathRefused(
                crate::record::Principal::Machine("ops".to_owned()),
                Some("/v1/heartbeat".to_owned())
            )));
        assert!(
            !frames
                .iter()
                .any(|f| matches!(f.record, crate::record::Record::Post(_)))
        );
    }

    async fn heartbeat(address: SocketAddr, body: &str) -> String {
        use tokio::io::AsyncReadExt as _;
        let mut stream = send_heartbeat(address, false, body).await;
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .await
            .expect("read answer");
        response
    }

    fn heartbeat_body() -> String {
        format!(
            r#"{{"host":"h0","id":"a","sent":"{}","sender":"test","queue":0,"rejected":0}}"#,
            crate::time::rfc3339(crate::time::now())
        )
    }

    #[tokio::test]
    async fn tailnet_serves_after_a_failed_bind() {
        let fixture = TailnetFixture::new("server-tailnet-rebind").await;
        let occupied = test_socket().await;
        let address = occupied.local_addr().expect("address");
        // Start healthy so the test can observe the failed bind before
        // making the address available.
        fixture.health.bound(true);
        let tail = fixture.serve(address, Duration::from_millis(20));
        wait_for_unbound(&fixture.health, true).await;
        assert_eq!(
            fixture.health.problems(),
            [crate::contract::health_problem::TAILNET_UNBOUND]
        );
        assert!(!tail.is_finished());
        drop(occupied);
        wait_for_unbound(&fixture.health, false).await;
        let body = heartbeat_body();
        let (answer, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(heartbeat(address, &body), answer_whois(&fixture.whois))
        })
        .await
        .expect("rebound request");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(fixture.health.problems().is_empty());
        drop(fixture.finish(tail).await);
    }

    #[tokio::test]
    async fn retry_on_tailnet_returns_the_public_answer_and_stores_one_post() {
        let fixture = TailnetFixture::new("server-tailnet-retry").await;
        let socket = test_socket().await;
        let address = socket.local_addr().expect("address");
        drop(socket);
        let tail = fixture.serve(address, BIND_RETRY);
        wait_for_unbound(&fixture.health, false).await;
        let (public, serving) =
            start(Arc::clone(&fixture.ingest), fixture.stop.subscribe(), DRAIN).await;
        let body = heartbeat_body();
        let second = tokio::time::timeout(Duration::from_secs(2), async {
            // Wait for the first answer to start, then close the client
            // without consuming it. The post is durable before the answer.
            let client = send_heartbeat(public, true, &body).await;
            let mut first_byte = [0];
            assert_eq!(client.peek(&mut first_byte).await.expect("public reply"), 1);
            assert_eq!(first_byte, [b'H']);
            drop(client);
            let (second, ()) =
                tokio::join!(heartbeat(address, &body), answer_whois(&fixture.whois));
            second
        })
        .await
        .expect("both requests");
        assert!(second.starts_with("HTTP/1.1 200"), "{second}");
        let (_, payload) = second.split_once("\r\n\r\n").expect("HTTP body");
        let json: serde_json::Value = serde_json::from_str(payload).expect("heartbeat answer");
        assert_eq!(json["id"], "a");
        assert_eq!(json["ok"], true);
        fixture.stop.send_replace(true);
        assert!(serving.await.expect("public task").expect("public serve"));
        let frames = fixture.finish(tail).await;
        assert_eq!(
            frames
                .iter()
                .filter(|f| matches!(f.record, crate::record::Record::Post(_)))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn tailnet_whois_stall_answers_503_and_degrades_health() {
        use tokio::io::AsyncWriteExt as _;
        let fixture = TailnetFixture::new("server-tailnet-stall").await;
        let socket = test_socket().await;
        let address = socket.local_addr().expect("address");
        drop(socket);
        let tail = fixture.serve(address, BIND_RETRY);
        wait_for_unbound(&fixture.health, false).await;
        let body = heartbeat_body();
        let stalled = async {
            let mut socket = whois_request(&fixture.whois).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                .await
                .expect("partial WhoIs answer");
            // Keep the answer open until the server sends its 503.
            socket
        };
        let (answer, socket) =
            tokio::time::timeout(tailnet::LOOKUP + Duration::from_secs(2), async {
                tokio::join!(heartbeat(address, &body), stalled)
            })
            .await
            .expect("lookup exceeded its budget");
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        assert_eq!(
            fixture.health.problems(),
            [crate::contract::health_problem::TAILNET_LOOKUP]
        );
        drop(socket);
        let frames = fixture.finish(tail).await;
        assert!(
            !frames
                .iter()
                .any(|f| matches!(f.record, crate::record::Record::Post(_)))
        );
    }

    /// Stop closes the listeners at once; a request in flight is still
    /// answered within the drain, which then reports clean.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_lets_an_in_flight_request_finish() {
        let (ingest, mut rx, stop) = fixture("server-drain-clean", 4);
        let (address, serving) = start(ingest, stop.subscribe(), Duration::from_secs(10)).await;
        let client = send(address);
        let Command::Post { reply, permits, .. } = held_post(&mut rx).await else {
            panic!("post expected");
        };
        stop.send_replace(true);
        closed(address).await;
        drop(permits);
        drop(reply.send(Answer::Stored {
            id: "a".to_owned(),
            counts: None,
            mail_open: Vec::new(),
        }));
        let response = client.await.expect("client task").expect("client");
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let clean = tokio::time::timeout(Duration::from_secs(10), serving).await;
        assert!(matches!(clean, Ok(Ok(Ok(true)))), "the drain was not clean");
    }

    /// A request still waiting on the writer when the drain ends makes
    /// serve report an unclean stop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_reports_a_request_still_open() {
        let (ingest, mut rx, stop) = fixture("server-drain-open", 4);
        let (address, serving) = start(ingest, stop.subscribe(), Duration::from_millis(200)).await;
        let client = send(address);
        let held = held_post(&mut rx).await;
        stop.send_replace(true);
        let clean = tokio::time::timeout(Duration::from_secs(10), serving).await;
        assert!(
            matches!(clean, Ok(Ok(Ok(false)))),
            "the drain did not time out"
        );
        drop(held);
        drop(client);
    }

    /// Has the ntfy token refused on a connection of `pool`, whose client
    /// then leaves. Gives back once the connection has ended for that and no
    /// deadline, with the refusal still on its way.
    async fn refused_then_left(ingest: &Arc<Ingest>, pool: &Arc<Semaphore>) {
        use tokio::io::AsyncWriteExt as _;
        let (mut client, stream) = tokio::io::duplex(1 << 16);
        let (_stop, stopping) = watch::channel(false);
        let serving = tokio::spawn(connection(
            stream,
            Arc::clone(pool).try_acquire_owned().expect("permit"),
            Arc::clone(ingest),
            stopping,
            Arc::new(DropCounts::default()),
            HEADER_READ,
            Listener::Public,
        ));
        client
            .write_all(&refused(&ntfy_token()))
            .await
            .expect("write request");
        // Paused time moves only once every task waits.
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!serving.is_finished(), "the refusal did not wait");
        let left = tokio::time::Instant::now();
        drop(client);
        serving.await.expect("connection task");
        assert_eq!(left.elapsed(), Duration::ZERO);
    }

    /// A refusal not queued yet when its client leaves keeps the
    /// connection's place, which the drain waits for, until the store has it.
    #[tokio::test(start_paused = true)]
    async fn the_drain_waits_for_a_refusal_whose_client_left() {
        let (ingest, mut rx, _stop) = fixture("server-refusal-waits", 1);
        fill(&ingest);
        let pool = Arc::new(Semaphore::new(1));
        refused_then_left(&ingest, &pool).await;
        assert_eq!(pool.available_permits(), 0);
        assert!(matches!(held_post(&mut rx).await, Command::Tick));
        let Command::Refusal { done, .. } = held_post(&mut rx).await else {
            panic!("refusal expected");
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(pool.available_permits(), 0);
        done.send(()).expect("the refusal is waited for");
        drop(pool.acquire().await.expect("pool"));
        assert!(!refusal_is_lost(&ingest));
        assert!(rx.is_empty());
    }

    /// One the store does not take after its client left is in health by the
    /// time the drain is over.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_lost_after_its_client_left_degrades_health() {
        let (ingest, mut rx, _stop) = fixture("server-refusal-lost", 1);
        let pool = Arc::new(Semaphore::new(1));
        refused_then_left(&ingest, &pool).await;
        let Command::Refusal { done, .. } = held_post(&mut rx).await else {
            panic!("refusal expected");
        };
        assert_eq!(pool.available_permits(), 0);
        drop(done);
        drop(pool.acquire().await.expect("pool"));
        assert!(refusal_is_lost(&ingest));
    }

    mod claims;
}
