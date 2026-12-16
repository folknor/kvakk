//! The HTTP listener behind Caddy.
//!
//! deploy's Caddy site proxies the whole domain to `localhost:$PORT`, and
//! Caddy may dial either loopback address for `localhost`, so kvakk listens
//! on both 127.0.0.1 and ::1. Both are bound before either serves: failing
//! to bind one fails the start. Every path Caddy forwards is public, so
//! kvakk serves nothing it does not mean to expose (requirements R1); there
//! is no status path, and every request goes to [`Ingest`], which answers
//! 401 to anything without a known token and serves the ntfy subscription
//! only to the ntfy token. HTTP/1.1 only, served with hyper directly: the owner
//! ruled out a web framework.
//!
//! With a `[tailnet]` table kvakk also listens on the host's tailnet address,
//! plain HTTP, where ingest asks tailscaled who each connection's peer is
//! ([`crate::tailnet`]). That listener has a connection pool of its own, is
//! bound on its own schedule (retried until the address exists, reported in
//! health meanwhile), and drains under the same deadline as the public ones.
//!
//! Shutdown stops accepting, lets open connections finish their requests
//! (hyper's graceful shutdown also refuses further requests on a kept-alive
//! connection), and gives them the drain ([`Timing`]) before the process exits anyway.
//! A connection carrying an ntfy subscription stream never finishes on its
//! own, so it is dropped at once instead; an upgraded WebSocket has left
//! hyper and ends itself ([`crate::subscribe`]).

use std::{
    convert::Infallible,
    error::Error as _,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use http_body_util::BodyExt;
use hyper::{
    Request,
    body::{Body as HttpBody, Bytes, Frame, Incoming},
    header::{CONNECTION, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, watch},
};

use crate::{
    auth::Unauthorized,
    ingest::{Dropped, Ingest, Listener},
    log, shutdown,
    subscribe::Body,
    tailnet,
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

/// How long a request's headers may take to arrive. Hyper applies this again
/// while an HTTP/1 keep-alive connection waits for its next request. It runs
/// before ingest's own 15 s budget, so the two together can outlast a client's
/// 30 s bound; protocol.md "Transport" states both. Caddy forwards headers
/// whole, so this guards against a stalled proxy connection, not a slow sender.
const HEADER_READ: Duration = Duration::from_secs(30);

/// The listener's two deadlines. Production serves with
/// [`Timing::PRODUCTION`], the values the assertions above check; tests on
/// real sockets pass short ones, since paused tokio time would fire them
/// while socket I/O is merely pending.
#[derive(Clone, Copy)]
struct Timing {
    drain: Duration,
    header_read: Duration,
}

impl Timing {
    const PRODUCTION: Self = Self {
        drain: DRAIN,
        header_read: HEADER_READ,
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
/// drain: every request connection finished. A live JSON stream gave its
/// permit back when it started and closes when its own task sees the stop,
/// which may be after this returns; an upgraded WebSocket handles the stop
/// in its own task ([`crate::subscribe`]).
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
    log::info!("kvakk", "listening on {a}, {b}, {hosts} hosts");
    let drops = Arc::new(DropCounts::default());
    let failing = addresses.map(|addr| (addr, log::Throttle::new(LOG_EVERY)));
    let mut every = tokio::time::interval(FLUSH_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let first_report = tokio::time::Instant::now() + LOG_EVERY;
    let mut drop_report = tokio::time::interval_at(first_report, LOG_EVERY);
    drop_report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let tailnet_failing = log::Throttle::new(LOG_EVERY);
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
            _ = drop_report.tick() => drops.flush(),
        }
    };
    unauthorized.flush(true);
    flush_accepts(&failing, true);
    drops.flush();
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
    // Every open connection holds a permit until it is done.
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
                        BIND_RETRY.as_secs()
                    );
                }
            }
        }
        tokio::select! {
            biased;
            () = shutdown::stopped(&mut stop) => return true,
            () = tokio::time::sleep(BIND_RETRY) => {}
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

async fn connection(
    stream: TcpStream,
    permit: OwnedSemaphorePermit,
    ingest: Arc<Ingest>,
    mut stop: watch::Receiver<bool>,
    drops: Arc<DropCounts>,
    header_read: Duration,
    listener: Listener,
) {
    let streaming = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&streaming);
    let service_stop = stop.clone();
    let service_drops = Arc::clone(&drops);
    let connection_permit = Arc::new(Mutex::new(Some(permit)));
    let service_permit = Arc::clone(&connection_permit);
    let service = service_fn(move |req: Request<Incoming>| {
        let ingest = Arc::clone(&ingest);
        let flag = Arc::clone(&flag);
        let stop = service_stop.clone();
        let drops = Arc::clone(&service_drops);
        let connection_permit = Arc::clone(&service_permit);
        // A live JSON response keeps this connection open for its lifetime.
        // Its body already holds one of subscribe's stream permits, taken
        // before the subscription slot, so the connection gives its general
        // permit back and closes when the stream ends.
        async move {
            let mut response = ingest
                .handle(req, &flag, listener)
                .await
                .inspect_err(|error| drops.service(error))?;
            let is_stream = flag.load(Ordering::Relaxed);
            if is_stream {
                response
                    .headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
                response = response.map(|body| {
                    StreamingBody {
                        body,
                        flag: Arc::clone(&flag),
                    }
                    .boxed()
                });
                drop(connection_permit.lock().await.take());
            }
            if !is_stream {
                return Ok(response);
            }
            // Graceful shutdown can still poll an in-flight request.
            // Fail before Hyper writes any part of a late stream.
            if *stop.borrow() {
                return Err(Dropped::Shutdown);
            }
            Ok(response)
        }
    });
    let conn = http1_builder(header_read)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    tokio::pin!(conn);
    let result = tokio::select! {
        biased;
        () = shutdown::stopped(&mut stop) => {
            // A subscription stream is dropped as shutdown begins,
            // even one stalled writing; other requests drain.
            if streaming.load(Ordering::Relaxed) {
                return;
            }
            conn.as_mut().graceful_shutdown();
            conn.await
        }
        result = conn.as_mut() => result,
    };
    if let Err(error) = result {
        drops.hyper(&error);
    }
}

fn http1_builder(header_read_timeout: Duration) -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    builder
}

/// Connection failures are routine behind a public proxy. Report aggregate
/// counts to the daemon log without emitting a record per connection. They
/// reach neither heartbeat health nor the digest (protocol.md, "The answer
/// carries kvakk's health"): Caddy resetting idle connections would make
/// either noise, and a dropped post stays queued on its sender.
#[derive(Default)]
struct DropCounts {
    header_timeout: AtomicU64,
    reset: AtomicU64,
    incomplete: AtomicU64,
    body_timeout: AtomicU64,
    body_read: AtomicU64,
    other: AtomicU64,
}

impl DropCounts {
    fn service(&self, error: &Dropped) {
        let count = match error {
            Dropped::BodyTimeout => &self.body_timeout,
            Dropped::BodyRead(_) => &self.body_read,
            Dropped::Shutdown => return,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    fn hyper(&self, error: &hyper::Error) {
        // Body failures are counted before Hyper wraps the service error.
        // A deliberate close during shutdown needs no failure count.
        if error.is_user() {
            return;
        }
        let count = if error.is_timeout() {
            &self.header_timeout
        } else if is_reset(error) {
            &self.reset
        } else if error.is_incomplete_message() {
            &self.incomplete
        } else {
            &self.other
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    fn flush(&self) {
        let header_timeout = self.header_timeout.swap(0, Ordering::Relaxed);
        let reset = self.reset.swap(0, Ordering::Relaxed);
        let incomplete = self.incomplete.swap(0, Ordering::Relaxed);
        let body_timeout = self.body_timeout.swap(0, Ordering::Relaxed);
        let body_read = self.body_read.swap(0, Ordering::Relaxed);
        let other = self.other.swap(0, Ordering::Relaxed);
        if [
            header_timeout,
            reset,
            incomplete,
            body_timeout,
            body_read,
            other,
        ] != [0; 6]
        {
            log::warning!(
                "ingress",
                "HTTP failures: {header_timeout} header timeouts, {reset} resets, {incomplete} incomplete messages, {body_timeout} body timeouts, {body_read} body read failures, {other} other"
            );
        }
    }
}

fn is_reset(error: &hyper::Error) -> bool {
    let mut cause = error.source();
    while let Some(error) = cause {
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::ConnectionReset)
        {
            return true;
        }
        cause = error.source();
    }
    false
}

/// Hyper drops the body when it finishes or abandons the response.
/// A later request on this connection then gets the normal shutdown drain.
struct StreamingBody {
    body: Body,
    flag: Arc<AtomicBool>,
}

impl HttpBody for StreamingBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }
}

impl Drop for StreamingBody {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn header_timeout_closes_an_idle_keep_alive_connection() {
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
            let service = service_fn(|_: Request<Incoming>| async {
                Ok::<_, Infallible>(hyper::Response::new(
                    http_body_util::Full::new(Bytes::new()),
                ))
            });
            http1_builder(Duration::from_millis(25))
                .serve_connection(TokioIo::new(stream), service)
                .await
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
        // The client must stay connected and silent: dropping it would end the
        // connection with a clean EOF instead of exercising the timeout.
        let (response, client) = response;
        assert!(response.starts_with(b"HTTP/1.1 200"));

        match tokio::time::timeout(Duration::from_secs(1), server).await {
            Ok(Ok(Err(error))) => assert!(error.is_timeout()),
            Ok(Ok(Ok(()))) => panic!("connection ended without a header timeout"),
            Ok(Err(error)) => panic!("test server task failed: {error}"),
            Err(_) => panic!("idle keep-alive connection did not time out"),
        }
        drop(client);
    }

    use crate::{
        ingest::tests::{fixture, post},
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
            header_read: HEADER_READ,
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
            header_read: HEADER_READ,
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

    /// Stop closes the listeners at once; a request in flight is still
    /// answered within the drain, which then reports clean.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_lets_an_in_flight_request_finish() {
        let (ingest, mut rx, stop) = fixture("server-drain-clean", 4);
        let (address, serving) = start(ingest, stop.subscribe(), Duration::from_secs(10)).await;
        let client = send(address);
        let Command::Post { reply, permit, .. } = held_post(&mut rx).await else {
            panic!("post expected");
        };
        stop.send_replace(true);
        closed(address).await;
        drop(permit);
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
}
