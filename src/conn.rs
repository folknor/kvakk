//! What the request on a connection makes of that connection, shared by the
//! one that serves it ([`crate::ingest`]) and the one that drives it
//! ([`crate::server`]).
//!
//! Every connection begins with a permit of its listener's general pool,
//! and what may last gives that back: an ntfy stream, which its own
//! ceiling bounds ([`crate::subscribe`]), and a machine's claims request
//! ([`crate::claims`]), so that no post ever waits for a connection one of
//! them has. A refusal being recorded holds a share of that permit, since it
//! goes on when its client leaves: the pool, and so the shutdown drain, counts
//! the connection until the refusal is done too.
//!
//! A claims request's permits are kept here and not by its handler or its
//! response body: the handler is done long before a slow reader has its
//! answer. The driver owns this for longer than the exchange
//! ([`crate::exchange`]), so the buffers are gone when the permits are free.

use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, Ordering},
};

use tokio::{
    sync::{OwnedSemaphorePermit, watch},
    time::Instant,
};

pub(crate) struct Conn {
    /// A subscription stream is being written ([`crate::subscribe`]).
    streaming: AtomicBool,
    general: Mutex<Option<Arc<OwnedSemaphorePermit>>>,
    /// Set for good once this is a claims connection: when it is cut.
    cut: watch::Sender<Option<Instant>>,
    claims: Mutex<Vec<OwnedSemaphorePermit>>,
}

/// Held by the body of a subscription stream: without it the connection is no
/// stream any more, and gets the normal shutdown drain.
pub(crate) struct Streaming(pub(crate) Arc<Conn>);

impl Drop for Streaming {
    fn drop(&mut self) {
        self.0.streaming.store(false, Ordering::Relaxed);
    }
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Conn {
    /// A connection holding `general`.
    pub(crate) fn new(general: OwnedSemaphorePermit) -> Arc<Self> {
        Arc::new(Self {
            streaming: AtomicBool::new(false),
            general: Mutex::new(Some(Arc::new(general))),
            cut: watch::Sender::new(None),
            claims: Mutex::default(),
        })
    }

    /// A connection of a pool of its own, for tests of the handlers alone.
    #[cfg(test)]
    pub(crate) fn alone() -> Arc<Self> {
        let pool = Arc::new(tokio::sync::Semaphore::new(1));
        Self::new(pool.try_acquire_owned().expect("a fresh pool"))
    }

    pub(crate) const fn streaming(&self) -> &AtomicBool {
        &self.streaming
    }

    pub(crate) fn is_streaming(&self) -> bool {
        self.streaming.load(Ordering::Relaxed)
    }

    /// A share of the general permit, which returns to its pool once every
    /// share is dropped; `None` once the connection has left the pool.
    pub(crate) fn general(&self) -> Option<Arc<OwnedSemaphorePermit>> {
        locked(&self.general).clone()
    }

    /// Gives the general permit back: what comes now is bounded elsewhere.
    pub(crate) fn leave_general(&self) {
        drop(locked(&self.general).take());
    }

    /// Makes this a claims connection until its end, under `permit` instead
    /// of the general one, to be cut at `until`.
    pub(crate) fn enter_claims(&self, permit: OwnedSemaphorePermit, until: Instant) {
        self.keep(permit);
        self.cut.send_replace(Some(until));
        self.leave_general();
    }

    /// Keeps a claims permit until the connection has ended.
    pub(crate) fn keep(&self, permit: OwnedSemaphorePermit) {
        locked(&self.claims).push(permit);
    }

    /// Whether shutdown drops the connection instead of draining it.
    pub(crate) fn ends_at_stop(&self) -> bool {
        self.is_streaming() || self.cut.borrow().is_some()
    }

    /// Ends when a claims connection is to be cut; never on another.
    pub(crate) async fn expired(&self) {
        let mut cut = self.cut.subscribe();
        let until = match cut.wait_for(Option::is_some).await {
            Ok(until) => *until,
            Err(_) => None,
        };
        match until {
            Some(until) => tokio::time::sleep_until(until).await,
            None => std::future::pending().await,
        }
    }
}
