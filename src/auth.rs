//! Who a request's bearer token belongs to (the sender contract, step 1).
//!
//! The presented token is hashed once and its SHA-256 compared with every
//! configured token's, in constant time and without stopping at a match, so
//! neither the comparison nor the position of a match shows in the timing
//! beyond which principal it was. Token text is never kept here or logged.

use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use base64::Engine as _;
use hyper::{HeaderMap, header::AUTHORIZATION};
use sha2::{Digest, Sha256};

use crate::{config::Config, log, record::Principal};

pub(crate) struct Auth {
    principals: Vec<([u8; 32], Principal)>,
    ntfy: [u8; 32],
    /// Pinned tailnet nodes: stable ID to host key. Until enrollment is
    /// built, a pin's binding is the config's, as a token's is.
    nodes: HashMap<String, String>,
}

impl Auth {
    pub(crate) fn new(config: &Config) -> Self {
        let mut principals: Vec<_> = config
            .hosts()
            .iter()
            .filter_map(|h| {
                h.token().map(|token| {
                    (
                        hash(token.as_bytes()),
                        Principal::Host(h.key().as_str().to_owned()),
                    )
                })
            })
            .collect();
        let ntfy = hash(config.ntfy().as_bytes());
        principals.push((ntfy, Principal::Ntfy));
        let nodes = config
            .hosts()
            .iter()
            .filter_map(|h| {
                h.node()
                    .map(|node| (node.to_owned(), h.key().as_str().to_owned()))
            })
            .collect();
        Self {
            principals,
            ntfy,
            nodes,
        }
    }

    /// The host a tailnet node is pinned to, by its stable ID (compared
    /// exactly: Tailscale's IDs are case-sensitive).
    pub(crate) fn node(&self, stable_id: &str) -> Option<Principal> {
        self.nodes
            .get(stable_id)
            .map(|host| Principal::Host(host.clone()))
    }

    /// The principal whose token the request carries, if any: any token as
    /// `Bearer`, or the ntfy token as the password of `Basic` (the ntfy app
    /// asks for a user and a password; the user name is ignored). A host
    /// token sent as `Basic` is not one kvakk knows.
    pub(crate) fn identify(&self, headers: &HeaderMap) -> Option<Principal> {
        let value = headers.get(AUTHORIZATION)?.as_bytes();
        if let Some(rest) = after_scheme(value, b"basic") {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(rest)
                .ok()?;
            let colon = decoded.iter().position(|b| *b == b':')?;
            let presented = hash(&decoded[colon + 1..]);
            return equal(&self.ntfy, &presented).then_some(Principal::Ntfy);
        }
        let token = after_scheme(value, b"bearer")?;
        let presented = hash(token);
        let mut found = None;
        for (digest, who) in &self.principals {
            if equal(digest, &presented) {
                found = Some(who);
            }
        }
        found.cloned()
    }
}

/// Returns bytes after an ASCII authorization scheme and its one required
/// space, preserving the scheme's case-insensitive comparison.
fn after_scheme<'a>(value: &'a [u8], scheme: &[u8]) -> Option<&'a [u8]> {
    let prefix = value.get(..scheme.len())?;
    if !prefix.eq_ignore_ascii_case(scheme) || value.get(scheme.len()) != Some(&b' ') {
        return None;
    }
    value.get(scheme.len() + 1..)
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Requests without a known token: counted for the digest, logged at most
/// once a minute while serving, with any pending count logged at shutdown.
/// Each line counts a batch of refusals. The digest's total counts them all
/// and starts at zero with each process.
pub(crate) struct Unauthorized {
    total: AtomicU64,
    throttle: log::Throttle,
}

impl Default for Unauthorized {
    fn default() -> Self {
        Self {
            total: AtomicU64::new(0),
            throttle: log::Throttle::new(LOG_EVERY),
        }
    }
}

/// At most one refusal line per this interval while serving.
const LOG_EVERY: Duration = Duration::from_secs(60);

impl Unauthorized {
    pub(crate) fn note(&self) {
        self.total.fetch_add(1, Ordering::Relaxed);
        if let Some(held) = self.throttle.admit() {
            log_refusals(held + 1);
        }
    }

    pub(crate) fn flush(&self, stopping: bool) {
        if let Some(held) = self.throttle.flush(stopping) {
            log_refusals(held);
        }
    }

    /// Since start; for the daily digest.
    pub(crate) fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

fn log_refusals(count: u64) {
    log::warning!("ingress", "refused {count} requests without a known token");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equality() {
        assert!(equal(&[1; 32], &[1; 32]));
        assert!(!equal(&[1; 32], &[2; 32]));
    }

    #[test]
    fn basic_carries_only_the_ntfy_token() {
        let host = "g".repeat(43);
        let ntfy = "h".repeat(43);
        let text =
            format!("[[host]]\nname = \"qa\"\ntoken = \"{host}\"\n[ntfy]\ntoken = \"{ntfy}\"\n");
        let path = crate::journal::tests::dir("auth").join("config.toml");
        std::fs::write(&path, text).expect("write");
        let Ok(crate::config::Mode::Receiver(config)) = crate::config::Mode::load(&path) else {
            panic!("not a receiver config");
        };
        let auth = Auth::new(&config);
        let with = |v: String| {
            let mut h = HeaderMap::new();
            h.insert(AUTHORIZATION, v.parse().expect("header"));
            auth.identify(&h)
        };
        let b64 = |s: String| base64::engine::general_purpose::STANDARD.encode(s);
        assert_eq!(
            with(format!("Basic {}", b64(format!("me:{ntfy}")))),
            Some(Principal::Ntfy)
        );
        assert_eq!(
            with(format!("basic {}", b64(format!(":{ntfy}")))),
            Some(Principal::Ntfy)
        );
        assert_eq!(with(format!("Basic {}", b64(format!("me:{host}")))), None);
        assert_eq!(with(format!("Bearer {ntfy}")), Some(Principal::Ntfy));
        assert_eq!(
            with(format!("Bearer {host}")),
            Some(Principal::Host("qa".to_owned()))
        );
    }

    #[test]
    fn counts_every_refusal() {
        let u = Unauthorized::default();
        u.note();
        u.note();
        assert_eq!(u.total(), 2);
    }
}
