//! Who a request's bearer token belongs to (the sender contract, step 1).
//!
//! The presented token is hashed once and its SHA-256 compared with every
//! configured token's, in constant time and without stopping at a match, so
//! neither the comparison nor the position of a match shows in the timing
//! beyond which principal it was. Token text is never kept here or logged.

use std::{
    fmt,
    net::IpAddr,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use base64::Engine as _;
use http::{HeaderMap, Method, header::AUTHORIZATION};
use sha2::{Digest, Sha256};

use crate::{
    config::Config,
    ingest::{is_note, route},
    log,
    record::Principal,
};

pub(crate) struct Auth {
    principals: Vec<([u8; 32], Principal)>,
    ntfy: [u8; 32],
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
        Self { principals, ntfy }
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

/// Requests without a known token, which only the public listener answers
/// (the tailnet listener stores and alerts its refusals instead): counted
/// for the digest, logged at most once a minute while serving, with any
/// pending batch logged at shutdown. Each line describes one batch: how
/// many, from which addresses, with what `Authorization`, the latest
/// request and the latest on a sender or machine path, so a scanner's
/// probing cannot hide a misconfigured sender.
///
/// The digest's total starts at zero with each process, so refusals after a
/// run's last stored digest are in no digest. That is the contract
/// (`reference/protocol.md`, "The answers"), not an oversight. A count
/// kept in the store or a file would give callers without a token a durable
/// write path, or lose a crashed run's part and have to say so in the
/// digest, for a number that cannot say who was refused. The clues to that,
/// the lines above, are in the log, which a restart does not clear.
///
/// The address is the last element of the last `X-Forwarded-For` value:
/// the peer Caddy saw when it is the edge, a proxy's address behind one.
/// It is a diagnostic clue, never a verified identity.
pub(crate) struct Unauthorized {
    total: AtomicU64,
    pending: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
    logged: Option<Instant>,
    batch: Batch,
}

impl Default for Unauthorized {
    fn default() -> Self {
        Self {
            total: AtomicU64::new(0),
            pending: Mutex::new(Pending::default()),
        }
    }
}

/// At most one refusal line per this interval while serving.
const LOG_EVERY: Duration = Duration::from_secs(60);
/// Addresses counted one by one in a batch; the rest are counted together.
const ADDRESSES: usize = 4;
/// Longest method and path kept in a sample, in bytes before escaping.
const METHOD_MAX: usize = 16;
const PATH_MAX: usize = 96;

impl Unauthorized {
    /// One refused request. `path` is the URI path without its query.
    pub(crate) fn note(&self, method: &Method, path: &str, headers: &HeaderMap) {
        self.total.fetch_add(1, Ordering::Relaxed);
        let sample = Sample::of(method, path, headers);
        let sender_path = route(&Method::POST, path).is_some()
            || is_note(&Method::POST, path)
            || crate::claims::http::named(path).is_some();
        let due = {
            let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            p.batch.add(sample, sender_path);
            p.take(false)
        };
        if let Some(batch) = due {
            batch.log();
        }
    }

    /// Logs a pending batch once the interval has elapsed, or at shutdown.
    pub(crate) fn flush(&self, stopping: bool) {
        let due = {
            let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            p.take(stopping)
        };
        if let Some(batch) = due {
            batch.log();
        }
    }

    /// Since this process started; for the daily digest.
    pub(crate) fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

impl Pending {
    /// The batch, detached, when it is not empty and either `stopping` or
    /// the interval since the last line has elapsed.
    fn take(&mut self, stopping: bool) -> Option<Batch> {
        let due = self.logged.is_none_or(|t| t.elapsed() >= LOG_EVERY);
        if self.batch.count == 0 || !(stopping || due) {
            return None;
        }
        self.logged = Some(Instant::now());
        Some(std::mem::take(&mut self.batch))
    }
}

/// What a refused request presented as `Authorization`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scheme {
    None,
    Bearer,
    Basic,
    Other,
}

impl Scheme {
    const ALL: [Self; 4] = [Self::None, Self::Bearer, Self::Basic, Self::Other];

    fn of(headers: &HeaderMap) -> Self {
        let Some(value) = headers.get(AUTHORIZATION) else {
            return Self::None;
        };
        let value = value.as_bytes();
        if after_scheme(value, b"bearer").is_some() {
            Self::Bearer
        } else if after_scheme(value, b"basic").is_some() {
            Self::Basic
        } else {
            Self::Other
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bearer => "Bearer",
            Self::Basic => "Basic",
            Self::Other => "other",
        }
    }
}

/// One refused request as the log shows it.
#[derive(Clone, Debug)]
struct Sample {
    address: Option<IpAddr>,
    method: String,
    path: String,
    scheme: Scheme,
}

impl Sample {
    fn of(method: &Method, path: &str, headers: &HeaderMap) -> Self {
        Self {
            address: forwarded(headers),
            method: quoted(method.as_str(), METHOD_MAX),
            path: quoted(path, PATH_MAX),
            scheme: Scheme::of(headers),
        }
    }
}

impl fmt::Display for Sample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} from ", self.method, self.path)?;
        match self.address {
            Some(a) => write!(f, "{a}")?,
            None => f.write_str("unknown")?,
        }
        write!(f, ", Authorization {}", self.scheme.word())
    }
}

/// The last element of the last `X-Forwarded-For` value, if it is an
/// address; nothing earlier is consulted.
fn forwarded(headers: &HeaderMap) -> Option<IpAddr> {
    let value = headers.get_all("x-forwarded-for").iter().next_back()?;
    let last = value.as_bytes().rsplit(|b| *b == b',').next()?;
    std::str::from_utf8(last).ok()?.trim().parse().ok()
}

/// `text` cut to `max` bytes, quoted, with every byte outside printable
/// ASCII, the quote and the backslash escaped, so a line stays one line.
fn quoted(text: &str, max: usize) -> String {
    let bytes = text.as_bytes();
    let cut = bytes.len() > max;
    let mut out = String::from("\"");
    for &b in &bytes[..bytes.len().min(max)] {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(char::from(b));
            }
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('"');
    if cut {
        out.push_str("...");
    }
    out
}

/// The refusals since the last line.
#[derive(Default, Debug)]
struct Batch {
    count: u64,
    /// Exact counts for the first addresses seen.
    addresses: Vec<(IpAddr, u64)>,
    other_addresses: u64,
    unknown_address: u64,
    schemes: [u64; 4],
    latest: Option<Sample>,
    latest_sender_path: Option<Sample>,
}

impl Batch {
    fn add(&mut self, sample: Sample, sender_path: bool) {
        self.count += 1;
        match sample.address {
            None => self.unknown_address += 1,
            Some(a) => {
                if let Some((_, n)) = self.addresses.iter_mut().find(|(seen, _)| *seen == a) {
                    *n += 1;
                } else if self.addresses.len() < ADDRESSES {
                    self.addresses.push((a, 1));
                } else {
                    self.other_addresses += 1;
                }
            }
        }
        if let Some(i) = Scheme::ALL.iter().position(|s| *s == sample.scheme) {
            self.schemes[i] += 1;
        }
        if sender_path {
            self.latest_sender_path = Some(sample.clone());
        }
        self.latest = Some(sample);
    }

    fn line(&self) -> String {
        let mut out = format!(
            "public listener refused {} requests without a known token; by address:",
            self.count
        );
        let mut parts: Vec<String> = self
            .addresses
            .iter()
            .map(|(a, n)| format!(" {a} {n}"))
            .collect();
        if self.other_addresses > 0 {
            parts.push(format!(" other {}", self.other_addresses));
        }
        if self.unknown_address > 0 {
            parts.push(format!(" unknown {}", self.unknown_address));
        }
        out.push_str(&parts.join(","));
        out.push_str("; Authorization:");
        let schemes: Vec<String> = Scheme::ALL
            .iter()
            .zip(self.schemes)
            .filter(|(_, n)| *n > 0)
            .map(|(s, n)| format!(" {} {n}", s.word()))
            .collect();
        out.push_str(&schemes.join(","));
        if let Some(s) = &self.latest {
            out.push_str(&format!("; latest: {s}"));
        }
        if let Some(s) = &self.latest_sender_path {
            out.push_str(&format!("; latest on a sender or machine path: {s}"));
        }
        out
    }

    fn log(&self) {
        let line = self.line();
        log::warning!("ingress", "{line}");
    }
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
        u.note(&Method::GET, "/", &HeaderMap::new());
        u.note(&Method::GET, "/", &HeaderMap::new());
        assert_eq!(u.total(), 2);
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.append(*name, value.parse().expect("header"));
        }
        h
    }

    #[test]
    fn forwarded_is_the_last_element_of_the_last_value() {
        assert_eq!(forwarded(&HeaderMap::new()), None);
        let one = headers(&[("x-forwarded-for", "203.0.113.5")]);
        assert_eq!(forwarded(&one), "203.0.113.5".parse().ok());
        let chain = headers(&[
            ("x-forwarded-for", "192.0.2.1"),
            ("x-forwarded-for", "10.0.0.1, 2001:db8::1"),
        ]);
        assert_eq!(forwarded(&chain), "2001:db8::1".parse().ok());
        let bad = headers(&[("x-forwarded-for", "192.0.2.1, nonsense")]);
        assert_eq!(forwarded(&bad), None);
        let empty = headers(&[("x-forwarded-for", "192.0.2.1,")]);
        assert_eq!(forwarded(&empty), None);
        let mut opaque = HeaderMap::new();
        opaque.insert(
            "x-forwarded-for",
            http::HeaderValue::from_bytes(b"\xff\xfe, 192.0.2.9").expect("header"),
        );
        assert_eq!(forwarded(&opaque), "192.0.2.9".parse().ok());
    }

    #[test]
    fn quoting_keeps_one_line_and_bounds_it() {
        assert_eq!(quoted("/a\"b\\c", 96), "\"/a\\\"b\\\\c\"");
        assert_eq!(quoted("/\n\u{e9}", 96), "\"/\\x0a\\xc3\\xa9\"");
        assert_eq!(quoted("/abcdef", 3), "\"/ab\"...");
    }

    #[test]
    fn a_batch_says_where_and_what() {
        let mut b = Batch::default();
        let from = |ip: &str, auth: Option<&str>| {
            let mut pairs = vec![("x-forwarded-for", ip)];
            if let Some(a) = auth {
                pairs.push(("authorization", a));
            }
            headers(&pairs)
        };
        let sender = Sample::of(
            &Method::POST,
            "/v1/events",
            &from("198.51.100.2", Some("Bearer x")),
        );
        b.add(sender, true);
        for i in 1..=5 {
            let s = Sample::of(
                &Method::GET,
                "/wp-login.php",
                &from(&format!("192.0.2.{i}"), None),
            );
            b.add(s, false);
        }
        b.add(
            Sample::of(&Method::GET, "/", &from("192.0.2.1", Some("Digest x"))),
            false,
        );
        b.add(Sample::of(&Method::GET, "/", &headers(&[])), false);
        assert_eq!(
            b.line(),
            "public listener refused 8 requests without a known token; \
             by address: 198.51.100.2 1, 192.0.2.1 2, 192.0.2.2 1, 192.0.2.3 1, other 2, unknown 1; \
             Authorization: none 6, Bearer 1, other 1; \
             latest: \"GET\" \"/\" from unknown, Authorization none; \
             latest on a sender or machine path: \"POST\" \"/v1/events\" from 198.51.100.2, Authorization Bearer"
        );
    }

    /// A pinned machine that uses the public address by mistake is not lost
    /// in the noise, on any of its paths and with any method.
    #[test]
    fn a_machines_path_is_kept_beside_the_noise() {
        for name in ["note", "open", "claim", "renew", "release", "resolve"] {
            let u = Unauthorized::default();
            let path = format!("/v1/{name}");
            for path in ["/", &path, "/"] {
                u.note(&Method::GET, path, &HeaderMap::new());
            }
            let line = u.pending.lock().expect("lock").batch.line();
            let kept = format!("latest on a sender or machine path: \"GET\" \"{path}\"");
            assert!(line.contains(&kept), "{line}");
        }
    }

    #[test]
    fn a_batch_is_logged_once_per_interval_and_whole() {
        let u = Unauthorized::default();
        u.note(&Method::GET, "/", &HeaderMap::new());
        u.note(&Method::GET, "/", &HeaderMap::new());
        u.note(&Method::GET, "/", &HeaderMap::new());
        let mut p = u.pending.lock().expect("lock");
        assert_eq!(p.batch.count, 2);
        assert!(p.take(false).is_none());
        assert_eq!(p.take(true).map(|b| b.count), Some(2));
        assert!(p.take(true).is_none());
    }
}
