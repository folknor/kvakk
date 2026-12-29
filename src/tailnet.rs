//! Who a peer on the tailnet listener is (`reference/protocol.md`, "The
//! tailnet listener", step 1): asked of the receiver host's own
//! `tailscaled` over its local API socket, on every request, uncached. No
//! Tailscale node runs inside kvakk, and kvakk holds no Tailscale
//! credential: reading the socket is the only access it needs, and WhoIs
//! is a read.
//!
//! The answer must name a node whose own addresses include the peer's
//! address exactly (a `/32` or `/128`): a subnet-routed or forwarded peer
//! is no node. A lookup that fails, times out or answers something kvakk
//! cannot use is no answer at all: the request gets 503 and nothing is
//! stored, and [`Health`] says so until a lookup answers again. tailscaled
//! saying it knows no node there (404) is an answer.

use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use straumr_http::{
    Client, Config, DecodedBytes, ErrorKind, LocalKind, Request, StatusCode, Unix, WireBytes,
};

use crate::{contract::health_problem, record::PEER_NAME_MAX};

/// The longest stable node ID kvakk accepts, in bytes.
pub(crate) const STABLE_ID_MAX: usize = 64;

/// How long one lookup may take, connection and answer included: a
/// bounded share of the request budget ([`crate::ingest::REQUEST_BUDGET`]),
/// so a stalled `tailscaled` leaves time to answer 503.
pub(crate) const LOOKUP: Duration = Duration::from_secs(5);

/// The most of a WhoIs answer kvakk reads.
const ANSWER_MAX: u64 = 1 << 20;

/// The `Host` tailscaled's local API expects.
const LOCAL_API_HOST: &str = "local-tailscaled.sock";

/// Whether `id` is a stable node ID as kvakk accepts one: 1 to
/// [`STABLE_ID_MAX`] ASCII letters, digits, hyphens or underscores.
/// Tailscale's own IDs are letters and digits; the check keeps a stored
/// ID plain enough to show and key by.
pub(crate) fn is_stable_id(id: &str) -> bool {
    (1..=STABLE_ID_MAX).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// An address as kvakk compares and stores it: an IPv4-mapped IPv6
/// address is its IPv4 address.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// A tailnet node, as tailscaled describes it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) stable_id: String,
    /// Its tailnet name without the trailing dot, cut to
    /// [`PEER_NAME_MAX`] bytes; none if WhoIs gave none.
    pub(crate) name: Option<String>,
    /// Its tailnet tags.
    pub(crate) tags: Vec<String>,
    /// Its `Hostinfo.OS`, if given.
    pub(crate) os: Option<String>,
    /// Its user's `LoginName`, if given.
    pub(crate) login: Option<String>,
}

/// What tailscaled said about a peer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    /// A node whose own address the peer's is.
    Node(Box<Node>),
    /// No node: tailscaled knows none at that address, or the node it
    /// names does not own it.
    NotNode,
    /// No usable answer; why, for the log.
    Failed(&'static str),
}

/// Asks tailscaled at `socket` who `peer` is, within [`LOOKUP`].
pub(crate) async fn whois(socket: &Path, peer: SocketAddr) -> Lookup {
    let peer = SocketAddr::new(canonical(peer.ip()), peer.port());
    tokio::time::timeout(LOOKUP, ask(socket, peer))
        .await
        .unwrap_or(Lookup::Failed("the lookup timed out"))
}

async fn ask(socket: &Path, peer: SocketAddr) -> Lookup {
    // One client per lookup and no pool: every lookup is a connection of its
    // own, so a restarted tailscaled is never met through a stale one.
    let config = Config {
        connector: Arc::new(Unix::new(socket)),
        idle_pool: None,
        decode: false,
        wire_limit: WireBytes(ANSWER_MAX),
        decoded_limit: DecodedBytes(ANSWER_MAX),
        ..Config::default()
    };
    let Ok(client) = Client::try_tokio(config) else {
        return Lookup::Failed("cannot set up the lookup");
    };
    let url = format!(
        "http://{LOCAL_API_HOST}/localapi/v0/whois?addr={}",
        query_escape(&peer.to_string())
    );
    let Ok(request) = Request::get(&url) else {
        return Lookup::Failed("cannot build the lookup");
    };
    let response = match client.send(request).await {
        Ok(response) => response,
        // The second is a socket kvakk may not open.
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::Connect | ErrorKind::Local(LocalKind::Socket)
            ) =>
        {
            return Lookup::Failed("cannot connect to tailscaled's socket");
        }
        Err(_) => return Lookup::Failed("tailscaled did not answer"),
    };
    match response.status {
        StatusCode::OK => {}
        // tailscaled's definitive "no match for IP:port".
        StatusCode::NOT_FOUND => return Lookup::NotNode,
        // Access denied (403) included: the socket refused kvakk.
        _ => return Lookup::Failed("tailscaled refused or failed the lookup"),
    }
    match response.bytes().await {
        Ok(body) => judge(&body, peer.ip()),
        Err(_) => Lookup::Failed("cannot read tailscaled's answer"),
    }
}

/// Percent-encodes the characters of an `ip:port` or `[ip]:port` that are
/// not plain in a query value.
fn query_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for c in text.chars() {
        match c {
            ':' => out.push_str("%3A"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            '%' => out.push_str("%25"),
            c => out.push(c),
        }
    }
    out
}

/// The part of a WhoIs answer kvakk reads. Typed, so a member it reads
/// given twice is no answer rather than whichever copy survived; members
/// it does not read are ignored.
#[derive(serde::Deserialize)]
struct WhoIs {
    #[serde(rename = "Node")]
    node: Option<WhoIsNode>,
    #[serde(rename = "UserProfile")]
    user: Option<WhoIsUser>,
}

#[derive(serde::Deserialize)]
struct WhoIsNode {
    #[serde(rename = "StableID")]
    stable_id: Option<String>,
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Addresses")]
    addresses: Option<Vec<String>>,
    #[serde(rename = "Tags")]
    tags: Option<Vec<String>>,
    #[serde(rename = "Hostinfo")]
    hostinfo: Option<WhoIsHostinfo>,
}

#[derive(serde::Deserialize)]
struct WhoIsHostinfo {
    #[serde(rename = "OS")]
    os: Option<String>,
}

#[derive(serde::Deserialize)]
struct WhoIsUser {
    #[serde(rename = "LoginName")]
    login: Option<String>,
}

/// Reads a 200 WhoIs answer about `peer` (canonical).
fn judge(body: &[u8], peer: IpAddr) -> Lookup {
    let Ok(answer) = serde_json::from_slice::<WhoIs>(body) else {
        return Lookup::Failed("tailscaled's answer is not one kvakk can read");
    };
    let Some(node) = answer.node else {
        return Lookup::Failed("tailscaled's answer names no node");
    };
    let Some(stable_id) = node.stable_id.filter(|id| is_stable_id(id)) else {
        return Lookup::Failed("tailscaled's answer has no usable stable ID");
    };
    let Some(addresses) = node.addresses else {
        return Lookup::Failed("tailscaled's answer has no addresses");
    };
    let mut owned = false;
    for address in &addresses {
        let Some((ip, single)) = prefix(address) else {
            return Lookup::Failed("tailscaled's answer has an unreadable address");
        };
        owned |= single && ip == peer;
    }
    if !owned {
        return Lookup::NotNode;
    }
    let name = node
        .name
        .as_deref()
        .map(|n| n.trim_end_matches('.'))
        .filter(|n| !n.is_empty())
        .map(|n| {
            let mut end = n.len().min(PEER_NAME_MAX);
            while !n.is_char_boundary(end) {
                end -= 1;
            }
            n[..end].to_owned()
        });
    Lookup::Node(Box::new(Node {
        stable_id,
        name,
        tags: node.tags.unwrap_or_default(),
        os: node.hostinfo.and_then(|h| h.os),
        login: answer.user.and_then(|u| u.login),
    }))
}

/// An address prefix `ip/len`: its canonical address and whether it is a
/// single address.
fn prefix(text: &str) -> Option<(IpAddr, bool)> {
    let (ip, len) = text.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let full = if ip.is_ipv4() { 32 } else { 128 };
    (len <= full).then_some((canonical(ip), len == full))
}

/// The tailnet listener's part of kvakk's health: whether it is bound,
/// and whether the latest lookup failed.
pub(crate) struct Health {
    unbound: AtomicBool,
    failing: AtomicBool,
}

impl Health {
    /// Unbound until the listener binds.
    pub(crate) const fn new() -> Self {
        Self {
            unbound: AtomicBool::new(true),
            failing: AtomicBool::new(false),
        }
    }

    pub(crate) fn bound(&self, bound: bool) {
        self.unbound.store(!bound, Ordering::Relaxed);
    }

    /// Records a lookup's outcome: a failure degrades health, any answer
    /// (a definitive not-found included) restores it.
    pub(crate) fn looked_up(&self, lookup: &Lookup) {
        self.failing
            .store(matches!(lookup, Lookup::Failed(_)), Ordering::Relaxed);
    }

    pub(crate) fn problems(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.unbound.load(Ordering::Relaxed) {
            out.push(health_problem::TAILNET_UNBOUND);
        }
        if self.failing.load(Ordering::Relaxed) {
            out.push(health_problem::TAILNET_LOOKUP);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: [u8; 4]) -> IpAddr {
        IpAddr::from(a)
    }

    fn answer(addresses: &str) -> Vec<u8> {
        format!(
            r#"{{"Node":{{"StableID":"nAbC123CNTRL","Name":"laptop.tail-net.ts.net.","Addresses":[{addresses}],"Tags":[]}},"UserProfile":{{}}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn a_node_owning_the_address_is_named() {
        let got = judge(
            &answer(r#""100.64.0.7/32","fd7a:115c:a1e0::7/128""#),
            v4([100, 64, 0, 7]),
        );
        assert_eq!(
            got,
            Lookup::Node(Box::new(Node {
                stable_id: "nAbC123CNTRL".to_owned(),
                name: Some("laptop.tail-net.ts.net".to_owned()),
                tags: Vec::new(),
                os: None,
                login: None,
            }))
        );
        let full = br#"{"Node":{"StableID":"n1","Addresses":["100.64.0.7/32"],"Tags":["tag:a"],"Hostinfo":{"OS":"windows"}},"UserProfile":{"LoginName":"me@example.com"}}"#;
        assert_eq!(
            judge(full, v4([100, 64, 0, 7])),
            Lookup::Node(Box::new(Node {
                stable_id: "n1".to_owned(),
                name: None,
                tags: vec!["tag:a".to_owned()],
                os: Some("windows".to_owned()),
                login: Some("me@example.com".to_owned()),
            }))
        );
        let six: IpAddr = "fd7a:115c:a1e0::7".parse().expect("ip");
        assert!(matches!(
            judge(&answer(r#""100.64.0.7/32","fd7a:115c:a1e0::7/128""#), six),
            Lookup::Node(_)
        ));
    }

    #[test]
    fn a_routed_or_forwarded_peer_is_no_node() {
        // The node's own address is another, or only a covering prefix.
        assert_eq!(
            judge(&answer(r#""100.64.0.8/32""#), v4([100, 64, 0, 7])),
            Lookup::NotNode
        );
        assert_eq!(
            judge(&answer(r#""10.0.0.0/24""#), v4([10, 0, 0, 7])),
            Lookup::NotNode
        );
    }

    #[test]
    fn an_unusable_answer_is_no_answer() {
        let peer = v4([100, 64, 0, 7]);
        assert!(matches!(judge(b"not json", peer), Lookup::Failed(_)));
        assert!(matches!(judge(b"{}", peer), Lookup::Failed(_)));
        let no_id = br#"{"Node":{"Addresses":["100.64.0.7/32"]}}"#;
        assert!(matches!(judge(no_id, peer), Lookup::Failed(_)));
        let bad_id = br#"{"Node":{"StableID":"a b","Addresses":["100.64.0.7/32"]}}"#;
        assert!(matches!(judge(bad_id, peer), Lookup::Failed(_)));
        let no_addresses = br#"{"Node":{"StableID":"n1"}}"#;
        assert!(matches!(judge(no_addresses, peer), Lookup::Failed(_)));
        assert!(matches!(
            judge(&answer(r#""100.64.0.7""#), peer),
            Lookup::Failed(_)
        ));
        // A member kvakk reads, given twice, is no answer.
        let twice = br#"{"Node":{"StableID":"n1","StableID":"n2","Addresses":["100.64.0.7/32"]}}"#;
        assert!(matches!(judge(twice, peer), Lookup::Failed(_)));
        let null = br#"{"Node":null}"#;
        assert!(matches!(judge(null, peer), Lookup::Failed(_)));
    }

    #[test]
    fn mapped_addresses_are_their_ipv4() {
        let mapped: IpAddr = "::ffff:100.64.0.7".parse().expect("ip");
        assert_eq!(canonical(mapped), v4([100, 64, 0, 7]));
        let six: IpAddr = "fd7a::1".parse().expect("ip");
        assert_eq!(canonical(six), six);
    }

    #[test]
    fn the_query_value_is_escaped() {
        assert_eq!(query_escape("100.64.0.7:41641"), "100.64.0.7%3A41641");
        assert_eq!(query_escape("[fd7a::1]:80"), "%5Bfd7a%3A%3A1%5D%3A80");
    }

    #[test]
    fn stable_ids() {
        assert!(is_stable_id("nAbC123CNTRL"));
        assert!(!is_stable_id(""));
        assert!(!is_stable_id("n 1"));
        assert!(!is_stable_id(&"n".repeat(STABLE_ID_MAX + 1)));
    }

    #[test]
    fn health_follows_the_latest_lookup() {
        let h = Health::new();
        assert_eq!(h.problems(), vec![health_problem::TAILNET_UNBOUND]);
        h.bound(true);
        h.looked_up(&Lookup::Failed("x"));
        assert_eq!(h.problems(), vec![health_problem::TAILNET_LOOKUP]);
        h.looked_up(&Lookup::NotNode);
        assert!(h.problems().is_empty());
    }

    /// A lookup against a socket nobody serves fails at once.
    #[tokio::test]
    async fn no_daemon_is_a_failed_lookup() {
        let dir = crate::journal::tests::dir("tailnet-no-daemon");
        let got = whois(
            &dir.join("absent.sock"),
            "100.64.0.7:1".parse().expect("addr"),
        )
        .await;
        assert!(matches!(got, Lookup::Failed(_)));
    }

    /// A fake tailscaled on a Unix socket answers the lookup over HTTP.
    #[tokio::test]
    async fn a_lookup_over_the_socket() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let dir = crate::journal::tests::dir("tailnet-socket");
        let path = dir.join("tailscaled.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let body = String::from_utf8(answer(r#""100.64.0.7/32""#)).expect("utf8");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.expect("read");
                assert!(n > 0, "request ended early");
                request.extend_from_slice(&buf[..n]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.expect("write");
            String::from_utf8(request).expect("utf8")
        });
        let got = whois(&path, "100.64.0.7:41641".parse().expect("addr")).await;
        assert!(matches!(got, Lookup::Node(_)), "{got:?}");
        let request = server.await.expect("server");
        assert!(
            request.starts_with("GET /localapi/v0/whois?addr=100.64.0.7%3A41641 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request
                .to_ascii_lowercase()
                .contains("host: local-tailscaled.sock"),
            "{request}"
        );
    }
}
