//! Posting to kvakk and judging its answer (contract "Transport", "The
//! answers"). One request per post, bounded as a whole at 30 seconds,
//! answer body included; no redirects; an answer over 1 MiB is no answer.
//! On the tailnet route no proxy and no `Authorization`: kvakk knows the
//! node by the TCP peer, which a proxy would replace. No proxy either for a
//! token posted in plain HTTP, which goes to this machine alone.
//!
//! HTTPS is straumr-tls, TLS 1.3 or 1.2. Windows decides on the certificate,
//! with the system store, and nothing is pinned (contract "Transport"). While
//! Windows looks up a revocation or a missing certificate no bound of ours
//! interrupts it; its own do. Off Windows the sender is built for
//! its tests alone, which post over plain HTTP, and has no TLS.

use std::{io::Read, time::Duration};

use ureq::{Agent, config::Config as AgentConfig};

use crate::{
    config::is_plain,
    error::{Error, Result},
    json,
    log::log,
};

/// The whole request, answer included: the contract's recommendation.
const REQUEST_BOUND: Duration = Duration::from_secs(30);
const CONNECT_BOUND: Duration = Duration::from_secs(10);
/// The largest answer read; kvakk's own are a few hundred bytes.
const ANSWER_MAX: u64 = 1 << 20;

/// What a post's answer means for the queued post.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// kvakk stored it: remove it from the queue.
    Stored,
    /// kvakk refused it (400, or 413 on anything it cannot split): move it
    /// to rejected\.
    Rejected,
    /// kvakk refused an events post of more than one event as too large:
    /// split it in two.
    Split,
    /// kvakk stored it, but the automatic name it carried could not be
    /// confirmed on disk: keep it queued ([`crate::tailnet`]).
    Unconfirmed,
    /// HTTP 403: refused for the host it names or for who sends it, which a
    /// human can change. Keep it queued.
    Forbidden,
    /// Not known to be stored: keep it queued.
    Retry,
}

impl Outcome {
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Rejected => "rejected",
            Self::Split => "split",
            Self::Unconfirmed => "unconfirmed",
            Self::Forbidden => "forbidden",
            Self::Retry => "retry",
        }
    }
}

pub(crate) struct Client {
    agent: Agent,
    url: String,
    /// `Bearer <token>` on the public route; none on the tailnet.
    authorization: Option<String>,
}

impl Client {
    /// `url` is the base, `.../v1/`; `token` is `None` on the tailnet.
    pub(crate) fn new(url: &str, token: Option<&str>) -> Result<Self> {
        let mut config = AgentConfig::builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(REQUEST_BOUND))
            .timeout_connect(Some(CONNECT_BOUND));
        if is_plain(url) {
            config = config.proxy(None);
        }
        Ok(Self {
            agent: agent(&config.build())?,
            url: url.to_owned(),
            authorization: token.map(|t| format!("Bearer {t}")),
        })
    }

    /// Posts `bytes` to `<url><kind>` and judges the answer. `events` is the
    /// post's event count (0 for a heartbeat). Returns the outcome and what
    /// sender.log says of the answer (`HTTP 200`, `no-answer`).
    pub(crate) fn post(
        &self,
        kind: &str,
        id: &str,
        bytes: &[u8],
        events: usize,
    ) -> (Outcome, String) {
        let mut req = self
            .agent
            .post(format!("{}{kind}", self.url))
            .header("Content-Type", "application/json");
        if let Some(a) = &self.authorization {
            req = req.header("Authorization", a.as_str());
        }
        let mut resp = match req.send(bytes) {
            Ok(r) => r,
            Err(e) => {
                log!("send {kind} {id}: {}", causes(&e));
                return (Outcome::Retry, "no-answer".to_owned());
            }
        };
        let status = resp.status().as_u16();
        let seen = format!("HTTP {status}");
        let mut body = Vec::new();
        match resp
            .body_mut()
            .as_reader()
            .take(ANSWER_MAX + 1)
            .read_to_end(&mut body)
        {
            Ok(n) if n as u64 > ANSWER_MAX => {
                log!("send {kind} {id}: HTTP {status}, answer over {ANSWER_MAX} bytes; kept");
                return (Outcome::Retry, seen);
            }
            Ok(_) => {}
            Err(e) => {
                log!(
                    "send {kind} {id}: HTTP {status}, answer not read: {}",
                    causes(&e)
                );
                return (Outcome::Retry, seen);
            }
        }
        (judge(kind, id, status, &body, events), seen)
    }
}

/// ureq as it comes, but with TLS as the module says. The connectors before it
/// are ureq's own, so a proxy of the environment serves as before.
#[cfg(windows)]
fn agent(config: &AgentConfig) -> Result<Agent> {
    use straumr_tls::{
        SystemTrust, TlsConnector,
        tls::{ClientConfig, ClientPolicy, Trust},
    };
    use ureq::unversioned::{
        resolver::DefaultResolver,
        transport::{ConnectProxyConnector, Connector as _, TcpConnector},
    };
    let trust = Trust::system(&SystemTrust::new()?);
    let tls = ClientConfig::builder(ClientPolicy::public(), trust)
        .build()
        .and_then(|config| TlsConnector::new(&config))
        .map_err(|e| Error::new(format!("TLS could not be set up: {e}")))?;
    let chain =
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .chain(tls);
    Ok(Agent::with_parts(
        config.clone(),
        chain,
        DefaultResolver::default(),
    ))
}

#[cfg(not(windows))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "setting TLS up on Windows can fail"
)]
fn agent(config: &AgentConfig) -> Result<Agent> {
    Ok(config.new_agent())
}

/// An error with what is behind it, which the first alone leaves out: that
/// the connection failed, and that it was refused.
fn causes(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut next = behind(error);
    while let Some(cause) = next {
        let said = cause.to_string();
        if !text.ends_with(&said) {
            text = format!("{text}: {said}");
        }
        next = behind(cause);
    }
    text
}

/// What an error was made from. ureq's names no source, and an I/O error made
/// around another names that one's source and not the error itself.
fn behind<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a (dyn std::error::Error + 'static)> {
    if let Some(ureq::Error::Other(inner)) = error.downcast_ref() {
        return Some(&**inner);
    }
    if let Some(inner) = error
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
    {
        return Some(inner);
    }
    error.source()
}

/// kvakk's answers are exactly one JSON object with unique member names at
/// every depth; anything else (an array, duplicates, a proxy's page) is not
/// kvakk's and moves nothing.
fn judge(kind: &str, id: &str, status: u16, body: &[u8], events: usize) -> Outcome {
    if status == 403 {
        return Outcome::Forbidden;
    }
    let Ok(answer) = json::parse_object(body) else {
        log!("send {kind} {id}: HTTP {status}, not kvakk's answer; kept");
        return Outcome::Retry;
    };
    let ok = answer.get("ok").and_then(serde_json::Value::as_bool);
    if status == 200 && ok == Some(true) && answer.get("id").and_then(|v| v.as_str()) == Some(id) {
        return Outcome::Stored;
    }
    if matches!(status, 400 | 413)
        && ok == Some(false)
        && let Some(why) = answer.get("refused").and_then(serde_json::Value::as_str)
    {
        log!("send {kind} {id}: {status} refused: {why}");
        if status == 413 && kind == "events" && events > 1 {
            return Outcome::Split;
        }
        return Outcome::Rejected;
    }
    log!("send {kind} {id}: HTTP {status}, not kvakk's answer; kept");
    Outcome::Retry
}

/// The bearer token from the token file: its text, trimmed.
pub(crate) fn read_token(path: &std::path::Path) -> Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = crate::files::read_text(path)?;
    let t = text.trim();
    if t.contains(|c: char| c.is_control()) {
        return Err(Error::new("the token file holds more than one token"));
    }
    Ok((!t.is_empty()).then(|| t.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows vouches for a public server, over the network.
    #[cfg(windows)]
    #[test]
    fn a_public_server_is_trusted() {
        let client = Client::new("https://github.com/", Some("x")).expect("client");
        // Without the token: only that there is an answer counts.
        if let Err(e) = client.agent.get("https://github.com/").call() {
            panic!("{}", causes(&e));
        }
    }

    /// Nobody vouches for a self-signed one, and it gets no request.
    #[cfg(windows)]
    #[test]
    fn an_unknown_server_is_refused() {
        use straumr_tls::{
            TlsStream,
            tls::{Connection, Identity, ServerConfig, ServerPolicy, SigningKey},
            x509::{Certificate, Time, Validity},
        };
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2124, 1, 1, 0, 0, 0),
        );
        let (cert, key) = Certificate::loopback_server(&validity, &[]).expect("certificate");
        let identity = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key));
        let config = ServerConfig::builder(ServerPolicy::public(), identity.expect("identity"))
            .build()
            .expect("server config");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            tcp.set_read_timeout(Some(CONNECT_BOUND)).expect("timeout");
            // A handshake the client breaks off is what is wanted.
            TlsStream::new(tcp, Connection::server(&config))
                .map_or(0, |mut tls| tls.read(&mut [0; 64]).unwrap_or(0))
        });
        // Without a token, and so past any proxy of the environment, which
        // would leave the server waiting.
        let client = Client::new(&format!("https://127.0.0.1:{port}/v1/"), None);
        let (outcome, seen) = client.expect("client").post("heartbeat", "a", b"{}", 0);
        assert_eq!((outcome, seen.as_str()), (Outcome::Retry, "no-answer"));
        assert_eq!(server.join().expect("server"), 0, "the post was sent");
    }

    #[test]
    fn an_error_is_told_with_its_cause_once() {
        /// As straumr's failures are: the cause is the source alone.
        #[derive(Debug)]
        struct Failed(std::io::Error);
        impl std::fmt::Display for Failed {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("the connection under TLS failed")
            }
        }
        impl std::error::Error for Failed {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let failed = || ureq::Error::Other(Box::new(Failed(std::io::Error::other("reset"))));
        let told = "other: the connection under TLS failed: reset";
        assert_eq!(causes(&failed()), told);
        // As it comes out of reading an answer.
        assert_eq!(causes(&std::io::Error::other(failed())), told);
    }

    #[test]
    fn judges_only_kvakks_answers() {
        let j =
            |status, body: &str, events| judge("events", "abc", status, body.as_bytes(), events);
        assert_eq!(
            j(200, r#"{"ok":true,"id":"abc","new":1}"#, 1),
            Outcome::Stored
        );
        assert_eq!(j(200, r#"{"ok":true,"id":"other"}"#, 1), Outcome::Retry);
        assert_eq!(j(200, r#"{"ok":1,"id":"abc"}"#, 1), Outcome::Retry);
        assert_eq!(
            j(200, r#"{"ok":true,"id":"abc","x":{"a":1,"a":2}}"#, 1),
            Outcome::Retry
        );
        assert_eq!(j(200, "<html>proxy</html>", 1), Outcome::Retry);
        assert_eq!(
            j(400, r#"{"ok":false,"refused":"x"}"#, 1),
            Outcome::Rejected
        );
        assert_eq!(j(413, r#"{"ok":false,"refused":"x"}"#, 2), Outcome::Split);
        assert_eq!(
            j(413, r#"{"ok":false,"refused":"x"}"#, 1),
            Outcome::Rejected
        );
        assert_eq!(
            j(403, r#"{"ok":false,"refused":"x"}"#, 2),
            Outcome::Forbidden
        );
        assert_eq!(j(403, "", 1), Outcome::Forbidden);
        assert_eq!(j(400, r#"{"ok":false,"refused":3}"#, 2), Outcome::Retry);
        assert_eq!(j(400, "Bad Request", 2), Outcome::Retry);
    }
}
