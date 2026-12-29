//! One probe: a fresh heartbeat posted to the receiver as the watcher's
//! configured host, and what its answer says (`reference/protocol.md`,
//! "POST heartbeat" and "The answer carries kvakk's health").
//!
//! The heartbeat is the contract's: `queue` and `rejected` 0 (the watcher
//! keeps no queue of posts and no rejected folder), `mail` and
//! `mail_failed` as the state reports them ([`super::state::Report`]), so
//! the owner's phone hears of mail that cannot reach them, or could not
//! for a while, through the receiver's mail rules (the answer's `mail_open`
//! says which of those alerts the receiver still holds open), and
//! no `defender` (the receiver's config has `defender = false` for the
//! watcher). A heartbeat that fails is
//! never sent again: the next probe, with a new `id`, is fresher evidence,
//! and it keeps the watcher's heartbeat current for the receiver's dead-man.
//!
//! TLS is straumr-tls with the system's
//! roots, as the contract asks of a client. No proxy from the environment
//! and no redirect: the post carries the watcher's token and goes to the
//! configured URL only. Every request is bounded as a whole, and so is the
//! answer read. Failure detail and mail text are separate; neither includes
//! a URL, a token or a raw response body.

use std::io::{self, Read};

use serde_json::{Value, json};
use straumr_tls::{
    TlsConnector, UreqFailure,
    tls::{ClientConfig, ClientPolicy, RootCertStore, Trust},
};

use super::{state::Report, tuning::Tuning};
use crate::{
    config,
    contract::{Health, HeartbeatAnswer, Mail, health_problem},
    time,
};

/// The envelope's `sender`.
const SENDER: &str = concat!("kvakk-watcher ", env!("CARGO_PKG_VERSION"));

pub(crate) struct Prober {
    agent: ureq::Agent,
    url: String,
    authorization: config::Bearer,
    host: String,
    tuning: Tuning,
}

/// One probe result, with independent incident detail and mail text. A
/// stored heartbeat's answer also says whether the receiver holds a send
/// failure alert open for this host (`send_open`), which the watcher must
/// prove cleared with a send of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeResult {
    Healthy {
        send_open: bool,
    },
    Degraded {
        what: String,
        mail: String,
        send_open: bool,
        /// The highest priority of which a message is overdue.
        waiting: Option<u8>,
    },
    Failed {
        what: String,
        mail: String,
    },
}

impl Prober {
    pub(super) fn new(config: &config::Watcher, tuning: Tuning) -> Result<Self, String> {
        let mut roots = RootCertStore::new();
        let found = roots.add_native_roots_reporting();
        // The native loader can return usable roots together with errors for
        // other certificates. Keep the roots so one bad entry does not stop
        // monitoring, but make an incomplete load visible in the journal.
        if !found.skipped.is_empty() {
            crate::log::warning!(
                "watcher",
                "loaded {} system root certificates with {} errors",
                found.loaded,
                found.skipped.len()
            );
        }
        if roots.is_empty() {
            return Err("no root certificates in the system store".to_owned());
        }
        Ok(Self {
            agent: agent(roots, tuning)?,
            url: config.heartbeat_url(),
            authorization: config.token().bearer_header(),
            host: config.host().to_owned(),
            tuning,
        })
    }

    /// Posts one heartbeat, reporting the mail path as `mail` when known
    /// and its unacknowledged failures as `mail_failed` when any, and
    /// judges the answer.
    pub(crate) fn probe(
        &self,
        report: &Report,
        draw_id: impl FnOnce() -> Result<String, String>,
    ) -> ProbeResult {
        let id = match draw_id() {
            Ok(id) => id,
            Err(e) => {
                return failed(
                    format!("the watcher could not draw a heartbeat id: {e}"),
                    "the watcher could not prepare a heartbeat",
                );
            }
        };
        let mut body = json!({
            "id": id,
            "host": self.host,
            "sent": time::rfc3339(time::now()),
            "sender": SENDER,
            "queue": 0,
            "rejected": 0,
        });
        if let Some(fields) = body.as_object_mut() {
            if let Some(mail) = report.mail {
                fields.insert("mail".to_owned(), Value::from(mail.wire()));
            }
            if !report.failed.is_empty() {
                let failed = report.failed.iter().map(|m| Value::from(m.wire()));
                fields.insert("mail_failed".to_owned(), failed.collect());
            }
        }
        let body = body.to_string();
        let answer = self
            .agent
            .post(&self.url)
            .header("Authorization", self.authorization.as_str())
            .header("Content-Type", "application/json")
            .send(body.as_str());
        match answer {
            Err(e) => transport(&e),
            Ok(mut r) => {
                let status = r.status().as_u16();
                let mut text = Vec::new();
                // One byte past the limit, so an oversized answer is seen
                // as one rather than cut to something that parses.
                let read = r
                    .body_mut()
                    .as_reader()
                    .take(self.tuning.probe_answer_bytes + 1)
                    .read_to_end(&mut text);
                match read {
                    Ok(n) if n as u64 > self.tuning.probe_answer_bytes => failed(
                        format!(
                            "the receiver's HTTP {status} answer exceeded {} bytes; read at least {n}",
                            self.tuning.probe_answer_bytes
                        ),
                        "the receiver returned an oversized answer",
                    ),
                    Ok(_) => judge(status, &text, &id, self.tuning),
                    Err(e) => failed(
                        format!(
                            "the receiver's HTTP {status} answer body could not be read ({})",
                            unread(&e)
                        ),
                        "the receiver's answer body could not be read",
                    ),
                }
            }
        }
    }
}

/// The client every probe goes through, trusting `roots` alone.
fn agent(roots: RootCertStore, tuning: Tuning) -> Result<ureq::Agent, String> {
    // The settings are fixed here, so an error is kvakk's own and names no host.
    let tls = Trust::roots(roots)
        .and_then(|trust| ClientConfig::builder(ClientPolicy::public(), trust).build())
        .and_then(|config| TlsConnector::new(&config))
        .map_err(|e| format!("TLS could not be set up: {e}"))?;
    Ok(tls.agent(
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(tuning.probe_request_bound))
            .build(),
    ))
}

/// Why an answer's body could not be read, without the error's own text.
fn unread(e: &io::Error) -> String {
    match UreqFailure::of_body(e) {
        Some(UreqFailure::Timeout(stage)) => format!("timed out during {stage}"),
        Some(UreqFailure::Connection(e) | UreqFailure::Io(e)) => e.kind().to_string(),
        Some(UreqFailure::Peer(_) | UreqFailure::Local(_)) => "TLS failed".to_owned(),
        _ => e.kind().to_string(),
    }
}

fn failed(what: impl Into<String>, mail: impl Into<String>) -> ProbeResult {
    ProbeResult::Failed {
        what: what.into(),
        mail: mail.into(),
    }
}

/// Turns transport errors into useful local detail and a separate safe mail
/// sentence. Wrapped errors can contain peer names, URLs or response text.
fn transport(e: &ureq::Error) -> ProbeResult {
    // Lookup, connection and TLS failures reach ureq as errors of the
    // connector's own, which only it can tell apart.
    match UreqFailure::of(e) {
        Some(UreqFailure::Timeout(stage)) => failed(
            format!("the heartbeat timed out during {stage}"),
            "the heartbeat timed out",
        ),
        Some(UreqFailure::Lookup(_)) => failed(
            "DNS lookup for the receiver failed",
            "the watcher could not resolve the receiver",
        ),
        Some(UreqFailure::ServerName) => failed(
            "the configured receiver's host is not a name a certificate can be checked for",
            "the configured receiver address is invalid",
        ),
        Some(UreqFailure::Connection(error) | UreqFailure::Io(error)) => failed(
            format!("network I/O failed ({:?})", error.kind()),
            "a network error prevented the heartbeat response",
        ),
        // The detail can include a peer name, so both forms stay generic.
        Some(UreqFailure::Peer(_)) => failed(
            "TLS handshake or certificate validation failed",
            "TLS failed",
        ),
        Some(UreqFailure::Local(_)) => failed(
            "TLS failed on the watcher's own side",
            "TLS failed on the watcher's own side",
        ),
        _ => protocol(e),
    }
}

/// The transport errors that are ureq's own: HTTP, addresses and policy.
fn protocol(e: &ureq::Error) -> ProbeResult {
    match e {
        ureq::Error::ConnectionFailed => failed(
            "the connection failed without a more specific cause",
            "the receiver could not be reached",
        ),
        ureq::Error::StatusCode(status) => failed(
            format!("the transport returned HTTP status {status}"),
            format!("the heartbeat received HTTP status {status}"),
        ),
        ureq::Error::Http(_) => failed(
            "the HTTP request could not be constructed",
            "the heartbeat request could not be sent",
        ),
        ureq::Error::BadUri(_) => failed(
            "the configured receiver address failed URI parsing",
            "the configured receiver address is invalid",
        ),
        ureq::Error::Protocol(_) => failed(
            "the HTTP response violated protocol framing",
            "the receiver sent an invalid HTTP response",
        ),
        ureq::Error::TooManyRedirects => failed(
            "the response exceeded the redirect limit",
            "the receiver answered with a redirect",
        ),
        ureq::Error::RedirectFailed => failed(
            "the POST redirect was refused by watcher policy",
            "the receiver answered with a redirect",
        ),
        ureq::Error::InvalidProxyUrl | ureq::Error::ConnectProxyFailed(_) => failed(
            "an unexpected proxy setup error occurred",
            "the configured proxy failed",
        ),
        ureq::Error::TlsRequired => failed(
            "the transport did not provide a TLS connection",
            "the heartbeat could not use TLS",
        ),
        ureq::Error::Other(_) => failed(
            "ureq returned an unclassified transport error",
            "the transport failed for an unclassified reason",
        ),
        ureq::Error::BodyStalled => failed(
            "the response body reader stopped making progress",
            "the receiver's response stopped making progress",
        ),
        _ => failed(
            "ureq returned an unclassified error",
            "the heartbeat failed for an unclassified reason",
        ),
    }
}

/// Judges an answer as `reference/protocol.md` specifies for the watcher: only
/// a 200 whose JSON echoes the heartbeat's `id` is kvakk's; its `health`
/// then says the rest. Any other answer may be a proxy's or a stranger's.
fn judge(status: u16, text: &[u8], id: &str, tuning: Tuning) -> ProbeResult {
    if status == 401 || status == 403 {
        return failed(
            format!("the receiver refused watcher credentials (HTTP {status})"),
            format!(
                "the receiver refused the heartbeat (HTTP {status}); \
                 check watcher credentials"
            ),
        );
    }
    // A 503 from kvakk's store out of space is not told apart from any
    // other 503 and waits out the confirmation window like them. A typed,
    // id-echoing refusal was considered and declined: sustained refusal is
    // mailed by the ordinary incident rule, and the one case it would add,
    // a transient refusal followed by a healthy answer, goes unmailed by
    // design, as any brief 503 does; kvakk logs each refusal.
    if status != 200 {
        return failed(
            format!("the receiver answered HTTP {status}"),
            format!("the receiver did not accept the heartbeat (HTTP {status})"),
        );
    }
    // kvakk's own strict reader: a member named twice is refused, so two
    // readings of one answer cannot disagree on `ok`, `id` or `health`.
    let Ok(object) = crate::json::parse_object(text) else {
        return failed(
            "HTTP 200 body was not a valid receiver JSON object",
            "HTTP 200 did not contain a valid receiver answer",
        );
    };
    // Serde also accepts {"ok":null} for a unit enum variant. The
    // receiver writes health and each open failure only as strings.
    if !object.get("health").is_some_and(Value::is_string)
        || !object
            .get("mail_open")
            .and_then(Value::as_array)
            .is_some_and(|open| open.iter().all(Value::is_string))
    {
        return failed(
            "HTTP 200 carried malformed health or mail_open",
            "HTTP 200 did not contain a valid heartbeat answer",
        );
    }
    let Ok(answer) = serde_json::from_value::<HeartbeatAnswer<Value>>(Value::Object(object)) else {
        return failed(
            "HTTP 200 did not carry the heartbeat acknowledgment and recognized health status",
            "HTTP 200 did not contain a valid heartbeat answer",
        );
    };
    if !answer.ok || answer.id != id {
        return failed(
            "HTTP 200 did not acknowledge this heartbeat's id",
            "HTTP 200 was not a valid heartbeat acknowledgment",
        );
    }
    // Only the two failures can be open; anything else is not kvakk's.
    if answer
        .mail_open
        .iter()
        .any(|m| !matches!(m, Mail::CheckFailed | Mail::SendFailed))
    {
        return failed(
            "HTTP 200 listed a value in mail_open that is not an open mail failure",
            "HTTP 200 did not contain a valid heartbeat answer",
        );
    }
    let send_open = answer.mail_open.contains(&Mail::SendFailed);
    match answer.health {
        Health::Ok => ProbeResult::Healthy { send_open },
        Health::Degraded => {
            let (what, mail) = problems(&answer.problems, tuning);
            ProbeResult::Degraded {
                what,
                mail,
                send_open,
                waiting: waiting(&answer.problems),
            }
        }
    }
}

/// The highest priority of which the receiver reports a message overdue,
/// among all its problems, however many [`problems`] shows.
fn waiting(problems: &Value) -> Option<u8> {
    let texts = problems.as_array()?.iter().filter_map(Value::as_str);
    texts
        .filter_map(|problem| match problem {
            crate::publish::UNSENT_PROBLEM => Some(5),
            crate::publish::HIGH_UNSENT_PROBLEM => Some(4),
            _ => None,
        })
        .max()
}

/// Quotes only exact matches for fixed receiver descriptions. Mail can use
/// simpler wording, and arbitrary wire strings never enter either output.
fn problems(problems: &Value, tuning: Tuning) -> (String, String) {
    let mut detail = Vec::new();
    let mut mail = Vec::new();
    if let Some(problems) = problems.as_array() {
        for problem in problems
            .iter()
            .filter_map(Value::as_str)
            .filter(|problem| problem.chars().any(|c| c.is_ascii_graphic()))
            .take(tuning.health_problem_count)
        {
            let summary = match problem {
                health_problem::STORE => "storage is unavailable",
                health_problem::DIGEST => "the daily summary could not be stored",
                health_problem::REFUSAL => "a refusal could not be stored",
                crate::publish::ABSENT_PROBLEM => crate::publish::ABSENT_PROBLEM,
                crate::publish::UNSENT_PROBLEM => {
                    "a priority 5 message is waiting for the phone; check the alert stream"
                }
                crate::publish::HIGH_UNSENT_PROBLEM => {
                    "a priority 4 message is waiting for the phone; check the alert stream"
                }
                crate::publish::FAILED_PROBLEM => {
                    "a notification stream stalled or fell behind recently"
                }
                health_problem::COLLISION => {
                    "two notification messages shared an id; one may be missing"
                }
                health_problem::TAILNET_UNBOUND => "the tailnet listener is not bound",
                health_problem::TAILNET_LOOKUP => "tailnet peers cannot be identified",
                _ => {
                    detail.push("an unrecognized receiver health problem");
                    mail.push("an unrecognized health problem");
                    continue;
                }
            };
            detail.push(problem);
            mail.push(summary);
        }
    }
    if detail.is_empty() {
        (
            "the receiver reported degraded health without problem details".to_owned(),
            "the receiver reported degraded health without a problem description".to_owned(),
        )
    } else {
        (
            format!(
                "the receiver reported itself degraded: {}",
                detail.join("; ")
            ),
            format!("the receiver reported degraded health: {}", mail.join("; ")),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
        thread::JoinHandle,
        time::Duration,
    };

    use straumr_tls::{
        TlsStream,
        tls::{Connection, Identity, ServerConfig, ServerPolicy, SigningKey},
        x509::{Certificate, Time, Validity},
    };

    use super::*;

    fn validity() -> Validity {
        Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2124, 1, 1, 0, 0, 0),
        )
    }

    /// A TLS server on loopback for one connection, which answers one
    /// request with `answer` if the handshake succeeds, and its certificate.
    fn tls_server(answer: &'static [u8]) -> (String, Vec<u8>, JoinHandle<()>) {
        let (cert, key) = Certificate::loopback_server(&validity(), &[]).expect("certificate");
        let der = cert.to_der().to_vec();
        let identity = Identity::new(vec![der.clone()], SigningKey::Ecdsa(key)).expect("identity");
        let config = ServerConfig::builder(ServerPolicy::public(), identity)
            .build()
            .expect("server config");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let serve = move || {
            let (tcp, _): (TcpStream, _) = listener.accept().expect("accept");
            tcp.set_read_timeout(Some(Duration::from_secs(10)))
                .expect("read timeout");
            let Ok(mut tls) = TlsStream::new(tcp, Connection::server(&config)) else {
                return;
            };
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                tls.read_exact(&mut byte).expect("request head");
                head.push(byte[0]);
            }
            tls.write_all(answer).expect("answer");
            tls.close().expect("close");
        };
        (
            format!("https://127.0.0.1:{port}/"),
            der,
            std::thread::spawn(serve),
        )
    }

    #[test]
    fn probes_ignore_the_environment_proxy() {
        crate::client::with_proxy(
            "watcher::probe::tests::probes_ignore_the_environment_proxy",
            || {
                let (url, der, server) = tls_server(b"HTTP/1.1 204 No Content\r\n\r\n");
                let mut roots = RootCertStore::new();
                roots.add_der(der).expect("root");
                let client = agent(roots, super::super::tuning::DEFAULT).expect("agent");
                assert!(client.config().proxy().is_none());
                let response = client
                    .post(url)
                    .header("Authorization", "Bearer test")
                    .send_empty()
                    .expect("direct");
                assert_eq!(response.status(), 204);
                server.join().expect("server");
            },
        );
    }

    #[test]
    fn a_server_the_roots_vouch_for_is_reached_and_another_is_a_tls_failure() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let tuning = super::super::tuning::DEFAULT;

        let (url, der, server) = tls_server(answer);
        let mut roots = RootCertStore::new();
        roots.add_der(der).expect("root");
        let mut answered = agent(roots.clone(), tuning)
            .expect("agent")
            .get(&url)
            .call()
            .expect("a trusted server");
        let body = answered.body_mut().read_to_string().expect("body");
        assert_eq!(body, "ok");
        server.join().expect("server");

        // The roots hold the first server's certificate, not this one's.
        let (url, _, server) = tls_server(answer);
        let error = agent(roots, tuning)
            .expect("agent")
            .get(&url)
            .call()
            .expect_err("an unknown issuer");
        assert_eq!(
            transport(&error),
            failed(
                "TLS handshake or certificate validation failed",
                "TLS failed"
            )
        );
        server.join().expect("server");
    }

    #[test]
    fn a_refused_connection_is_a_network_error() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        // Without a root there is no agent.
        let (cert, _) = Certificate::loopback_server(&validity(), &[]).expect("certificate");
        let mut roots = RootCertStore::new();
        roots.add_der(cert.to_der().to_vec()).expect("root");
        let error = agent(roots, super::super::tuning::DEFAULT)
            .expect("agent")
            .get(format!("https://127.0.0.1:{port}/"))
            .call()
            .expect_err("nobody listens");
        assert_eq!(
            transport(&error),
            failed(
                "network I/O failed (ConnectionRefused)",
                "a network error prevented the heartbeat response"
            )
        );
    }

    fn judge_default(status: u16, text: &[u8], id: &str) -> ProbeResult {
        judge(status, text, id, super::super::tuning::DEFAULT)
    }

    #[test]
    fn only_kvakks_own_answer_counts() {
        let ok = br#"{"ok":true,"id":"abc","health":"ok","problems":[],"mail_open":[]}"#;
        assert_eq!(
            judge_default(200, ok, "abc"),
            ProbeResult::Healthy { send_open: false }
        );
        // `mail_open` is required: its absence is not evidence of a clear.
        let no_open = br#"{"ok":true,"id":"abc","health":"ok","problems":[]}"#;
        assert!(matches!(
            judge_default(200, no_open, "abc"),
            ProbeResult::Failed { .. }
        ));
        let open =
            br#"{"ok":true,"id":"abc","health":"ok","mail_open":["check-failed","send-failed"]}"#;
        assert_eq!(
            judge_default(200, open, "abc"),
            ProbeResult::Healthy { send_open: true }
        );
        for bad in [
            br#"{"ok":true,"id":"abc","health":"ok","mail_open":["ok"]}"#.as_slice(),
            br#"{"ok":true,"id":"abc","health":"ok","mail_open":["check-ok"]}"#,
            br#"{"ok":true,"id":"abc","health":"ok","mail_open":["maybe"]}"#,
            br#"{"ok":true,"id":"abc","health":"ok","mail_open":"send-failed"}"#,
            br#"{"ok":true,"id":"abc","health":{"ok":null},"mail_open":[]}"#,
            br#"{"ok":true,"id":"abc","health":{"degraded":null},"mail_open":[]}"#,
            br#"{"ok":true,"id":"abc","health":"ok","mail_open":[{"send-failed":null}]}"#,
            br#"{"ok":true,"id":"abc","health":"ok","mail_open":[{"check-failed":null}]}"#,
        ] {
            assert!(matches!(
                judge_default(200, bad, "abc"),
                ProbeResult::Failed { .. }
            ));
        }
        let check = br#"{"ok":true,"id":"abc","health":"ok","mail_open":["check-failed"]}"#;
        assert_eq!(
            judge_default(200, check, "abc"),
            ProbeResult::Healthy { send_open: false }
        );
        assert!(matches!(
            judge_default(200, ok, "other"),
            ProbeResult::Failed { .. }
        ));
        assert!(matches!(
            judge_default(502, ok, "abc"),
            ProbeResult::Failed { .. }
        ));
        assert!(matches!(
            judge_default(200, b"<html>", "abc"),
            ProbeResult::Failed { .. }
        ));
        let twice = br#"{"ok":true,"id":"abc","health":"degraded","health":"ok"}"#;
        assert!(matches!(
            judge_default(200, twice, "abc"),
            ProbeResult::Failed { .. }
        ));
        let no_health = br#"{"ok":true,"id":"abc"}"#;
        assert!(matches!(
            judge_default(200, no_health, "abc"),
            ProbeResult::Failed { .. }
        ));
        let ProbeResult::Failed { what, mail } = judge_default(401, b"watch-01", "abc") else {
            panic!("401 is a failure");
        };
        assert!(what.contains("refused"), "{what}");
        assert!(mail.contains("refused"), "{mail}");
        assert!(!mail.contains("watch-01"), "{mail}");
    }

    #[test]
    fn ingress_heartbeat_answers_are_understood_by_the_watcher() {
        let healthy = crate::ingest::heartbeat_answer("abc".to_owned(), vec![], vec![]);
        assert_eq!(
            healthy,
            json!({"ok": true, "id": "abc", "health": "ok", "problems": [], "mail_open": []})
        );
        assert_eq!(
            judge_default(200, healthy.to_string().as_bytes(), "abc"),
            ProbeResult::Healthy { send_open: false }
        );
        let open =
            crate::ingest::heartbeat_answer("abc".to_owned(), vec![], vec![Mail::SendFailed]);
        assert_eq!(open["mail_open"], json!(["send-failed"]));
        assert_eq!(
            judge_default(200, open.to_string().as_bytes(), "abc"),
            ProbeResult::Healthy { send_open: true }
        );

        let degraded = crate::ingest::heartbeat_answer(
            "abc".to_owned(),
            vec![
                health_problem::REFUSAL,
                crate::publish::ABSENT_PROBLEM,
                crate::publish::FAILED_PROBLEM,
            ],
            vec![],
        );
        assert_eq!(
            degraded,
            json!({
                "ok": true,
                "id": "abc",
                "health": "degraded",
                "problems": [
                    "a refused request went unrecorded, and its alert with it",
                    "no ntfy subscription has been active for over 15 minutes",
                    "an ntfy stream stalled or fell behind in the last 15 minutes"
                ],
                "mail_open": []
            })
        );
        assert_eq!(
            judge_default(200, degraded.to_string().as_bytes(), "abc"),
            ProbeResult::Degraded {
                what: concat!(
                    "the receiver reported itself degraded: ",
                    "a refused request went unrecorded, and its alert with it; ",
                    "no ntfy subscription has been active for over 15 minutes; ",
                    "an ntfy stream stalled or fell behind in the last 15 minutes"
                )
                .to_owned(),
                mail: concat!(
                    "the receiver reported degraded health: a refusal could not be stored; ",
                    "no ntfy subscription has been active for over 15 minutes; ",
                    "a notification stream stalled or fell behind recently"
                )
                .to_owned(),
                send_open: false,
                waiting: None,
            }
        );
    }

    #[test]
    fn the_highest_overdue_priority_is_found_beyond_the_problems_shown() {
        let high = crate::publish::HIGH_UNSENT_PROBLEM;
        let mut problems = vec![high];
        assert_eq!(waiting(&json!(problems)), Some(4));
        problems.resize(super::super::tuning::DEFAULT.health_problem_count, high);
        problems.push(crate::publish::UNSENT_PROBLEM);
        assert_eq!(waiting(&json!(problems)), Some(5));
        assert_eq!(waiting(&json!([crate::publish::ABSENT_PROBLEM, 5])), None);
        assert_eq!(waiting(&Value::Null), None);
        let answer = crate::ingest::heartbeat_answer("abc".to_owned(), vec![high], vec![]);
        let ProbeResult::Degraded { mail, waiting, .. } =
            judge_default(200, answer.to_string().as_bytes(), "abc")
        else {
            panic!("not degraded");
        };
        assert_eq!(waiting, Some(4));
        assert!(mail.contains("a priority 4 message is waiting"), "{mail}");
    }

    #[test]
    fn degraded_carries_its_problems_in_words() {
        let d = br#"{
            "ok": true,
            "id": "a",
            "health": "degraded",
            "problems": ["no ntfy subscription has been active for over 15 minutes", "x"],
            "mail_open": ["send-failed"]
        }"#;
        assert_eq!(
            judge_default(200, d, "a"),
            ProbeResult::Degraded {
                what: concat!(
                    "the receiver reported itself degraded: no ntfy subscription has been active ",
                    "for over 15 minutes; an unrecognized receiver health problem"
                )
                .to_owned(),
                mail: concat!(
                    "the receiver reported degraded health: no ntfy subscription has been active ",
                    "for over 15 minutes; an unrecognized health problem"
                )
                .to_owned(),
                send_open: true,
                waiting: None,
            }
        );
        let bare = br#"{"ok":true,"id":"a","health":"degraded","mail_open":[]}"#;
        assert_eq!(
            judge_default(200, bare, "a"),
            ProbeResult::Degraded {
                what: "the receiver reported degraded health without problem details".to_owned(),
                mail: "the receiver reported degraded health without a problem description"
                    .to_owned(),
                send_open: false,
                waiting: None,
            }
        );
    }
}
