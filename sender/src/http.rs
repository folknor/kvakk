//! Posting to kvakk and judging its answer (contract "Transport", "The
//! answers"). One request per post, bounded as a whole at 30 seconds,
//! answer body included; no redirects; an answer over 1 MiB is no answer.
//! On the tailnet route no proxy and no `Authorization`: kvakk knows the
//! node by the TCP peer, which a proxy would replace.
//!
//! HTTPS is Windows' own: Schannel, verifying the certificate against the
//! system store and pinning nothing (contract "Transport"), with the TLS
//! versions the operating system has. Off Windows the sender is built for
//! its tests alone, which post over plain HTTP, and has no TLS.

use std::{io::Read, time::Duration};

use ureq::{Agent, config::Config as AgentConfig};

use crate::{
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
    /// Not known to be stored: keep it queued.
    Retry,
}

impl Outcome {
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Rejected => "rejected",
            Self::Split => "split",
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
    pub(crate) fn new(url: &str, token: Option<&str>) -> Self {
        let mut config = AgentConfig::builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(REQUEST_BOUND))
            .timeout_connect(Some(CONNECT_BOUND));
        if token.is_none() {
            config = config.proxy(None);
        }
        #[cfg(windows)]
        {
            use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
            config = config.tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            );
        }
        Self {
            agent: config.build().new_agent(),
            url: url.to_owned(),
            authorization: token.map(|t| format!("Bearer {t}")),
        }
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
                log!("send {kind} {id}: {e}");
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
                log!("send {kind} {id}: HTTP {status}, answer not read: {e}");
                return (Outcome::Retry, seen);
            }
        }
        (judge(kind, id, status, &body, events), seen)
    }
}

/// kvakk's answers are exactly one JSON object with unique member names at
/// every depth; anything else (an array, duplicates, a proxy's page) is not
/// kvakk's and moves nothing.
fn judge(kind: &str, id: &str, status: u16, body: &[u8], events: usize) -> Outcome {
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
        assert_eq!(j(403, r#"{"ok":false,"refused":"x"}"#, 2), Outcome::Retry);
        assert_eq!(j(400, r#"{"ok":false,"refused":3}"#, 2), Outcome::Retry);
        assert_eq!(j(400, "Bad Request", 2), Outcome::Retry);
    }
}
