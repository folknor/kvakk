//! What the commands that ask a receiver share (`kvakk note`,
//! [`crate::send`], and those of the claims, [`crate::commands`]): where it
//! is, one request to it, and how often one is sent again.

use std::{io::Read as _, time::Duration};

/// Where a receiver is when `--to` does not say: a person's own setting for
/// the commands they type.
pub(crate) const TO: &str = "KVAKK_TO";

/// One request's bound, connection to answer.
const REQUEST_BOUND: Duration = Duration::from_secs(15);

/// The pauses before each resend after a failure that may pass.
pub(crate) const BACKOFF: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];

/// The origin to ask: `--to`, which always wins, or what [`TO`] says.
pub(crate) fn origin(given: Option<&str>, set: Option<&str>) -> Result<String, String> {
    match (given, set) {
        (Some(to), _) => bare(to, "--to"),
        (None, Some(to)) => bare(to, TO),
        (None, None) => Err(format!(
            "--to is required: the receiver's tailnet listener, http://HOST:PORT, once here or for good in {TO}"
        )),
    }
}

/// `given` as `http://HOST[:PORT]`, a trailing slash allowed and dropped.
/// Plain HTTP only: the tailnet listener is the one that serves these
/// commands, and it is plain HTTP.
pub(crate) fn bare(given: &str, named: &str) -> Result<String, String> {
    let bad = || {
        format!(
            "{named} is an origin, http://HOST:PORT, not {}",
            crate::text::shown(given)
        )
    };
    let authority = given.strip_prefix("http://").ok_or_else(bad)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', ' '])
        || authority.chars().any(char::is_control)
    {
        return Err(bad());
    }
    match format!("http://{authority}/").parse::<http::Uri>() {
        Ok(u) if u.host().is_some_and(|h| !h.is_empty()) && port_ok(authority) => {
            Ok(format!("http://{authority}"))
        }
        _ => Err(bad()),
    }
}

/// An authority's port, if it names one after its host (an IPv6 host is
/// bracketed), is 1 to 65535.
fn port_ok(authority: &str) -> bool {
    let after_host = authority.rsplit_once(']').map_or(authority, |(_, p)| p);
    after_host
        .rsplit_once(':')
        .is_none_or(|(_, p)| p.parse::<u16>().is_ok_and(|n| n != 0))
}

pub(crate) struct Client(ureq::Agent);

impl Client {
    pub(crate) fn new() -> Self {
        Self(
            ureq::Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .http_status_as_error(false)
                .timeout_global(Some(REQUEST_BOUND))
                .build()
                .new_agent(),
        )
    }

    /// Sends one request, a POST of `body` or a GET without one, on a
    /// connection of its own, as the contract asks. The answer's status and,
    /// if `reads` says that status has one worth reading, its body, at most
    /// `max` bytes; or why there is none.
    pub(crate) fn once(
        &self,
        url: &str,
        body: Option<&[u8]>,
        max: u64,
        reads: impl Fn(u16) -> bool,
    ) -> Result<(u16, Option<Vec<u8>>), String> {
        let sent = match body {
            Some(body) => self
                .0
                .post(url)
                .header("Content-Type", "application/json")
                .header("Connection", "close")
                .send(body),
            None => self.0.get(url).header("Connection", "close").call(),
        };
        let mut r = sent.map_err(|e| format!("the receiver could not be reached ({e})"))?;
        let status = r.status().as_u16();
        if !reads(status) {
            return Ok((status, None));
        }
        let mut text = Vec::new();
        let read = r
            .body_mut()
            .as_reader()
            .take(max + 1)
            .read_to_end(&mut text);
        match read {
            Ok(n) if n as u64 > max => Err(format!(
                "the receiver's HTTP {status} answer is over {max} bytes"
            )),
            Ok(_) => Ok((status, Some(text))),
            Err(e) => Err(format!(
                "the receiver's HTTP {status} answer could not be read ({})",
                e.kind()
            )),
        }
    }
}

/// Give just this test an environment proxy, even when the parent has
/// NO_PROXY set for loopback. A direct request leaves the listener untouched.
#[cfg(test)]
pub(crate) fn with_proxy(test: &str, run: impl FnOnce()) {
    const INSIDE: &str = "KVAKK_TEST_PROXY";
    if std::env::var_os(INSIDE).is_some() {
        assert!(ureq::Proxy::try_from_env().is_some());
        run();
        return;
    }
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("proxy");
    let url = format!("http://{}", proxy.local_addr().expect("address"));
    let result = std::process::Command::new(std::env::current_exe().expect("this"))
        .args(["--exact", test])
        .env_clear()
        .env(INSIDE, "1")
        .env("ALL_PROXY", url)
        .output()
        .expect("run with proxy");
    assert!(result.status.success(), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("1 passed"),
        "{result:?}"
    );
    proxy.set_nonblocking(true).expect("nonblocking");
    assert_eq!(
        proxy.accept().expect_err("proxy contacted").kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_ignore_the_environment_proxy() {
        use std::io::{BufRead, BufReader, Write};

        with_proxy(
            "client::tests::commands_ignore_the_environment_proxy",
            || {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                let url = format!("http://{}/v1/open", listener.local_addr().expect("address"));
                let server = std::thread::spawn(move || {
                    let (mut tcp, _) = listener.accept().expect("accept");
                    tcp.set_read_timeout(Some(REQUEST_BOUND)).expect("timeout");
                    let mut lines = BufReader::new(&tcp).lines();
                    assert_eq!(
                        lines.next().expect("request").expect("line"),
                        "GET /v1/open HTTP/1.1"
                    );
                    assert!(lines.any(|line| line.expect("header").is_empty()));
                    tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .expect("answer");
                });
                let client = Client::new();
                assert!(client.0.config().proxy().is_none());
                let reply = client.once(&url, None, 2, |_| true).expect("direct");
                assert_eq!(reply, (200, Some(b"ok".to_vec())));
                server.join().expect("server");
            },
        );
    }

    #[test]
    fn the_origin_is_plain_http_and_bare() {
        assert_eq!(
            bare("http://100.64.0.1:8080", "--to").as_deref(),
            Ok("http://100.64.0.1:8080")
        );
        assert_eq!(
            bare("http://[fd7a::1]:8080/", "--to").as_deref(),
            Ok("http://[fd7a::1]:8080")
        );
        for bad in [
            "",
            "https://h:1",
            "h:1",
            "http://",
            "http://h:1/v1",
            "http://u@h:1",
            "http://h:1?x",
            "http://h:1#x",
            "http://h:x",
        ] {
            assert!(bare(bad, "--to").is_err(), "{bad}");
        }
    }

    #[test]
    fn what_is_given_wins_over_what_is_set() {
        let (a, b) = ("http://a:1", "http://b:1");
        assert_eq!(origin(Some(a), Some(b)).as_deref(), Ok(a));
        assert_eq!(origin(None, Some(b)).as_deref(), Ok(b));
        // Neither is ever passed over for being wrong.
        assert!(origin(Some(""), Some(b)).is_err());
        let e = origin(None, Some("")).expect_err("empty");
        assert!(e.starts_with("KVAKK_TO is an origin"), "{e}");
        let e = origin(None, None).expect_err("none");
        assert!(e.starts_with("--to is required"), "{e}");
    }
}
