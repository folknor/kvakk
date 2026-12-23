//! `kvakk note`: the command line for `POST note`
//! (`reference/protocol.md`, "Machines and notes"). It runs on a
//! pinned machine and posts to the receiver's tailnet listener, where
//! the machine's node is its credential: no token, no config, no state.
//!
//! A fresh send builds the body once (a new `id`, `sent` now) and checks it
//! with [`crate::note::read`] before it leaves, so a note the receiver
//! would refuse is refused here. A transport failure, a timeout, a 503 or a
//! 200 that does not confirm this `id` is retried a few times with the same
//! bytes, as the contract asks. When the note is still not known to be
//! stored, the command exits [`TEMPFAIL`] and writes the exact bytes it
//! sent to stdout, and only then: rerunning the command would draw a new
//! `id` and could publish the note twice, while `--resend FILE` sends those
//! bytes again verbatim. If that write fails the exit is [`IOERR`]
//! instead, so a caller never keeps a cut body as pending. A resend writes
//! nothing to stdout: its caller keeps the file it read until a resend
//! exits 0, and never redirects a resend's output onto it.
//!
//! A kill or crash between the post and the exit can lose the bytes; a
//! caller that needs more keeps its own queue.

use std::{io::Read, io::Write, process::ExitCode, time::Duration};

use serde_json::{Map, Value};

/// The envelope's `sender`.
const SENDER: &str = concat!("kvakk-note ", env!("CARGO_PKG_VERSION"));

/// Not known to be stored, or refused for now: send the same bytes later.
/// sysexits' `EX_TEMPFAIL`.
pub(crate) const TEMPFAIL: u8 = 75;

/// Not known to be stored, and the bytes to resend could not be written to
/// stdout. sysexits' `EX_IOERR`.
pub(crate) const IOERR: u8 = 74;

/// The most a note body read from a file or stdin may hold: the contract's
/// body limit.
const BODY_MAX: u64 = crate::contract::BODY_MAX as u64;

/// The most of an answer read.
const ANSWER_MAX: u64 = 64 * 1024;

/// One request's bound, connection to answer.
const REQUEST_BOUND: Duration = Duration::from_secs(15);

/// The pauses before each resend after a failure that may pass.
const BACKOFF: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];

pub(crate) const USAGE: &str = "usage: kvakk note --to http://HOST:PORT [--title TITLE] [--priority 1-5] [--] MESSAGE|-\n       kvakk note --to http://HOST:PORT --resend FILE|-";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
struct Args {
    to: String,
    what: What,
}

#[derive(Debug, PartialEq, Eq)]
enum What {
    /// A new note; `message` is `-` for stdin.
    Fresh {
        message: String,
        title: Option<String>,
        priority: Option<u8>,
    },
    /// A body an earlier send wrote to stdout; `-` for stdin.
    Resend(String),
}

/// Runs `kvakk note` with the arguments after `note`.
pub(crate) fn run(args: &[String]) -> ExitCode {
    let args = match parse(args) {
        Ok(args) => args,
        Err(e) => return fail(&format!("kvakk note: {e}\n{USAGE}"), ExitCode::from(2)),
    };
    let url = match note_url(&args.to) {
        Ok(url) => url,
        Err(e) => return fail(&format!("kvakk note: {e}"), ExitCode::from(2)),
    };
    let (body, fresh) = match prepare(&args.what) {
        Ok(prepared) => prepared,
        Err(e) => return fail(&format!("kvakk note: {e}"), ExitCode::from(2)),
    };
    let id = match crate::json::parse_object(&body)
        .map_err(str::to_owned)
        .and_then(|b| crate::note::read(&b))
    {
        Ok(note) => note.id,
        Err(e) => return fail(&format!("kvakk note: {e}"), ExitCode::from(2)),
    };
    match send(&url, &body, &id) {
        Outcome::Stored => ExitCode::SUCCESS,
        Outcome::Refused(why) => fail(&format!("kvakk note: {why}"), ExitCode::FAILURE),
        Outcome::Later(why) => {
            if fresh
                && let Err(e) = {
                    let mut out = std::io::stdout().lock();
                    out.write_all(&body).and_then(|()| out.flush())
                }
            {
                return fail(
                    &format!(
                        "kvakk note: {why}; and the note could not be written to stdout for a resend: {e}"
                    ),
                    ExitCode::from(IOERR),
                );
            }
            fail(&format!("kvakk note: {why}"), ExitCode::from(TEMPFAIL))
        }
    }
}

/// A command-line error, as plain stderr text.
#[allow(clippy::print_stderr)]
fn fail(text: &str, code: ExitCode) -> ExitCode {
    eprintln!("{text}");
    code
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut to = None;
    let mut title = None;
    let mut priority = None;
    let mut resend = None;
    let mut message = None;
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        let mut value = |name: &str| {
            rest.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match a.as_str() {
            "--to" if to.is_none() => to = Some(value("--to")?),
            "--title" if title.is_none() => title = Some(value("--title")?),
            "--priority" if priority.is_none() => {
                let p = value("--priority")?;
                priority = Some(
                    p.parse::<u8>()
                        .ok()
                        .filter(|p| (1..=5).contains(p))
                        .ok_or("--priority is an integer 1 to 5")?,
                );
            }
            "--resend" if resend.is_none() => resend = Some(value("--resend")?),
            "--" => {
                let m = rest.next().ok_or("-- needs a message after it")?;
                if message.is_some() || rest.next().is_some() {
                    return Err("one message only".to_owned());
                }
                message = Some(m.clone());
            }
            s if s.starts_with('-') && s != "-" => {
                return Err(format!(
                    "unknown or repeated option {}",
                    crate::text::shown(s)
                ));
            }
            _ if message.is_none() => message = Some(a.clone()),
            _ => return Err("one message only".to_owned()),
        }
    }
    let to = to.ok_or("--to is required")?;
    let what = match (resend, message) {
        (Some(file), None) if title.is_none() && priority.is_none() => What::Resend(file),
        (Some(_), _) => {
            return Err("--resend takes no message, --title or --priority".to_owned());
        }
        (None, Some(message)) => What::Fresh {
            message,
            title,
            priority,
        },
        (None, None) => return Err("a message is required".to_owned()),
    };
    Ok(Args { to, what })
}

/// The note URL under an origin `http://HOST[:PORT]`, a trailing slash
/// allowed. Plain HTTP only: the tailnet listener is the one that serves
/// notes, and it is plain HTTP.
fn note_url(origin: &str) -> Result<String, String> {
    let bad = || {
        format!(
            "--to is an origin, http://HOST:PORT, not {}",
            crate::text::shown(origin)
        )
    };
    let authority = origin.strip_prefix("http://").ok_or_else(bad)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', ' '])
        || authority.chars().any(char::is_control)
    {
        return Err(bad());
    }
    let uri = format!(
        "http://{authority}{}{}",
        crate::contract::API_PREFIX,
        crate::ingest::NOTE
    );
    match uri.parse::<hyper::Uri>() {
        Ok(u) if u.host().is_some_and(|h| !h.is_empty()) && port_ok(authority) => Ok(uri),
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

/// The bytes to post, and whether they are a fresh note's.
fn prepare(what: &What) -> Result<(Vec<u8>, bool), String> {
    match what {
        What::Resend(file) => Ok((read_input(file)?, false)),
        What::Fresh {
            message,
            title,
            priority,
        } => {
            let message = if message == "-" {
                String::from_utf8(read_input("-")?)
                    .map_err(|_| "the message on stdin is not UTF-8".to_owned())?
            } else {
                message.clone()
            };
            let id = crate::entropy::hex()?;
            Ok((
                fresh(
                    &id,
                    crate::time::now(),
                    &message,
                    title.as_deref(),
                    *priority,
                ),
                true,
            ))
        }
    }
}

/// A fresh note's body: compact JSON and a newline, absent fields omitted.
fn fresh(
    id: &str,
    sent: crate::time::Ticks,
    message: &str,
    title: Option<&str>,
    priority: Option<u8>,
) -> Vec<u8> {
    let mut body = Map::new();
    body.insert("id".to_owned(), Value::from(id));
    body.insert("sent".to_owned(), Value::from(crate::time::rfc3339(sent)));
    body.insert("sender".to_owned(), Value::from(SENDER));
    body.insert("message".to_owned(), Value::from(message));
    if let Some(title) = title {
        body.insert("title".to_owned(), Value::from(title));
    }
    if let Some(priority) = priority {
        body.insert("priority".to_owned(), Value::from(priority));
    }
    let mut bytes = Value::Object(body).to_string().into_bytes();
    bytes.push(b'\n');
    bytes
}

/// Reads a file, or stdin for `-`, up to [`BODY_MAX`] bytes.
fn read_input(path: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let read = if path == "-" {
        std::io::stdin()
            .lock()
            .take(BODY_MAX + 1)
            .read_to_end(&mut bytes)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(BODY_MAX + 1).read_to_end(&mut bytes))
    };
    match read {
        Ok(n) if n as u64 > BODY_MAX => {
            Err(format!("{} is over {BODY_MAX} bytes", input_name(path)))
        }
        Ok(_) => Ok(bytes),
        Err(e) => Err(format!("cannot read {}: {e}", input_name(path))),
    }
}

fn input_name(path: &str) -> String {
    if path == "-" {
        "stdin".to_owned()
    } else {
        crate::text::shown(path)
    }
}

/// What came of a send.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Answered 200 for this `id`.
    Stored,
    /// Refused for good, with kvakk's reason: sending it again cannot help.
    Refused(String),
    /// Not known to be stored, or refused for now: the same bytes may be
    /// sent again later.
    Later(String),
}

/// One answer's verdict: an outcome, or a failure the next attempt may
/// not meet.
enum Verdict {
    Done(Outcome),
    Retry(String),
}

fn send(url: &str, body: &[u8], id: &str) -> Outcome {
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(REQUEST_BOUND))
        .build()
        .new_agent();
    let mut pauses = BACKOFF.iter();
    loop {
        // A fresh connection for every post, as the contract asks of a
        // sender, whatever the peer keeps open.
        let verdict = match agent
            .post(url)
            .header("Content-Type", "application/json")
            .header("Connection", "close")
            .send(body)
        {
            Err(e) => Verdict::Retry(format!("the receiver could not be reached ({e})")),
            Ok(mut r) => {
                let status = r.status().as_u16();
                match by_status(status) {
                    Some(verdict) => verdict,
                    None => {
                        let mut text = Vec::new();
                        match r
                            .body_mut()
                            .as_reader()
                            .take(ANSWER_MAX + 1)
                            .read_to_end(&mut text)
                        {
                            Ok(n) if n as u64 > ANSWER_MAX => Verdict::Retry(format!(
                                "the receiver's HTTP {status} answer is over {ANSWER_MAX} bytes"
                            )),
                            Ok(_) => judge(status, &text, id),
                            Err(e) => Verdict::Retry(format!(
                                "the receiver's HTTP {status} answer could not be read ({})",
                                e.kind()
                            )),
                        }
                    }
                }
            }
        };
        match verdict {
            Verdict::Done(outcome) => return outcome,
            Verdict::Retry(why) => match pauses.next() {
                Some(pause) => std::thread::sleep(*pause),
                None => {
                    return Outcome::Later(format!("{why}; the note is not known to be stored"));
                }
            },
        }
    }
}

/// The verdict of a status whose meaning needs no body; `None` for 200,
/// 400, 409 and 413, which [`judge`] reads.
fn by_status(status: u16) -> Option<Verdict> {
    match status {
        200 | 400 | 409 | 413 => None,
        429 => Some(Verdict::Done(Outcome::Later(
            "the note was rate-limited (429), by kvakk's note budget or something before it; send it later".to_owned(),
        ))),
        403 => Some(Verdict::Done(Outcome::Later(
            "the receiver refused this machine on the note path (403): does a [[machine]] in its config pin this one, and is --to the tailnet listener?".to_owned(),
        ))),
        503 => Some(Verdict::Retry(
            "the receiver is unavailable (503)".to_owned(),
        )),
        _ => Some(Verdict::Done(Outcome::Later(format!(
            "the receiver answered HTTP {status}, which a note's answers do not include"
        )))),
    }
}

/// Reads a 200, 400, 409 or 413 answer as the contract's table gives it.
fn judge(status: u16, text: &[u8], id: &str) -> Verdict {
    let answer = crate::json::parse_object(text).ok();
    if status == 200 {
        let stored = answer.as_ref().is_some_and(|a| {
            a.get("ok") == Some(&Value::Bool(true))
                && a.get("id").and_then(Value::as_str) == Some(id)
        });
        return if stored {
            Verdict::Done(Outcome::Stored)
        } else {
            Verdict::Retry("the receiver answered 200 without confirming this note".to_owned())
        };
    }
    let refused = answer
        .as_ref()
        .filter(|a| a.get("ok") == Some(&Value::Bool(false)))
        .and_then(|a| a.get("refused"))
        .and_then(Value::as_str)
        .map(crate::text::shown);
    match refused {
        Some(why) => Verdict::Done(Outcome::Refused(format!(
            "the receiver refused the note ({status}): {why}"
        ))),
        None => Verdict::Done(Outcome::Later(format!(
            "something other than kvakk answered HTTP {status}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Result<Args, String> {
        parse(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn the_command_line_reads() {
        assert_eq!(
            args(&[
                "--to",
                "http://h:1",
                "--title",
                "t",
                "--priority",
                "5",
                "On it!"
            ]),
            Ok(Args {
                to: "http://h:1".to_owned(),
                what: What::Fresh {
                    message: "On it!".to_owned(),
                    title: Some("t".to_owned()),
                    priority: Some(5),
                },
            })
        );
        assert_eq!(
            args(&["--to", "http://h:1", "--", "-dash"]).map(|a| a.what),
            Ok(What::Fresh {
                message: "-dash".to_owned(),
                title: None,
                priority: None
            })
        );
        assert_eq!(
            args(&["--resend", "-", "--to", "http://h:1"]).map(|a| a.what),
            Ok(What::Resend("-".to_owned()))
        );
        assert!(args(&["m"]).is_err());
        assert!(args(&["--to", "http://h:1"]).is_err());
        assert!(args(&["--to", "http://h:1", "a", "b"]).is_err());
        assert!(args(&["--to", "http://h:1", "--priority", "6", "m"]).is_err());
        assert!(args(&["--to", "http://h:1", "--priority", "0", "m"]).is_err());
        assert!(args(&["--to", "http://h:1", "--resend", "f", "m"]).is_err());
        assert!(args(&["--to", "http://h:1", "--resend", "f", "--title", "t"]).is_err());
        assert!(args(&["--to", "a", "--to", "b", "m"]).is_err());
        assert!(args(&["--to", "http://h:1", "--bogus", "m"]).is_err());
    }

    #[test]
    fn the_origin_is_plain_http_and_bare() {
        assert_eq!(
            note_url("http://100.64.0.1:8080").as_deref(),
            Ok("http://100.64.0.1:8080/v1/note")
        );
        assert_eq!(
            note_url("http://[fd7a::1]:8080/").as_deref(),
            Ok("http://[fd7a::1]:8080/v1/note")
        );
        for bad in [
            "https://h:1",
            "h:1",
            "http://",
            "http://h:1/v1",
            "http://u@h:1",
            "http://h:1?x",
            "http://h:1#x",
            "http://h:x",
        ] {
            assert!(note_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_fresh_body_is_a_note_the_receiver_reads() {
        let body = fresh("ab12", 0, "line\tone\nline two", Some("verdict"), Some(4));
        assert_eq!(body.last(), Some(&b'\n'));
        let note =
            crate::note::read(&crate::json::parse_object(&body).expect("object")).expect("note");
        assert_eq!(note.id, "ab12");
        assert_eq!(note.message, "line\tone\nline two");
        assert_eq!(note.title.as_deref(), Some("verdict"));
        assert_eq!(note.priority, 4);
        let bare = fresh("ab12", 0, "m", None, None);
        let map = crate::json::parse_object(&bare).expect("object");
        assert!(!map.contains_key("title"));
        assert!(!map.contains_key("priority"));
        // A bad message is refused before it leaves.
        let bad = fresh("ab12", 0, "a\rb", None, None);
        assert!(crate::note::read(&crate::json::parse_object(&bad).expect("object")).is_err());
    }

    #[test]
    fn answers_read_as_the_contract_gives_them() {
        let done = |v: Verdict| match v {
            Verdict::Done(o) => Some(o),
            Verdict::Retry(_) => None,
        };
        assert_eq!(
            done(judge(200, br#"{"ok":true,"id":"x"}"#, "x")),
            Some(Outcome::Stored)
        );
        // A 200 that does not confirm this note is resent.
        assert!(done(judge(200, br#"{"ok":true,"id":"y"}"#, "x")).is_none());
        assert!(done(judge(200, b"", "x")).is_none());
        assert!(by_status(200).is_none());
        let refusal = br#"{"ok":false,"refused":"no"}"#;
        for status in [400, 409, 413] {
            assert!(by_status(status).is_none());
            assert!(matches!(
                done(judge(status, refusal, "x")),
                Some(Outcome::Refused(_))
            ));
            // Not kvakk's refusal: something else answered.
            assert!(matches!(
                done(judge(status, b"<html>", "x")),
                Some(Outcome::Later(_))
            ));
        }
        // Decided by status alone, before any body is read.
        for status in [403, 429, 502] {
            assert!(matches!(
                by_status(status).and_then(done),
                Some(Outcome::Later(_))
            ));
        }
        assert!(matches!(by_status(503), Some(Verdict::Retry(_))));
    }
}
