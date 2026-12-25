//! `kvakk note`: the command line for `POST note`
//! (`reference/protocol.md`, "Machines and notes"). It runs on a
//! pinned machine and posts to the receiver's tailnet listener, where
//! the machine's node is its credential: no token, no config, no state. Where
//! that is comes from `--to`, or for a new note from `KVAKK_TO`
//! ([`crate::client`]).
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
//! exits 0 (accepted) or 1 (definitively refused), and never redirects a
//! resend's output onto it.
//!
//! A kill or crash between the post and the exit can lose the bytes; a
//! caller that needs more keeps its own queue.

use std::{io::Read, io::Write, process::ExitCode};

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

pub(crate) const USAGE: &str = "usage: kvakk note [--to http://HOST:PORT] [--title TITLE] [--priority 1-5] [--] MESSAGE|-\n       kvakk note --to http://HOST:PORT --resend FILE|-\n--to can be left out of a new note if KVAKK_TO holds it";

/// What `kvakk note --help` prints.
const HELP: &str = "\
usage: kvakk note [--to http://HOST:PORT] [--title TITLE] [--priority 1-5] [--] MESSAGE
Sends a message to the phone the alerts go to.
  MESSAGE     what to say, in quotes; - reads it from the input
  --title     shown after this machine's name
  --priority  5 interrupts as a critical alert does; 3 if left out
  --to        the receiver; can be left out if KVAKK_TO holds it
If it is not known to have arrived it exits 75 and writes the message to the
output. Save that to a file and send the same one, never a second, with
       kvakk note --to http://HOST:PORT --resend FILE
";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
struct Args {
    /// Always given for a resend: a saved body does not say where it was
    /// going, and what the environment says can have changed.
    to: Option<String>,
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
    // Alone, or a message that is these words would be taken for a question.
    if let [one] = args
        && (one == "--help" || one == "-h")
    {
        return match crate::commands::print(HELP) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&format!("kvakk note: {e}"), ExitCode::from(IOERR)),
        };
    }
    let args = match parse(args) {
        Ok(args) => args,
        Err(e) => return fail(&format!("kvakk note: {e}\n{USAGE}"), ExitCode::from(2)),
    };
    let set = std::env::var(crate::client::TO).ok();
    let url = match note_url(args.to.as_deref(), set.as_deref()) {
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
fn fail(text: &str, code: ExitCode) -> ExitCode {
    crate::log::tell(text);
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
    if to.is_none() && matches!(what, What::Resend(_)) {
        return Err("--to is required with --resend".to_owned());
    }
    Ok(Args { to, what })
}

/// The note URL under `--to`, or else under what the environment says.
fn note_url(given: Option<&str>, set: Option<&str>) -> Result<String, String> {
    Ok(format!(
        "{}{}{}",
        crate::client::origin(given, set)?,
        crate::contract::API_PREFIX,
        crate::ingest::NOTE
    ))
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
    let client = crate::client::Client::new();
    let mut pauses = crate::client::BACKOFF.iter();
    loop {
        let reads = |status| by_status(status).is_none();
        let verdict = match client.once(url, Some(body), ANSWER_MAX, reads) {
            Err(why) => Verdict::Retry(why),
            Ok((status, text)) => {
                by_status(status).unwrap_or_else(|| judge(status, &text.unwrap_or_default(), id))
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
                to: Some("http://h:1".to_owned()),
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
        // Where to can come from the environment, but not for a saved body.
        assert_eq!(args(&["m"]).map(|a| a.to), Ok(None));
        assert!(args(&["--resend", "f"]).is_err());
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
    fn a_note_goes_to_the_note_path() {
        let want = Ok("http://100.64.0.1:8080/v1/note");
        let to = "http://100.64.0.1:8080/";
        assert_eq!(note_url(Some(to), None).as_deref(), want);
        assert_eq!(note_url(None, Some(to)).as_deref(), want);
        assert!(note_url(None, None).is_err());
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
