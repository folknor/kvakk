//! `POST /v1/note`: a message published to the owner's phone from a machine
//! (`reference/protocol.md`, "Machines and notes"). A machine is a configured
//! `[[machine]]`, a tailnet node pinned by its stable ID; it is no host, so
//! kvakk watches nothing of it, and it may use this path and, if its pin
//! allows it, the claims' ([`crate::claims::http`]), and no other.
//!
//! This module reads a note's body: a pure function of the bytes. The
//! ordered decisions (retries, a reused `id`, the budget) are
//! [`crate::ledger`]'s, and what the phone shows is [`crate::publish`]'s.
//! A body that does not conform is refused with a 400 and stored nowhere:
//! a note is a request to publish one exact message, so kvakk publishes it
//! whole or not at all, and the sender reads the refusal.
//!
//! A stored note decodes only if [`read`] reads its body as the very note
//! stored beside it ([`crate::record`]), so these rules may grow more
//! permissive but never stricter: a body accepted once must read the same
//! for every later kvakk.

use serde_json::{Map, Value};

use crate::time;

/// The most UTF-8 bytes a note's `message` holds.
pub(crate) const MESSAGE_MAX: usize = 4096;
/// The most UTF-8 bytes a note's `title` holds.
pub(crate) const TITLE_MAX: usize = 256;
/// The ntfy priority a note without one is published at.
pub(crate) const PRIORITY_DEFAULT: u8 = 3;
/// The most notes one machine may have stored within [`BUDGET_WINDOW`].
pub(crate) const BUDGET: usize = 100;
/// The span [`BUDGET`] counts over, by arrival.
pub(crate) const BUDGET_WINDOW: time::Ticks = time::TICKS_PER_DAY;

/// A conforming note: its envelope's `id` and what is published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note {
    pub(crate) id: String,
    pub(crate) title: Option<String>,
    pub(crate) message: String,
    /// 1 to 5, ntfy's scale.
    pub(crate) priority: u8,
}

/// A character the phone would show escaped: a control or line-separating
/// one ([`crate::text::note_message`] escapes the same).
fn escaped(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{85}')
}

/// A message kvakk publishes as written: not blank, at most
/// [`MESSAGE_MAX`] bytes, and no character the phone would show escaped
/// but a newline or a tab, so it is never longer published than received
/// and never cut.
pub(crate) fn message_ok(m: &str) -> bool {
    !m.trim().is_empty()
        && m.len() <= MESSAGE_MAX
        && m.chars().all(|c| matches!(c, '\n' | '\t') || !escaped(c))
}

/// A title kvakk publishes as written, on one line: not blank, at most
/// [`TITLE_MAX`] bytes, and no character the phone would show escaped.
pub(crate) fn title_ok(t: &str) -> bool {
    !t.trim().is_empty() && t.len() <= TITLE_MAX && !t.chars().any(escaped)
}

/// A machine's key as stored: a configured name lowercased.
pub(crate) fn is_machine_key(k: &str) -> bool {
    crate::contract::is_host_name(k) && !k.bytes().any(|b| b.is_ascii_uppercase())
}

/// Reads a note body, or says what is wrong with it, in the refusal body's
/// words. Every problem is named, in field order.
pub(crate) fn read(body: &Map<String, Value>) -> Result<Note, String> {
    let mut problems: Vec<&str> = Vec::new();
    let id = body
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| crate::content::valid_id(s));
    if id.is_none() {
        problems.push(crate::content::Problem::Id.text());
    }
    if body
        .get("sent")
        .and_then(Value::as_str)
        .and_then(time::parse)
        .is_none()
    {
        problems.push(crate::content::Problem::Sent.text());
    }
    if !body.get("sender").is_some_and(Value::is_string) {
        problems.push(crate::content::Problem::Sender.text());
    }
    let message = body
        .get("message")
        .and_then(Value::as_str)
        .filter(|m| message_ok(m));
    if message.is_none() {
        problems.push(
            "message is missing, blank, not a string, over 4096 bytes or holds a control character other than a newline or tab",
        );
    }
    let title = match body.get("title") {
        None => Ok(None),
        Some(Value::String(t)) if title_ok(t) => Ok(Some(t.clone())),
        Some(_) => Err(()),
    };
    if title.is_err() {
        problems.push("title is blank, not a string, over 256 bytes or holds a control character");
    }
    let priority = match body.get("priority") {
        None => Some(PRIORITY_DEFAULT),
        Some(p) => p
            .as_u64()
            .filter(|p| (1..=5).contains(p))
            .and_then(|p| u8::try_from(p).ok()),
    };
    if priority.is_none() {
        problems.push("priority is not an integer 1 to 5");
    }
    match (id, message, title, priority) {
        (Some(id), Some(message), Ok(title), Some(priority)) if problems.is_empty() => Ok(Note {
            id: id.to_owned(),
            title,
            message: message.to_owned(),
            priority,
        }),
        _ => Err(format!("the note is invalid: {}", problems.join("; "))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(json: &str) -> Map<String, Value> {
        crate::json::parse_object(json.as_bytes()).expect("object")
    }

    const ENVELOPE: &str = r#""id":"n1","sent":"2026-12-18T10:00:00Z","sender":"ops-agent 1.0""#;

    #[test]
    fn a_note_needs_its_envelope_and_a_message() {
        let n = read(&body(&format!(r#"{{{ENVELOPE},"message":"On it!"}}"#))).expect("note");
        assert_eq!(
            n,
            Note {
                id: "n1".to_owned(),
                title: None,
                message: "On it!".to_owned(),
                priority: PRIORITY_DEFAULT,
            }
        );
        let n = read(&body(&format!(
            r#"{{{ENVELOPE},"message":"We are under attack","title":"verdict","priority":5}}"#
        )))
        .expect("note");
        assert_eq!(n.title.as_deref(), Some("verdict"));
        assert_eq!(n.priority, 5);
        let e = read(&body(r#"{"message":"x"}"#)).expect_err("no envelope");
        assert!(e.starts_with("the note is invalid: id is missing"), "{e}");
        assert!(e.contains("sent is missing"), "{e}");
        assert!(e.contains("sender is missing"), "{e}");
    }

    #[test]
    fn content_is_bounded_and_typed() {
        let with = |extra: &str| read(&body(&format!("{{{ENVELOPE},{extra}}}")));
        assert!(with(r#""message":" ""#).is_err());
        assert!(with(r#""message":5"#).is_err());
        assert!(with(&format!(r#""message":"{}""#, "x".repeat(MESSAGE_MAX))).is_ok());
        assert!(with(&format!(r#""message":"{}""#, "x".repeat(MESSAGE_MAX + 1))).is_err());
        assert!(
            with(&format!(
                r#""message":"m","title":"{}""#,
                "t".repeat(TITLE_MAX)
            ))
            .is_ok()
        );
        let e = with(&format!(
            r#""message":"m","title":"{}""#,
            "t".repeat(TITLE_MAX + 1)
        ))
        .expect_err("long title");
        assert_eq!(
            e,
            "the note is invalid: title is blank, not a string, over 256 bytes or holds a control character"
        );
        // Published as written, so nothing the phone would escape, but a
        // message keeps its lines and tabs.
        assert!(with(r#""message":"line one\nline two\tend""#).is_ok());
        assert!(with(r#""message":"a\u0000b""#).is_err());
        assert!(with(r#""message":"a\u2028b""#).is_err());
        assert!(with(r#""message":"a\rb""#).is_err());
        assert!(with(r#""message":"m","title":"a\nb""#).is_err());
        assert!(with(r#""message":"m","title":"a\tb""#).is_err());
        assert!(is_machine_key("ops-1"));
        assert!(!is_machine_key("Ops"));
        assert!(!is_machine_key("o.ps"));
        for bad in ["0", "6", "2.5", "\"5\"", "-1"] {
            let e = with(&format!(r#""message":"m","priority":{bad}"#)).expect_err(bad);
            assert_eq!(e, "the note is invalid: priority is not an integer 1 to 5");
        }
        for good in 1..=5 {
            assert_eq!(
                with(&format!(r#""message":"m","priority":{good}"#))
                    .expect("priority")
                    .priority,
                good
            );
        }
    }
}
