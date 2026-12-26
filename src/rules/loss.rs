//! Where a host's history has a hole.
//!
//! Some events are judged by what kvakk stored of the host before them: SQL
//! Server's stops ([`crate::sqlstop`]) and what a firewall rule was
//! ([`crate::firewall`]). A post that shows events may be missing puts all of
//! that in doubt, not only what has arrived: a delayed post may still bring
//! evidence from before the hole. So each history keeps a cutoff, and only
//! what is dated strictly later counts. Which events are a loss is each
//! history's own to say; when a loss was, and which log it may be of, is the
//! same for all and is here (`reference/protocol.md`, "Sysmon and services"
//! and "Security settings").

use serde_json::{Map, Value};

use super::Fields;
use crate::time::{TICKS_PER_MINUTE, Ticks};

/// How far after its arrival an event may be dated, as for a heartbeat.
const AHEAD: Ticks = 2 * TICKS_PER_MINUTE;

/// The latest time taken at its word in a post that arrived at `arrival`.
fn limit(arrival: Ticks) -> Ticks {
    arrival.saturating_add(AHEAD)
}

/// An event's `time`, unless a wrong clock gave it.
pub(crate) fn usable(time: Option<Ticks>, arrival: Ticks) -> Option<Ticks> {
    time.filter(|&t| t <= limit(arrival))
}

/// Whether the log an event names in `field` may be one of `logs`. A field
/// that is missing, repeated or empty names none, so it may be any.
pub(crate) fn may_be(fields: Fields<'_>, field: &str, logs: &[&str]) -> bool {
    match fields.one(field) {
        Ok(name) if !name.is_empty() => logs.iter().any(|l| name.eq_ignore_ascii_case(l)),
        _ => true,
    }
}

/// Whether an events post holds no list of events. It gives no verdict that
/// would show a loss, though it may have held any event.
pub(crate) fn unlisted(body: Option<&Map<String, Value>>) -> bool {
    !body
        .and_then(|b| b.get("events"))
        .is_some_and(Value::is_array)
}

/// When a loss may have been that has no usable time of its own: up to
/// `sent`, since a post is built after its events and by the same clock. The
/// receiver's clock would not do: it may be behind the sender's, and is hours
/// past the events of a post that waited in the queue. A later time of any
/// entry, one kvakk could not read included, shows that the clock was set back
/// in between, and counts instead. No time counts past [`limit`], or one post
/// from a clock years ahead would end the history for good.
pub(crate) fn bound(body: Option<&Map<String, Value>>, arrival: Ticks) -> Ticks {
    let member = |name: &str| body.and_then(|b| b.get(name));
    let entries = member("events").and_then(Value::as_array);
    let times = entries.into_iter().flatten().map(|e| e.get("time"));
    std::iter::once(member("sent"))
        .chain(times)
        .filter_map(|t| crate::time::parse(t?.as_str()?))
        .max()
        .map_or(limit(arrival), |t| t.min(limit(arrival)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::channels::{APPLICATION, SECURITY, SYSTEM};

    #[test]
    fn a_field_that_names_no_log_may_mean_any() {
        let logs = [SYSTEM, APPLICATION];
        for (fields, expected) in [
            (&[][..], true),
            (&[("channel", "")], true),
            (&[("channel", SECURITY), ("channel", SECURITY)], true),
            (&[("channel", ""), ("channel", SECURITY)], true),
            // Another spelling of the field's name is another field.
            (&[("Channel", SECURITY)], true),
            (&[("channel", "application")], true),
            (&[("channel", SECURITY)], false),
        ] {
            assert_eq!(
                may_be(Fields(fields), "channel", &logs),
                expected,
                "{fields:?}"
            );
        }
    }

    #[test]
    fn an_undated_loss_is_bounded_by_the_senders_clock() {
        let at = |t: &str| crate::time::parse(t).expect("a time");
        let arrival = at("2026-12-14T12:00:00Z");
        let latest = at("2026-12-14T12:02:00Z");
        for (body, expected) in [
            // Queued for hours, or from a clock a little ahead.
            (
                serde_json::json!({"sent": "2026-12-14T03:00:00Z", "events": 1}),
                at("2026-12-14T03:00:00Z"),
            ),
            (
                serde_json::json!({"sent": "2026-12-14T12:01:00Z"}),
                at("2026-12-14T12:01:00Z"),
            ),
            // An entry dated after the post was built.
            (
                serde_json::json!({
                    "sent": "2026-12-14T11:00:00Z",
                    "events": [{"time": "2026-12-14T11:05:00Z"}, {"time": "x"}, 1],
                }),
                at("2026-12-14T11:05:00Z"),
            ),
            (serde_json::json!({"sent": "9999-12-31T00:00:00Z"}), latest),
            (serde_json::json!({}), latest),
            (serde_json::json!([]), latest),
        ] {
            let body = body.as_object();
            assert_eq!(bound(body, arrival), expected, "{body:?}");
        }
        assert_eq!(usable(Some(latest), arrival), Some(latest));
        assert_eq!(usable(Some(latest + 1), arrival), None);
        assert_eq!(usable(None, arrival), None);
    }

    #[test]
    fn only_a_post_without_a_list_is_unlisted() {
        for (body, expected) in [
            (serde_json::json!({}), true),
            (serde_json::json!([]), true),
            (serde_json::json!({"events": {}}), true),
            (serde_json::json!({"events": []}), false),
        ] {
            assert_eq!(unlisted(body.as_object()), expected);
        }
    }
}
