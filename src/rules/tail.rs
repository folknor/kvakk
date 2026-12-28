//! Which collection gaps are the end of a log that an unclean stop took
//! (`reference/protocol.md`, "Lost tails", kvakk#71).
//!
//! Windows writes the newest records of a log to disk a while after it takes
//! them in, so a power loss or a crash drops them, the sender's anchor with
//! them if it was among them. The sender then tells what it still finds: where
//! the log was cut, and what System says of the boots since. The facts are its
//! own; what they are worth is decided here alone, and any doubt is a
//! [`super::Kind::CollectionGap`]. None of it is proof: an administrator can
//! cut the power too, and can write what they like, so such a gap warns and is
//! never dropped.

use super::Fields;
use crate::time::{TICKS_PER_MINUTE, Ticks, parse};

/// How long a host may have run on after the channel was last read through, or
/// in a boot whose records were lost whole: three of the sender's runs. What
/// was logged that long before a stop is on disk, so a hole that long is not
/// what a stop leaves.
const UNREAD_MAX: Ticks = 15 * TICKS_PER_MINUTE;

/// Whether the fields of a continuity failure show a log that lost its end to
/// an unclean stop. Every field must be there once and read as what it is.
pub(super) fn lost_to_a_stop(fields: Fields<'_>) -> bool {
    judge(fields).unwrap_or(false)
}

fn judge(fields: Fields<'_>) -> Option<bool> {
    let text = |name: &str| fields.one(name).ok();
    let number = |name: &str| text(name)?.parse::<u64>().ok();
    let time = |name: &str| parse(text(name)?);
    // A time that is "" where there is nothing to tell.
    let maybe = |name: &str| match text(name)? {
        "" => Some(None),
        t => parse(t).map(Some),
    };
    let named = !text("channel")?.is_empty();
    let (anchor, anchored) = (number("anchor record")?, time("anchor time")?);
    let (oldest, newest) = (number("oldest")?, number("newest")?);
    let (survived, cut) = (number("survived record")?, time("survived time")?);
    let (read, alive) = (time("read")?, time("alive")?);
    let (boot, unclean) = (time("boot")?, time("unclean stop")?);
    let (resumed, next, last_alive) =
        (maybe("resumed")?, maybe("next boot")?, maybe("last alive")?);
    // The log is the one it was, and lost only its end.
    let same_log = oldest <= survived && survived < anchor && cut <= anchored;
    let stopped = anchored < boot && read < boot && boot <= unclean;
    let soon = alive - read <= UNREAD_MAX
        && match (next, last_alive) {
            (None, None) => true,
            // In order, or the clock was set in between and dates neither boot.
            (Some(next), Some(last)) => unclean < next && boot <= last && last - boot <= UNREAD_MAX,
            _ => return None,
        };
    // It went on in that same boot, or has had nothing since.
    let went_on = resumed.map_or(newest == survived && next.is_none(), |at| {
        newest > survived && boot <= at && next.is_none_or(|next| at < next)
    });
    Some(named && same_log && stopped && soon && went_on)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A log cut at record 90 and gone on, its anchor at 100: power lost at
    /// 12:04, a boot at 12:10.
    pub(crate) const LOST: [(&str, &str); 14] = [
        ("channel", "Security"),
        ("anchor record", "100"),
        ("anchor time", "2026-12-10T12:02:59.5Z"),
        ("oldest", "1"),
        ("newest", "140"),
        ("survived record", "90"),
        ("survived time", "2026-12-10T12:01:00Z"),
        ("resumed", "2026-12-10T12:10:05Z"),
        ("read", "2026-12-10T12:03:00Z"),
        ("alive", "2026-12-10T12:03:30Z"),
        ("boot", "2026-12-10T12:10:00Z"),
        ("unclean stop", "2026-12-10T12:10:20Z"),
        ("next boot", ""),
        ("last alive", ""),
    ];

    fn with(changes: &[(&'static str, &'static str)]) -> bool {
        let mut fields = LOST;
        for (name, value) in changes {
            let f = fields.iter_mut().find(|f| f.0 == *name);
            f.expect("a known field").1 = value;
        }
        lost_to_a_stop(Fields(&fields))
    }

    #[test]
    fn a_log_cut_by_an_unclean_stop_is_told_from_other_gaps() {
        assert!(with(&[]));
        // The channel has had nothing since.
        assert!(with(&[("resumed", ""), ("newest", "90")]));
        // A second boot soon after the first.
        let twice = [
            ("next boot", "2026-12-10T12:20:00Z"),
            ("last alive", "2026-12-10T12:15:00Z"),
        ];
        assert!(with(&twice));
        // At the bounds.
        assert!(with(&[("alive", "2026-12-10T12:18:00Z")]));
        assert!(with(&[("unclean stop", "2026-12-10T12:10:00Z")]));
        assert!(with(&[("resumed", "2026-12-10T12:10:00Z")]));
        assert!(with(&[("survived time", "2026-12-10T12:02:59.5Z")]));
        assert!(with(&[("oldest", "90")]));
    }

    #[test]
    fn any_doubt_about_a_lost_tail_is_a_gap() {
        let next = ("next boot", "2026-12-10T12:40:00Z");
        let cases: &[&[(&str, &str)]] = &[
            // Nothing from before the anchor is left, or the cut is no cut.
            &[("oldest", "91")],
            &[("survived record", "100")],
            &[("survived time", "2026-12-10T12:03:00Z")],
            // The boot came before what is missing, or before the last read.
            &[("boot", "2026-12-10T12:02:59.5Z")],
            &[("boot", "2026-12-10T12:03:00Z")],
            &[("unclean stop", "2026-12-10T12:09:59Z")],
            // The host ran on unread for longer than a stop can explain.
            &[("alive", "2026-12-10T12:18:00.0000001Z")],
            &[next, ("last alive", "2026-12-10T12:25:01Z")],
            // The two boots' times contradict each other.
            &[next, ("last alive", "2026-12-10T12:09:59Z")],
            &[
                next,
                ("last alive", "2026-12-10T12:15:00Z"),
                ("unclean stop", "2026-12-10T12:40:00Z"),
            ],
            // One of the pair about a second boot without the other.
            &[next],
            &[("last alive", "2026-12-10T12:15:00Z")],
            // The log went on before the boot, or only in a later one.
            &[("resumed", "2026-12-10T12:09:59Z")],
            &[
                ("next boot", "2026-12-10T12:10:05Z"),
                ("last alive", "2026-12-10T12:10:04Z"),
            ],
            &[("resumed", "")],
            &[
                ("resumed", ""),
                ("newest", "90"),
                next,
                ("last alive", "2026-12-10T12:15:00Z"),
            ],
            &[("newest", "90")],
            // Not what they should be.
            &[("channel", "")],
            &[("anchor time", "")],
            &[("read", "yesterday")],
            &[("newest", "")],
            &[("survived record", "-1")],
        ];
        for case in cases {
            assert!(!with(case), "{case:?}");
        }
        for (i, field) in LOST.into_iter().enumerate() {
            let mut fields = LOST.to_vec();
            fields.push(field);
            assert!(!lost_to_a_stop(Fields(&fields)), "{field:?} twice");
            fields.pop();
            fields.remove(i);
            assert!(!lost_to_a_stop(Fields(&fields)), "no {field:?}");
        }
    }
}
