//! How the commands show alerts and claims on a terminal.
//!
//! The words of an alert, a title, a name another gave themselves: all of it
//! came from somewhere else, and an attacker may have chosen it. So every
//! line is escaped as an alert's values are ([`crate::text::visible`]), and
//! whatever is quoted stands behind an indent and a bar that no line of the
//! command's own has, so that none can pass for one. A line that has some of
//! it, such as an alert's title, is broken here at the width, and goes on
//! under an indent of its own: broken by the terminal or a pager, its rest
//! would begin where the command's own lines do.

use std::fmt::Write as _;

use crate::text::visible;

/// Hexadecimal digits of a short name: the first of the sixteen after the
/// hyphen, which come from the very record as stored. The part before the
/// hyphen would not do, since a restored store gives another alert the same.
/// This many, so that one of an alert no longer open does not fit another
/// that is: they are for copying, not for typing.
pub(super) const SHORT: usize = 12;

/// What a line is broken to where the output goes to no terminal: a pager may
/// show it on one. A script has `--json`.
pub(super) const WIDTH: usize = 80;

/// The digits of a whole name.
pub(super) fn digits(kvakk: &str) -> &str {
    kvakk.split_once('-').map_or("", |(_, d)| d)
}

pub(super) fn short(kvakk: &str) -> &str {
    digits(kvakk).get(..SHORT).unwrap_or(kvakk)
}

/// `n` with its noun.
pub(super) fn count(n: usize, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}

/// Seconds as a person counts them, to the nearest minute.
pub(super) fn left(seconds: i64) -> String {
    match nearest(seconds, crate::time::SECONDS_PER_MINUTE) {
        ..1 => "less than a minute".to_owned(),
        n => some(n, "minute"),
    }
}

/// How long ago it was `seconds` ago, roughly; nothing for what is ahead of
/// this machine's clock.
pub(super) fn ago(seconds: i64) -> Option<String> {
    use crate::time::{SECONDS_PER_DAY, SECONDS_PER_HOUR, SECONDS_PER_MINUTE};
    let n = match seconds {
        ..0 => return None,
        s if s < SECONDS_PER_MINUTE => return Some("just now".to_owned()),
        s if s < 2 * SECONDS_PER_HOUR => some(s / SECONDS_PER_MINUTE, "minute"),
        s if s < 2 * SECONDS_PER_DAY => some(s / SECONDS_PER_HOUR, "hour"),
        s => some(s / SECONDS_PER_DAY, "day"),
    };
    Some(format!("{n} ago"))
}

fn some(n: i64, one: &str) -> String {
    count(usize::try_from(n).unwrap_or(0), one)
}

const fn nearest(seconds: i64, unit: i64) -> i64 {
    seconds.saturating_add(unit / 2) / unit
}

/// Who holds one, as `kim on ops`; without a name of their own, `someone on
/// ops`.
pub(super) fn who(by: Option<&str>, machine: &str) -> String {
    format!(
        "{} on {}",
        visible(by.unwrap_or("someone")),
        visible(machine)
    )
}

/// An alert on a line of its own, under the name to call it by.
pub(super) fn alert(name: &str, title: Option<&str>, width: usize) -> String {
    let title = title.map_or_else(|| "(not on the open list)".to_owned(), visible);
    lines(&format!("  {name}  {title}"), 6 + SHORT, width)
}

/// `line`, which holds some of someone else's text, broken at `width`
/// columns, its rest under `indent`.
pub(super) fn lines(line: &str, indent: usize, width: usize) -> String {
    let indent = indent.min(width / 2);
    let mut first = broken(line, width);
    let mut out = format!("{}\n", first.remove(0));
    if first.is_empty() {
        return out;
    }
    let pad = " ".repeat(indent);
    for part in broken(&first.concat(), width - indent) {
        writeln!(out, "{pad}{part}").ok();
    }
    out
}

/// Recoverable even for malformed UTF-8. Escape spaces too, so no byte
/// depends on copying trailing whitespace. Never wrap inside an escape.
pub(super) fn recovery(bytes: &[u8], width: usize) -> String {
    const PREFIX: &str = "  | ";
    let mut out = PREFIX.to_owned();
    let mut used = PREFIX.len();
    for &byte in bytes {
        let escaped = std::ascii::escape_default(byte);
        let len = if byte == b' ' { 4 } else { escaped.len() };
        if used + len > width {
            out.push('\n');
            out.push_str(PREFIX);
            used = PREFIX.len();
        }
        used += len;
        if byte == b' ' {
            out.push_str("\\x20");
        } else {
            out.extend(escaped.map(char::from));
        }
    }
    out
}

/// Text of someone else's behind an indent and a bar, broken at `width` columns,
/// bar and all: `whole`, or as much of its first line as fits and how many
/// follow.
pub(super) fn quoted(text: &str, indent: usize, width: usize, whole: bool) -> String {
    const BAR: &str = "| ";
    let pad = " ".repeat(indent);
    let mut lines = text.trim_end_matches('\n').split('\n').map(visible);
    let room = width.saturating_sub(indent + BAR.len());
    let mut out = String::new();
    let mut put = |line: &str| {
        for part in broken(line, room) {
            writeln!(out, "{pad}{BAR}{part}").ok();
        }
    };
    if whole {
        lines.for_each(|line| put(&line));
        return out;
    }
    let first = lines.next().unwrap_or_default();
    let more = match lines.count() {
        0 => String::new(),
        n => format!(" (+{})", count(n, "line")),
    };
    // Cut to fit on one line with how many follow, where there is any room.
    let room = room.saturating_sub(more.len()).max(4);
    match broken(&first, room).as_slice() {
        [one] => put(&format!("{one}{more}")),
        _ => {
            let cut = broken(&first, room - 3);
            let cut = cut.first().map_or("", String::as_str);
            put(&format!("{cut}...{more}"));
        }
    }
    out
}

/// `line` in parts of at most `room` columns, at least one. A letter from
/// where the wide ones begin counts as two.
fn broken(line: &str, room: usize) -> Vec<String> {
    let room = room.max(1);
    let mut parts = vec![String::new()];
    let mut taken = 0;
    for c in line.chars() {
        let columns = if c < '\u{1100}' { 1 } else { 2 };
        if taken > 0 && taken + columns > room {
            parts.push(String::new());
            taken = 0;
        }
        taken += columns;
        if let Some(part) = parts.last_mut() {
            part.push(c);
        }
    }
    parts
}

/// How wide the terminal at the descriptor `fd` is; none if it is none.
pub(super) fn width(fd: i32) -> Option<usize> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `size` is a valid winsize for the call to write to; the call
    // fails, writing nothing, where the descriptor is no terminal.
    let got = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut size) };
    (got == 0).then(|| match size.ws_col {
        0 => WIDTH,
        n => usize::from(n),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_someone_elses_stays_one() {
        let text = "a\u{1b}[2J\rb\u{202e}c\n0f3a9c51d27b  free\u{200b}\n";
        assert_eq!(
            quoted(text, 4, 80, true),
            "    | a\\u{1b}[2J\\rb\\u{202e}c\n    | 0f3a9c51d27b  free\\u{200b}\n"
        );
        assert_eq!(who(Some("kim"), "ops"), "kim on ops");
        assert_eq!(who(None, "o\u{7}ps"), "someone on o\\u{7}ps");
        assert_eq!(
            alert("0f3a9c51d27b", Some("h\n: x"), 80),
            "  0f3a9c51d27b  h\\n: x\n"
        );
    }

    #[test]
    fn a_list_shows_the_start_of_an_alert() {
        let long = format!("{}\nsecond\nthird", "x".repeat(100));
        let shown = quoted(&long, 4, 80, false);
        assert_eq!(shown.trim_end().chars().count(), 80);
        assert!(shown.ends_with("x... (+2 lines)\n"), "{shown}");
        // However narrow, no line is wider than the terminal.
        for width in [7, 9, 20] {
            for whole in [true, false] {
                let narrow = quoted(&long, 4, width, whole);
                assert!(narrow.lines().all(|l| l.starts_with("    | ")));
                if whole || width > 9 {
                    assert!(narrow.lines().all(|l| l.chars().count() <= width.max(10)));
                }
            }
        }
        assert_eq!(quoted("one", 4, 80, false), "    | one\n");
    }

    /// What a terminal would break by itself is broken before it, so that
    /// nothing of someone else's ever stands in the first column.
    #[test]
    fn a_long_line_keeps_its_bar_or_its_indent() {
        let row = "0f3a9c51d27b  free";
        let forged = format!("{}{row}", " ".repeat(74));
        let shown = quoted(&forged, 4, 80, true);
        let of: Vec<&str> = shown.lines().collect();
        assert_eq!(of.len(), 2);
        assert_eq!(of[1], format!("    | {row}"));
        let wide = quoted(&"\u{4e00}".repeat(38), 4, 80, true);
        assert_eq!(wide.lines().count(), 2);
        // A title too, whatever fills it up to the width, and however long.
        for n in 0..200 {
            let title = format!("{}{row}", " ".repeat(n));
            let shown = alert("9f9f9f9f9f9f", Some(&title), 80);
            for line in shown.lines().skip(1) {
                assert!(line.starts_with(&" ".repeat(18)), "{n}: {shown}");
            }
            assert!(shown.lines().all(|l| l.chars().count() <= 80));
        }
    }

    #[test]
    fn times_are_as_a_person_counts() {
        assert_eq!(left(899), "15 minutes");
        assert_eq!(left(869), "14 minutes");
        assert_eq!(left(30), "1 minute");
        assert_eq!(left(29), "less than a minute");
        assert_eq!(left(-500), "less than a minute");
        assert!(left(i64::MAX).ends_with(" minutes"));
        let ago = |s| ago(s).unwrap_or_default();
        assert_eq!(ago(-1), "");
        assert_eq!(ago(59), "just now");
        assert_eq!(ago(61), "1 minute ago");
        assert_eq!(ago(7199), "119 minutes ago");
        assert_eq!(ago(7200), "2 hours ago");
        assert_eq!(ago(400_000), "4 days ago");
    }
}
