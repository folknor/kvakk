//! How the commands show alerts and claims on a terminal.
//!
//! The words of an alert, a title, a name another gave themselves: all of it
//! came from somewhere else, and an attacker may have chosen it. So every
//! line is escaped as an alert's values are ([`crate::text::visible`]), and
//! whatever is quoted stands behind an indent and a bar that no line of the
//! command's own has, so that none can pass for one.

use std::fmt::Write as _;

use crate::text::visible;

/// Hexadecimal digits of a short name: the first of the sixteen after the
/// hyphen, which come from the very record as stored. The part before the
/// hyphen would not do, since a restored store gives another alert the same.
/// This many, so that one of an alert no longer open does not fit another
/// that is: they are for copying, not for typing.
pub(super) const SHORT: usize = 12;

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
    let minute = crate::time::SECONDS_PER_MINUTE;
    let minutes = (seconds + minute / 2) / minute;
    match minutes {
        ..1 => "less than a minute".to_owned(),
        1 => "1 minute".to_owned(),
        n => format!("{n} minutes"),
    }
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
pub(super) fn alert(name: &str, title: Option<&str>) -> String {
    let title = title.map_or_else(|| "(not on the open list)".to_owned(), visible);
    format!("  {name}  {title}\n")
}

/// Text of someone else's behind an indent and a bar: `whole`, or its first
/// line and how many follow. On a terminal of `width` columns a line that is
/// longer is broken here, bar and all, or cut: broken by the terminal, its
/// rest would begin where the command's own lines do.
pub(super) fn quoted(text: &str, indent: usize, width: Option<usize>, whole: bool) -> String {
    const BAR: &str = "| ";
    let pad = " ".repeat(indent);
    let mut lines = text.trim_end_matches('\n').split('\n').map(visible);
    let room = width.map(|w| w.saturating_sub(indent + BAR.len()).max(1));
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
    let room = room.map(|r| r.saturating_sub(more.len()).max(4));
    match broken(&first, room).as_slice() {
        [one] => put(&format!("{one}{more}")),
        _ => {
            let cut = broken(&first, room.map(|r| r - 3));
            let cut = cut.first().map_or("", String::as_str);
            put(&format!("{cut}...{more}"));
        }
    }
    out
}

/// `line` in parts of at most `room` columns, at least one. A letter from
/// where the wide ones begin counts as two.
fn broken(line: &str, room: Option<usize>) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut taken = 0;
    for c in line.chars() {
        let columns = if c < '\u{1100}' { 1 } else { 2 };
        if room.is_some_and(|room| taken + columns > room) {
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

/// How wide the terminal is that the output goes to; none if it goes
/// elsewhere, where nothing is cut.
pub(super) fn width(out: &impl std::os::fd::AsRawFd) -> Option<usize> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `size` is a valid winsize for the call to write to; the call
    // fails, writing nothing, where the descriptor is no terminal.
    let got = unsafe { libc::ioctl(out.as_raw_fd(), libc::TIOCGWINSZ, &raw mut size) };
    (got == 0).then(|| match size.ws_col {
        0 => 80,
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
            quoted(text, 4, None, true),
            "    | a\\u{1b}[2J\\rb\\u{202e}c\n    | 0f3a9c51d27b  free\\u{200b}\n"
        );
        assert_eq!(who(Some("kim"), "ops"), "kim on ops");
        assert_eq!(who(None, "o\u{7}ps"), "someone on o\\u{7}ps");
        assert_eq!(
            alert("0f3a9c51d27b", Some("h\n: x")),
            "  0f3a9c51d27b  h\\n: x\n"
        );
    }

    #[test]
    fn a_list_shows_the_start_of_an_alert() {
        let long = format!("{}\nsecond\nthird", "x".repeat(100));
        let shown = quoted(&long, 4, Some(80), false);
        assert_eq!(shown.trim_end().chars().count(), 80);
        assert!(shown.ends_with("x... (+2 lines)\n"), "{shown}");
        // Not a terminal: nothing is cut.
        let whole = quoted(&long, 4, None, false);
        assert!(whole.contains(&"x".repeat(100)) && whole.ends_with(" (+2 lines)\n"));
        // However narrow, no line is wider than the terminal.
        for width in [7, 9, 20] {
            for whole in [true, false] {
                let narrow = quoted(&long, 4, Some(width), whole);
                assert!(narrow.lines().all(|l| l.starts_with("    | ")));
                assert!(narrow.lines().all(|l| l.chars().count() <= width));
            }
        }
        assert_eq!(quoted("one", 4, Some(80), false), "    | one\n");
    }

    /// What a terminal would break by itself is broken before it, so that
    /// nothing quoted ever stands in the first column.
    #[test]
    fn a_long_line_keeps_its_bar() {
        let forged = format!("{}0f3a9c51d27b  free", " ".repeat(74));
        let shown = quoted(&forged, 4, Some(80), true);
        let lines: Vec<&str> = shown.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1], "    | 0f3a9c51d27b  free");
        let wide = quoted(&"\u{4e00}".repeat(38), 4, Some(80), true);
        assert_eq!(wide.lines().count(), 2);
    }

    #[test]
    fn time_left_is_in_minutes() {
        assert_eq!(left(899), "15 minutes");
        assert_eq!(left(869), "14 minutes");
        assert_eq!(left(30), "1 minute");
        assert_eq!(left(29), "less than a minute");
        assert_eq!(left(-500), "less than a minute");
    }
}
