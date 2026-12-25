//! Times as the contract writes them ("Times"): UTC, 100 ns resolution,
//! counted here in ticks of 100 ns since 1970-01-01. The wall clock is read
//! only in [`now`].

use std::time::{SystemTime, UNIX_EPOCH};

/// Ticks of 100 ns in one second.
pub(crate) const TICKS_PER_SECOND: i64 = 10_000_000;
const SECONDS_PER_DAY: i64 = 86_400;
const TICKS_PER_DAY: i64 = SECONDS_PER_DAY * TICKS_PER_SECOND;

/// Ticks in `n` minutes.
pub(crate) const fn minutes(n: i64) -> i64 {
    n * 60 * TICKS_PER_SECOND
}

/// Ticks in `n` milliseconds.
#[cfg(any(windows, test))]
pub(crate) const fn milliseconds(n: i64) -> Option<i64> {
    n.checked_mul(TICKS_PER_SECOND / 1000)
}

/// The wall clock in ticks since the Unix epoch. A clock before 1970 reads
/// as the epoch itself.
pub(crate) fn now() -> i64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ticks = since.as_secs().saturating_mul(10_000_000) + u64::from(since.subsec_nanos() / 100);
    i64::try_from(ticks).unwrap_or(i64::MAX)
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a day count since 1970-01-01.
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

struct Parts {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    ticks: i64,
}

fn split(t: i64) -> Parts {
    let days = t.div_euclid(TICKS_PER_DAY);
    let rest = t.rem_euclid(TICKS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let secs = rest / TICKS_PER_SECOND;
    Parts {
        year,
        month,
        day,
        hour: secs / 3_600,
        minute: secs % 3_600 / 60,
        second: secs % 60,
        ticks: rest % TICKS_PER_SECOND,
    }
}

/// `yyyy-MM-ddTHH:mm:ss.fffffffZ`, the form every time the sender makes
/// takes, and the only form [`parse_exact`] accepts.
pub(crate) fn format_utc(t: i64) -> String {
    let p = split(t);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        p.year, p.month, p.day, p.hour, p.minute, p.second, p.ticks
    )
}

/// `yyyy-MM-dd HH:mm:ssZ`, sender.log's line stamp.
pub(crate) fn format_log(t: i64) -> String {
    let p = split(t);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
        p.year, p.month, p.day, p.hour, p.minute, p.second
    )
}

fn digits(s: &[u8]) -> Option<i64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.iter().try_fold(0_i64, |n, d| {
        n.checked_mul(10)?.checked_add(i64::from(d - b'0'))
    })
}

/// A calendar date and time of day as ticks, if every part is in range.
fn ticks_of(date: &[u8], time: &[u8], fraction: &[u8]) -> Option<i64> {
    // date: yyyy-MM-dd, time: HH:mm:ss
    if date.len() != 10 || date[4] != b'-' || date[7] != b'-' {
        return None;
    }
    if time.len() != 8 || time[2] != b':' || time[5] != b':' {
        return None;
    }
    let year = digits(&date[..4])?;
    let month = digits(&date[5..7])?;
    let day = digits(&date[8..])?;
    let hour = digits(&time[..2])?;
    let minute = digits(&time[3..5])?;
    let second = digits(&time[6..])?;
    let valid = year >= 1
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !valid || fraction.len() > 9 || !fraction.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // Truncated to 100 ns, as the contract compares times.
    let mut sub = 0_i64;
    for k in 0..7 {
        sub = sub * 10 + fraction.get(k).map_or(0, |d| i64::from(d - b'0'));
    }
    let secs =
        days_from_civil(year, month, day) * SECONDS_PER_DAY + hour * 3_600 + minute * 60 + second;
    Some(secs * TICKS_PER_SECOND + sub)
}

/// Is `s` exactly what [`format_utc`] writes, and a real date and time?
pub(crate) fn parse_exact(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 28 || b[10] != b'T' || b[19] != b'.' || b[27] != b'Z' {
        return None;
    }
    let fraction = &b[20..27];
    if fraction.len() != 7 {
        return None;
    }
    ticks_of(&b[..10], &b[11..19], fraction)
}

/// A SystemTime copied unchanged must already have the contract's UTC
/// spelling. Year zero has the calendar of 2000 but is outside local dates.
pub(crate) fn is_wire_time(s: &str) -> bool {
    if s.as_bytes().get(10) != Some(&b'T') || !s.ends_with('Z') {
        return false;
    }
    if let Some(rest) = s.strip_prefix("0000") {
        return parse_rfc3339(&format!("2000{rest}")).is_some();
    }
    parse_rfc3339(s).is_some()
}

/// An RFC 3339 time with zero to nine fractional digits and `Z` or a
/// `+hh:mm`/`-hh:mm` offset, as ticks in UTC.
pub(crate) fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || !matches!(b[10], b'T' | b't') {
        return None;
    }
    let (body, offset) = if let Some(body) = b.strip_suffix(b"Z").or_else(|| b.strip_suffix(b"z")) {
        (body, 0)
    } else if b.len() >= 25 && matches!(b[b.len() - 6], b'+' | b'-') && b[b.len() - 3] == b':' {
        let tail = &b[b.len() - 6..];
        let hours = digits(&tail[1..3])?;
        let mins = digits(&tail[4..])?;
        if hours > 23 || mins > 59 {
            return None;
        }
        let minutes = hours * 60 + mins;
        let sign = if tail[0] == b'-' { -1 } else { 1 };
        (&b[..b.len() - 6], sign * minutes * 60 * TICKS_PER_SECOND)
    } else {
        return None;
    };
    if body.len() < 19 {
        return None;
    }
    let fraction = match body.get(19) {
        None => &body[19..],
        Some(b'.') if body.len() > 20 => &body[20..],
        Some(_) => return None,
    };
    ticks_of(&body[..10], &body[11..19], fraction).map(|t| t - offset)
}

/// A WMI (DMTF) datetime, `yyyymmddHHMMSS.mmmmmmsUUU` with `sUUU` the
/// offset from UTC in minutes, as ticks in UTC.
#[cfg(any(windows, test))]
pub(crate) fn parse_dmtf(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 25 || b[14] != b'.' || !matches!(b[21], b'+' | b'-') {
        return None;
    }
    let date = format!("{}-{}-{}", s.get(..4)?, s.get(4..6)?, s.get(6..8)?);
    let clock = format!("{}:{}:{}", s.get(8..10)?, s.get(10..12)?, s.get(12..14)?);
    let t = ticks_of(date.as_bytes(), clock.as_bytes(), &b[15..21])?;
    let minutes = digits(&b[22..])?;
    let offset = minutes * 60 * TICKS_PER_SECOND;
    Some(if b[21] == b'-' {
        t + offset
    } else {
        t - offset
    })
}

/// Sysmon's `UtcTime` (`2025-01-01 20:14:03.123`) as an RFC 3339 UTC time
/// with the fraction as written, or `None` if it is not one.
pub(crate) fn sysmon_time(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 19 || b[10] != b' ' {
        return None;
    }
    let fraction = match b.get(19) {
        None => &b[19..],
        Some(b'.') if b.len() > 20 => &b[20..],
        Some(_) => return None,
    };
    ticks_of(&b[..10], &b[11..19], fraction)?;
    Some(format!("{}T{}Z", &s[..10], &s[11..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses_round_trip() {
        let t = parse_exact("2025-01-01T06:00:00.1234567Z");
        assert_eq!(
            t.map(format_utc).as_deref(),
            Some("2025-01-01T06:00:00.1234567Z")
        );
        assert_eq!(format_utc(0), "1970-01-01T00:00:00.0000000Z");
        assert_eq!(milliseconds(1500), Some(TICKS_PER_SECOND * 3 / 2));
        assert_eq!(milliseconds(i64::MAX), None);
        assert_eq!(format_log(0), "1970-01-01 00:00:00Z");
        let leap = parse_exact("2024-02-29T23:59:59.9999999Z");
        assert_eq!(
            leap.map(format_utc).as_deref(),
            Some("2024-02-29T23:59:59.9999999Z")
        );
    }

    #[test]
    fn exact_form_only() {
        for s in [
            "2025-01-01T06:00:00Z",
            "2025-01-01T06:00:00.123456Z",
            "2025-02-29T06:00:00.0000000Z",
            "2025-01-01T24:00:00.0000000Z",
            "2025-01-01 06:00:00.0000000Z",
        ] {
            assert_eq!(parse_exact(s), None, "{s}");
        }
    }

    #[test]
    fn rfc3339_fractions_and_offsets() {
        let z = parse_rfc3339("2025-01-01T06:00:00Z");
        assert_eq!(
            z.map(format_utc).as_deref(),
            Some("2025-01-01T06:00:00.0000000Z")
        );
        let off = parse_rfc3339("2025-01-01T07:30:00.5+01:30");
        assert_eq!(
            off.map(format_utc).as_deref(),
            Some("2025-01-01T06:00:00.5000000Z")
        );
        let nine = parse_rfc3339("2025-01-01T06:00:00.123456789Z");
        assert_eq!(
            nine.map(format_utc).as_deref(),
            Some("2025-01-01T06:00:00.1234567Z")
        );
        assert_eq!(parse_rfc3339("2025-01-01T06:00:00.Z"), None);
        assert_eq!(parse_rfc3339("2025-01-01"), None);
    }

    #[test]
    fn dmtf_times() {
        let utc = parse_dmtf("20250101060000.123456+000");
        assert_eq!(
            utc.map(format_utc).as_deref(),
            Some("2025-01-01T06:00:00.1234560Z")
        );
        let east = parse_dmtf("20250101070000.000000+060");
        assert_eq!(
            east.map(format_utc).as_deref(),
            Some("2025-01-01T06:00:00.0000000Z")
        );
        let west = parse_dmtf("20250101010000.000000-300");
        assert_eq!(
            west.map(format_utc).as_deref(),
            Some("2025-01-01T06:00:00.0000000Z")
        );
        for bad in [
            "2025010106000.000000+000",
            "20250101060000.******+000",
            "20251301060000.000000+000",
        ] {
            assert_eq!(parse_dmtf(bad), None, "{bad}");
        }
    }

    #[test]
    fn sysmon_times() {
        assert_eq!(
            sysmon_time("2025-01-01 00:00:01.000").as_deref(),
            Some("2025-01-01T00:00:01.000Z")
        );
        assert_eq!(
            sysmon_time("2025-01-01 00:00:01").as_deref(),
            Some("2025-01-01T00:00:01Z")
        );
        for s in [
            "2025-13-01 00:00:01",
            "2025-01-01T00:00:01",
            "2025-01-01 00:00:01.",
            "",
        ] {
            assert_eq!(sysmon_time(s), None, "{s}");
        }
    }
}
