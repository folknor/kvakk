//! Times as the sender contract writes them, and kvakk's clock.
//!
//! A time is an instant in ticks of 100 ns since the Unix epoch, Windows'
//! resolution: the contract truncates every time to it, so equal ticks are
//! equal times. An `i64` of ticks spans about 29,000 years either side of
//! 1970, which covers every year RFC 3339 can write.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 100 ns ticks since 1970-01-01T00:00:00Z.
pub(crate) type Ticks = i64;

const TICKS_PER_SECOND: Ticks = 10_000_000;
const NANOS_PER_TICK: u64 = 100;
const MINUTES_PER_HOUR: i64 = 60;
const HOURS_PER_DAY: i64 = 24;

pub(crate) const SECONDS_PER_MINUTE: i64 = 60;
pub(crate) const SECONDS_PER_HOUR: i64 = MINUTES_PER_HOUR * SECONDS_PER_MINUTE;
pub(crate) const SECONDS_PER_DAY: i64 = HOURS_PER_DAY * SECONDS_PER_HOUR;

pub(crate) const TICKS_PER_MINUTE: Ticks = ticks_from_seconds(SECONDS_PER_MINUTE);
pub(crate) const TICKS_PER_HOUR: Ticks = ticks_from_seconds(SECONDS_PER_HOUR);
pub(crate) const TICKS_PER_DAY: Ticks = ticks_from_seconds(SECONDS_PER_DAY);

/// The whole Unix second containing this instant, including before 1970.
/// Ticks stay an i64 so stored fields and same-unit arithmetic can use them directly.
pub(crate) const fn unix_seconds(ticks: Ticks) -> i64 {
    ticks.div_euclid(TICKS_PER_SECOND)
}

/// Whole seconds as ticks. Callers bound seconds to the range of Ticks.
pub(crate) const fn ticks_from_seconds(seconds: i64) -> Ticks {
    seconds * TICKS_PER_SECOND
}

/// Whole seconds and remaining ticks in an unsigned elapsed duration.
pub(crate) const fn split_tick_duration(ticks: u64) -> (u64, u64) {
    let per_second = TICKS_PER_SECOND.unsigned_abs();
    (ticks / per_second, ticks % per_second)
}

/// An unsigned elapsed duration in ticks, without overflowing at large values.
pub(crate) const fn duration_from_ticks(ticks: u64) -> Duration {
    let (seconds, fraction) = split_tick_duration(ticks);
    Duration::from_secs(seconds).saturating_add(Duration::from_nanos(fraction * NANOS_PER_TICK))
}

/// kvakk's clock now. A clock before 1970 reads as negative ticks.
///
/// Decisions read it through an injected clock (the store writer's), so
/// their tests run on a fixed time. Callers that only stamp what they send
/// (stream events, the watcher's probe) read it directly, and so do startup
/// replay and the watcher's wall-clock checks. No lint or text check bans
/// direct reads: the legitimate exceptions would outnumber what it guards.
pub(crate) fn now() -> Ticks {
    system_ticks(SystemTime::now())
}

fn system_ticks(instant: SystemTime) -> Ticks {
    let nanos =
        |d: Duration| i128::from(d.as_secs()) * 1_000_000_000 + i128::from(d.subsec_nanos());
    let elapsed = match instant.duration_since(UNIX_EPOCH) {
        Ok(d) => nanos(d),
        Err(e) => -nanos(e.duration()),
    };
    let ticks = elapsed.div_euclid(i128::from(NANOS_PER_TICK));
    Ticks::try_from(ticks).unwrap_or(if ticks < 0 { Ticks::MIN } else { Ticks::MAX })
}

/// Parses the contract's time: `YYYY-MM-DDTHH:MM:SS`, then optionally `.`
/// and one to nine digits, then `Z`. Upper-case `T` and `Z` only, UTC only.
/// Digits past the seventh are truncated. A leap second (`:60`) is refused:
/// ticks cannot name it, and Windows never writes one.
pub(crate) fn parse(s: &str) -> Option<Ticks> {
    let (date, clock) = s.split_once('T')?;
    let mut date_parts = date.split('-');
    let year = digits(date_parts.next()?.as_bytes(), 4)?;
    let month = digits(date_parts.next()?.as_bytes(), 2)?;
    let day = digits(date_parts.next()?.as_bytes(), 2)?;
    if date_parts.next().is_some() {
        return None;
    }

    let clock = clock.strip_suffix('Z')?;
    let mut clock_parts = clock.split(':');
    let hour = digits(clock_parts.next()?.as_bytes(), 2)?;
    let minute = digits(clock_parts.next()?.as_bytes(), 2)?;
    let second_and_fraction = clock_parts.next()?;
    if clock_parts.next().is_some() {
        return None;
    }
    let (second_text, fraction_text) = match second_and_fraction.split_once('.') {
        Some((second, fraction)) => (second, Some(fraction)),
        None => (second_and_fraction, None),
    };
    let second = digits(second_text.as_bytes(), 2)?;
    let fraction = fraction_text.map_or(Some(0), |f| fraction(f.as_bytes()))?;
    let valid = (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour < HOURS_PER_DAY
        && minute < MINUTES_PER_HOUR
        && second < SECONDS_PER_MINUTE;
    if !valid {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds =
        days * SECONDS_PER_DAY + hour * SECONDS_PER_HOUR + minute * SECONDS_PER_MINUTE + second;
    Some(ticks_from_seconds(seconds) + fraction)
}

/// `ticks` as `YYYY-MM-DD HH:MM UTC`, for what the owner reads.
pub(crate) fn show(ticks: Ticks) -> String {
    let secs = unix_seconds(ticks);
    let (y, m, d) = civil(secs.div_euclid(SECONDS_PER_DAY));
    let rem = secs.rem_euclid(SECONDS_PER_DAY);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / SECONDS_PER_HOUR,
        rem % SECONDS_PER_HOUR / SECONDS_PER_MINUTE
    )
}

/// `ticks` as the contract writes a time, with all seven fractional digits:
/// what the watcher puts in its heartbeat's `sent`.
pub(crate) fn rfc3339(ticks: Ticks) -> String {
    let secs = unix_seconds(ticks);
    let fraction = ticks.rem_euclid(TICKS_PER_SECOND);
    let (y, m, d) = civil(secs.div_euclid(SECONDS_PER_DAY));
    let rem = secs.rem_euclid(SECONDS_PER_DAY);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{fraction:07}Z",
        rem / SECONDS_PER_HOUR,
        rem % SECONDS_PER_HOUR / SECONDS_PER_MINUTE,
        rem % SECONDS_PER_MINUTE
    )
}

/// Civil date from days since 1970 (Howard Hinnant's algorithm).
const fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

fn digits(b: &[u8], width: usize) -> Option<i64> {
    if b.len() != width {
        return None;
    }
    let mut n = 0i64;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n * 10 + i64::from(c - b'0');
    }
    Some(n)
}

/// One to nine fractional digits, truncated to ticks.
fn fraction(b: &[u8]) -> Option<Ticks> {
    if b.is_empty() || b.len() > 9 {
        return None;
    }
    let mut ticks = 0;
    for i in 0..7 {
        let d = match b.get(i) {
            Some(c) if c.is_ascii_digit() => i64::from(c - b'0'),
            Some(_) => return None,
            None => 0,
        };
        ticks = ticks * 10 + d;
    }
    if b.iter().skip(7).all(u8::is_ascii_digit) {
        Some(ticks)
    } else {
        None
    }
}

const fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

const fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the given proleptic Gregorian date (Howard
/// Hinnant's algorithm).
const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_and_known_instants() {
        assert_eq!(parse("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse("2000-03-01T00:00:01Z"),
            Some(951_868_801 * TICKS_PER_SECOND)
        );
        assert_eq!(parse("1969-12-31T23:59:59Z"), Some(-TICKS_PER_SECOND));
    }

    #[test]
    fn system_clock_floors_partial_ticks_across_the_epoch() {
        for (ns, before, after) in [
            (0, 0, 0),
            (1, -1, 0),
            (99, -1, 0),
            (100, -1, 1),
            (101, -2, 1),
        ] {
            let delta = Duration::from_nanos(ns);
            assert_eq!(system_ticks(UNIX_EPOCH - delta), before);
            assert_eq!(system_ticks(UNIX_EPOCH + delta), after);
        }
    }

    #[test]
    fn whole_unix_seconds_floor_on_both_sides_of_epoch() {
        assert_eq!(unix_seconds(ticks_from_seconds(-1) - 1), -2);
        assert_eq!(unix_seconds(ticks_from_seconds(-1)), -1);
        assert_eq!(unix_seconds(-1), -1);
        assert_eq!(unix_seconds(0), 0);
        assert_eq!(unix_seconds(ticks_from_seconds(1) - 1), 0);
        assert_eq!(unix_seconds(ticks_from_seconds(1)), 1);
    }

    #[test]
    fn shows_minutes_in_utc() {
        let t = parse("2026-12-14T06:00:59.9Z").expect("time");
        assert_eq!(show(t), "2026-12-14 06:00 UTC");
        assert_eq!(
            show(parse("2024-02-29T23:59:00Z").expect("time")),
            "2024-02-29 23:59 UTC"
        );
        assert_eq!(show(-1), "1969-12-31 23:59 UTC");
    }

    #[test]
    fn writes_what_it_parses() {
        let t = parse("2026-12-10T20:14:03.6568712Z").expect("time");
        assert_eq!(rfc3339(t), "2026-12-10T20:14:03.6568712Z");
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.0000000Z");
        for t in [1, -1, 951_868_801 * TICKS_PER_SECOND + 7, now()] {
            assert_eq!(parse(&rfc3339(t)), Some(t), "{t}");
        }
    }

    #[test]
    fn fractions_truncate_to_100_ns() {
        let a = parse("2026-12-10T20:14:03.6568712Z");
        assert!(a.is_some());
        assert_eq!(a, parse("2026-12-10T20:14:03.656871200Z"));
        assert_eq!(a, parse("2026-12-10T20:14:03.65687129Z"));
        assert_eq!(
            parse("2026-12-10T20:14:03.5Z"),
            parse("2026-12-10T20:14:03Z").map(|t| t + 5_000_000)
        );
    }

    #[test]
    fn refuses_what_the_contract_does_not_write() {
        for bad in [
            "2026-12-10T20:14:03",
            "2026-12-10t20:14:03Z",
            "2026-12-10T20:14:03z",
            "2026-12-10T20:14:03+00:00",
            "2026-12-10T20:14:03.Z",
            "2026-12-10T20:14:03.1234567890Z",
            "2026-12-10T20:14:60Z",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-10 20:14:03Z",
            "",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert!(parse("2024-02-29T00:00:00Z").is_some());
    }
}
