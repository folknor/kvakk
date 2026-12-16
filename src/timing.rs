//! The receiver's configurable timings: the daily digest's slot, the R5
//! dedup window, the R4 silence threshold, the R3 signature age, the
//! collection-gap grace and a client's long-absence threshold. Each
//! defaults to the value in [`Timing::default`] and is validated when the
//! config is read ([`crate::config`]), so every value here is in range.
//!
//! A changed value applies from the next start on and never re-judges the
//! store: silences, dedup windows, digests and state findings are stored
//! decisions with absolute times, and replay honours them as written. Only
//! the digest's history is rebuilt under the running slot; see
//! [`crate::digest`].

use crate::time::{TICKS_PER_DAY, TICKS_PER_HOUR, TICKS_PER_MINUTE, Ticks, duration_from_ticks};

/// The lowest silence threshold a config may set: two nominal sender
/// intervals (one missed five-minute run) plus two minutes of margin. It is
/// a policy floor, not a guarantee that one missed run never alerts: a
/// heartbeat can arrive anywhere within freshness of its `sent`, and a
/// sender's run can start late.
pub(crate) const SILENT_AFTER_MIN: Ticks = 12 * TICKS_PER_MINUTE;

/// The highest silence threshold and dedup window a config may set.
const SPAN_MAX: Ticks = TICKS_PER_DAY;

/// Upper bound on evaluation spacing and the watcher's heartbeat budget:
/// half the lowest silence threshold any config can set, so at least half
/// the dead-man window is left for delays beyond either budget. The watcher
/// never reads the receiver's config, so it is checked against the floor.
pub(crate) const SILENCE_MARGIN_NANOS: u128 =
    duration_from_ticks(SILENT_AFTER_MIN.unsigned_abs()).as_nanos() / 2;

const _: () = assert!(crate::TICK.as_nanos() < SILENCE_MARGIN_NANOS);

/// The validated timings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Timing {
    /// The digest's daily slot, as an offset after midnight UTC, in whole
    /// minutes below a day.
    pub(crate) digest_at: Ticks,
    /// How long an R5 window stays open.
    pub(crate) dedup_window: Ticks,
    /// How long a watched host may go without a fresh heartbeat (R4).
    pub(crate) silent_after: Ticks,
    /// Signatures older than this alert (R3).
    pub(crate) signatures_stale: Ticks,
    /// How long a channel the sender reports unreadable may stay so before
    /// it pages (kvakk#13, owner's ruling, 2026-12-16): whole minutes, zero
    /// (page at once) to below `silent_after`. Each hold stores its own
    /// deadline, so a change applies to holds opened from then on.
    pub(crate) gap_grace: Ticks,
    /// How long a client may go without a fresh heartbeat before its long
    /// absence warns (`reference/requirements.md`, point 17): whole days,
    /// 1 to 365.
    pub(crate) absent_after: Ticks,
}

/// Each timing a config leaves out.
pub(crate) const DEFAULT: Timing = Timing {
    digest_at: 6 * TICKS_PER_HOUR,
    dedup_window: TICKS_PER_HOUR,
    silent_after: 15 * TICKS_PER_MINUTE,
    signatures_stale: 3 * TICKS_PER_DAY,
    gap_grace: 10 * TICKS_PER_MINUTE,
    absent_after: 14 * TICKS_PER_DAY,
};

const _: () = {
    assert!(DEFAULT.digest_at >= 0 && DEFAULT.digest_at < TICKS_PER_DAY);
    assert!(DEFAULT.silent_after >= SILENT_AFTER_MIN && DEFAULT.silent_after <= SPAN_MAX);
    assert!(DEFAULT.dedup_window >= TICKS_PER_MINUTE && DEFAULT.dedup_window <= SPAN_MAX);
    // Below the floor, so the default fits under every silence threshold.
    assert!(DEFAULT.gap_grace >= 0 && DEFAULT.gap_grace < SILENT_AFTER_MIN);
    assert!(DEFAULT.absent_after >= TICKS_PER_DAY && DEFAULT.absent_after <= 365 * TICKS_PER_DAY);
};

impl Default for Timing {
    fn default() -> Self {
        DEFAULT
    }
}

/// The `[timing]` table as written; every field optional.
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTiming {
    digest_at: Option<String>,
    dedup_window_minutes: Option<u32>,
    silent_after_minutes: Option<u32>,
    signatures_stale_days: Option<u32>,
    gap_grace_minutes: Option<u32>,
    absent_after_days: Option<u32>,
}

impl RawTiming {
    /// Validates each field given, the default standing for each absent.
    /// An error names the field and its rule, never the value.
    pub(crate) fn validate(self) -> Result<Timing, String> {
        let mut t = Timing::default();
        if let Some(text) = self.digest_at {
            t.digest_at = clock(&text).ok_or("digest_at must be HH:MM, 00:00 to 23:59 UTC")?;
        }
        let minutes = |name: &str, v: u32, min: Ticks| {
            let ticks = Ticks::from(v) * TICKS_PER_MINUTE;
            if (min..=SPAN_MAX).contains(&ticks) {
                Ok(ticks)
            } else {
                Err(format!(
                    "{name} must be {} to {} minutes",
                    min / TICKS_PER_MINUTE,
                    SPAN_MAX / TICKS_PER_MINUTE
                ))
            }
        };
        if let Some(v) = self.dedup_window_minutes {
            t.dedup_window = minutes("dedup_window_minutes", v, TICKS_PER_MINUTE)?;
        }
        if let Some(v) = self.silent_after_minutes {
            t.silent_after = minutes("silent_after_minutes", v, SILENT_AFTER_MIN)?;
        }
        if let Some(v) = self.signatures_stale_days {
            if !(1..=365).contains(&v) {
                return Err("signatures_stale_days must be 1 to 365".to_owned());
            }
            t.signatures_stale = Ticks::from(v) * TICKS_PER_DAY;
        }
        if let Some(v) = self.absent_after_days {
            if !(1..=365).contains(&v) {
                return Err("absent_after_days must be 1 to 365".to_owned());
            }
            t.absent_after = Ticks::from(v) * TICKS_PER_DAY;
        }
        if let Some(v) = self.gap_grace_minutes {
            t.gap_grace = Ticks::from(v) * TICKS_PER_MINUTE;
        }
        if t.gap_grace >= t.silent_after {
            return Err("gap_grace_minutes must be 0 to less than silent_after_minutes".to_owned());
        }
        Ok(t)
    }
}

/// `HH:MM`, exactly five ASCII characters, as ticks after midnight.
fn clock(text: &str) -> Option<Ticks> {
    let b = text.as_bytes();
    let digit = |i: usize| {
        b.get(i)
            .filter(|c| c.is_ascii_digit())
            .map(|c| Ticks::from(c - b'0'))
    };
    if b.len() != 5 || b.get(2) != Some(&b':') {
        return None;
    }
    let hours = digit(0)? * 10 + digit(1)?;
    let minutes = digit(3)? * 10 + digit(4)?;
    (hours < 24 && minutes < 60).then(|| hours * TICKS_PER_HOUR + minutes * TICKS_PER_MINUTE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Timing, String> {
        toml::from_str::<RawTiming>(text)
            .map_err(|e| e.to_string())?
            .validate()
    }

    #[test]
    fn absent_fields_keep_the_defaults() {
        assert_eq!(parse("").expect("empty"), Timing::default());
        let t = parse("silent_after_minutes = 30").expect("valid");
        assert_eq!(t.silent_after, 30 * TICKS_PER_MINUTE);
        assert_eq!(t.dedup_window, Timing::default().dedup_window);
    }

    #[test]
    fn every_field_is_range_checked() {
        let t = parse(
            "digest_at = \"23:59\"\ndedup_window_minutes = 1\n\
             silent_after_minutes = 12\nsignatures_stale_days = 365",
        )
        .expect("bounds");
        assert_eq!(t.digest_at, 23 * TICKS_PER_HOUR + 59 * TICKS_PER_MINUTE);
        assert_eq!(t.dedup_window, TICKS_PER_MINUTE);
        assert_eq!(t.silent_after, SILENT_AFTER_MIN);
        assert_eq!(t.signatures_stale, 365 * TICKS_PER_DAY);
        assert_eq!(
            parse("digest_at = \"00:00\"").expect("midnight").digest_at,
            0
        );
        for bad in [
            "24:00",
            "6:00",
            "06:60",
            "06:00 ",
            "+6:00",
            "06-00",
            "\u{661}6:00",
        ] {
            let e = parse(&format!("digest_at = \"{bad}\"")).expect_err(bad);
            assert!(e.starts_with("digest_at must be"), "{e}");
        }
        assert!(parse("dedup_window_minutes = 0").is_err());
        assert!(parse("dedup_window_minutes = 1441").is_err());
        let e = parse("silent_after_minutes = 11").expect_err("below the floor");
        assert_eq!(e, "silent_after_minutes must be 12 to 1440 minutes");
        assert!(parse("silent_after_minutes = 1441").is_err());
        assert!(parse("signatures_stale_days = 0").is_err());
        assert!(parse("signatures_stale_days = 366").is_err());
        assert!(parse("silent_after = 15").is_err());
        assert_eq!(parse("").expect("default").absent_after, 14 * TICKS_PER_DAY);
        assert_eq!(
            parse("absent_after_days = 365").expect("max").absent_after,
            365 * TICKS_PER_DAY
        );
        assert_eq!(
            parse("absent_after_days = 1").expect("min").absent_after,
            TICKS_PER_DAY
        );
        let e = parse("absent_after_days = 0").expect_err("zero");
        assert_eq!(e, "absent_after_days must be 1 to 365");
        assert!(parse("absent_after_days = 366").is_err());
    }

    #[test]
    fn the_gap_grace_stays_below_the_silence_threshold() {
        assert_eq!(parse("").expect("default").gap_grace, 10 * TICKS_PER_MINUTE);
        assert_eq!(parse("gap_grace_minutes = 0").expect("zero").gap_grace, 0);
        assert_eq!(
            parse("gap_grace_minutes = 14").expect("below").gap_grace,
            14 * TICKS_PER_MINUTE
        );
        let e = parse("gap_grace_minutes = 15").expect_err("equal");
        assert_eq!(
            e,
            "gap_grace_minutes must be 0 to less than silent_after_minutes"
        );
        assert!(parse("gap_grace_minutes = 20\nsilent_after_minutes = 30").is_ok());
        assert!(parse("silent_after_minutes = 12\ngap_grace_minutes = 12").is_err());
    }
}
