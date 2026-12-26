//! Linux storage as heartbeat state (`reference/requirements.md`, point
//! 18; `reference/protocol.md`, "POST heartbeat"): a heartbeat's `pools`
//! and `filesystems` as content reads them, and the receiver's `[storage]`
//! thresholds that fill is judged against.
//!
//! Pool health is one state rule per pool, keyed by its `guid`; fill is one
//! rule per pool or filesystem with two levels, keyed by `guid` or `mount`.
//! A reading the reporter could not take is a finding too, never a guess.
//! The findings and their keys are [`crate::rules`]'; the level an episode
//! has reached is the ledger's, which holds the open episodes.

use std::collections::HashSet;

use serde_json::Value;

use crate::rules::bounded_threat;

/// How many entries a `pools` or `filesystems` array may hold. A longer one
/// is a content finding and is judged as absent, so one heartbeat cannot
/// open an unbounded number of alert keys.
pub(crate) const RESOURCES_MAX: usize = 100;

/// The fill level a reading or an episode is at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Warning,
    Critical,
}

/// The validated `[storage]` thresholds, in percent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Storage {
    pub(crate) warn: u8,
    pub(crate) critical: u8,
}

/// The thresholds a config leaves out.
pub(crate) const DEFAULT: Storage = Storage {
    warn: 80,
    critical: 90,
};

const _: () =
    assert!(DEFAULT.warn >= 1 && DEFAULT.warn < DEFAULT.critical && DEFAULT.critical <= 100);

impl Default for Storage {
    fn default() -> Self {
        DEFAULT
    }
}

impl Storage {
    /// The level `used` is at: critical at or above `critical`, warning at
    /// or above `warn`, none below.
    pub(crate) const fn level(self, used: u8) -> Option<Level> {
        if used >= self.critical {
            Some(Level::Critical)
        } else if used >= self.warn {
            Some(Level::Warning)
        } else {
            None
        }
    }
}

/// The `[storage]` table as written; every field optional.
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawStorage {
    warn_percent: Option<u8>,
    critical_percent: Option<u8>,
}

impl RawStorage {
    /// Validates each field given, the default standing for each absent.
    /// An error names the field and its rule, never the value.
    pub(crate) fn validate(self) -> Result<Storage, String> {
        let percent = |name: &str, v: Option<u8>, default: u8| match v {
            None => Ok(default),
            Some(v) if (1..=100).contains(&v) => Ok(v),
            Some(_) => Err(format!("{name} must be 1 to 100")),
        };
        let warn = percent("warn_percent", self.warn_percent, DEFAULT.warn)?;
        let critical = percent("critical_percent", self.critical_percent, DEFAULT.critical)?;
        if warn >= critical {
            return Err("warn_percent must be below critical_percent".to_owned());
        }
        Ok(Storage { warn, critical })
    }
}

/// A resource's fill in percent, or why the reporter could not read it.
pub(crate) type Fill = Result<u8, String>;

/// How many characters of a reporter's reason are kept with a finding; the
/// stored body has it whole.
const ERROR_MAX: usize = 200;

/// A ZFS pool as a heartbeat reports it. Strings are bounded as event
/// threats are, so a key built from one compares with the stored key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pool {
    pub(crate) name: String,
    pub(crate) guid: String,
    pub(crate) health: String,
    pub(crate) fill: Fill,
}

/// A watched filesystem as a heartbeat reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Filesystem {
    pub(crate) mount: String,
    pub(crate) fill: Fill,
}

/// The health a pool must report to be healthy.
pub(crate) const ONLINE: &str = "ONLINE";

fn text(entry: &serde_json::Map<String, Value>, name: &str) -> Option<String> {
    let s = entry.get(name)?.as_str()?;
    (!s.is_empty()).then(|| bounded_threat(s.to_owned()))
}

/// A reporter's reason for a reading it could not take: a non-empty string.
pub(crate) fn error(v: &Value) -> Option<String> {
    let s = v.as_str().filter(|s| !s.is_empty())?;
    Some(s.chars().take(ERROR_MAX).collect())
}

/// `used`, or `error` where `used` is absent. An `error` beside a `used` is
/// ignored like any unknown member: stored bodies were judged so before
/// `error` had a meaning, and [`pool_name`] reads them again.
fn fill(entry: &serde_json::Map<String, Value>) -> Option<Fill> {
    let Some(used) = entry.get("used") else {
        return error(entry.get("error")?).map(Err);
    };
    let n = u8::try_from(used.as_u64()?).ok()?;
    (n <= 100).then_some(Ok(n))
}

fn entries(v: &Value) -> Option<&Vec<Value>> {
    v.as_array().filter(|a| a.len() <= RESOURCES_MAX)
}

/// `pools`: at most [`RESOURCES_MAX`] objects with a non-empty `name`,
/// `guid` and `health`, and `used` 0 to 100 or an `error`, no `name` or
/// `guid` twice.
/// Anything else is malformed as a whole.
pub(crate) fn pools(v: &Value) -> Option<Vec<Pool>> {
    let mut names = HashSet::new();
    let mut guids = HashSet::new();
    entries(v)?
        .iter()
        .map(|e| {
            let e = e.as_object()?;
            let pool = Pool {
                name: text(e, "name")?,
                guid: text(e, "guid")?,
                health: text(e, "health")?,
                fill: fill(e)?,
            };
            (names.insert(pool.name.clone()) && guids.insert(pool.guid.clone())).then_some(pool)
        })
        .collect()
}

/// `filesystems`: at most [`RESOURCES_MAX`] objects with a non-empty
/// `mount` and `used` 0 to 100 or an `error`, no `mount` twice. Anything
/// else is malformed as a whole.
pub(crate) fn filesystems(v: &Value) -> Option<Vec<Filesystem>> {
    let mut mounts = HashSet::new();
    entries(v)?
        .iter()
        .map(|e| {
            let e = e.as_object()?;
            let fs = Filesystem {
                mount: text(e, "mount")?,
                fill: fill(e)?,
            };
            mounts.insert(fs.mount.clone()).then_some(fs)
        })
        .collect()
}

/// The name a stored heartbeat body gives the pool whose bounded `guid` is
/// `guid`, for wording a clearing; none if it lists no such pool.
pub(crate) fn pool_name(body: &[u8], guid: &str) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    pools(v.get("pools")?)?
        .into_iter()
        .find(|p| p.guid == guid)
        .map(|p| p.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Storage, String> {
        toml::from_str::<RawStorage>(text)
            .map_err(|e| e.to_string())?
            .validate()
    }

    #[test]
    fn thresholds_default_and_are_checked() {
        assert_eq!(parse("").expect("empty"), DEFAULT);
        assert_eq!(
            parse("warn_percent = 1\ncritical_percent = 100").expect("bounds"),
            Storage {
                warn: 1,
                critical: 100
            }
        );
        assert_eq!(
            parse("warn_percent = 0").expect_err("zero"),
            "warn_percent must be 1 to 100"
        );
        assert!(parse("critical_percent = 101").is_err());
        assert_eq!(
            parse("warn_percent = 90").expect_err("equal"),
            "warn_percent must be below critical_percent"
        );
        assert!(parse("warn = 80").is_err());
    }

    #[test]
    fn levels_follow_the_thresholds() {
        let s = DEFAULT;
        assert_eq!(s.level(79), None);
        assert_eq!(s.level(80), Some(Level::Warning));
        assert_eq!(s.level(89), Some(Level::Warning));
        assert_eq!(s.level(90), Some(Level::Critical));
        assert_eq!(s.level(100), Some(Level::Critical));
    }

    #[test]
    fn arrays_conform_as_a_whole() {
        let v = |s: &str| serde_json::from_str::<Value>(s).expect("json");
        let ok = v(r#"[{"name":"tank","guid":"1","health":"ONLINE","used":5},
            {"name":"b","guid":"2","health":"DEGRADED","used":100}]"#);
        assert_eq!(pools(&ok).map(|p| p.len()), Some(2));
        assert!(
            pools(&v(r#"[{"name":"a","guid":"1","health":"ONLINE","used":5},
            {"name":"b","guid":"1","health":"ONLINE","used":5}]"#))
            .is_none()
        );
        assert!(
            pools(&v(
                r#"[{"name":"a","guid":"1","health":"ONLINE","used":101}]"#
            ))
            .is_none()
        );
        assert!(pools(&v(r#"[{"name":"","guid":"1","health":"ONLINE","used":1}]"#)).is_none());
        assert!(filesystems(&v(r#"[{"mount":"/","used":1},{"mount":"/","used":2}]"#)).is_none());
        assert_eq!(filesystems(&v("[]")), Some(Vec::new()));
        // Why there is no reading stands in for one, and only for one.
        let fill = |member: &str| {
            filesystems(&v(&format!(r#"[{{"mount":"/"{member}}}]"#)))
                .map(|f| f.into_iter().map(|f| f.fill).collect::<Vec<_>>())
        };
        assert_eq!(
            fill(r#","error":"not mounted""#),
            Some(vec![Err("not mounted".to_owned())])
        );
        assert_eq!(fill(r#","used":7,"error":3"#), Some(vec![Ok(7)]));
        assert_eq!(
            fill(&format!(r#","error":"{}""#, "\u{e9}".repeat(ERROR_MAX + 1))),
            Some(vec![Err("\u{e9}".repeat(ERROR_MAX))])
        );
        for bad in [
            "",
            r#","error":"""#,
            r#","error":3"#,
            r#","used":null,"error":"x""#,
        ] {
            assert_eq!(fill(bad), None, "{bad}");
        }
        let list = |n: usize| {
            let entries: Vec<String> = (0..n)
                .map(|i| format!(r#"{{"mount":"/m{i}","used":1}}"#))
                .collect();
            v(&format!("[{}]", entries.join(",")))
        };
        assert!(filesystems(&list(RESOURCES_MAX)).is_some());
        assert!(filesystems(&list(RESOURCES_MAX + 1)).is_none());
    }
}
