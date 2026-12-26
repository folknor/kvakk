//! Version lag (`requirements.md` point 19, `protocol.md` "Heartbeat
//! additions"): what a heartbeat's `version` object reports, and which
//! hosts' reports fall behind the newest in the fleet.
//!
//! The extractor reads the stored body of a heartbeat that became current,
//! live and on replay alike, so its grammar is part of the store's meaning:
//! tightening it changes what replay rebuilds for stored heartbeats. Keep it
//! as it is; loosening it only lets more reports be compared.
//!
//! The comparison is made when a digest is committed, among the hosts it
//! lists, and the result is stored in the digest; nothing here is read
//! again once that digest is stored.

use std::{cmp::Ordering, collections::HashMap};

use serde_json::Value;

/// The longest reporter name or version compared, in bytes. Bounds the
/// rows a digest stores.
pub(crate) const MAX_LEN: usize = 64;

/// What a current heartbeat reported, each component on its own: one that
/// is missing or does not follow the grammar is `None` and is not compared.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Versions {
    /// The reporter's name and version.
    pub(crate) reporter: Option<(String, String)>,
    /// The host's Tailscale version.
    pub(crate) tailscale: Option<String>,
}

/// One component behind the fleet: what the host reported, and the newest
/// that a host compared with it reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Behind {
    pub(crate) own: String,
    pub(crate) newest: String,
}

impl Behind {
    /// Both are versions under the grammar and `own` is below `newest`.
    pub(crate) fn valid(&self) -> bool {
        version(&self.own)
            .zip(version(&self.newest))
            .is_some_and(|(own, newest)| compare(&own, &newest) == Ordering::Less)
    }
}

/// A host's lag in a digest: each component apart.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Lag {
    /// The reporter's name, and how far behind the newest of that name.
    pub(crate) reporter: Option<(String, Behind)>,
    pub(crate) tailscale: Option<Behind>,
}

impl Lag {
    pub(crate) const fn is_empty(&self) -> bool {
        self.reporter.is_none() && self.tailscale.is_none()
    }

    /// Every row follows the grammar, as the comparison makes them.
    pub(crate) fn valid(&self) -> bool {
        self.reporter
            .as_ref()
            .is_none_or(|(name, b)| reporter_name(name) && b.valid())
            && self.tailscale.as_ref().is_none_or(Behind::valid)
    }
}

/// The `version` object of a heartbeat body, as far as it follows the
/// grammar. Never a content problem: a malformed component is just not
/// compared.
///
/// Replay asks this of nearly every heartbeat stored, so the rest of the
/// body is passed over and not built. No stored body names a member twice
/// ([`crate::json`]).
pub(crate) fn extract(body: &[u8]) -> Versions {
    #[derive(serde::Deserialize)]
    struct Heartbeat {
        version: Option<Value>,
    }
    let Ok(Heartbeat {
        version: Some(Value::Object(v)),
    }) = serde_json::from_slice(body)
    else {
        return Versions::default();
    };
    let reporter = v.get("reporter").and_then(|r| {
        let name = r.get("name")?.as_str()?;
        let ver = r.get("version")?.as_str()?;
        (reporter_name(name) && version(ver).is_some()).then(|| (name.to_owned(), ver.to_owned()))
    });
    let tailscale = v
        .get("tailscale")
        .and_then(Value::as_str)
        .filter(|t| version(t).is_some())
        .map(str::to_owned);
    Versions {
        reporter,
        tailscale,
    }
}

/// A reporter name compared: 1 to [`MAX_LEN`] ASCII letters, digits, dots,
/// underscores and hyphens, so it reads unescaped in the digest.
pub(crate) fn reporter_name(name: &str) -> bool {
    (1..=MAX_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A dotted decimal of at most [`MAX_LEN`] bytes, each component ASCII
/// digits worth at most 2^32 - 1, with trailing zero components dropped
/// so `1.4` and `1.4.0` are equal.
fn version(s: &str) -> Option<Vec<u32>> {
    if s.is_empty() || s.len() > MAX_LEN {
        return None;
    }
    let mut parts = s
        .split('.')
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse::<u32>().ok()
        })
        .collect::<Option<Vec<u32>>>()?;
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Some(parts)
}

/// Orders two normalised versions: component by component, a missing one
/// reading as 0.
fn compare(a: &[u32], b: &[u32]) -> Ordering {
    let n = a.len().max(b.len());
    (0..n)
        .map(|i| {
            a.get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&b.get(i).copied().unwrap_or(0))
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// The numerically newest version, keeping the byte-smallest spelling
/// on ties so the choice does not depend on host order.
#[derive(Default)]
struct Newest<'a>(Option<(Vec<u32>, &'a str)>);

impl<'a> Newest<'a> {
    fn include(&mut self, spelling: &'a str) {
        let Some(parts) = version(spelling) else {
            return;
        };
        if self.0.as_ref().is_none_or(|(best, text)| {
            compare(&parts, best)
                .then_with(|| text.cmp(&spelling))
                .is_gt()
        }) {
            self.0 = Some((parts, spelling));
        }
    }

    fn behind(&self, own: &str) -> Option<Behind> {
        let (best, text) = self.0.as_ref()?;
        compare(&version(own)?, best).is_lt().then(|| Behind {
            own: own.to_owned(),
            newest: (*text).to_owned(),
        })
    }
}

/// One pass over eligible hosts gives the newest Tailscale version and
/// the newest version of each reporter.
#[derive(Default)]
pub(crate) struct Fleet<'a> {
    reporters: HashMap<&'a str, Newest<'a>>,
    tailscale: Newest<'a>,
}

impl<'a> Fleet<'a> {
    pub(crate) fn include(&mut self, versions: &'a Versions) {
        if let Some((name, ver)) = &versions.reporter {
            self.reporters.entry(name).or_default().include(ver);
        }
        if let Some(ver) = &versions.tailscale {
            self.tailscale.include(ver);
        }
    }

    pub(crate) fn lag(&self, versions: &Versions) -> Lag {
        Lag {
            reporter: versions.reporter.as_ref().and_then(|(name, own)| {
                let behind = self.reporters.get(name.as_str())?.behind(own)?;
                Some((name.clone(), behind))
            }),
            tailscale: versions
                .tailscale
                .as_deref()
                .and_then(|own| self.tailscale.behind(own)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reporting(name: &str, ver: &str, tailscale: Option<&str>) -> Versions {
        Versions {
            reporter: Some((name.to_owned(), ver.to_owned())),
            tailscale: tailscale.map(str::to_owned),
        }
    }

    #[test]
    fn the_grammar_is_dotted_decimals_and_plain_names() {
        assert_eq!(version("1.4"), version("1.4.0"));
        assert_eq!(version("4294967295"), Some(vec![u32::MAX]));
        for bad in ["", "1.", ".1", "1..2", "1.4-beta", "v1", "4294967296", " 1"] {
            assert_eq!(version(bad), None, "{bad}");
        }
        assert_eq!(version(&"1.".repeat(32)), None);
        assert!(version(&format!("{}1", "0.".repeat(31))).is_some());
        assert!(reporter_name("kvakk-linux"));
        assert!(!reporter_name("kvakk linux"));
        assert!(!reporter_name(""));
        assert!(!reporter_name(&"a".repeat(MAX_LEN + 1)));
    }

    #[test]
    fn components_are_extracted_on_their_own() {
        let v = extract(
            br#"{"version":{"reporter":{"name":"kvakk linux","version":"1.0"},"tailscale":"1.78.1"}}"#,
        );
        assert_eq!(v.reporter, None);
        assert_eq!(v.tailscale.as_deref(), Some("1.78.1"));
        let v = extract(br#"{"version":{"reporter":{"name":"r","version":"2.0"},"tailscale":7}}"#);
        assert_eq!(v, reporting("r", "2.0", None));
        assert_eq!(extract(b"{}"), Versions::default());
        assert_eq!(extract(br#"{"version":"1.0"}"#), Versions::default());
        assert_eq!(extract(b"not json"), Versions::default());
    }

    #[test]
    fn hosts_behind_the_newest_are_listed() {
        let a = reporting("r", "1.4", Some("1.78.0"));
        let b = reporting("r", "1.4.0.0", Some("1.76.1"));
        let c = reporting("r", "1.3.9", None);
        let other = reporting("s", "0.1", Some("1.80"));
        let mut fleet = Fleet::default();
        for v in [&b, &c, &a, &other] {
            fleet.include(v);
        }
        let lags = [&a, &b, &c, &other, &Versions::default()].map(|v| fleet.lag(v));
        let behind = |own: &str, newest: &str| Behind {
            own: own.to_owned(),
            newest: newest.to_owned(),
        };
        // Equal versions do not lag; the newest is spelled byte smallest.
        assert_eq!(lags[0].reporter, None);
        assert_eq!(lags[0].tailscale, Some(behind("1.78.0", "1.80")));
        assert_eq!(lags[1].reporter, None);
        assert_eq!(
            lags[2].reporter,
            Some(("r".to_owned(), behind("1.3.9", "1.4")))
        );
        assert_eq!(lags[2].tailscale, None);
        // Alone under its name or reporting nothing: no lag.
        assert!(lags[3].is_empty());
        assert!(lags[4].is_empty());
        assert!(lags.iter().all(Lag::valid));
        assert!(!behind("1.4", "1.4.0").valid());
    }
}
