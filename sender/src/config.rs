//! config.json in the state folder:
//!
//! ```json
//! {"url": "https://<kvakk domain>/v1/", "host": "<host name in kvakk>",
//!  "channels": {"<channel>": [event ids]}, "run_budget_seconds": 240,
//!  "tailnet": false}
//! ```
//!
//! `channels` is read in the file's order, which is the order a run gives
//! them their turns in, but for Application (`capture::order`). Its event IDs pre-select; the contract's own predicates apply
//! after ([`crate::select`]). `url` is HTTPS, or plain HTTP to `127.0.0.1` or
//! `[::1]`, and `host` a host name (contract "Authentication"). `run_budget_seconds` (optional, 1 to 240,
//! default 240) is a soft cutoff for starting more work, counted from when
//! capture.lock is had, or what the task's 5 minutes leave of it: reads and
//! requests under way can overrun it. `defender_retry_seconds`
//! (optional, 1 to 30, default 15) is how long a failed Defender read waits
//! before it is read again (kvakk#40). With `"tailnet": true` the
//! sender posts to kvakk's tailnet listener: `url` must then be
//! `http://<kvakk's tailnet address>:<port>/v1/`, and `host` may be left out
//! ([`crate::tailnet`]); a null or empty one is refused, as it is without
//! `tailnet`.
//!
//! `file_activity` (optional) sets the file activity reports (contract
//! "File activity reports"): `{"files": 500, "notes": 20, "minutes": 10}`,
//! each optional and a whole JSON number, `files` 1 to 100000, `notes` 1 to
//! 10000, `minutes` 1 to 1440; a value present but null, of another type
//! or out of range fails the config. Its `exclude` (optional, kvakk#31)
//! lists `{"image": "System", "folder": "C:\\App\\Scratch"}` pairs: a
//! Sysmon 11 whose `Image` is `image` and whose `TargetFilename` lies
//! directly in `folder`, both ASCII case-insensitively, counts toward no
//! files burst.

use std::{fmt, path::Path, time::Duration};

use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::Value;

use crate::{
    error::{Error, Result},
    files,
    select::ascii_lower,
    state::{Exclude, Settings},
    wire::is_host_name,
};

/// The longest run budget, and the default: the task's limit is 5 minutes.
const BUDGET_MAX_SECONDS: u64 = 240;
/// `defender_retry_seconds`' default and longest value. Capped so that a
/// read hanging twice leaves the periodic run time to capture
/// ([`crate::defender::report`]).
const DEFENDER_RETRY_DEFAULT_SECONDS: u64 = 15;
const DEFENDER_RETRY_MAX_SECONDS: u64 = 30;

/// Each `file_activity` setting: its name, default and range.
const FILE_ACTIVITY: [(&str, u64, u64); 3] = [
    ("files", 500, 100_000),
    ("notes", 20, 10_000),
    ("minutes", 10, 1_440),
];

pub(crate) struct Config {
    pub(crate) url: String,
    pub(crate) host: Option<String>,
    pub(crate) channels: Vec<(String, Vec<u32>)>,
    pub(crate) budget: Duration,
    /// The wait before a failed Defender read is read again
    /// ([`crate::defender::report`]).
    pub(crate) defender_retry: Duration,
    pub(crate) tailnet: bool,
    pub(crate) activity: Settings,
}

/// `file_activity` from the config document: absent gives the defaults.
fn file_activity(doc: &serde_json::Map<String, Value>) -> Result<Settings> {
    let set = match doc.get("file_activity") {
        None => None,
        Some(Value::Object(m)) => Some(m),
        Some(_) => return Err(Error::new("file_activity must be an object")),
    };
    let mut v = [0_u64; 3];
    for (slot, (name, default, max)) in v.iter_mut().zip(FILE_ACTIVITY) {
        *slot = match set.and_then(|m| m.get(name)) {
            None => default,
            Some(x) => x
                .as_u64()
                .filter(|n| (1..=max).contains(n))
                .ok_or_else(|| {
                    Error::new(format!(
                        "file_activity {name} must be a whole number from 1 to {max}"
                    ))
                })?,
        };
    }
    Ok(Settings {
        files: v[0],
        notes: v[1],
        minutes: v[2],
        exclude: exclusions(set.and_then(|m| m.get("exclude")))?,
    })
}

/// `file_activity.exclude`: an array of `{"image": ..., "folder": ...}`,
/// both nonempty strings, `folder` not ending in `\`. Canonical: ASCII
/// lowercased, sorted, deduplicated.
fn exclusions(v: Option<&Value>) -> Result<Vec<Exclude>> {
    const SHAPE: &str = "file_activity exclude must be an array of objects with a nonempty \
                         image and a nonempty folder not ending in a backslash";
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let items = v.as_array().ok_or_else(|| Error::new(SHAPE))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let field = |name| {
            item.get(name)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ascii_lower)
        };
        let (Some(image), Some(folder)) = (field("image"), field("folder")) else {
            return Err(Error::new(SHAPE));
        };
        if folder.ends_with('\\') {
            return Err(Error::new(SHAPE));
        }
        out.push(Exclude { image, folder });
    }
    out.sort();
    out.dedup();
    Ok(out)
}

#[derive(Deserialize)]
struct Raw {
    url: Option<String>,
    channels: Option<Channels>,
}

/// What follows `scheme` in a URL that begins with it, in any case.
fn after<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    let (start, rest) = url.split_at_checked(scheme.len())?;
    start.eq_ignore_ascii_case(scheme).then_some(rest)
}

/// Does the URL say plain HTTP?
pub(crate) fn is_plain(url: &str) -> bool {
    after(url, "http://").is_some()
}

/// May a token be posted to this URL: over HTTPS, or in clear to this machine
/// itself? Only by number, since a name such as localhost is looked up, and
/// could be another machine's. The end-to-end run on Windows posts so with the
/// released executable, which has no other way in for a test.
fn is_public(url: &str) -> bool {
    if let Some(rest) = after(url, "https://") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    let Some((authority, _)) = after(url, "http://").and_then(|rest| rest.split_once('/')) else {
        return false;
    };
    ["127.0.0.1", "[::1]"].iter().any(|host| {
        authority.strip_prefix(host).is_some_and(|port| {
            port.is_empty()
                || port
                    .strip_prefix(':')
                    .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
    })
}

/// The channels object in document order.
struct Channels(Vec<(String, Vec<u32>)>);

impl<'de> Deserialize<'de> for Channels {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_map(ChannelsVisitor)
    }
}

struct ChannelsVisitor;

impl<'de> Visitor<'de> for ChannelsVisitor {
    type Value = Channels;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object of channel names to arrays of event IDs")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Channels, A::Error> {
        let mut out = Vec::new();
        while let Some((name, ids)) = map.next_entry::<String, Vec<u32>>()? {
            out.push((name, ids));
        }
        Ok(Channels(out))
    }
}

impl Config {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let text = files::read_text(path)?;
        let raw: Raw =
            serde_json::from_str(&text).map_err(|e| Error::new(format!("config.json: {e}")))?;
        let doc: serde_json::Map<String, Value> =
            serde_json::from_str(&text).map_err(|e| Error::new(format!("config.json: {e}")))?;
        let activity = file_activity(&doc)?;
        // Only absent keys take defaults. Option<Value> would lose explicit nulls.
        let budget = match doc.get("run_budget_seconds") {
            None => BUDGET_MAX_SECONDS,
            Some(v) => v
                .as_u64()
                .filter(|b| (1..=BUDGET_MAX_SECONDS).contains(b))
                .ok_or_else(|| {
                    Error::new("run_budget_seconds must be a whole number from 1 to 240")
                })?,
        };
        let defender_retry = match doc.get("defender_retry_seconds") {
            None => DEFENDER_RETRY_DEFAULT_SECONDS,
            Some(v) => v
                .as_u64()
                .filter(|s| (1..=DEFENDER_RETRY_MAX_SECONDS).contains(s))
                .ok_or_else(|| {
                    Error::new("defender_retry_seconds must be a whole number from 1 to 30")
                })?,
        };
        let tailnet = match doc.get("tailnet") {
            None => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| Error::new("tailnet must be true or false"))?,
        };
        let url = raw
            .url
            .filter(|url| !url.is_empty())
            .ok_or_else(|| Error::new("config.json gives no url"))?;
        if tailnet && !is_plain(&url) {
            return Err(Error::new(
                "with tailnet, url must be http://<kvakk tailnet address>:<port>/v1/",
            ));
        }
        if !tailnet && !is_public(&url) {
            return Err(Error::new(
                "url must be https://<kvakk domain>/v1/, or http to 127.0.0.1 or [::1]",
            ));
        }
        let host = match doc.get("host") {
            None if tailnet => None,
            None => return Err(Error::new("config.json gives no host")),
            Some(v) => Some(
                v.as_str()
                    .filter(|h| is_host_name(h))
                    .ok_or_else(|| {
                        Error::new(
                            "host must be a host name: 1 to 63 ASCII letters, digits and \
                             hyphens, no hyphen first or last",
                        )
                    })?
                    .to_owned(),
            ),
        };
        Ok(Self {
            url,
            host,
            channels: raw.channels.map(|c| c.0).unwrap_or_default(),
            budget: Duration::from_secs(budget),
            defender_retry: Duration::from_secs(defender_retry),
            tailnet,
            activity,
        })
    }
}
