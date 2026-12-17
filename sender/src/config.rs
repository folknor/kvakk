//! config.json in the state folder:
//!
//! ```json
//! {"url": "https://<kvakk domain>/v1/", "host": "<host name in kvakk>",
//!  "channels": {"<channel>": [event ids]}, "run_budget_seconds": 240,
//!  "tailnet": false}
//! ```
//!
//! `channels` is read in the file's order, which is the order a run reads
//! them in. Its event IDs pre-select; the contract's own predicates apply
//! after ([`crate::select`]). `run_budget_seconds` (optional, 1 to 240,
//! default 240) is a soft cutoff for starting more work: reads, lock waits
//! and requests under way can overrun it. With `"tailnet": true` the
//! sender posts to kvakk's tailnet listener: `url` must then be
//! `http://<kvakk's tailnet address>:<port>/v1/`, and `host` may be left out
//! ([`crate::tailnet`]).

use std::{fmt, path::Path, time::Duration};

use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::Value;

use crate::{
    error::{Error, Result},
    files,
};

/// The longest run budget, and the default: the task's limit is 5 minutes.
const BUDGET_MAX_SECONDS: u64 = 240;

pub(crate) struct Config {
    pub(crate) url: String,
    pub(crate) host: Option<String>,
    pub(crate) channels: Vec<(String, Vec<u32>)>,
    pub(crate) budget: Duration,
    pub(crate) tailnet: bool,
}

#[derive(Deserialize)]
struct Raw {
    url: Option<String>,
    host: Option<String>,
    channels: Option<Channels>,
    run_budget_seconds: Option<Value>,
    tailnet: Option<Value>,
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
        let raw: Raw = serde_json::from_str(&files::read_text(path)?)
            .map_err(|e| Error::new(format!("config.json: {e}")))?;
        let budget = match raw.run_budget_seconds {
            None => BUDGET_MAX_SECONDS,
            Some(v) => v
                .as_u64()
                .filter(|b| (1..=BUDGET_MAX_SECONDS).contains(b))
                .ok_or_else(|| {
                    Error::new("run_budget_seconds must be a whole number from 1 to 240")
                })?,
        };
        let tailnet = match raw.tailnet {
            None => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| Error::new("tailnet must be true or false"))?,
        };
        let url = raw
            .url
            .ok_or_else(|| Error::new("config.json gives no url"))?;
        if tailnet
            && !url
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        {
            return Err(Error::new(
                "with tailnet, url must be http://<kvakk tailnet address>:<port>/v1/",
            ));
        }
        let host = raw.host.filter(|h| !h.is_empty());
        if !tailnet && host.is_none() {
            return Err(Error::new("config.json gives no host"));
        }
        Ok(Self {
            url,
            host,
            channels: raw.channels.map(|c| c.0).unwrap_or_default(),
            budget: Duration::from_secs(budget),
            tailnet,
        })
    }
}
