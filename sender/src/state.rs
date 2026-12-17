//! state.json: per channel the anchor (the last record processed, contract
//! "Cursor"), the Sysmon 11 counts per `ProcessGuid` (contract "File
//! activity reports"), and per channel the time, by the sender's clock, its
//! last capture finished without a read error (`read`, contract "Collection
//! gaps"). One file written in one piece, so anchors, counts and read times
//! move together.

use std::{collections::BTreeMap, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    error::{Error, Result},
    files,
};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Anchor {
    pub(crate) record: u64,
    /// `System/TimeCreated/@SystemTime` as the record's XML spells it.
    pub(crate) time: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Count {
    pub(crate) files: u64,
    /// Folders a README.md was created in, ASCII-lowercased.
    #[serde(default)]
    pub(crate) notes: Vec<String>,
    /// The first counted file's time.
    pub(crate) first: String,
    /// When this process was last counted, by the sender's clock.
    pub(crate) last: String,
}

#[derive(Default, Serialize)]
pub(crate) struct State {
    pub(crate) anchors: BTreeMap<String, Anchor>,
    pub(crate) counts: BTreeMap<String, Count>,
    pub(crate) read: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    anchors: Option<BTreeMap<String, Anchor>>,
    #[serde(default)]
    counts: Option<BTreeMap<String, Count>>,
    #[serde(default)]
    read: Value,
}

impl State {
    /// The state as saved, or empty when there is none. A state file that
    /// cannot be read fails the capture: starting over would be a silent
    /// restart from the newest record.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw: Raw = serde_json::from_str(&files::read_text(path)?)
            .map_err(|e| Error::new(format!("state.json: {e}")))?;
        Ok(Self {
            anchors: raw.anchors.unwrap_or_default(),
            counts: raw.counts.unwrap_or_default(),
            read: read_times(&raw.read),
        })
    }

    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        files::write_durable(path, &serde_json::to_vec(self)?)
    }
}

/// The string entries of a `read` object; anything else reads as none.
pub(crate) fn read_times(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}
