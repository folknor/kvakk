//! state.json: per channel the anchor (the last record processed, contract
//! "Cursor"), the file activity detector's state (`activity`, contract
//! "File activity reports"), and per channel the time, by the sender's
//! clock, its last capture finished without a read error (`read`, contract
//! "Collection gaps"). For a channel never anchored, `starts` has the time its
//! first read goes back to (contract "No anchor"). `turn` is where a run was
//! cut (contract "Turns"). One file written in one
//! piece, so all of it moves together. The lifetime `counts` of senders before
//! kvakk#26 are neither read nor written: a cutover between the two forms
//! starts the detector afresh, keeping the anchors and the queue.

use std::{collections::BTreeMap, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    error::{Error, Result},
    files, time,
};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Anchor {
    pub(crate) record: u64,
    /// `System/TimeCreated/@SystemTime` as the record's XML spells it, or
    /// "" for a record it could not be read from.
    pub(crate) time: String,
}

/// The detector's settings (config.json `file_activity`). Activity saved
/// under other settings is dropped at load.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub(crate) struct Settings {
    pub(crate) files: u64,
    pub(crate) notes: u64,
    pub(crate) minutes: u64,
    /// Files no files burst counts (kvakk#31), ASCII lowercased, sorted
    /// and deduplicated, so equal configs compare equal. Left out when
    /// empty, and read as empty when absent: a state from a sender before
    /// kvakk#31 carries on unless the config names one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) exclude: Vec<Exclude>,
}

/// One `file_activity` exclusion: files created by `image` directly in
/// `folder`, both ASCII lowercased, `folder` with no trailing `\`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) struct Exclude {
    pub(crate) image: String,
    pub(crate) folder: String,
}

/// The shape of [`Activity`] this sender writes, and the built-in rules it
/// counts under; any other is dropped. 2 since kvakk#36 kept Edge's own
/// update out of files bursts, 3 since kvakk#52 kept Firefox's profile out,
/// so a handoff either way across such a change starts the detector afresh.
pub(crate) const ACTIVITY_VERSION: u64 = 3;

/// The file activity detector (contract "File activity reports"). Times
/// are milliseconds since 1970 UTC.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub(crate) struct Activity {
    pub(crate) version: u64,
    pub(crate) settings: Settings,
    /// The latest file time counted since the last reset, if any.
    pub(crate) watermark: Option<i64>,
    pub(crate) processes: BTreeMap<String, Process>,
}

impl Activity {
    pub(crate) fn new(settings: Settings) -> Self {
        Self {
            version: ACTIVITY_VERSION,
            settings,
            watermark: None,
            processes: BTreeMap::new(),
        }
    }
}

/// One process, by `ProcessGuid`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug, Default)]
pub(crate) struct Process {
    /// Its latest effective time.
    pub(crate) newest: i64,
    /// Its latest files as `[effective, real]` times, oldest first: those
    /// within the window, at most the threshold.
    pub(crate) files: Vec<(i64, i64)>,
    pub(crate) burst: Option<Burst>,
    /// Folders it wrote a README.md into as `[folder, effective, real]`,
    /// by latest write, oldest first: those within the window, at most the
    /// threshold.
    pub(crate) notes: Vec<(String, i64, i64)>,
    pub(crate) notes_burst: Option<NotesBurst>,
}

/// An open files burst.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub(crate) struct Burst {
    /// Files in this burst, the opening window's included.
    pub(crate) count: u64,
    /// The real time of the opening window's earliest file.
    pub(crate) first: i64,
    /// The effective time of its latest record at which the window held.
    pub(crate) last_hit: i64,
}

/// An open notes burst.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub(crate) struct NotesBurst {
    pub(crate) last_hit: i64,
}

#[derive(Default, Serialize)]
pub(crate) struct State {
    pub(crate) anchors: BTreeMap<String, Anchor>,
    /// None until a Sysmon read has counted under this sender's settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) activity: Option<Activity>,
    pub(crate) read: BTreeMap<String, String>,
    /// Per channel without an anchor, the time its first read goes back to,
    /// kept until it has one. A sender before kvakk#50 drops it.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) starts: BTreeMap<String, String>,
    /// The channel that had its turn last, where a run ended before each had
    /// one: the next run begins after it. An older sender drops it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) turn: Option<String>,
}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    anchors: Option<BTreeMap<String, Anchor>>,
    #[serde(default)]
    activity: Value,
    #[serde(default)]
    read: Value,
    #[serde(default)]
    starts: Value,
    #[serde(default)]
    turn: Value,
}

impl State {
    /// The state as saved, or empty when there is none. A state file that
    /// cannot be read fails the capture: starting over would silently skip
    /// what lies between the anchors and a first read's start. Activity that does not read as this
    /// sender's shape is dropped instead: it only delays a detection.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw: Raw = serde_json::from_str(&files::read_text(path)?)
            .map_err(|e| Error::new(format!("state.json: {e}")))?;
        Ok(Self {
            anchors: raw.anchors.unwrap_or_default(),
            // Processes are counted against a watermark: none without one.
            activity: serde_json::from_value::<Activity>(raw.activity)
                .ok()
                .filter(|a| a.version == ACTIVITY_VERSION)
                .filter(|a| a.watermark.is_some() || a.processes.is_empty()),
            read: times(&raw.read),
            starts: times(&raw.starts),
            turn: raw.turn.as_str().map(str::to_owned),
        })
    }

    /// Whether this channel's log was found empty when it was last read
    /// through: only that leaves a read time without an anchor.
    pub(crate) fn emptied(&self, ch: &str) -> bool {
        !self.anchors.contains_key(ch)
            && self
                .read
                .get(ch)
                .is_some_and(|t| time::parse_exact(t).is_some())
    }

    /// Notes `start` for a channel that has never been read, unless it has
    /// one. Whether it did.
    pub(crate) fn note_start(&mut self, ch: &str, start: i64) -> bool {
        if self.anchors.contains_key(ch) || self.emptied(ch) || self.start(ch).is_some() {
            return false;
        }
        self.starts.insert(ch.to_owned(), time::format_utc(start));
        true
    }

    /// The start noted for a channel.
    pub(crate) fn start(&self, ch: &str) -> Option<i64> {
        self.starts.get(ch).and_then(|t| time::parse_exact(t))
    }

    /// Drops activity kept under other settings, so the next save of any
    /// channel removes it and settings changed back cannot revive it.
    pub(crate) fn settle_activity(&mut self, settings: &Settings) {
        if self
            .activity
            .as_ref()
            .is_some_and(|a| a.settings != *settings)
        {
            self.activity = None;
        }
    }

    /// The activity to count into under `settings`: the saved one if it was
    /// kept under the same settings, else a fresh one.
    pub(crate) fn activity_for(&self, settings: &Settings) -> Activity {
        self.activity
            .clone()
            .filter(|a| a.settings == *settings)
            .unwrap_or_else(|| Activity::new(settings.clone()))
    }

    /// A gap or a failed read: the detector starts afresh.
    pub(crate) fn reset_activity(&mut self) {
        if let Some(a) = &mut self.activity {
            *a = Activity::new(a.settings.clone());
        }
    }

    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        files::write_durable(path, &serde_json::to_vec(self)?)
    }
}

/// The string entries of a `read` or `starts` object; anything else reads as
/// none.
pub(crate) fn times(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}
