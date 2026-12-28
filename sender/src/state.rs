//! state.json: per channel the anchor (the last record processed, contract
//! "Cursor"), the file activity detector's state (`activity`, contract
//! "File activity reports"), and per channel the time, by the sender's
//! clock, its last capture finished without a read error (`read`, contract
//! "Collection gaps"). For a channel never anchored, `starts` has the time its
//! first read goes back to (contract "No anchor"). `turn` is where a run was
//! cut (contract "Turns"), `reading` the turn under way (contract "Stopped
//! reads"), and `looks` the record numbers found missing in a
//! channel and not passed yet (contract "Missing numbers"). `marks` and
//! `system_marks` are records by which a channel's log, and System, are known
//! again after an unclean stop (contract "Lost tails"). One file written in one
//! piece, so all of it moves together. The lifetime `counts` of senders before
//! kvakk#26 are neither read nor written: a cutover between the two forms
//! starts the detector afresh, keeping the anchors and the queue.

use std::{
    cell::OnceCell,
    collections::{BTreeMap, VecDeque},
    io::ErrorKind,
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    error::{Error, Result},
    files,
    sysmon::millis,
    time,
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
    pub(crate) files: VecDeque<(i64, i64)>,
    pub(crate) burst: Option<Burst>,
    /// Folders it wrote a README.md into as `[folder, effective, real]`,
    /// by latest write, oldest first: those within the window, at most the
    /// threshold.
    pub(crate) notes: Notes,
    pub(crate) notes_burst: Option<NotesBurst>,
}

/// The latest write by folder and by position in the stream. Equal
/// effective times still have an order. Only the triples go to disk.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(crate) struct Notes {
    positions: BTreeMap<String, u64>,
    writes: BTreeMap<u64, (String, i64, i64)>,
}

impl Notes {
    pub(crate) fn record(&mut self, dir: String, e: i64, t: i64) {
        // Numbered afresh on load, so at most the saved window plus
        // the records of this run.
        let next = self.writes.last_key_value().map_or(0, |(i, _)| i + 1);
        if let Some(old) = self.positions.insert(dir.clone(), next) {
            self.writes.remove(&old);
        }
        self.writes.insert(next, (dir, e, t));
    }

    pub(crate) fn trim(&mut self, cut: i64, keep: usize) {
        while let Some(entry) = self.writes.first_entry() {
            if entry.get().1 > cut && self.positions.len() <= keep {
                break;
            }
            self.positions.remove(&entry.remove().0);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.writes.len()
    }

    pub(crate) fn earliest(&self) -> Option<i64> {
        self.writes.values().map(|x| x.2).min()
    }
}

impl Serialize for Notes {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.writes.values())
    }
}

impl<'de> Deserialize<'de> for Notes {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let mut notes = Self::default();
        for (dir, e, t) in Vec::<(String, i64, i64)>::deserialize(deserializer)? {
            notes.record(dir, e, t);
        }
        Ok(notes)
    }
}

/// Every turn writes the whole state. Encode the committed detector once,
/// replacing it and its cached JSON together when a slice commits or resets.
struct SavedActivity {
    detector: Activity,
    json: OnceCell<serde_json::Result<Box<serde_json::value::RawValue>>>,
}

impl SavedActivity {
    fn new(detector: Activity) -> Self {
        Self {
            detector,
            json: OnceCell::new(),
        }
    }
}

impl Serialize for SavedActivity {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.json
            .get_or_init(|| serde_json::value::to_raw_value(&self.detector))
            .as_ref()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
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

/// How long after numbers were first found missing in a channel they may be
/// passed, so that a record that only shows late is still read.
const SECOND_LOOK: i64 = time::minutes(1);

/// The first look at numbers missing in a channel: when, and which, as
/// `[first, last]` runs.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub(crate) struct Look {
    time: String,
    missing: Vec<(u64, u64)>,
}

impl Look {
    /// How long ago it was. None for a time that is none, or is yet to come:
    /// the clock was set back.
    fn age(&self, now: i64) -> Option<i64> {
        time::parse_exact(&self.time)
            .map(|t| now - t)
            .filter(|age| *age >= 0)
    }

    fn covers(&self, (first, last): (u64, u64)) -> bool {
        self.missing.iter().any(|m| m.0 <= first && last <= m.1)
    }
}

/// How many marks of one log are kept, and how far apart they are, in
/// milliseconds or else in records: enough to reach behind what an unclean
/// stop costs a log, with a run every 5 minutes and one on every trigger.
const MARKS_MAX: usize = 8;
const MARKS_APART_MS: i64 = 60_000;
const MARKS_APART: u64 = 1000;

/// Records a log was seen to have, oldest first, by which it is known again
/// (contract "Lost tails").
#[derive(Clone, Default, Serialize)]
#[serde(transparent)]
pub(crate) struct Marks(Vec<Anchor>);

impl Marks {
    /// Those of a saved list; none where one of them is no mark.
    fn read(v: &Value) -> Option<Self> {
        let marks = Vec::<Anchor>::deserialize(v).ok()?;
        let sound = v.as_array()?.iter().all(Value::is_object)
            && marks
                .iter()
                .all(|m| i64::try_from(m.record).is_ok() && millis(&m.time).is_some());
        sound.then_some(Self(marks))
    }

    /// Keeps `mark`, unless its time is not known or it is close to the last.
    pub(crate) fn keep(&mut self, mark: &Anchor) {
        let Some(t) = millis(&mark.time) else {
            return;
        };
        let near = self.0.last().is_some_and(|last| {
            mark.record.abs_diff(last.record) < MARKS_APART
                && millis(&last.time).is_some_and(|l| l.abs_diff(t) < MARKS_APART_MS.unsigned_abs())
        });
        if !near {
            self.0.push(mark.clone());
            let over = self.0.len().saturating_sub(MARKS_MAX);
            self.0.drain(..over);
        }
    }

    /// Drops those above `record`.
    pub(crate) fn cut(&mut self, record: u64) {
        self.0.retain(|m| m.record <= record);
    }

    pub(crate) fn all(&self) -> &[Anchor] {
        &self.0
    }
}

/// The marks of each channel in a saved `marks` or `system_marks`.
fn marks(v: &Value) -> BTreeMap<String, Marks> {
    let saved = v.as_object().into_iter().flatten();
    saved
        .filter_map(|(ch, m)| Some((ch.clone(), Marks::read(m)?)))
        .collect()
}

/// A channel's turn under way: which, and since when by the sender's clock.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub(crate) struct Reading {
    pub(crate) channel: String,
    pub(crate) time: String,
}

#[derive(Default, Serialize)]
pub(crate) struct State {
    pub(crate) anchors: BTreeMap<String, Anchor>,
    /// None until a Sysmon read has counted under this sender's settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    activity: Option<SavedActivity>,
    pub(crate) read: BTreeMap<String, String>,
    /// Per channel without an anchor, the time its first read goes back to,
    /// kept until it has one. A sender before kvakk#50 drops it.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) starts: BTreeMap<String, String>,
    /// The channel that had its turn last, where a run ended before each had
    /// one: the next run begins after it. An older sender drops it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) turn: Option<String>,
    /// The turn under way, saved before it begins and gone with the save that
    /// ends it. Found under capture.lock, it is one whose end no run could
    /// save. An older sender drops it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reading: Option<Reading>,
    /// Per channel the missing numbers that stand in its way, kept until its
    /// anchor is set anew. An older sender drops it, and the look starts over.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) looks: BTreeMap<String, Look>,
    /// Per channel earlier anchors: everything up to each was queued. An older
    /// sender drops them, as it does the next.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) marks: BTreeMap<String, Marks>,
    /// Per channel records System had before a capture that read the channel
    /// through, so that every boot since that read is after each of them.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) system_marks: BTreeMap<String, Marks>,
}

#[derive(Deserialize)]
struct Raw {
    anchors: BTreeMap<String, Anchor>,
    #[serde(default)]
    activity: Value,
    #[serde(default)]
    read: Value,
    #[serde(default)]
    starts: Value,
    #[serde(default)]
    turn: Value,
    #[serde(default)]
    reading: Value,
    #[serde(default)]
    looks: Value,
    #[serde(default)]
    marks: Value,
    #[serde(default)]
    system_marks: Value,
}

impl State {
    /// The state as saved, or empty when there is none. A state file that
    /// cannot be read fails the capture: starting over would silently skip
    /// what lies between the anchors and a first read's start. So does one
    /// without the anchors every sender writes, or with a number the
    /// PowerShell sender cannot hold. Activity that does not read as this
    /// sender's shape is dropped instead: it only delays a detection.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let unusable = |why: &dyn std::fmt::Display| Error::new(format!("state.json: {why}"));
        // Only its absence is a first run, not a failure to look for it.
        let bytes = match std::fs::read(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            read => read.map_err(|e| unusable(&e))?,
        };
        let text = files::text(bytes).ok_or_else(|| unusable(&"not UTF-8"))?;
        let doc: Map<String, Value> = serde_json::from_str(&text).map_err(|e| unusable(&e))?;
        // Objects all of them: serde takes an array for a struct too.
        let anchors = doc.get("anchors").and_then(Value::as_object);
        if !anchors.is_some_and(|a| a.values().all(Value::is_object)) {
            return Err(unusable(&"it has no anchors, or one that is no record"));
        }
        let raw: Raw = serde_json::from_value(Value::Object(doc)).map_err(|e| unusable(&e))?;
        if let Some((ch, _)) = raw
            .anchors
            .iter()
            .find(|(_, a)| i64::try_from(a.record).is_err())
        {
            return Err(unusable(&format_args!("the anchor of {ch} is no record")));
        }
        Ok(Self {
            anchors: raw.anchors,
            // Processes are counted against a watermark: none without one.
            activity: serde_json::from_value::<Activity>(raw.activity)
                .ok()
                .filter(|a| a.version == ACTIVITY_VERSION)
                .filter(|a| a.watermark.is_some() || a.processes.is_empty())
                .map(SavedActivity::new),
            read: times(&raw.read),
            starts: times(&raw.starts),
            turn: raw.turn.as_str().map(str::to_owned),
            reading: Some(raw.reading)
                .filter(Value::is_object)
                .and_then(|r| Reading::deserialize(r).ok())
                .filter(|r| time::parse_exact(&r.time).is_some()),
            looks: raw
                .looks
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(ch, look)| Some((ch.clone(), Look::deserialize(look).ok()?)))
                .collect(),
            marks: marks(&raw.marks),
            system_marks: marks(&raw.system_marks),
        })
    }

    /// Whether the numbers missing from `run.0` to `run.1` were already
    /// missing at a look long enough ago.
    pub(crate) fn passable(&self, ch: &str, run: (u64, u64), now: i64) -> bool {
        self.looks
            .get(ch)
            .is_some_and(|l| l.covers(run) && l.age(now).is_some_and(|age| age >= SECOND_LOOK))
    }

    /// Notes the runs of numbers missing in a channel, the first of which
    /// stands in its way, unless that one's first look is noted.
    pub(crate) fn note_look(&mut self, ch: &str, missing: Vec<(u64, u64)>, now: i64) {
        let noted = self.looks.get(ch).is_some_and(|l| {
            l.age(now).is_some() && missing.first().is_some_and(|first| l.covers(*first))
        });
        if !noted {
            let time = time::format_utc(now);
            self.looks.insert(ch.to_owned(), Look { time, missing });
        }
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
            .is_some_and(|a| a.detector.settings != *settings)
        {
            self.activity = None;
        }
    }

    /// After settle_activity, stage a copy of the saved detector or
    /// start one under the current settings.
    pub(crate) fn activity_for(&self, settings: &Settings) -> Activity {
        self.activity
            .as_ref()
            .map(|a| a.detector.clone())
            .unwrap_or_else(|| Activity::new(settings.clone()))
    }

    pub(crate) fn commit_activity(&mut self, activity: Activity) {
        self.activity = Some(SavedActivity::new(activity));
    }

    /// A gap or a failed read: the detector starts afresh.
    pub(crate) fn reset_activity(&mut self) {
        if let Some(a) = &mut self.activity {
            *a = SavedActivity::new(Activity::new(a.detector.settings.clone()));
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
