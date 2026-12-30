//! Changes to Windows security settings (`reference/protocol.md`, "Security
//! settings"): Defender 5007 and 5013, Security 4719 and the Windows
//! Firewall's profile and rule events.
//!
//! What is decided here, once, at commit, is whether a 5007 weakened
//! protection, and every event's R5 threat. A 5007 reports one registry
//! value Defender logged changing, `Old Value` and `New Value` each written
//! as `<key> = <data>`, empty where there is none. kvakk judges the new state
//! (Defender logs a value only when it changes), the old side only for a
//! removal, an exclusion rewrite, the cloud block level and the moves it
//! counts as strengthening ([`strengthening`]). It does not model effective
//! policy: precedence between local, policy and Policy Manager values, and
//! what a removed value falls back to, are not in the event. So the alert
//! is a logged change to a protective setting, never a claim that
//! protection is off.
//!
//! A side keyed `Default\<path>` is the value at `<path>` below Defender's
//! root where Defender uses its built-in default, the data being that
//! default ([`form`]). A flip to it is judged on that data, not as a
//! removal: the event carries the fallback a removal lacks.
//!
//! Every defect threat starts with `defect:`, a prefix no well-formed threat
//! built here can start with, so a malformed event never shares an R5 bucket
//! with a real setting.

use std::collections::BTreeSet;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    defect::{Defect, DefectReason},
    numbers,
    rules::Fields,
    sysmon::guid,
};

/// What a 5007 was judged as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Change {
    /// An exclusion added or a protective setting weakened or removed.
    Weakened(String),
    /// A setting moved along a transition [`strengthening`] knows: counted,
    /// never alerted.
    Strengthened(String),
    /// Any other well-formed change.
    Changed(String),
    /// `Old Value` or `New Value` kvakk cannot read.
    Unreadable(String),
    /// Defender rewriting one of its own housekeeping values
    /// ([`HOUSEKEEPING`]): counted, never alerted.
    Bookkeeping(String),
    /// Defender installing a new platform: its `InstallLocation` set to a
    /// `Platform\<version>` folder. The string is that folder's name.
    /// Counted, never alerted; the digest names the version.
    PlatformUpdate(String),
}

/// Where Defender keeps its own state. Housekeeping lives only here, never
/// under `Policies` or any other root.
const DEFENDER_ROOT: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\";

/// Values Defender writes as its own housekeeping, relative to
/// [`DEFENDER_ROOT`] (owner's rulings, 2026-12-15, from the hosts' captured
/// events, widened by kvakk#8 after a platform update paged the owner about
/// 20 times): the hash of its configuration, the flag for showing the user a
/// toast, its install and data folders, its service start states and
/// running flag, and its last cloud failure time. An entry ending in `\`
/// covers every value below it: its diagnostics (component progress, the
/// platform candidate it falls back to), the feature controls it adds and
/// removes as it starts, and the configuration Microsoft pushes from the
/// cloud.
///
/// Settings an attacker would change (exclusions, protective controls,
/// Tamper Protection) are not here, and a value under a listed key that
/// classifies as a control or an exclusion is never housekeeping. Nor is
/// any value whose name starts with [`DISABLE_PREFIX`], even under a listed
/// subtree: on a host without Tamper Protection a local admin can write
/// one, and an occasional warning when Microsoft flips one from the cloud
/// is the price (owner's ruling, 2026-12-16).
const HOUSEKEEPING: [&str; 10] = [
    "CoreService\\WdConfigHash",
    "UX Configuration\\ToastOrSsoTrigger",
    "InstallLocation",
    "ProductAppDataPath",
    "IsServiceRunning",
    "ServiceStartStates",
    "SpyNet\\LastMAPSFailureTimeString",
    "Diagnostics\\",
    // Removing a numbered feature flag (empty New Value) counts as housekeeping.
    "Features\\Controls\\",
    "Features\\EcsConfigs\\",
];

/// The value a side's key names relative to [`DEFENDER_ROOT`], and whether
/// it was written in full: the full key, or `Default\<relative>`, which
/// Defender writes when a value falls back to its built-in default.
fn relative(key: &str) -> Option<(&str, bool)> {
    let strip = |prefix: &str| {
        key.get(..prefix.len())
            .filter(|p| p.eq_ignore_ascii_case(prefix))
            .and_then(|_| key.get(prefix.len()..))
            .filter(|rest| !rest.is_empty())
    };
    strip(DEFENDER_ROOT)
        .map(|r| (r, true))
        .or_else(|| strip(DEFAULT_PREFIX).map(|r| (r, false)))
}

/// The leading component, lower case, of a key Defender writes for a value
/// where it uses its built-in default: `Default\<path below DEFENDER_ROOT>`.
const DEFAULT_PREFIX: &str = "default\\";

/// How an old side's key relates to the new side's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// The same key as written (ASCII case-insensitively).
    Same,
    /// The old side is `Default\` for the value the new side names in full.
    OldDefault,
    /// The new side is `Default\` for the value the old side names in full.
    NewDefault,
    /// Another value.
    Other,
}

/// How `old` relates to `new`. A `Default\<rel>` key and the full key of
/// `<rel>` below [`DEFENDER_ROOT`] are one value: the event carries the
/// data Defender falls back to, so a flip between the forms is judged on
/// that data like any change, not as a removal. A key under the policy
/// root is never the same value as a `Default\` one.
pub(crate) fn form(old: &str, new: &str) -> Form {
    if old.eq_ignore_ascii_case(new) {
        return Form::Same;
    }
    match (relative(old), relative(new)) {
        (Some((a, a_full)), Some((b, b_full))) if a.eq_ignore_ascii_case(b) => {
            match (a_full, b_full) {
                (false, true) => Form::OldDefault,
                (true, false) => Form::NewDefault,
                _ => Form::Other,
            }
        }
        _ => Form::Other,
    }
}

/// The start of a value name that switches part of Defender off, which is
/// never [`HOUSEKEEPING`] wherever it sits.
const DISABLE_PREFIX: &str = "MpDisable";

/// The one `MpDisable` value that is housekeeping all the same: an internal
/// engine switch Microsoft pushes from the cloud to every server some time
/// after a platform update (kvakk#14, owner's ruling, 2026-12-16). Exactly
/// this relative value, ASCII case-insensitively; every other `MpDisable`
/// name keeps alerting wherever it sits.
const CLOUD_DISABLE: &str = "Features\\EcsConfigs\\MpDisableEngineControlledResolveVid";

/// Whether a relative value name is one of [`HOUSEKEEPING`]'s.
fn housekeeping_value(rel: &str) -> bool {
    let leaf = rel.rsplit('\\').next().unwrap_or(rel);
    let disables = !rel.eq_ignore_ascii_case(CLOUD_DISABLE)
        && leaf
            .get(..DISABLE_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(DISABLE_PREFIX));
    !disables
        && HOUSEKEEPING.iter().any(|&entry| {
            if entry.ends_with('\\') {
                rel.len() > entry.len()
                    && rel
                        .get(..entry.len())
                        .is_some_and(|p| p.eq_ignore_ascii_case(entry))
            } else {
                rel.eq_ignore_ascii_case(entry)
            }
        })
}

/// The housekeeping value a 5007 is about, relative to [`DEFENDER_ROOT`],
/// if it is one: every keyed side an ordinary value (never a protective
/// control or an exclusion), naming the same listed value, at least one
/// side by its full key (two `Default\` sides prove nothing about where
/// the value lives). A creation or a removal (one side empty) qualifies:
/// Defender sets and resets these as it works. Judged after the parse, so
/// it never changes which reading wins.
fn housekeeping<'a>(old: (&Side<'a>, Class), new: (&Side<'a>, Class)) -> Option<&'a str> {
    let mut named: Option<&'a str> = None;
    let mut full = false;
    for (side, class) in [old, new] {
        let &Side::Pair(key, _) = side else { continue };
        if class != Class::Other {
            return None;
        }
        let (rel, is_full) = relative(key)?;
        if !housekeeping_value(rel) {
            return None;
        }
        if named.is_some_and(|n| !n.eq_ignore_ascii_case(rel)) {
            return None;
        }
        // Prefer the full side's spelling.
        if is_full || named.is_none() {
            named = Some(rel);
        }
        full |= is_full;
    }
    named.filter(|_| full)
}

/// At least two decimal groups and an optional decimal build suffix.
fn dotted_version(version: &str) -> bool {
    let decimal = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let dotted = match version.split_once('-') {
        Some((base, suffix)) if decimal(suffix) => base,
        Some(_) => return false,
        None => version,
    };
    dotted.contains('.') && dotted.split('.').all(decimal)
}

/// The platform version in an `InstallLocation`'s data: the name of the
/// folder after a `Platform` folder, such as `4.18.1.2-0`, digits and dots
/// with an optional dash suffix, at most 32 characters. Anything else is
/// not read as a version.
fn platform_version(data: &str) -> Option<&str> {
    let mut parts = data.trim_end_matches('\\').rsplit('\\');
    let version = parts.next()?;
    let parent = parts.next()?;
    let ok =
        parent.eq_ignore_ascii_case("Platform") && version.len() <= 32 && dotted_version(version);
    ok.then_some(version)
}

/// Keep the settings-specific defect wording while sharing field lookup.
fn one<'a>(fields: Fields<'a>, name: &'static str, what: &'static str) -> Result<&'a str, String> {
    fields
        .one(name)
        .map_err(|reason| Defect::prefixed_field(what, name, reason).to_string())
}

/// A protective Defender setting kvakk knows the safe direction of. The
/// table is the whole of what kvakk calls weakening: a value in it moving
/// into its weak state, unless the change is a [`strengthening`], which is
/// judged first and counted. Any other change, and any other to a value not
/// in it, warns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    /// Weak when nonzero.
    Disable,
    /// `DisableLocalAdminMerge`: weak when 0 (local exclusions merge in).
    LocalMerge,
    /// Weak when not 1 (network protection, Controlled Folder Access, PUA).
    EnabledOne,
    /// A protection enabled by a nonzero value.
    EnabledNonzero,
    /// `SubmitSamplesConsent`: weak when 0 (prompt) or 2 (never).
    Samples,
    /// `MpCloudBlockLevel`: weak when 0 or lower than before.
    CloudLevel,
    /// `TamperProtection`: weak when not 5. Confirmed on the hosts
    /// (2026-12-15): switching it on writes 0x0 to 0x5.
    Tamper,
    /// An ASR rule's mode: weak when not 1 (block).
    AsrRule,
    /// A default or per-threat action: weak when 6 (allow), 8 (user
    /// defined) or 9 (no action).
    Action,
}

const DISABLES: [&str; 13] = [
    "disablerealtimemonitoring",
    "disablebehaviormonitoring",
    "disableioavprotection",
    "disableonaccessprotection",
    "disablescanonrealtimeenable",
    "disablescriptscanning",
    "disableantispyware",
    "disableantivirus",
    "disableblockatfirstseen",
    "disablearchivescanning",
    "disableemailscanning",
    "disableintrusionpreventionsystem",
    "disableroutinelytakingaction",
];

impl Control {
    fn weak(self, n: u64, before: Option<u64>) -> bool {
        match self {
            Self::Disable => n != 0,
            Self::LocalMerge | Self::EnabledNonzero => n == 0,
            Self::EnabledOne | Self::AsrRule => n != 1,
            Self::Samples => matches!(n, 0 | 2),
            Self::CloudLevel => n == 0 || before.is_some_and(|b| n < b),
            Self::Tamper => n != 5,
            Self::Action => matches!(n, 6 | 8 | 9),
        }
    }
}

/// What a 5007 key names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    ExclusionEntry,
    ExclusionList(Separator),
    Control(Control),
    Other,
}

/// The character an exclusion list's entries are joined with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Separator {
    Pipe,
    Arrow,
}

impl Separator {
    const fn character(self) -> char {
        match self {
            Self::Pipe => '|',
            Self::Arrow => '>',
        }
    }
}

fn class([ancestor, grand, parent]: [&str; 3], leaf: &str, exclusion_entry: bool) -> Class {
    if exclusion_entry {
        return Class::ExclusionEntry;
    }
    let policy_manager = grand == "windows defender" && parent == "policy manager";
    if policy_manager
        && matches!(
            leaf,
            "excludedpaths" | "excludedprocesses" | "excludedextensions"
        )
    {
        return Class::ExclusionList(Separator::Pipe);
    }
    if ancestor == "windows defender exploit guard"
        && grand == "asr"
        && parent == "asronlyperruleexclusions"
        && !leaf.is_empty()
    {
        return Class::ExclusionList(Separator::Arrow);
    }
    let control = match leaf {
        _ if parent == "rules" && grand == "asr" => Control::AsrRule,
        _ if matches!(
            parent,
            "threatiddefaultaction" | "threatseveritydefaultaction"
        ) =>
        {
            Control::Action
        }
        "lowthreatdefaultaction"
        | "moderatethreatdefaultaction"
        | "highthreatdefaultaction"
        | "severethreatdefaultaction" => Control::Action,
        "disablelocaladminmerge" => Control::LocalMerge,
        "enablenetworkprotection"
        | "enablecontrolledfolderaccess"
        | "puaprotection"
        | "mpenablepus" => Control::EnabledOne,
        "spynetreporting" | "mapsreporting" => Control::EnabledNonzero,
        "allowrealtimemonitoring"
        | "allowbehaviormonitoring"
        | "allowioavprotection"
        | "allowscriptscanning"
        | "allowcloudprotection"
            if policy_manager =>
        {
            Control::EnabledNonzero
        }
        "submitsamplesconsent" => Control::Samples,
        "mpcloudblocklevel" => Control::CloudLevel,
        "tamperprotection" => Control::Tamper,
        l if DISABLES.contains(&l) => Control::Disable,
        _ => return Class::Other,
    };
    Class::Control(control)
}

/// An exclusion entry follows one of these three-component prefixes.
/// After a `Windows Defender` component,
/// `Exclusions\Paths|Processes|Extensions\<entry>`; after `Windows Defender
/// Exploit Guard`, `ASR\ASROnlyExclusions\<entry>` or `Controlled Folder
/// Access\AllowedApplications\<entry>`. The entry is opaque and non-empty.
fn exclusion_parent(parts: [&str; 3]) -> bool {
    matches!(
        parts,
        [
            "windows defender",
            "exclusions",
            "paths" | "processes" | "extensions"
        ] | ["windows defender exploit guard", "asr", "asronlyexclusions"]
            | [
                "windows defender exploit guard",
                "controlled folder access",
                "allowedapplications"
            ]
    )
}

/// One side of a 5007.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Side<'a> {
    Empty,
    Pair(&'a str, &'a str),
}

/// Every way to cut `s` into `<key> = <data>`: at each ` = `, and with
/// empty data where it ends in ` =`. The longest key is taken; if the cuts
/// disagree about what the key names, the side is ambiguous.
pub(crate) fn side(s: &str) -> Option<Side<'_>> {
    classified_side(s).map(|(side, _)| side)
}

fn classified_side(s: &str) -> Option<(Side<'_>, Class)> {
    if s.is_empty() {
        return Some((Side::Empty, Class::Other));
    }

    // ASCII folding preserves byte offsets. Scan completed key components
    // once as the cuts advance. Only the last three can affect the leaf's
    // class, except that a completed exclusion entry stays an exclusion
    // even when the opaque entry contains more backslashes.
    let folded = s.to_ascii_lowercase();
    let mut components = folded.match_indices('\\').map(|(i, _)| i).peekable();
    let mut start = 0;
    let mut parents = [""; 3];
    // A `Default\<relative>` key names the value at `<relative>` below
    // Defender's root, so it classifies as that full key would: a control
    // or exclusion that depends on its parents is still recognised. Only
    // the leading component is replaced; the side keeps the key as written.
    if folded.starts_with(DEFAULT_PREFIX) {
        components.next();
        start = DEFAULT_PREFIX.len();
        parents = ["software", "microsoft", "windows defender"];
    }
    let mut under_exclusions = false;
    let mut entry = false;
    let mut previous = None;

    // Byte windows include overlapping delimiters such as "a = = b".
    let cuts = s
        .as_bytes()
        .windows(3)
        .enumerate()
        .filter(|(_, window)| *window == b" = ")
        .map(|(i, _)| (i, i + 3))
        .chain(s.strip_suffix(" =").map(|key| (key.len(), s.len())));
    for (end, data_start) in cuts.filter(|&(end, _)| end != 0) {
        while let Some(separator) = components.next_if(|&i| i < end) {
            let component = &folded[start..separator];
            under_exclusions |= exclusion_parent(parents);
            entry |= under_exclusions && !component.is_empty();
            parents = [parents[1], parents[2], component];
            start = separator + 1;
        }
        // A cut inside the leading `Default` component has no leaf.
        let leaf = folded.get(start..end).unwrap_or("");
        let current = class(
            parents,
            leaf,
            entry || (!leaf.is_empty() && (under_exclusions || exclusion_parent(parents))),
        );
        if previous
            .as_ref()
            .is_some_and(|(_, earlier)| *earlier != current)
        {
            return None;
        }
        previous = Some((Side::Pair(&s[..end], &s[data_start..]), current));
    }
    previous
}

/// How a 5007 side's data reads on the phone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataKind {
    Entry,
    List,
    Setting,
}

pub(crate) fn display_side(s: &str) -> Option<(Side<'_>, DataKind)> {
    let (side, class) = classified_side(s)?;
    let kind = match class {
        Class::ExclusionEntry => DataKind::Entry,
        Class::ExclusionList(_) => DataKind::List,
        Class::Control(_) | Class::Other => DataKind::Setting,
    };
    Some((side, kind))
}

/// The policy root, whose values a push names as policy.
const POLICY_ROOT: &str = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\";

/// A 5007 key as a push names it: below Defender's own root, or below its
/// policy root with `policy ` before it; any other key whole. The prefix
/// is compared ASCII case-insensitively.
pub(crate) fn short_key(key: &str) -> (&'static str, &str) {
    for (root, scope) in [(DEFENDER_ROOT, ""), (POLICY_ROOT, "policy ")] {
        if let Some(rest) = key
            .get(..root.len())
            .filter(|p| p.eq_ignore_ascii_case(root))
            .and_then(|_| key.get(root.len()..))
            .filter(|rest| !rest.is_empty())
        {
            return (scope, rest);
        }
    }
    ("", key)
}

/// Defender 5007.
pub(crate) fn defender_change(fields: Fields<'_>) -> Change {
    let read = |name: &'static str| -> Result<(Side<'_>, Class), String> {
        let v = one(fields, name, "5007 ")?;
        classified_side(v)
            .ok_or_else(|| Defect::prefixed_field("5007 ", name, DefectReason::Invalid).to_string())
    };
    let (old, new) = match (read("Old Value"), read("New Value")) {
        (Err(e), _) | (_, Err(e)) => return Change::Unreadable(e),
        (Ok(o), Ok(n)) => (o, n),
    };
    // Two empty sides name nothing, so they are never housekeeping.
    if let Some(rel) = housekeeping((&old.0, old.1), (&new.0, new.1)) {
        return routine(rel, &new.0);
    }
    match (old, new) {
        ((Side::Empty, _), (Side::Empty, _)) => {
            Change::Unreadable(Defect::Both5007ValuesEmpty.to_string())
        }
        ((Side::Pair(key, data), class), (Side::Empty, _)) => removed(key, data, class),
        ((old, _), (Side::Pair(key, data), class)) => changed(&old, key, data, class),
    }
}

/// The one value Defender sets for itself while it swaps platforms
/// (kvakk#15): `NIS\Consumers\IPS\DisableBmNetworkSensor`, relative to
/// [`DEFENDER_ROOT`]. It turns the network inspection behaviour sensor
/// off, so it is never housekeeping by its key alone: only a set close to
/// a platform update the store holds is counted ([`update_flag`]).
const UPDATE_FLAG: &str = "NIS\\Consumers\\IPS\\DisableBmNetworkSensor";

/// Whether a 5007's `Old Value` and `New Value` set [`UPDATE_FLAG`] to a
/// non-zero number: the new side by its full key below [`DEFENDER_ROOT`],
/// the old side empty, the same key, or its `Default\` form. Any other
/// transition (a policy key, another value on the old side, a clear, data
/// that is not a number) is judged as every 5007 is. Whether the set is
/// counted is the ledger's decision, from the platform updates the store
/// holds; this says only that the event is such a set.
pub(crate) fn update_flag(old: &str, new: &str) -> bool {
    let (Some((old, _)), Some((Side::Pair(key, data), _))) =
        (classified_side(old), classified_side(new))
    else {
        return false;
    };
    let named =
        relative(key).is_some_and(|(rel, full)| full && rel.eq_ignore_ascii_case(UPDATE_FLAG));
    let before = match old {
        Side::Empty => true,
        Side::Pair(k, _) => matches!(form(k, key), Form::Same | Form::OldDefault),
    };
    named && before && numbers::registry_number(data).is_some_and(|n| n != 0)
}

/// The event ID of Defender's configuration change.
pub(crate) const DEFENDER_CHANGE_ID: u64 = 5007;

/// Whether a stored 5007 threat is the one an [`update_flag`] set gets: its
/// key by its full name below [`DEFENDER_ROOT`], ` = `, and a non-zero
/// number. What tells a held network sensor flag's key from every other
/// 5007's, at commit and on replay.
pub(crate) fn update_flag_threat(threat: &str) -> bool {
    let Some((key, data)) = threat.split_once(" = ") else {
        return false;
    };
    relative(key).is_some_and(|(rel, full)| full && rel.eq_ignore_ascii_case(UPDATE_FLAG))
        && data.parse::<u64>().is_ok_and(|n| n != 0)
}

/// A housekeeping change, `rel` the value relative to [`DEFENDER_ROOT`].
/// Its threat is the full key in lower case and the new data, or
/// `removed <key>`, like any 5007's, so the store reads the same either
/// way. An `InstallLocation` set to a platform folder is a platform update.
fn routine(rel: &str, new: &Side<'_>) -> Change {
    let key = format!("{DEFENDER_ROOT}{rel}").to_ascii_lowercase();
    let Side::Pair(_, data) = new else {
        return Change::Bookkeeping(format!("removed {key}"));
    };
    if rel.eq_ignore_ascii_case("InstallLocation")
        && let Some(version) = platform_version(data)
    {
        return Change::PlatformUpdate(version.to_owned());
    }
    let data = numbers::registry_number(data).map_or_else(|| (*data).to_owned(), |n| n.to_string());
    Change::Bookkeeping(format!("{key} = {data}"))
}

/// A value removed. A protective setting removed from a state that was not
/// weak, or one whose old data cannot be read, is weakened: what it falls
/// back to is not in the event.
fn removed(key: &str, data: &str, class: Class) -> Change {
    // The displayed key follows the contract's ASCII-only comparison rule.
    let threat = format!("removed {}", key.to_ascii_lowercase());
    match class {
        Class::Control(c) if numbers::registry_number(data).is_none_or(|n| !c.weak(n, None)) => {
            Change::Weakened(threat)
        }
        _ => Change::Changed(threat),
    }
}

fn changed(old: &Side<'_>, key: &str, data: &str, class: Class) -> Change {
    let normalized = match class {
        Class::ExclusionList(_) => None,
        _ => numbers::registry_number(data).map(|n| n.to_string()),
    };
    // Keep the stored threat's key normalization ASCII-only as well.
    let threat = format!(
        "{} = {}",
        key.to_ascii_lowercase(),
        normalized.as_deref().unwrap_or(data)
    );
    // The old data counts when it is the same value, in either form. An
    // exclusion entry is the exception: its data is a placeholder, so a
    // `Default\` entry says nothing about whether the entry was in force,
    // and a flip between the forms is judged as an entry added.
    let before = match old {
        Side::Pair(k, d) => match form(k, key) {
            Form::Same => Some(*d),
            Form::OldDefault | Form::NewDefault if class != Class::ExclusionEntry => Some(*d),
            _ => None,
        },
        Side::Empty => None,
    };
    let strengthened = || {
        // The full side names the value; two `Default\` sides prove
        // nothing about where it lives. Only an empty old side is an unset
        // value: one naming another value, or whose data is no number, is
        // never a strengthening.
        let (full, from) = match old {
            Side::Empty => (key, None),
            Side::Pair(old_key, old_data) => {
                let full = match form(old_key, key) {
                    Form::Same | Form::OldDefault => key,
                    Form::NewDefault => old_key,
                    Form::Other => return false,
                };
                let Some(from) = numbers::registry_number(old_data) else {
                    return false;
                };
                (full, Some(from))
            }
        };
        rooted(full)
            .zip(numbers::registry_number(data))
            .is_some_and(|(rel, to)| strengthening(rel, from, to))
    };
    let weak = match class {
        // A rewrite of the same entry is assumed to leave its coverage as
        // it was: the entry is the key, the data carries no scope.
        Class::ExclusionEntry => before.is_none(),
        Class::ExclusionList(kind) => {
            let separator = kind.character();
            let previous: BTreeSet<_> = before.unwrap_or_default().split(separator).collect();
            data.split(separator)
                .any(|entry| !entry.is_empty() && !previous.contains(entry))
        }
        Class::Control(c) => numbers::registry_number(data)
            .is_none_or(|n| c.weak(n, before.and_then(numbers::registry_number))),
        Class::Other => false,
    };
    // Before the weak test: audit is weak as a state, but a move to it from
    // off is not a weakening. The exact paths decide, whatever the class:
    // the server switch is no table control.
    if strengthened() {
        Change::Strengthened(threat)
    } else if weak {
        Change::Weakened(threat)
    } else {
        Change::Changed(threat)
    }
}

/// A full key's path below Defender's own root, or below its policy root:
/// what [`strengthening`] names. None for a `Default\` key or any other.
fn rooted(key: &str) -> Option<(bool, &str)> {
    match short_key(key) {
        ("", rest) if rest.len() < key.len() => Some((false, rest)),
        ("", _) => None,
        (_, rest) => Some((true, rest)),
    }
}

/// The parent of every ASR rule's mode value, below either root; the leaf
/// must be a GUID.
const ASR_RULES: &str = "windows defender exploit guard\\asr\\rules\\";

/// Network protection's mode value, below either root.
const NETWORK_PROTECTION: &str =
    "windows defender exploit guard\\network protection\\enablenetworkprotection";

/// The audit mode of an ASR rule, network protection and Controlled Folder
/// Access.
const AUDIT: u64 = 2;

/// The value that lets network protection run on Windows Server at all, below
/// either root. Not a [`Control`]: turning it off or removing it warns.
const NETWORK_PROTECTION_ON_SERVER: &str =
    "windows defender exploit guard\\network protection\\allownetworkprotectiononwinserver";

/// Controlled Folder Access's mode value, below either root.
const FOLDER_ACCESS: &str =
    "windows defender exploit guard\\controlled folder access\\enablecontrolledfolderaccess";

/// Whether the value at `(policy, rel)` going from `from` to `to` is a
/// logged change toward stronger protection (kvakk#43, kvakk#45, kvakk#47).
/// `from` is `None` only where the event's old side is empty, so the value
/// was not set; an old side that is another value or no number is not that.
/// Each transition is a documented or observed mode, never the complement
/// of the weakening table; any other is judged by that table.
fn strengthening((policy, rel): (bool, &str), from: Option<u64>, to: u64) -> bool {
    let rel = rel.to_ascii_lowercase();
    let asr = rel
        .strip_prefix(ASR_RULES)
        .is_some_and(|leaf| guid(leaf).is_some());
    match rel.as_str() {
        path if asr || path == NETWORK_PROTECTION => match (from, to) {
            // Block is the strictest mode: whatever a new value overrides,
            // it does not loosen it.
            (None | Some(0 | AUDIT), 1) | (Some(0), AUDIT) => true,
            // Warn, a mode only ASR rules have.
            (Some(6), 1) => asr,
            // A value created below Defender's own root overrides nothing;
            // one created below the policy root may override a local block,
            // which the event does not show.
            (None, AUDIT) => !policy,
            _ => false,
        },
        NETWORK_PROTECTION_ON_SERVER => matches!((from, to), (None | Some(0), 1)),
        FOLDER_ACCESS => matches!((from, to), (Some(0 | AUDIT), 1)),
        // Off to on, as seen on the hosts (2026-12-15); Defender's root only.
        "features\\tamperprotection" => !policy && matches!((from, to), (Some(0), 5)),
        "real-time protection\\disablerealtimemonitoring" => {
            matches!((from, to), (Some(1), 0))
        }
        _ => false,
    }
}

/// Defender 1121: the ASR rule that blocked, its `ID` lower case without
/// braces, so each rule has its own R5 bucket (kvakk#46). A missing,
/// repeated or invalid `ID` is one bucket per defect, never one per value.
/// [`crate::asr::threat`] adds what tells one LSASS block from another.
pub(crate) fn asr_rule(fields: Fields<'_>) -> String {
    match one(fields, "ID", "") {
        Ok(id) => guid(id)
            .unwrap_or_else(|| Defect::prefixed_field("", "ID", DefectReason::Invalid).to_string()),
        Err(e) => e,
    }
}

/// Defender 5013: the blocked value and, where present, how it was to
/// change.
pub(crate) fn tamper_threat(fields: Fields<'_>) -> String {
    let value = match one(fields, "Value", "") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let changed_type = match fields.one("Changed Type") {
        Ok(t) => Some(t),
        Err(DefectReason::Missing) => None,
        Err(reason) => return Defect::prefixed_field("", "Changed Type", reason).to_string(),
    };
    // Frame the fields so that a value containing the label for the
    // optional Changed Type cannot impersonate a different change.
    let pair = serde_json::json!([value, changed_type]);
    format!("value {pair}")
}

/// Security 4719: the subcategory and the set of changes made to it.
pub(crate) fn audit_threat(fields: Fields<'_>) -> String {
    let guid = match one(fields, "SubcategoryGuid", "") {
        Ok(g) => match guid(g) {
            Some(g) => g,
            None => {
                return Defect::prefixed_field("", "SubcategoryGuid", DefectReason::Invalid)
                    .to_string();
            }
        },
        Err(e) => return e,
    };
    match one(fields, "AuditPolicyChanges", "") {
        Ok(c) => format!("{guid} {}", tokens(c).join(",")),
        Err(e) => e,
    }
}

fn tokens(changes: &str) -> Vec<&str> {
    let mut t: Vec<&str> = changes
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    t.sort_unstable();
    t.dedup();
    t
}

/// The 4719 fields an addition's digest row names; each must be present
/// once for [`audit_added`].
pub(crate) const AUDIT_FIELDS: [&str; 4] = [
    "SubjectUserName",
    "SubjectDomainName",
    "SubcategoryGuid",
    "AuditPolicyChanges",
];

/// Whether a 4719 only adds auditing (kvakk#20): every element of the raw
/// `AuditPolicyChanges` list, split on `,` and trimmed, is `%%8449`
/// (success added) or `%%8451` (failure added), with at least one and no
/// empty element; each of [`AUDIT_FIELDS`] is present once; both subject
/// fields are non-blank after trimming, so the digest never names a blank
/// actor; and the subcategory is a valid GUID as [`audit_threat`] reads it.
/// A removal, alone or beside an addition, an unknown token, or anything
/// malformed stays critical: what an attacker does to audit policy is turn
/// it off.
pub(crate) fn audit_added(fields: Fields<'_>) -> bool {
    let (Ok(user), Ok(domain), Ok(subcategory), Ok(changes)) = (
        fields.one(AUDIT_FIELDS[0]),
        fields.one(AUDIT_FIELDS[1]),
        fields.one(AUDIT_FIELDS[2]),
        fields.one(AUDIT_FIELDS[3]),
    ) else {
        return false;
    };
    let mut elements = changes.split(',').map(str::trim).peekable();
    elements.peek().is_some()
        && elements.all(|t| matches!(t, "%%8449" | "%%8451"))
        && !user.trim().is_empty()
        && !domain.trim().is_empty()
        && guid(subcategory).is_some()
}

/// A 4719's `AuditPolicyChanges` as its threat lists it: tokens trimmed,
/// sorted, deduplicated and joined by `,`. An addition's is at most
/// `%%8449,%%8451`, whatever padding the event carried.
pub(crate) fn audit_changes(changes: &str) -> String {
    tokens(changes).join(",")
}

/// A 4719's `AuditPolicyChanges` in words; an unknown token stays as
/// written.
pub(crate) fn audit_words(changes: &str) -> String {
    let word = |t| match t {
        "%%8448" => "success removed",
        "%%8449" => "success added",
        "%%8450" => "failure removed",
        "%%8451" => "failure added",
        other => other,
    };
    tokens(changes)
        .into_iter()
        .map(word)
        .collect::<Vec<_>>()
        .join(", ")
}

const PROFILE_FIELDS: [&str; 4] = [
    "Profiles",
    "SettingType",
    "SettingValue",
    "SettingValueString",
];

/// Every value of each named field, JSON-encoded, so missing, empty and
/// repeated stay apart.
fn encoded(fields: Fields<'_>, names: &[&str]) -> String {
    let list: Vec<Value> = names
        .iter()
        .map(|n| Value::from(fields.all(n).collect::<Vec<_>>()))
        .collect();
    Value::from(list).to_string()
}

/// Whether a firewall rule event's field is one of the rule's properties
/// [`FirewallOperation::threat`] hashes: not `RuleId`, which the threat names
/// already, nor a bookkeeping field. An alert shows only a few of them, in
/// one line; a change to any of them is still a new threat.
pub(crate) fn firewall_rule_property(name: &str) -> bool {
    !matches!(
        name,
        "RuleId"
            | "ModifyingUser"
            | "ModifyingApplication"
            | "RuleStatus"
            | "ErrorCode"
            | "SchemaVersion"
            | "Origin"
    )
}

/// A rule event's `Action` when the rule blocks, allows, or allows past the
/// block rules (a secured connection's override).
pub(crate) const BLOCK: &str = "2";
pub(crate) const ALLOW: &str = "3";
pub(crate) const ALLOW_BYPASS: &str = "1";

/// Whether a rule event names a rule of a family that has its own rules for
/// what counts, here and in [`ipban_rule`], so that what else is known of the
/// rule never quiets it (`crate::firewall`): any `ServiceName` WinDefend, or
/// any `RuleName` that begins as IPBan's do.
pub(crate) fn protected_rule(fields: Fields<'_>) -> bool {
    fields
        .all("ServiceName")
        .any(|s| s.eq_ignore_ascii_case(WINDEFEND))
        || fields.all("RuleName").any(|n| n.starts_with(IPBAN_PREFIX))
}

/// The service Defender's own firewall rules are written for.
const WINDEFEND: &str = "WinDefend";

/// Defender's engine in its platform folder, by component after the drive:
/// `<drive>:\ProgramData\Microsoft\Windows Defender\Platform\<version>\MsMpEng.exe`.
const DEFENDER_ENGINE: [&str; 4] = ["ProgramData", "Microsoft", "Windows Defender", "Platform"];

/// Whether `path` is the in-box engine at its exact path on C: or
/// Defender's engine in a versioned platform folder on any drive: a
/// drive letter, the folders of [`DEFENDER_ENGINE`], a version of at least
/// two dot-separated decimal groups with an optional `-` and decimal
/// suffix, and `MsMpEng.exe`, every component compared ASCII
/// case-insensitively.
fn defender_engine(path: &str) -> bool {
    if path.eq_ignore_ascii_case(r"C:\Program Files\Windows Defender\MsMpEng.exe") {
        return true;
    }
    let parts: Vec<&str> = path.split('\\').collect();
    let [drive, a, b, c, d, version, exe] = parts.as_slice() else {
        return false;
    };
    let drive_ok = drive.len() == 2
        && drive.as_bytes()[0].is_ascii_alphabetic()
        && drive.as_bytes()[1] == b':';
    drive_ok
        && [*a, *b, *c, *d]
            .iter()
            .zip(DEFENDER_ENGINE)
            .all(|(p, e)| p.eq_ignore_ascii_case(e))
        && dotted_version(version)
        && exe.eq_ignore_ascii_case("MsMpEng.exe")
}

/// Whether a rule event is Defender's engine, as SYSTEM, rewriting its own
/// rules (kvakk#13, owner's ruling, 2026-12-16): on a platform update it
/// deletes its WinDefend rules and adds them again with the new platform
/// path. `ModifyingUser` once and exactly SYSTEM, `ModifyingApplication`
/// once and [`defender_engine`]. A delete carries only the rule's name and
/// ID, and names are localized, so for a delete the writer is the match;
/// an add or a change also needs `ServiceName` once and `WinDefend` (ASCII
/// case-insensitively).
pub(crate) fn defender_firewall_rule(operation: RuleOperation, fields: Fields<'_>) -> bool {
    let rule = match operation {
        RuleOperation::Deleted => true,
        RuleOperation::Added | RuleOperation::Changed => fields
            .one("ServiceName")
            .is_ok_and(|s| s.eq_ignore_ascii_case(WINDEFEND)),
    };
    rule && fields.one("ModifyingUser").is_ok_and(|u| u == SYSTEM_SID)
        && fields
            .one("ModifyingApplication")
            .is_ok_and(defender_engine)
}

/// Whether an add or a change names the WinDefend service in any
/// `ServiceName` it carries. One [`defender_firewall_rule`] does not count
/// warns as an ordinary rule event and is never judged by the other
/// exceptions: a WinDefend rule written by anything but Defender's engine
/// as SYSTEM alerts.
fn names_windefend(operation: RuleOperation, fields: Fields<'_>) -> bool {
    matches!(operation, RuleOperation::Added | RuleOperation::Changed)
        && fields
            .all("ServiceName")
            .any(|s| s.eq_ignore_ascii_case(WINDEFEND))
}

/// IPBan's block rules; its allow-list rules (`IPBan_GlobalWhitelist_*`)
/// are deliberately outside this, so editing that list still alerts.
/// IPBan's rule names are IPBan's and stay built in; where IPBan is
/// installed, and on which hosts, is the site's config
/// ([`crate::site::HostRules::ipban`]): `application` here is that path,
/// and the event's `ModifyingApplication` is compared to it exactly, never
/// case-folded.
const IPBAN_BLOCK_PREFIX: &str = "IPBan_Block_";

/// Whether a rule event is IPBan rewriting one of its own block rules:
/// `RuleName` once, starting with the block prefix (case-sensitive), and
/// `ModifyingApplication` once, exactly the configured `application`. A
/// missing or repeated field is not evidence of it. Decided independently
/// of `RuleId` and the rule's threat.
pub(crate) fn ipban_block_rule(fields: Fields<'_>, application: &str) -> bool {
    fields
        .one("RuleName")
        .is_ok_and(|n| n.starts_with(IPBAN_BLOCK_PREFIX))
        && fields
            .one("ModifyingApplication")
            .is_ok_and(|a| a == application)
}

/// The rules IPBan loads its downloaded Emerging Threats blocklist into,
/// rewritten on every refresh of the list (kvakk#13).
pub(crate) const IPBAN_EMERGING_THREATS_PREFIX: &str = "IPBan_EmergingThreats_";

/// Whether any `RuleName` the event carries names an Emerging Threats
/// rule. Such an event is judged by [`ipban_emerging_threats_rule`] alone:
/// one it does not count warns as an ordinary rule event, so neither the
/// Windows Firewall service rule nor IPBan's hash memory can absorb a
/// write by another actor or an allow conversion.
fn names_emerging_threats(fields: Fields<'_>) -> bool {
    fields
        .all("RuleName")
        .any(|n| n.starts_with(IPBAN_EMERGING_THREATS_PREFIX))
}

/// The families of firewall rules whose events their own rule alone judges:
/// it counts one or the event warns, whatever a later rule or the rule's
/// history says ([`crate::rules::Recognised::unmatched`]). Nor does an add of
/// one make a rule a package's ([`package_evidence`]). The memory of what a
/// rule was guards more than these ([`protected_rule`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirewallFamily {
    /// Defender's own, by [`names_windefend`]: never a delete, which names
    /// no service.
    WinDefend,
    /// IPBan's downloaded blocklist, by [`names_emerging_threats`].
    EmergingThreats,
}

impl FirewallFamily {
    pub(crate) fn of(operation: RuleOperation, fields: Fields<'_>) -> Option<Self> {
        if names_windefend(operation, fields) {
            Some(Self::WinDefend)
        } else if names_emerging_threats(fields) {
            Some(Self::EmergingThreats)
        } else {
            None
        }
    }
}

/// Whether a rule event is IPBan itself refreshing its Emerging Threats
/// blocklist: `RuleName` once, starting with the
/// prefix (case-sensitive); `ModifyingApplication` once, exactly the
/// configured `application`; `ModifyingUser` once, exactly SYSTEM; and
/// for an add or a change, `Action` once and exactly `2` (block), so
/// turning the rule into an allow rule warns. A delete carries no action
/// and counts: the owner ruled IPBan's own writes to this blocklist
/// routine, so IPBan disabling a chunk, narrowing its scope or removing
/// it counts too, though each of those can widen access.
pub(crate) fn ipban_emerging_threats_rule(
    operation: RuleOperation,
    fields: Fields<'_>,
    application: &str,
) -> bool {
    let action = match operation {
        RuleOperation::Deleted => true,
        RuleOperation::Added | RuleOperation::Changed => {
            fields.one("Action").is_ok_and(|a| a == BLOCK)
        }
    };
    action
        && fields
            .one("RuleName")
            .is_ok_and(|n| n.starts_with(IPBAN_EMERGING_THREATS_PREFIX))
        && fields
            .one("ModifyingApplication")
            .is_ok_and(|a| a == application)
        && fields.one("ModifyingUser").is_ok_and(|u| u == SYSTEM_SID)
}

/// Every rule IPBan names, block and allow-list alike.
const IPBAN_PREFIX: &str = "IPBan_";

/// Whether a rule event is IPBan itself changing another of its rules (an
/// allow-list): `RuleName` once, starting `IPBan_`, `ModifyingApplication`
/// once, exactly the configured `application`, and `RuleId` once and
/// non-empty, so the threat names one real rule. Checked after
/// [`ipban_block_rule`]. The store decides whether its property hash was
/// seen before for that rule (`crate::ledger`); a defect `RuleId` stays an
/// ordinary rule event, so malformed events never share that memory.
pub(crate) fn ipban_rule(fields: Fields<'_>, application: &str) -> bool {
    fields.one("RuleId").is_ok_and(|r| !r.is_empty())
        && fields
            .one("RuleName")
            .is_ok_and(|n| n.starts_with(IPBAN_PREFIX))
        && fields
            .one("ModifyingApplication")
            .is_ok_and(|a| a == application)
}

/// The service host the Windows Firewall service's rule writes report. A
/// configured IPBan path may not name it (ASCII case-insensitively), so
/// the IPBan and Windows service rules never claim the same writer.
pub(crate) const SVCHOST: &str = "C:\\Windows\\System32\\svchost.exe";
/// The one service SID seen adding and deleting Windows' own per-app and
/// per-session rules on every enrolled server (AppContainer, Edge, Office
/// add-ins, Acrobat, the font driver host) and never changing a rule.
const FIREWALL_SERVICE_SID: &str = "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052";

/// Whether a rule event is that service adding or deleting a rule (owner's
/// ruling, 2026-12-15, after about 200 a day on one RDP server): an add or
/// a delete, `RuleId` once and non-empty, `ModifyingApplication` once and
/// exactly svchost, `ModifyingUser` once and exactly that SID, whatever the
/// rule's name or scope. It proves who wrote the rule, not what the rule
/// is. A change is never this, and any other actor (an installer or `netsh`
/// reports its own process) still warns.
pub(crate) fn windows_service_rule(operation: RuleOperation, fields: Fields<'_>) -> bool {
    matches!(operation, RuleOperation::Added | RuleOperation::Deleted)
        && fields.one("RuleId").is_ok_and(|r| !r.is_empty())
        && fields
            .one("ModifyingApplication")
            .is_ok_and(|a| a == SVCHOST)
        && fields
            .one("ModifyingUser")
            .is_ok_and(|u| u == FIREWALL_SERVICE_SID)
}

/// The names Edge's mDNS rule has been reported under; the ticket's
/// wording may have dropped the parentheses Windows shows.
const EDGE_MDNS_NAMES: [&str; 2] = ["Microsoft Edge (mDNS-In)", "Microsoft Edge mDNS-In"];
/// The folder Edge Update runs Edge's installer from, by component.
const EDGE_INSTALL: [&str; 5] = [
    "C:",
    "Program Files (x86)",
    "Microsoft",
    "EdgeUpdate",
    "Install",
];
/// The local system account.
pub(crate) const SYSTEM_SID: &str = "S-1-5-18";

/// Whether a rule event is Edge's installer adding Edge's mDNS rule (seen
/// once per server overnight, kvakk#11): an add (never a change or a
/// delete), `ModifyingUser` once and exactly SYSTEM, `ModifyingApplication`
/// once and a `setup.exe` at least one folder below Edge Update's
/// `Install` folder (components compared ASCII case-insensitively, none
/// empty, `.` or `..`), `RuleName` once and exactly one of
/// [`EDGE_MDNS_NAMES`], `RuleId` once and non-empty, and `LocalPorts`
/// once and exactly `5353`. Direction, protocol, action, remote addresses
/// and profiles are not checked, since their encodings were not seen in a
/// stored event: such an add counts whatever they say. Matched from the
/// report alone, not a stored event; one that does not match falls through
/// to the other rule classifiers.
pub(crate) fn edge_mdns_rule(operation: RuleOperation, fields: Fields<'_>) -> bool {
    let writer = |a: &str| {
        below(a, &EDGE_INSTALL).is_some_and(|n| n > 1)
            && a.rsplit('\\')
                .next()
                .is_some_and(|f| f.eq_ignore_ascii_case("setup.exe"))
    };
    operation == RuleOperation::Added
        && fields.one("ModifyingUser").is_ok_and(|u| u == SYSTEM_SID)
        && fields.one("ModifyingApplication").is_ok_and(writer)
        && fields
            .one("RuleName")
            .is_ok_and(|n| EDGE_MDNS_NAMES.contains(&n))
        && fields.one("RuleId").is_ok_and(|r| !r.is_empty())
        && fields.one("LocalPorts").is_ok_and(|p| p == "5353")
}

/// How many components `path` has below `folder`, each compared ASCII
/// case-insensitively; `None` unless `path` starts with every component of
/// `folder` and no component of it is empty, `.` or `..` or holds a `/`,
/// which Windows also reads as a separator (kvakk#21).
fn below(path: &str, folder: &[&str]) -> Option<usize> {
    let parts: Vec<&str> = path.split('\\').collect();
    let well_formed = parts.len() > folder.len()
        && parts
            .iter()
            .all(|p| !matches!(*p, "" | "." | "..") && !p.contains('/'))
        && parts
            .iter()
            .zip(folder)
            .all(|(p, f)| p.eq_ignore_ascii_case(f));
    well_formed.then(|| parts.len() - folder.len())
}

/// Whether `path` is a program that only an administrator can have put where
/// it is and that installs or updates others: Windows Installer, or a program
/// in a Program Files folder. A path is no signature: it decides how long a
/// warning may wait (`crate::firewall`), never that there is none.
pub(crate) fn installed_program(path: &str) -> bool {
    [
        ["C:", "Program Files"].as_slice(),
        ["C:", "Program Files (x86)"].as_slice(),
        ["C:", "Windows", "System32", "msiexec.exe"].as_slice(),
        ["C:", "Windows", "SysWOW64", "msiexec.exe"].as_slice(),
    ]
    .iter()
    .any(|known| match known.split_last() {
        Some((exe, folder)) if exe.eq_ignore_ascii_case("msiexec.exe") => {
            below(path, folder) == Some(1)
                && path
                    .rsplit('\\')
                    .next()
                    .is_some_and(|f| f.eq_ignore_ascii_case(exe))
        }
        _ => below(path, known).is_some(),
    })
}

/// A browser whose updater, as SYSTEM, rewrites the browser's own firewall
/// rules when it installs a new version (kvakk#17).
struct Browser {
    /// The folder the updater runs the browser's installer from.
    updater: &'static [&'static str],
    /// The folders the browser's program is installed in.
    programs: &'static [&'static [&'static str]],
}

/// The browsers whose updaters' rule writes are counted. Brave's was seen
/// changing, deleting and adding its mDNS rule in one update; Edge Update
/// is the updater [`edge_mdns_rule`] was written for; Google Update is the
/// updater Brave's is built from, with the same folder layout. Chrome may
/// sit in either Program Files folder, by when it was first installed.
const BROWSERS: [Browser; 3] = [
    Browser {
        updater: &[
            "C:",
            "Program Files (x86)",
            "BraveSoftware",
            "Update",
            "Install",
        ],
        programs: &[&[
            "C:",
            "Program Files",
            "BraveSoftware",
            "Brave-Browser",
            "Application",
        ]],
    },
    Browser {
        updater: &["C:", "Program Files (x86)", "Google", "Update", "Install"],
        programs: &[
            &["C:", "Program Files", "Google", "Chrome", "Application"],
            &[
                "C:",
                "Program Files (x86)",
                "Google",
                "Chrome",
                "Application",
            ],
        ],
    },
    Browser {
        updater: &EDGE_INSTALL,
        programs: &[&[
            "C:",
            "Program Files (x86)",
            "Microsoft",
            "Edge",
            "Application",
        ]],
    },
];

/// Whether a rule event is a browser's updater rewriting that browser's
/// own rule (kvakk#17): `ModifyingUser` once and
/// exactly SYSTEM; `ModifyingApplication` once and at least one folder
/// below a [`BROWSERS`] updater's folder (whatever its file name, which
/// was not seen whole); `RuleId` once and non-empty; and for an add or a
/// change, `ApplicationPath` once and below one of that same browser's
/// program folders, so the updater writing a rule for any other program
/// warns. A delete carries only the rule's name and ID, so for a delete
/// the writer is the whole match. Ports, addresses and action are not
/// checked: the owner ruled the browser's own program the boundary.
pub(crate) fn browser_updater_rule(operation: RuleOperation, fields: Fields<'_>) -> bool {
    if !fields.one("ModifyingUser").is_ok_and(|u| u == SYSTEM_SID)
        || !fields.one("RuleId").is_ok_and(|r| !r.is_empty())
    {
        return false;
    }
    let Ok(writer) = fields.one("ModifyingApplication") else {
        return false;
    };
    let Some(browser) = BROWSERS
        .iter()
        .find(|b| below(writer, b.updater).is_some_and(|n| n > 1))
    else {
        return false;
    };
    operation == RuleOperation::Deleted
        || fields
            .one("ApplicationPath")
            .is_ok_and(|p| browser.programs.iter().any(|f| below(p, f).is_some()))
}

/// The folder Windows installs packaged apps in, by component.
const WINDOWS_APPS: [&str; 3] = ["C:", "Program Files", "WindowsApps"];

/// A packaged app whose rules are added by `svchost.exe` as SYSTEM, by
/// its package folder name: `<name>_<version>_<arch>__<publisher id>`.
struct Package {
    name: &'static str,
    arch: &'static str,
    publisher: &'static str,
}

/// The packages whose rule adds are counted. Teams was seen adding eight
/// rules on every update on each RDP server (kvakk#21), x64 only.
const PACKAGES: [Package; 1] = [Package {
    name: "MSTeams",
    arch: "x64",
    publisher: "8wekyb3d8bbwe",
}];

/// Whether `folder` is `package`'s folder for some version: its name, `_`,
/// four `.`-separated ASCII decimal groups each at most 65535, `_`, its
/// architecture, an empty resource ID and its publisher ID, compared ASCII
/// case-insensitively.
fn package_folder(folder: &str, package: &Package) -> bool {
    let mut parts = folder.split('_');
    let (Some(name), Some(version), Some(arch), Some(""), Some(publisher), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let groups: Vec<&str> = version.split('.').collect();
    name.eq_ignore_ascii_case(package.name)
        && arch.eq_ignore_ascii_case(package.arch)
        && publisher.eq_ignore_ascii_case(package.publisher)
        && groups.len() == 4
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_digit()) && g.parse::<u16>().is_ok())
}

/// Whether `name` is an ordinary Windows file or folder name: no control
/// character, none of `<>:"/\|?*`, not ending in `.` or a space, and not a
/// reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM` or `LPT` and
/// a digit `1` to `9` or a superscript one, two or three, U+00B9, U+00B2
/// or U+00B3), with or without an extension.
fn ordinary_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let port = |rest: &str| {
        let mut c = rest.chars();
        matches!(
            (c.next(), c.next()),
            (Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
        )
    };
    let reserved = ["CON", "PRN", "AUX", "NUL"]
        .iter()
        .any(|r| stem.eq_ignore_ascii_case(r))
        || ["COM", "LPT"].iter().any(|p| {
            stem.get(..3).is_some_and(|s| s.eq_ignore_ascii_case(p))
                && stem.get(3..).is_some_and(port)
        });
    !name.is_empty()
        && !reserved
        && !name.ends_with(['.', ' '])
        && !name
            .chars()
            .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
}

/// Whether a rule event is `svchost.exe`, as SYSTEM, adding a rule for a
/// program inside a [`PACKAGES`] package (kvakk#21, owner's ruling): an add
/// (never a change or a delete), `ModifyingApplication` once and exactly
/// [`SVCHOST`], `ModifyingUser` once and exactly SYSTEM, `RuleId` once and
/// non-empty, and `ApplicationPath` once, below [`WINDOWS_APPS`] in a
/// [`package_folder`], with at least one [`ordinary_name`] below that. The
/// event does not name the service svchost hosts, so this proves neither an
/// updater nor an update: any SYSTEM service in svchost adding a rule for a
/// program in the package counts. Ports, addresses and action are not
/// checked: the package's own program is the boundary.
pub(crate) fn package_rule(operation: RuleOperation, fields: Fields<'_>) -> bool {
    let program = |p: &str| {
        below(p, &WINDOWS_APPS).is_some_and(|n| n > 1) && {
            let rest: Vec<&str> = p.split('\\').skip(WINDOWS_APPS.len()).collect();
            rest.first()
                .is_some_and(|f| PACKAGES.iter().any(|k| package_folder(f, k)))
                && rest[1..].iter().all(|n| ordinary_name(n))
        }
    };
    operation == RuleOperation::Added
        && fields
            .one("ModifyingApplication")
            .is_ok_and(|a| a == SVCHOST)
        && fields.one("ModifyingUser").is_ok_and(|u| u == SYSTEM_SID)
        && fields.one("RuleId").is_ok_and(|r| !r.is_empty())
        && fields.one("ApplicationPath").is_ok_and(program)
}

/// The Click-to-Run roots Microsoft 365 Apps installs in, by component:
/// 64-bit Office (seen, kvakk#24) and 32-bit Office on 64-bit Windows,
/// which has the same layout below its root.
const OFFICE_ROOTS: [[&str; 4]; 2] = [
    ["C:", "Program Files", "Microsoft Office", "root"],
    ["C:", "Program Files (x86)", "Microsoft Office", "root"],
];

/// Office's Integrator below an [`OFFICE_ROOTS`] root, by component.
const OFFICE_INTEGRATOR: [&str; 2] = ["Integration", "Integrator.exe"];

/// Whether a rule event is Office's Integrator, as SYSTEM, adding or
/// changing a rule for a program inside its own Office root (kvakk#24,
/// owner's ruling): it re-registers Office's rules on every Office update.
/// An add or a change (never a delete, which names no program),
/// `ModifyingUser` once and exactly SYSTEM, `RuleId` once
/// and non-empty, `ModifyingApplication` once and exactly
/// [`OFFICE_INTEGRATOR`] below a root, and `ApplicationPath` once, below
/// that same root with every component below it an [`ordinary_name`].
/// Components compare ASCII case-insensitively, as [`below`] reads them. A
/// change is judged by the rule it leaves: what it allowed before is not in
/// the event. Ports, addresses and action are not checked: Office's own
/// program is the boundary, as for browsers.
pub(crate) fn office_rule(operation: RuleOperation, fields: Fields<'_>) -> bool {
    if !matches!(operation, RuleOperation::Added | RuleOperation::Changed)
        || !fields.one("ModifyingUser").is_ok_and(|u| u == SYSTEM_SID)
        || !fields.one("RuleId").is_ok_and(|r| !r.is_empty())
    {
        return false;
    }
    let (Ok(writer), Ok(program)) = (
        fields.one("ModifyingApplication"),
        fields.one("ApplicationPath"),
    ) else {
        return false;
    };
    OFFICE_ROOTS.iter().any(|root| {
        below(writer, root) == Some(OFFICE_INTEGRATOR.len())
            && writer
                .split('\\')
                .skip(root.len())
                .zip(OFFICE_INTEGRATOR)
                .all(|(p, e)| p.eq_ignore_ascii_case(e))
            && below(program, root).is_some()
            && program.split('\\').skip(root.len()).all(ordinary_name)
    })
}

/// What one firewall rule event says about whether a rule ID is a
/// [`PACKAGES`] package's own (kvakk#27). A delete names no program, so
/// the ledger links it to the package by its `RuleId` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleEvidence {
    /// A [`package_rule`] add of no [`FirewallFamily`]: the ID is the
    /// package's, unless something else ever named it.
    Package,
    /// Any other add, and any change: the ID is never the package's again.
    Taint,
    /// A delete by `svchost.exe` as SYSTEM: counted when the ID is the
    /// package's, if the history may count the event at all.
    Delete,
}

/// A rule event's [`RuleEvidence`] and the `RuleId` it is about, which must
/// be present once and non-empty. A delete by any other writer or user, an
/// event about no one rule, and one without one `RuleId` give none.
///
/// In the order the rules judge in: an add of a family is no package's even
/// where [`package_rule`] matches it.
pub(crate) fn package_evidence(
    operation: FirewallOperation,
    fields: Fields<'_>,
) -> Option<(&str, RuleEvidence)> {
    let FirewallOperation::Rule(operation) = operation else {
        return None;
    };
    let rule = fields.one("RuleId").ok().filter(|r| !r.is_empty())?;
    let evidence = match operation {
        RuleOperation::Added
            if FirewallFamily::of(operation, fields).is_none()
                && package_rule(operation, fields) =>
        {
            RuleEvidence::Package
        }
        RuleOperation::Added | RuleOperation::Changed => RuleEvidence::Taint,
        RuleOperation::Deleted
            if fields
                .one("ModifyingApplication")
                .is_ok_and(|a| a == SVCHOST)
                && fields.one("ModifyingUser").is_ok_and(|u| u == SYSTEM_SID) =>
        {
            RuleEvidence::Delete
        }
        RuleOperation::Deleted => return None,
    };
    Some((rule, evidence))
}

/// The operation reported by a recognised Windows Firewall event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirewallOperation {
    /// A setting of one or more profiles changed.
    Profile,
    /// A setting that belongs to no profile changed, or the profile in use
    /// did ([`network_profile`]).
    Global,
    /// One rule, which the event names.
    Rule(RuleOperation),
    /// Every rule of one store deleted at once. It names none of them.
    AllDeleted,
    /// The whole firewall put back to its defaults. It names no rule either.
    Reset,
}

/// What a rule event did to its rule. A rule on what counts that asks this
/// cannot be asked about an event that is about no one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleOperation {
    Added,
    Changed,
    Deleted,
}

/// What an alert shows of a global setting change, a store's deletion and a
/// reset, and what tells their R5 buckets apart: who did it too, since
/// nothing else says it was another program the second time.
pub(crate) const GLOBAL_FIELDS: [&str; 5] = [
    "SettingType",
    "SettingValue",
    "SettingValueDisplay",
    "ModifyingUser",
    "ModifyingApplication",
];
pub(crate) const STORE_FIELDS: [&str; 3] = ["Store Type", "ModifyingUser", "ModifyingApplication"];
pub(crate) const RESET_FIELDS: [&str; 2] = ["ModifyingUser", "ModifyingApplication"];

/// The store the Windows Firewall service empties by itself. No list of
/// Microsoft's names it.
const SERVICE_STORE: &str = "12";

/// Whether a [`FirewallOperation::AllDeleted`] is the Windows Firewall
/// service emptying its own store: `Store Type` once and exactly
/// [`SERVICE_STORE`], `ModifyingApplication` once and exactly svchost,
/// `ModifyingUser` once and exactly that service's SID. Published logs of
/// Windows 11 hold one at every start of the service and at every Group
/// Policy refresh, each just before a Tenant Restrictions update, and no
/// other deletion of all rules. In them, rules reported before one are changed
/// or deleted one by one after it. So kvakk assumes that it leaves the rules
/// it remembers alone ([`crate::firewall`]); were one gone after all, this
/// relies on an add being reported before the rule's next change or delete,
/// which replaces what was known. The same service emptying another store, or
/// another writer this one, warns.
pub(crate) fn service_store_cleared(fields: Fields<'_>) -> bool {
    fields.one("Store Type") == Ok(SERVICE_STORE)
        && fields.one("ModifyingApplication") == Ok(SVCHOST)
        && fields.one("ModifyingUser") == Ok(FIREWALL_SERVICE_SID)
}

/// The `SettingType` of the profile in use, among the global settings.
const CURRENT_PROFILE: &str = "2";

/// Whether a [`FirewallOperation::Global`] says only that the profile in use
/// is another: `SettingType` once and exactly [`CURRENT_PROFILE`],
/// `ModifyingUser` once and exactly the Windows Firewall service's SID. It
/// writes one when a network comes or goes. `ModifyingApplication` is empty in
/// every one in the published logs, and is not asked: a switch by hand that is
/// reported with those two fields is stored only too, whatever it names.
pub(crate) fn network_profile(fields: Fields<'_>) -> bool {
    fields.one("SettingType") == Ok(CURRENT_PROFILE)
        && fields.one("ModifyingUser") == Ok(FIREWALL_SERVICE_SID)
}

impl FirewallOperation {
    /// Windows gave each operation new numbers over time. A later one reports
    /// the fields of the first, and 2082, like the later rule numbers, an
    /// `ErrorCode` too, which kvakk neither judges nor shows.
    ///
    /// The sender leaves out 2008 (Group Policy applied, no change named)
    /// and 2088 to 2092, 2101 and 2102 (the separate Hyper-V firewall).
    /// MDM rollbacks (2108 to 2110) also go unseen. Undoing a delete gives
    /// only the restored rule's name, without the ID an ordinary add gives.
    /// Our history can be stale after a rollback.
    /// Connection security (IPsec) rules have their own unread channel.
    pub(crate) const fn from_id(id: u64) -> Option<Self> {
        match id {
            2002 | 2083 => Some(Self::Global),
            2003 | 2082 => Some(Self::Profile),
            2004 | 2071 | 2097 => Some(Self::Rule(RuleOperation::Added)),
            2005 | 2073 | 2099 => Some(Self::Rule(RuleOperation::Changed)),
            2006 | 2052 => Some(Self::Rule(RuleOperation::Deleted)),
            2032 | 2060 => Some(Self::Reset),
            2033 | 2059 => Some(Self::AllDeleted),
            _ => None,
        }
    }

    pub(crate) const fn description(self) -> &'static str {
        match self {
            Self::Profile => "firewall profile setting changed",
            Self::Global => "firewall global setting changed",
            Self::Rule(RuleOperation::Added) => "firewall rule added",
            Self::Rule(RuleOperation::Changed) => "firewall rule changed",
            Self::Rule(RuleOperation::Deleted) => "firewall rule deleted",
            Self::AllDeleted => "all rules of a firewall store deleted",
            Self::Reset => "firewall reset to its defaults",
        }
    }

    /// The provider's own name for a number one of its events holds in
    /// `field`, for the reader; `None` for one its list does not have.
    pub(crate) fn number_name(self, field: &str, value: &str) -> Option<&'static str> {
        Some(match (self, field, value) {
            (Self::AllDeleted, "Store Type", "1") => "Group Policy result",
            (Self::AllDeleted, "Store Type", "2") => "local",
            (Self::AllDeleted, "Store Type", "3") => "service hardening, static",
            (Self::AllDeleted, "Store Type", "4") => "service hardening, configurable",
            (Self::AllDeleted, "Store Type", "5") => "dynamic",
            (Self::AllDeleted, "Store Type", "6") => "Group Policy",
            (Self::AllDeleted, "Store Type", "11") => "MDM",
            (Self::Global, "SettingType", "2") => "current profile",
            (Self::Global, "SettingType", "3") => "disable stateful FTP",
            (Self::Global, "SettingType", "4") => "disable stateful PPTP, ignored",
            (Self::Global, "SettingType", "5") => "IPsec SA idle time",
            (Self::Global, "SettingType", "6") => "IPsec preshared key encoding",
            (Self::Global, "SettingType", "7") => "IPsec exempt",
            (Self::Global, "SettingType", "8") => "IPsec CRL check",
            (Self::Global, "SettingType", "9") => "IPsec through NAT",
            (Self::Global, "SettingType", "10") => "policy version",
            (Self::Global, "SettingType", "11") => "binary version supported",
            (Self::Global, "SettingType", "12") => "remote machine authorization list",
            (Self::Global, "SettingType", "13") => "remote user authorization list",
            _ => return None,
        })
    }

    /// The rule ID and hash of its reported properties, or for an event
    /// about no one rule, what it reports of the setting, store or reset.
    pub(crate) fn threat(self, fields: Fields<'_>) -> String {
        match self {
            Self::Profile => return format!("profile {}", encoded(fields, &PROFILE_FIELDS)),
            Self::Global => return format!("global {}", encoded(fields, &GLOBAL_FIELDS)),
            Self::AllDeleted => return format!("store {}", encoded(fields, &STORE_FIELDS)),
            Self::Reset => return format!("reset {}", encoded(fields, &RESET_FIELDS)),
            Self::Rule(_) => {}
        }
        let rule = match one(fields, "RuleId", "") {
            Ok(r) => r,
            Err(e) => return e,
        };
        // Include properties added by newer Windows schemas. Sort distinct
        // names independently of XML order and preserve repeated values in order.
        let mut properties: Vec<_> = fields
            .0
            .iter()
            .copied()
            .filter(|(name, _)| firewall_rule_property(name))
            .collect();
        properties.sort_by_key(|&(name, _)| name);
        let encoded = serde_json::json!(properties).to_string();
        let digest = Sha256::digest(encoded.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        format!("rule {rule} {hex}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RT: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring";
    const EX: &str =
        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\work";

    fn judge(old: &str, new: &str) -> Change {
        defender_change(Fields(&[("Old Value", old), ("New Value", new)]))
    }

    #[test]
    fn a_value_that_disables_is_never_bookkeeping() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender";
        let is = |old: &str, new: &str| matches!(judge(old, new), Change::Bookkeeping(_));
        // Even in a listed subtree, in any case.
        for name in [
            "Features\\EcsConfigs\\MpDisableEngineControlledResolveVidX",
            "Features\\EcsConfigs\\mpdisableSomething",
            "Features\\Controls\\MpDisableEngineControlledResolveVid",
            "Diagnostics\\EcsConfigs\\MpDisableEngineControlledResolveVid",
        ] {
            let k = format!("{WD}\\{name}");
            assert!(!is(&format!("{k} = 0x0"), &format!("{k} = 0x1")), "{name}");
            assert!(!is("", &format!("{k} = 0x1")), "{name}");
        }
    }

    #[test]
    fn microsofts_cloud_resolve_switch_is_bookkeeping() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender";
        let is = |old: &str, new: &str| matches!(judge(old, new), Change::Bookkeeping(_));
        for name in [
            "Features\\EcsConfigs\\MpDisableEngineControlledResolveVid",
            "features\\ecsconfigs\\mpdisableenginecontrolledresolvevid",
        ] {
            let k = format!("{WD}\\{name}");
            assert!(is("", &format!("{k} = 0x1")), "{name}");
            assert!(is(&format!("{k} = 0x0"), &format!("{k} = 0x1")), "{name}");
            assert!(is(&format!("{k} = 0x1"), ""), "{name}");
        }
        // Under the policy root it is not Defender's own value.
        let policy = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Features\\EcsConfigs\\MpDisableEngineControlledResolveVid";
        assert!(!is("", &format!("{policy} = 0x1")));
    }

    #[test]
    fn the_network_sensor_flag_set_as_the_hosts_write_it() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender";
        let k = format!("{WD}\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor");
        let default = "Default\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor";
        let set = format!("{k} = 0x1");
        // As captured: an old `Default\` side, the new by its full key.
        assert!(update_flag(&format!("{default} = 0x0"), &set));
        assert!(update_flag("", &set));
        assert!(update_flag(&format!("{k} = 0x0"), &set));
        assert!(update_flag(
            "",
            &format!("{} = 0x1", k.to_ascii_lowercase())
        ));
        // Judged on its own it is an ordinary warning, never bookkeeping.
        assert!(matches!(
            judge(&format!("{default} = 0x0"), &set),
            Change::Changed(_)
        ));
        // A clear, a zero, a `Default\` new side, a policy key, another old
        // value or data that is no number is not the set.
        assert!(!update_flag(&set, ""));
        assert!(!update_flag(&set, &format!("{default} = 0x0")));
        assert!(!update_flag("", &format!("{k} = 0x0")));
        assert!(!update_flag("", &format!("{default} = 0x1")));
        let policy = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\NIS\\Consumers\\IPS\\DisableBmNetworkSensor";
        assert!(!update_flag("", &format!("{policy} = 0x1")));
        assert!(!update_flag(&format!("{WD}\\NIS\\Other = 0x0"), &set));
        assert!(!update_flag("", &format!("{k} = on")));
        assert!(!update_flag(
            "",
            &format!("{WD}\\NIS\\Consumers\\IPS\\Other = 0x1")
        ));
    }

    #[test]
    fn a_default_side_is_the_same_value_as_its_full_key() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender";
        let weak = |old: &str, new: &str| matches!(judge(old, new), Change::Weakened(_));
        // A parent-dependent control is still a control under `Default\`.
        let allow = format!("{WD}\\Policy Manager\\AllowRealtimeMonitoring");
        assert!(weak(
            &format!("{allow} = 0x1"),
            "Default\\Policy Manager\\AllowRealtimeMonitoring = 0x0"
        ));
        assert!(!weak(
            &format!("{allow} = 0x0"),
            "Default\\Policy Manager\\AllowRealtimeMonitoring = 0x1"
        ));
        // A flip to the default is judged on the data it carries, not as a
        // removal: a safe default warns.
        let rt = format!("{WD}\\Real-Time Protection\\DisableRealtimeMonitoring");
        assert!(!weak(
            &format!("{rt} = 0x0"),
            "Default\\Real-Time Protection\\DisableRealtimeMonitoring = 0x0"
        ));
        // The old data counts across the forms for a relative rule.
        let level = format!("{WD}\\MpEngine\\MpCloudBlockLevel");
        assert!(weak(
            &format!("{level} = 0x4"),
            "Default\\MpEngine\\MpCloudBlockLevel = 0x2"
        ));
        assert!(weak(
            "Default\\MpEngine\\MpCloudBlockLevel = 0x4",
            &format!("{level} = 0x2")
        ));
        assert!(!weak(
            "Default\\MpEngine\\MpCloudBlockLevel = 0x2",
            &format!("{level} = 0x4")
        ));
        // A managed list compares entries across the forms.
        let paths = format!("{WD}\\Policy Manager\\ExcludedPaths");
        assert!(!weak(
            "Default\\Policy Manager\\ExcludedPaths = C:\\a|C:\\b",
            &format!("{paths} = C:\\a")
        ));
        assert!(weak(
            "Default\\Policy Manager\\ExcludedPaths = C:\\a",
            &format!("{paths} = C:\\a|C:\\b")
        ));
        // An exclusion entry is never matched across the forms: its data is
        // a placeholder, so either direction alerts.
        let entry = format!("{WD}\\Exclusions\\Paths\\C:\\work");
        assert!(weak(
            "Default\\Exclusions\\Paths\\C:\\work = 0x0",
            &format!("{entry} = 0x0")
        ));
        assert!(weak(
            &format!("{entry} = 0x0"),
            "Default\\Exclusions\\Paths\\C:\\work = 0x0"
        ));
        assert!(matches!(
            display_side("Default\\Exclusions\\Paths\\C:\\work = 0x0"),
            Some((_, DataKind::Entry))
        ));
        // The policy root is another value.
        assert_eq!(
            form(
                "Default\\MpEngine\\MpCloudBlockLevel",
                "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\MpEngine\\MpCloudBlockLevel"
            ),
            Form::Other
        );
        // Cuts that disagree once the alias applies are unreadable.
        assert!(matches!(
            judge(
                "",
                "Default\\Policy Manager\\AllowRealtimeMonitoring = 0 = x"
            ),
            Change::Unreadable(_)
        ));
        // A key that is only the prefix's component reads as an ordinary value.
        assert!(matches!(judge("", "Default = 0x1"), Change::Changed(_)));
    }

    #[test]
    fn defender_bookkeeping_as_the_hosts_write_it() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender";
        let is = |old: &str, new: &str| matches!(judge(old, new), Change::Bookkeeping(_));
        // Every listed value, full key on both sides, any ASCII case.
        for name in [
            "CoreService\\WdConfigHash",
            "UX Configuration\\ToastOrSsoTrigger",
            "Diagnostics\\InitializingComponentProgress",
            "Diagnostics\\CleanupComponentProgress",
            "ServiceStartStates",
            "IsServiceRunning",
            "Features\\EcsConfigs\\ETag\\Tag",
            "SpyNet\\LastMAPSFailureTimeString",
        ] {
            let k = format!("{WD}\\{name}");
            assert!(is(&format!("{k} = 0x0"), &format!("{k} = 0x1")), "{name}");
            let lower = k.to_ascii_lowercase();
            assert!(
                is(&format!("{k} = 0x0"), &format!("{lower} = 0x1")),
                "{name}"
            );
        }
        // A value flipping to and from its built-in default, which Defender
        // names `Default\` and the value's path below its root.
        let running = format!("{WD}\\IsServiceRunning");
        assert!(is(
            "Default\\IsServiceRunning = 0x0",
            &format!("{running} = 0x1")
        ));
        assert!(is(
            &format!("{running} = 0x1"),
            "Default\\IsServiceRunning = 0x0"
        ));
        let states = format!("{WD}\\ServiceStartStates");
        assert!(is(
            "Default\\ServiceStartStates = 0x0",
            &format!("{states} = 0x3")
        ));
        let candidate = format!("{WD}\\Diagnostics\\LastKnownGoodPlatformCandidate");
        let folder = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1.2-0";
        assert!(is(
            "Default\\Diagnostics\\LastKnownGoodPlatformCandidate = ",
            &format!("{candidate} = {folder}")
        ));
        assert!(is(
            &format!("{candidate} = {folder}"),
            "Default\\Diagnostics\\LastKnownGoodPlatformCandidate = "
        ));
        assert!(is(
            "Default\\ProductAppDataPath = C:\\x",
            &format!("{WD}\\ProductAppDataPath = C:\\y")
        ));
        // Whole subtrees: diagnostics, feature controls, cloud configuration.
        for name in [
            "Diagnostics\\Other",
            "Features\\Controls\\123",
            "Features\\EcsConfigs\\SomeCloudValue",
        ] {
            let k = format!("{WD}\\{name}");
            assert!(is(&format!("{k} = 0x0"), &format!("{k} = 0x1")), "{name}");
            // Added and removed, as Defender does at start.
            assert!(is("", &format!("{k} = 0x1")), "{name}");
            assert!(is(&format!("{k} = 0x1"), ""), "{name}");
        }
        // Creations and removals of listed values.
        assert!(is("", &format!("{running} = 0x1")));
        assert!(is(&format!("{running} = 0x1"), ""));
        // Two Default sides, or a Default side naming another path, are not
        // evidence.
        assert!(!is(
            "Default\\IsServiceRunning = 0x0",
            "Default\\IsServiceRunning = 0x1"
        ));
        assert!(!is("", "Default\\IsServiceRunning = 0x1"));
        let tag = format!("{WD}\\Features\\EcsConfigs\\ETag\\Tag");
        assert!(!is("Default\\Tag = 0x0", &format!("{tag} = 0x1")));
        // Unlisted: the same leaf elsewhere, a subtree root itself, the
        // policy root, a parent of a listed subtree.
        let elsewhere = format!("{WD}\\Other\\IsServiceRunning");
        assert!(!is(
            &format!("{elsewhere} = 0x0"),
            &format!("{elsewhere} = 0x1")
        ));
        assert!(!is("", &format!("{WD}\\Diagnostics\\ = 0x1")));
        let policy = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Features\\Controls\\1";
        assert!(!is("", &format!("{policy} = 0x1")));
        assert!(!is("", &format!("{WD}\\Features\\Other = 0x1")));
        // Between two listed values: judged as before.
        assert!(!is(&format!("{running} = 0x0"), &format!("{states} = 0x0")));
        // Tamper Protection sits under Features but is a control.
        assert!(matches!(
            judge(
                &format!("{WD}\\Features\\TamperProtection = 0x5"),
                &format!("{WD}\\Features\\TamperProtection = 0x0")
            ),
            Change::Weakened(_)
        ));
        // A protective control under Default\ is still judged.
        assert!(matches!(
            judge(
                "Default\\DisableRealtimeMonitoring = 0x0",
                &format!("{WD}\\Real-Time Protection\\DisableRealtimeMonitoring = 0x1")
            ),
            Change::Weakened(_)
        ));
        // An exclusion entry ending in a listed leaf is still an exclusion.
        assert!(matches!(
            judge("", &format!("{WD}\\Exclusions\\Paths\\C:\\x\\Tag = 0x0")),
            Change::Weakened(_)
        ));
    }

    #[test]
    fn a_platform_install_location_is_a_platform_update() {
        let key = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\InstallLocation";
        let at = |v: &str| {
            format!("{key} = C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\{v}\\")
        };
        assert_eq!(
            judge(&at("4.18.1.2-0"), &at("4.18.3.4-0")),
            Change::PlatformUpdate("4.18.3.4-0".to_owned())
        );
        assert_eq!(
            judge("", &at("4.18.3.4-0")),
            Change::PlatformUpdate("4.18.3.4-0".to_owned())
        );
        // Not a version folder: housekeeping, never a version.
        assert!(matches!(
            judge(
                "",
                &format!("{key} = C:\\Program Files\\Windows Defender\\")
            ),
            Change::Bookkeeping(_)
        ));
        for invalid in [
            "latest", "4", "4.", ".18", "4..18", "4.18-", "4.18--", "4.18-1.2", "4.18-1-2",
            "4.18-x",
        ] {
            assert!(
                matches!(judge("", &at(invalid)), Change::Bookkeeping(_)),
                "{invalid}"
            );
        }
        let limit = format!("4.{}", "1".repeat(30));
        assert_eq!(
            judge("", &at(&limit)),
            Change::PlatformUpdate(limit.clone())
        );
        assert!(matches!(
            judge("", &at(&format!("{limit}0"))),
            Change::Bookkeeping(_)
        ));
        assert!(matches!(
            judge(&at("4.18.1.2-0"), ""),
            Change::Bookkeeping(_)
        ));
        assert_eq!(platform_version("x\\Platform\\4.18.1"), Some("4.18.1"));
        assert_eq!(platform_version("4.18.1"), None);
        assert_eq!(platform_version("x\\Other\\4.18.1"), None);
    }

    #[test]
    fn short_keys_drop_the_known_roots() {
        assert_eq!(
            short_key("HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Scan\\X"),
            ("", "Scan\\X")
        );
        assert_eq!(
            short_key("hklm\\software\\policies\\microsoft\\windows defender\\X"),
            ("policy ", "X")
        );
        assert_eq!(short_key("N/A\\Scan\\X"), ("", "N/A\\Scan\\X"));
    }

    #[test]
    fn tamper_protection_on_is_five_as_the_hosts_write_it() {
        // Seen on the hosts 2026-12-15: switching it on writes 0x0 to 0x5.
        let tp = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\TamperProtection";
        let (off, on) = (format!("{tp} = 0x0"), format!("{tp} = 0x5"));
        assert!(matches!(judge(&off, &on), Change::Strengthened(_)));
        assert!(matches!(judge(&on, &off), Change::Weakened(_)));
    }

    #[test]
    fn strengthening_counts_only_known_transitions_on_exact_paths() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\";
        const POL: &str = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\";
        const RULE: &str =
            "Windows Defender Exploit Guard\\ASR\\Rules\\d4f940ab-401b-4efc-aadc-ad5f3c50688a";
        let kind = |old: &str, new: &str| match judge(old, new) {
            Change::Strengthened(_) => "strong",
            Change::Weakened(_) => "weak",
            Change::Changed(_) => "changed",
            _ => "other",
        };
        let pair = |root: &str, rel: &str, from: &str, to: &str| {
            kind(
                &format!("{root}{rel} = {from}"),
                &format!("{root}{rel} = {to}"),
            )
        };
        // As seen: an ASR rule from audit to block, on either root, and
        // from off or warn.
        assert_eq!(pair(WD, RULE, "0x2", "0x1"), "strong");
        assert_eq!(pair(POL, RULE, "2", "1"), "strong");
        assert_eq!(pair(WD, RULE, "0", "1"), "strong");
        assert_eq!(pair(WD, RULE, "6", "1"), "strong");
        // The threat is the one any 5007 gets.
        assert_eq!(
            judge(&format!("{WD}{RULE} = 2"), &format!("{WD}{RULE} = 0x1")),
            Change::Strengthened(format!("{WD}{RULE} = 1").to_ascii_lowercase())
        );
        // An unknown old mode, a leaf that is no GUID, a lookalike parent.
        assert_eq!(pair(WD, RULE, "7", "1"), "changed");
        assert_eq!(
            pair(
                WD,
                "Windows Defender Exploit Guard\\ASR\\Rules\\x",
                "2",
                "1"
            ),
            "changed"
        );
        assert_eq!(
            pair(WD, &format!("Other\\{}", &RULE[31..]), "2", "1"),
            "changed"
        );
        // The reverse still weakens, and audit to warn is no strengthening.
        assert_eq!(pair(WD, RULE, "1", "2"), "weak");
        assert_eq!(pair(WD, RULE, "2", "6"), "weak");
        // Network protection and Controlled Folder Access, off or audit to
        // block; CFA's other modes keep warning.
        for rel in [
            "Windows Defender Exploit Guard\\Network Protection\\EnableNetworkProtection",
            "Windows Defender Exploit Guard\\Controlled Folder Access\\EnableControlledFolderAccess",
        ] {
            assert_eq!(pair(WD, rel, "2", "1"), "strong", "{rel}");
            assert_eq!(pair(POL, rel, "0", "1"), "strong", "{rel}");
            assert_eq!(pair(WD, rel, "3", "1"), "changed", "{rel}");
        }
        // The same leaf elsewhere is matched by name for weakening only.
        assert_eq!(
            pair(WD, "Other\\EnableNetworkProtection", "2", "1"),
            "changed"
        );
        // Tamper Protection on, by Defender's own root only.
        assert_eq!(pair(WD, "Features\\TamperProtection", "0", "5"), "strong");
        assert_eq!(pair(WD, "Features\\TamperProtection", "4", "5"), "changed");
        assert_eq!(pair(POL, "Features\\TamperProtection", "0", "5"), "changed");
        // Real-time protection back on, either root.
        let rt = "Real-Time Protection\\DisableRealtimeMonitoring";
        assert_eq!(pair(POL, rt, "1", "0"), "strong");
        assert_eq!(pair(WD, rt, "2", "0"), "changed");
        // Other table controls keep warning in either direction they do
        // not weaken: samples, cloud level, threat actions, other switches.
        assert_eq!(
            pair(WD, "SpyNet\\SubmitSamplesConsent", "0", "1"),
            "changed"
        );
        assert_eq!(pair(WD, "MpEngine\\MpCloudBlockLevel", "0", "2"), "changed");
        assert_eq!(
            pair(WD, "Threats\\ThreatIdDefaultAction\\1", "6", "2"),
            "changed"
        );
        assert_eq!(
            pair(WD, "Real-Time Protection\\DisableIOAVProtection", "1", "0"),
            "changed"
        );
        // A `Default\` side counts against the full key of its value; two
        // `Default\` sides, another value or a removal do not.
        let default = format!("Default\\{RULE}");
        assert_eq!(
            kind(&format!("{default} = 2"), &format!("{WD}{RULE} = 1")),
            "strong"
        );
        assert_eq!(
            kind(&format!("{WD}{RULE} = 2"), &format!("{default} = 1")),
            "strong"
        );
        assert_eq!(
            kind(&format!("{default} = 2"), &format!("{default} = 1")),
            "changed"
        );
        assert_eq!(
            kind(&format!("{POL}{RULE} = 2"), &format!("{WD}{RULE} = 1")),
            "changed"
        );
        assert_eq!(kind(&format!("{WD}{RULE} = 2"), ""), "changed");
        // Data that is no number keeps warning.
        assert_eq!(pair(WD, RULE, "audit", "1"), "changed");
    }

    #[test]
    fn audit_from_off_or_unset_strengthens_and_from_anything_else_weakens() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\";
        const POL: &str = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\";
        const RULE: &str =
            "Windows Defender Exploit Guard\\ASR\\Rules\\d4f940ab-401b-4efc-aadc-ad5f3c50688a";
        const NP: &str =
            "Windows Defender Exploit Guard\\Network Protection\\EnableNetworkProtection";
        let strong = |old: &str, new: &str| match judge(old, new) {
            Change::Strengthened(_) => true,
            Change::Weakened(_) => false,
            other => panic!("{old} to {new}: {other:?}"),
        };
        for rel in [RULE, NP] {
            let at = |root: &str, data: &str| format!("{root}{rel} = {data}");
            // Set where there was nothing, below Defender's own root.
            assert!(strong("", &at(WD, "0x2")), "{rel}");
            assert_eq!(
                judge("", &at(WD, "0x2")),
                Change::Strengthened(at(WD, "2").to_ascii_lowercase())
            );
            // A new policy value may override a local block.
            assert!(!strong("", &at(POL, "0x2")), "{rel}");
            // From off, on either root and across the `Default\` forms.
            assert!(strong(&at(WD, "0x0"), &at(WD, "0x2")), "{rel}");
            assert!(strong(&at(POL, "0"), &at(POL, "2")), "{rel}");
            assert!(strong(&at("Default\\", "0"), &at(WD, "2")), "{rel}");
            assert!(strong(&at(WD, "0"), &at("Default\\", "2")), "{rel}");
            // From block, warn, an unknown mode, no data or no number.
            for from in ["0x1", "6", "7", "", "off"] {
                assert!(!strong(&at(WD, from), &at(WD, "2")), "{rel} {from}");
            }
            assert!(!strong(&at("Default\\", "1"), &at(WD, "2")), "{rel}");
            // Another value on the old side is not an unset one.
            assert!(!strong(&at(POL, "0"), &at(WD, "2")), "{rel}");
            // Off, warn, an unknown mode, and a creation under `Default\`.
            assert!(!strong(&at(WD, "1"), &at(WD, "0")), "{rel}");
            for to in ["0", "6", "7", "audit"] {
                assert!(!strong("", &at(WD, to)), "{rel} {to}");
            }
            assert!(!strong("", &at("Default\\", "2")), "{rel}");
        }
        // Only the exact paths, a GUID leaf, and these two controls.
        for rel in [
            "Other\\EnableNetworkProtection",
            "Other\\ASR\\Rules\\d4f940ab-401b-4efc-aadc-ad5f3c50688a",
            "Windows Defender Exploit Guard\\ASR\\Rules\\x",
            "Windows Defender Exploit Guard\\Controlled Folder Access\\EnableControlledFolderAccess",
            "PUAProtection",
        ] {
            let new = format!("{WD}{rel} = 2");
            assert!(!strong("", &new), "{rel}");
            assert!(!strong(&format!("{WD}{rel} = 0"), &new), "{rel}");
        }
    }

    #[test]
    fn a_value_set_straight_to_its_strictest_strengthens() {
        const WD: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\";
        const POL: &str = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\";
        const DEF: &str = "Default\\";
        const EG: &str = "Windows Defender Exploit Guard\\";
        let rule = format!("{EG}ASR\\Rules\\d4f940ab-401b-4efc-aadc-ad5f3c50688a");
        let mode = format!("{EG}Network Protection\\EnableNetworkProtection");
        let switch = format!("{EG}Network Protection\\AllowNetworkProtectionOnWinServer");
        let kind = |old: &str, new: &str| match judge(old, new) {
            Change::Strengthened(_) => "strong",
            Change::Weakened(_) => "weak",
            Change::Changed(_) => "changed",
            other => panic!("{old} to {new}: {other:?}"),
        };
        for rel in [&rule, &mode, &switch] {
            let at = |root: &str, data: &str| format!("{root}{rel} = {data}");
            // Set where there was nothing, or from off, on either root; as
            // reported, from the built-in default too.
            for root in [WD, POL] {
                assert_eq!(kind("", &at(root, "0x1")), "strong", "{rel}");
                assert_eq!(kind(&at(root, "0"), &at(root, "1")), "strong", "{rel}");
            }
            assert_eq!(kind(&at(DEF, "0x0"), &at(WD, "0x1")), "strong", "{rel}");
            assert_eq!(
                judge("", &at(WD, "0x1")),
                Change::Strengthened(at(WD, "1").to_ascii_lowercase())
            );
            // Another value or unreadable data on the old side is not an
            // unset one, and a lone or paired `Default\` key names no root.
            assert_eq!(kind(&at(DEF, "0"), &at(POL, "1")), "changed", "{rel}");
            assert_eq!(kind(&at(WD, "0"), &at(POL, "1")), "changed", "{rel}");
            for from in ["", "off", "7"] {
                assert_eq!(kind(&at(WD, from), &at(WD, "1")), "changed", "{rel}");
            }
            assert_eq!(kind("", &at(DEF, "1")), "changed", "{rel}");
            assert_eq!(kind(&at(DEF, "0"), &at(DEF, "1")), "changed", "{rel}");
        }
        // The other way alerts as before: critical for the two modes, a
        // warning for the switch, which is no table control.
        for (rel, back) in [(&rule, "weak"), (&mode, "weak"), (&switch, "changed")] {
            for root in [WD, POL] {
                let on = format!("{root}{rel} = 1");
                for to in ["0", "off"] {
                    let new = format!("{root}{rel} = {to}");
                    assert_eq!(kind(&on, &new), back, "{new}");
                    assert_eq!(kind("", &new), back, "{new}");
                }
                assert_eq!(kind(&on, ""), back, "{on}");
            }
            let default = format!("{DEF}{rel} = 0");
            assert_eq!(kind(&format!("{WD}{rel} = 1"), &default), back, "{rel}");
        }
        // Warn is a mode of ASR rules only.
        for (rel, from_warn) in [(&rule, "strong"), (&mode, "changed")] {
            let warn = format!("{WD}{rel} = 6");
            assert_eq!(kind(&warn, &format!("{WD}{rel} = 1")), from_warn, "{rel}");
        }
        // The switch has no other mode.
        for to in ["2", "on"] {
            assert_eq!(kind("", &format!("{WD}{switch} = {to}")), "changed", "{to}");
        }
        // Other values set to their safe state where unset still warn.
        for new in [
            format!("{EG}Network Protection\\AllowNetworkProtectionDownLevel = 1"),
            "Other\\AllowNetworkProtectionOnWinServer = 1".to_owned(),
            format!("{EG}ASR\\Rules\\x = 1"),
            format!("{EG}Controlled Folder Access\\EnableControlledFolderAccess = 1"),
            "Features\\TamperProtection = 5".to_owned(),
            "Real-Time Protection\\DisableRealtimeMonitoring = 0".to_owned(),
        ] {
            assert_eq!(kind("", &format!("{WD}{new}")), "changed", "{new}");
        }
    }

    #[test]
    fn an_asr_block_is_told_apart_by_its_rule() {
        const LSASS: &str = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
        let braced = format!("{{{}}}", LSASS.to_ascii_uppercase());
        for id in [LSASS, &braced] {
            assert_eq!(asr_rule(Fields(&[("ID", id), ("Path", "x")])), LSASS);
        }
        // Another field never stands in for a missing rule.
        let other = [("Threat ID", "1"), ("Threat Name", "n"), ("id", LSASS)];
        assert_eq!(asr_rule(Fields(&other)), "defect: ID missing");
        let twice = [("ID", LSASS), ("ID", LSASS)];
        assert_eq!(asr_rule(Fields(&twice)), "defect: ID repeated");
        for id in [
            "",
            "x",
            " 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert_eq!(asr_rule(Fields(&[("ID", id)])), "defect: ID invalid");
        }
    }

    #[test]
    fn weakening() {
        let on = format!("{RT} = 0x0");
        let off = format!("{RT} = 0x1");
        let key = RT.to_ascii_lowercase();
        assert_eq!(judge(&on, &off), Change::Weakened(format!("{key} = 1")));
        assert_eq!(judge(&off, &on), Change::Strengthened(format!("{key} = 0")));
        assert_eq!(judge(&on, ""), Change::Weakened(format!("removed {key}")));
        assert_eq!(judge(&off, ""), Change::Changed(format!("removed {key}")));
        let asr = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules\\d4f940ab-401b-4efc-aadc-ad5f3c50688a";
        assert!(matches!(
            judge("", &format!("{asr} = 2")),
            Change::Weakened(_)
        ));
        assert!(matches!(
            judge("", &format!("{asr} = 1")),
            Change::Strengthened(_)
        ));
        let cloud =
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\MpEngine\\MpCloudBlockLevel";
        assert!(matches!(
            judge(&format!("{cloud} = 6"), &format!("{cloud} = 4")),
            Change::Weakened(_)
        ));
        assert!(matches!(
            judge("", &format!("{cloud} = 4")),
            Change::Changed(_)
        ));
        assert!(matches!(
            judge("", &format!("{RT} = yes")),
            Change::Weakened(_)
        ));
        let other = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Scan\\ScanParameters";
        assert!(matches!(
            judge("", &format!("{other} = 0x2")),
            Change::Changed(_)
        ));
        assert!(matches!(
            judge("", "N/A\\Scan\\OfflineScanRun ="),
            Change::Changed(_)
        ));
    }

    #[test]
    fn exclusions() {
        assert!(matches!(
            judge("", &format!("{EX} = 0x0")),
            Change::Weakened(_)
        ));
        assert!(matches!(
            judge(
                &format!("{EX} = 0x0"),
                &format!("{} = 0x1", EX.to_ascii_uppercase())
            ),
            Change::Changed(_)
        ));
        assert!(matches!(
            judge(&format!("{EX} = 0x0"), ""),
            Change::Changed(_)
        ));
        let nested = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\D:\\x\\Exclusions\\Paths\\y";
        assert!(matches!(
            judge("", &format!("{nested} = 0x0")),
            Change::Weakened(_)
        ));
        let other = "HKLM\\SOFTWARE\\Vendor\\Exclusions\\Paths\\C:\\x";
        assert!(matches!(
            judge("", &format!("{other} = 0x0")),
            Change::Changed(_)
        ));
    }

    #[test]
    fn managed_exclusion_lists() {
        let policy = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Policy Manager\ExcludedPaths";
        let asr = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\ASROnlyPerRuleExclusions\d4f940ab-401b-4efc-aadc-ad5f3c50688a";
        for (key, separator) in [(policy, '|'), (asr, '>')] {
            assert_eq!(
                judge("", &format!("{key} = 001")),
                Change::Weakened(format!("{} = 001", key.to_ascii_lowercase()))
            );
            let first = format!(r"{key} = C:\work");
            let both = format!(r"{key} = C:\work{separator}D:\new");
            let reordered = format!(r"{key} = D:\new{separator}C:\work");
            assert!(matches!(judge("", &first), Change::Weakened(_)));
            assert!(matches!(judge(&first, &both), Change::Weakened(_)));
            assert!(matches!(judge(&both, &reordered), Change::Changed(_)));
            assert!(matches!(judge(&both, &first), Change::Changed(_)));
            assert!(matches!(judge(&both, ""), Change::Changed(_)));
        }
    }

    #[test]
    fn managed_defender_controls() {
        let allow = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Policy Manager\AllowCloudProtection";
        let disable =
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableRoutinelyTakingAction";
        for (key, weak, strong) in [(allow, 0, 1), (disable, 1, 0)] {
            let weak = format!("{key} = {weak}");
            let strong = format!("{key} = {strong}");
            assert!(matches!(judge(&strong, &weak), Change::Weakened(_)));
            assert!(matches!(judge(&weak, &strong), Change::Changed(_)));
        }
    }

    #[test]
    fn unreadable() {
        assert_eq!(
            defender_change(Fields(&[("New Value", "a = 1")])),
            Change::Unreadable("defect: 5007 Old Value missing".into())
        );
        assert_eq!(
            judge("", "no delimiter"),
            Change::Unreadable("defect: 5007 New Value invalid".into())
        );
        assert_eq!(
            judge("", ""),
            Change::Unreadable("defect: 5007 both values empty".into())
        );
        // The cuts disagree: `...\DisableRealtimeMonitoring` or a key
        // that is not a control.
        assert!(matches!(
            judge("", &format!("{RT} = 1 =")),
            Change::Unreadable(_)
        ));
    }

    #[test]
    fn overlapping_side_delimiters() {
        assert_eq!(side("a = = b"), Some(Side::Pair("a =", "b")));
        let key = r"Windows Defender\Exclusions\Paths\\first = literal\second";
        assert_eq!(
            classified_side(&format!("{key} =")),
            Some((Side::Pair(key, ""), Class::ExclusionEntry))
        );
        let key = r"Windows Defender\Exclusions\Paths\";
        assert_eq!(side(&format!("{key} = text =")), None);
        let key = format!("path{}", " = data".repeat(512));
        assert_eq!(side(&format!("{key} = end")), Some(Side::Pair(&key, "end")));
    }

    #[test]
    fn invalid_audit_subcategories() {
        for value in [
            "",
            "{{x}}",
            "{{0CCE922B-69AE-11D9-BED3-505054503030}}",
            "0CCE922B-69AE-11D9-BED3-505054503030}",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert_eq!(
                audit_threat(Fields(&[
                    ("SubcategoryGuid", value),
                    ("AuditPolicyChanges", "%%8448")
                ])),
                "defect: SubcategoryGuid invalid"
            );
        }
    }

    #[test]
    fn other_threats() {
        assert_eq!(
            audit_threat(Fields(&[
                ("SubcategoryGuid", "{0CCE922B-69AE-11D9-BED3-505054503030}"),
                ("AuditPolicyChanges", "%%8450, %%8448"),
            ])),
            "0cce922b-69ae-11d9-bed3-505054503030 %%8448,%%8450"
        );
        assert_eq!(audit_words("%%8448, %%9999"), "success removed, %%9999");
        assert_eq!(audit_threat(Fields(&[])), "defect: SubcategoryGuid missing");
        assert_eq!(
            tamper_threat(Fields(&[("Value", "x = 1")])),
            r#"value ["x = 1",null]"#
        );
        assert_ne!(
            tamper_threat(Fields(&[("Value", "x, changed type y")])),
            tamper_threat(Fields(&[("Value", "x"), ("Changed Type", "y")]))
        );
        let changed = FirewallOperation::Rule(RuleOperation::Changed);
        let a = changed.threat(Fields(&[("RuleId", "r"), ("Action", "3")]));
        let b = changed.threat(Fields(&[("RuleId", "r"), ("Action", "2")]));
        assert!(a.starts_with("rule r ") && a != b);
        assert_eq!(
            FirewallOperation::Rule(RuleOperation::Deleted).threat(Fields(&[])),
            "defect: RuleId missing"
        );
        assert_eq!(
            FirewallOperation::Profile.threat(Fields(&[("Profiles", "2")])),
            "profile [[\"2\"],[],[],[]]"
        );
        assert_eq!(
            FirewallOperation::from_id(2097),
            Some(FirewallOperation::Rule(RuleOperation::Added))
        );
        for id in [2003, 2082] {
            assert_eq!(
                FirewallOperation::from_id(id),
                Some(FirewallOperation::Profile)
            );
        }
        for (ids, operation) in [
            ([2002, 2083], FirewallOperation::Global),
            ([2033, 2059], FirewallOperation::AllDeleted),
            ([2032, 2060], FirewallOperation::Reset),
        ] {
            assert_eq!(ids.map(FirewallOperation::from_id), [Some(operation); 2]);
        }
        for id in [
            2007, 2008, 2088, 2089, 2090, 2091, 2092, 2101, 2102, 2108, 2109, 2110,
        ] {
            assert_eq!(FirewallOperation::from_id(id), None);
        }
    }

    /// Who did it is part of what tells two apart, and a repeated or missing
    /// field reads as neither.
    #[test]
    fn a_firewall_event_about_no_one_rule_is_keyed_by_what_it_reports() {
        let by = [("ModifyingUser", "u"), ("ModifyingApplication", "a")];
        let with = |first: &[(&'static str, &'static str)]| [first, &by].concat();
        assert_eq!(
            FirewallOperation::Reset.threat(Fields(&by)),
            r#"reset [["u"],["a"]]"#
        );
        assert_eq!(
            FirewallOperation::AllDeleted.threat(Fields(&with(&[("Store Type", "2")]))),
            r#"store [["2"],["u"],["a"]]"#
        );
        assert_eq!(
            FirewallOperation::AllDeleted.threat(Fields(&with(&[]))),
            r#"store [[],["u"],["a"]]"#
        );
        let global = with(&[
            ("SettingType", "3"),
            ("SettingValueSize", "4"),
            ("SettingValue", "00000000"),
            ("SettingValueDisplay", "No"),
        ]);
        assert_eq!(
            FirewallOperation::Global.threat(Fields(&global)),
            r#"global [["3"],["00000000"],["No"],["u"],["a"]]"#
        );
    }

    #[test]
    fn only_the_firewall_service_clears_its_own_store_and_reports_the_network() {
        let store = [
            ("Store Type", SERVICE_STORE),
            ("ModifyingUser", FIREWALL_SERVICE_SID),
            ("ModifyingApplication", SVCHOST),
        ];
        let network = [
            ("SettingType", CURRENT_PROFILE),
            ("ModifyingUser", FIREWALL_SERVICE_SID),
        ];
        assert!(service_store_cleared(Fields(&store)));
        assert!(network_profile(Fields(&network)));
        // Whatever else the event says, or does not.
        let more = [network[0], network[1], ("ModifyingApplication", "")];
        assert!(network_profile(Fields(&more)));
        type Judge = fn(Fields<'_>) -> bool;
        let cases: [(&[(&str, &str)], Judge); 2] =
            [(&store, service_store_cleared), (&network, network_profile)];
        for (whole, judge) in cases {
            for at in 0..whole.len() {
                let mut other = whole.to_vec();
                other[at].1 = "3";
                assert!(!judge(Fields(&other)), "{other:?}");
                other.remove(at);
                assert!(!judge(Fields(&other)), "{other:?}");
                let mut twice = whole.to_vec();
                twice.push(whole[at]);
                assert!(!judge(Fields(&twice)), "{twice:?}");
            }
        }
    }

    #[test]
    fn defenders_engine_rewriting_its_rules() {
        use RuleOperation::{Added, Changed, Deleted};
        const INBOX: &str = r"C:\Program Files\Windows Defender\MsMpEng.exe";
        const ENGINE: &str =
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26100.4-0\\MsMpEng.exe";
        let fields = |app: &str, user: &str, service: Option<&str>| {
            let mut f = vec![
                ("RuleId", "{abc}"),
                ("RuleName", "Begrensningsregel for WinDefend"),
                ("ModifyingApplication", app),
                ("ModifyingUser", user),
            ];
            if let Some(s) = service {
                f.push(("ServiceName", s));
            }
            f.into_iter()
                .map(|(a, b)| (a.to_owned(), b.to_owned()))
                .collect::<Vec<_>>()
        };
        let judge = |op, f: &[(String, String)]| {
            let pairs: Vec<(&str, &str)> =
                f.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            defender_firewall_rule(op, Fields(&pairs))
        };
        for engine in [ENGINE, INBOX] {
            // A delete needs only the writer. An add or change also needs the service.
            assert!(judge(Deleted, &fields(engine, SYSTEM_SID, None)));
            assert!(!judge(Deleted, &fields(engine, "S-1-5-19", None)));
            assert!(judge(Added, &fields(engine, SYSTEM_SID, Some("WinDefend"))));
            let lower = engine.to_ascii_lowercase();
            assert!(judge(
                Changed,
                &fields(&lower, SYSTEM_SID, Some("windefend"))
            ));
            assert!(!judge(Added, &fields(engine, SYSTEM_SID, None)));
            assert!(!judge(Added, &fields(engine, SYSTEM_SID, Some("Other"))));
        }
        let lower = ENGINE.to_ascii_lowercase().replace("c:", "d:");
        assert!(judge(Deleted, &fields(&lower, SYSTEM_SID, None)));
        for v in ["4.18.26110.10", "4.18.1"] {
            let p = ENGINE.replace("4.18.26100.4-0", v);
            assert!(judge(Deleted, &fields(&p, SYSTEM_SID, None)), "{v}");
        }
        for bad in [
            r"D:\Program Files\Windows Defender\MsMpEng.exe",
            r"C:\Program Files\Windows Defender\MsMpEng.exe.bak",
            r"C:\Program Files (x86)\Windows Defender\MsMpEng.exe",
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4\\MsMpEng.exe",
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18-x\\MsMpEng.exe",
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\..\\MsMpEng.exe",
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\x\\MsMpEng.exe",
            "C:\\Temp\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe",
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe.bak",
            "CC:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe",
            "C:\\Windows\\System32\\svchost.exe",
        ] {
            assert!(!judge(Deleted, &fields(bad, SYSTEM_SID, None)), "{bad}");
        }
        // A repeated writer is not evidence.
        let mut twice = fields(ENGINE, SYSTEM_SID, None);
        twice.push(("ModifyingApplication".to_owned(), ENGINE.to_owned()));
        assert!(!judge(Deleted, &twice));
        // Any WinDefend service name on an add or change is named.
        let pairs = [("ServiceName", "x"), ("ServiceName", "WINDEFEND")];
        assert!(names_windefend(Added, Fields(&pairs)));
        assert!(!names_windefend(Deleted, Fields(&pairs)));
    }

    #[test]
    fn a_family_with_its_own_rule_is_never_a_packages() {
        use FirewallOperation::{AllDeleted, Global, Profile, Reset, Rule};
        use RuleOperation::{Added, Changed, Deleted};
        const TEAMS: &str = "C:\\Program Files\\WindowsApps\\MSTeams_25290.205.3863.3390_x64__8wekyb3d8bbwe\\ms-teams.exe";
        let judge = |operation, named: (&str, &str), writer: &str| {
            let pairs = [
                ("RuleId", "{R}"),
                named,
                ("ModifyingUser", SYSTEM_SID),
                ("ModifyingApplication", writer),
                ("ApplicationPath", TEAMS),
            ];
            package_evidence(operation, Fields(&pairs)).map(|(rule, evidence)| {
                assert_eq!(rule, "{R}");
                evidence
            })
        };
        let plain = ("RuleName", "Microsoft Teams");
        let threats = ("RuleName", "IPBan_EmergingThreats_0");
        let defender = ("ServiceName", "windefend");
        let (package, taint, delete) = (
            Some(RuleEvidence::Package),
            Some(RuleEvidence::Taint),
            Some(RuleEvidence::Delete),
        );
        for (operation, named, expected) in [
            (Rule(Added), plain, package),
            (Rule(Added), threats, taint),
            (Rule(Added), defender, taint),
            (Rule(Changed), plain, taint),
            (Rule(Changed), threats, taint),
            (Rule(Deleted), plain, delete),
            // Whether a delete may be counted is the classification's to say.
            (Rule(Deleted), threats, delete),
            // Only an add or a change is a WinDefend rule by its service.
            (Rule(Deleted), defender, delete),
            (Profile, plain, None),
            (Global, plain, None),
            (AllDeleted, plain, None),
            (Reset, plain, None),
        ] {
            assert_eq!(
                judge(operation, named, SVCHOST),
                expected,
                "{operation:?} {named:?}"
            );
        }
        assert_eq!(judge(Rule(Deleted), plain, "C:\\other.exe"), None);
    }

    #[test]
    fn an_installed_program_is_below_program_files_or_windows_installer() {
        for (path, installed) in [
            (r"C:\Program Files\Agent\service.exe", true),
            (r"c:\program files (x86)\Agent\bin\service.exe", true),
            (r"C:\Windows\System32\msiexec.exe", true),
            (r"C:\Windows\SysWOW64\MsiExec.exe", true),
            (r"C:\Windows\System32\x\msiexec.exe", false),
            (r"C:\Windows\System32\netsh.exe", false),
            (r"C:\Windows\msiexec.exe", false),
            (r"C:\Program Files", false),
            (r"C:\Program Files\..\Users\x.exe", false),
            (r"C:\Program Files\Agent/../../x.exe", false),
            (r"C:\Program Files Agent\x.exe", false),
            (r"D:\Program Files\Agent\service.exe", false),
            (r"C:\ProgramData\Agent\service.exe", false),
            ("msiexec.exe", false),
            ("", false),
        ] {
            assert_eq!(installed_program(path), installed, "{path}");
        }
    }

    #[test]
    fn firewall_rule_properties() {
        let original = [("RuleId", "r"), ("Action", "3"), ("EdgeTraversal", "0")];
        let changed = [("RuleId", "r"), ("Action", "3"), ("EdgeTraversal", "1")];
        let reordered = [
            ("EdgeTraversal", "0"),
            ("ModifyingUser", "user"),
            ("Action", "3"),
            ("RuleId", "r"),
        ];
        let changed_rule = FirewallOperation::Rule(RuleOperation::Changed);
        assert_ne!(
            changed_rule.threat(Fields(&original)),
            changed_rule.threat(Fields(&changed))
        );
        assert_eq!(
            changed_rule.threat(Fields(&original)),
            changed_rule.threat(Fields(&reordered))
        );
    }
}
