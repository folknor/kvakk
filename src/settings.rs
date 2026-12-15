//! Changes to Windows security settings (`reference/protocol.md`, "Security
//! settings"): Defender 5007 and 5013, Security 4719 and the Windows
//! Firewall's profile and rule events.
//!
//! What is decided here, once, at commit, is whether a 5007 weakened
//! protection, and every event's R5 threat. A 5007 reports one registry
//! value Defender logged changing, `Old Value` and `New Value` each written
//! as `<key> = <data>`, empty where there is none. kvakk judges the new state
//! (Defender logs a value only when it changes), the old side only for a
//! removal, an exclusion rewrite and the cloud block level. It does
//! not model effective policy: precedence between local, policy and Policy
//! Manager values, and what a removed value falls back to, are not in the
//! event. So the alert is a logged change to a protective setting, never a
//! claim that protection is off.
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
    /// Any other well-formed change.
    Changed(String),
    /// `Old Value` or `New Value` kvakk cannot read.
    Unreadable(String),
    /// Defender rewriting one of its own bookkeeping values ([`BOOKKEEPING`]),
    /// the same key on both sides: counted, never alerted.
    Bookkeeping(String),
}

/// Values Defender rewrites as its own bookkeeping (owner's rulings,
/// 2026-12-15, from the hosts' captured events): the hash of its
/// configuration, the flag for showing the user a toast, its component
/// start and cleanup progress, its service start states and running flag,
/// the tag of its downloaded configuration, and its last cloud failure
/// time. Only a change of one of these values, the same value on both
/// sides, is bookkeeping: a creation, a removal, or a change from another
/// value (even another listed one) is not evidence that only that value
/// moved. Other values under the same keys still warn.
///
/// Each entry says whether a side may also name the value as `Default\`
/// and its last component, which Defender writes when it uses the built-in
/// default (no registry value). Only the two values seen flipping that way
/// take it, and only against the full key on the other side: two `Default\`
/// sides were never seen, so they prove nothing.
const BOOKKEEPING: [(&str, bool); 8] = [
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\CoreService\\WdConfigHash",
        false,
    ),
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\UX Configuration\\ToastOrSsoTrigger",
        false,
    ),
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Diagnostics\\InitializingComponentProgress",
        false,
    ),
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Diagnostics\\CleanupComponentProgress",
        false,
    ),
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\ServiceStartStates",
        true,
    ),
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\IsServiceRunning",
        true,
    ),
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\EcsConfigs\\ETag\\Tag",
        false,
    ),
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\SpyNet\\LastMAPSFailureTimeString",
        false,
    ),
];

/// Whether a change is Defender rewriting one of [`BOOKKEEPING`]'s values:
/// both sides keyed, both ordinary values (never a protective control or
/// an exclusion, should a name ever collide), and both naming the same
/// listed value: its full key on both sides, or, where allowed, its full
/// key on one side and `Default\<name>` on the other. Judged after the
/// parse, so it never changes which reading wins.
fn bookkeeping(old: &Side<'_>, old_class: Class, key: &str, class: Class) -> bool {
    let Side::Pair(old_key, _) = old else {
        return false;
    };
    if old_class != Class::Other || class != Class::Other {
        return false;
    }
    BOOKKEEPING.iter().any(|&(full, alias)| {
        let is_full = |k: &str| k.eq_ignore_ascii_case(full);
        let is_default = |k: &str| {
            alias
                && full.rsplit('\\').next().is_some_and(|name| {
                    k.strip_prefix("Default\\")
                        .is_some_and(|rest| rest.eq_ignore_ascii_case(name))
                })
        };
        (is_full(old_key) && (is_full(key) || is_default(key)))
            || (is_default(old_key) && is_full(key))
    })
}

/// Keep the settings-specific defect wording while sharing field lookup.
fn one<'a>(fields: Fields<'a>, name: &'static str, what: &'static str) -> Result<&'a str, String> {
    fields
        .one(name)
        .map_err(|reason| Defect::prefixed_field(what, name, reason).to_string())
}

/// A protective Defender setting kvakk knows the safe direction of. The
/// table is the whole of what kvakk calls weakening; a value not in it
/// changes at warning.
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
        let leaf = &folded[start..end];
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
    match (old, new) {
        ((Side::Empty, _), (Side::Empty, _)) => {
            Change::Unreadable(Defect::Both5007ValuesEmpty.to_string())
        }
        ((Side::Pair(key, data), class), (Side::Empty, _)) => removed(key, data, class),
        ((old, old_class), (Side::Pair(key, data), class)) => {
            changed(&old, old_class, key, data, class)
        }
    }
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

fn changed(old: &Side<'_>, old_class: Class, key: &str, data: &str, class: Class) -> Change {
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
    // Match the old registry key using the same ASCII-only comparison.
    let before = match old {
        Side::Pair(k, d) if k.eq_ignore_ascii_case(key) => Some(*d),
        _ => None,
    };
    if bookkeeping(old, old_class, key, class) {
        return Change::Bookkeeping(threat);
    }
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
    if weak {
        Change::Weakened(threat)
    } else {
        Change::Changed(threat)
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
/// already, nor a bookkeeping field. Alerts show the same set.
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
pub(crate) fn ipban_block_rule(
    operation: FirewallOperation,
    fields: Fields<'_>,
    application: &str,
) -> bool {
    operation != FirewallOperation::Profile
        && fields
            .one("RuleName")
            .is_ok_and(|n| n.starts_with(IPBAN_BLOCK_PREFIX))
        && fields
            .one("ModifyingApplication")
            .is_ok_and(|a| a == application)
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
pub(crate) fn ipban_rule(
    operation: FirewallOperation,
    fields: Fields<'_>,
    application: &str,
) -> bool {
    operation != FirewallOperation::Profile
        && fields.one("RuleId").is_ok_and(|r| !r.is_empty())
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
pub(crate) fn windows_service_rule(operation: FirewallOperation, fields: Fields<'_>) -> bool {
    matches!(
        operation,
        FirewallOperation::Added | FirewallOperation::Deleted
    ) && fields.one("RuleId").is_ok_and(|r| !r.is_empty())
        && fields
            .one("ModifyingApplication")
            .is_ok_and(|a| a == SVCHOST)
        && fields
            .one("ModifyingUser")
            .is_ok_and(|u| u == FIREWALL_SERVICE_SID)
}

/// The operation reported by a recognised Windows Firewall event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirewallOperation {
    Profile,
    Added,
    Changed,
    Deleted,
}

impl FirewallOperation {
    pub(crate) const fn from_id(id: u64) -> Option<Self> {
        match id {
            2003 => Some(Self::Profile),
            2004 | 2071 | 2097 => Some(Self::Added),
            2005 | 2073 | 2099 => Some(Self::Changed),
            2006 | 2052 => Some(Self::Deleted),
            _ => None,
        }
    }

    pub(crate) const fn description(self) -> &'static str {
        match self {
            Self::Profile => "firewall profile setting changed",
            Self::Added => "firewall rule added",
            Self::Changed => "firewall rule changed",
            Self::Deleted => "firewall rule deleted",
        }
    }

    /// The rule ID and hash of its reported properties, or for a profile
    /// change, the setting and its new value.
    pub(crate) fn threat(self, fields: Fields<'_>) -> String {
        if self == Self::Profile {
            return format!("profile {}", encoded(fields, &PROFILE_FIELDS));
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
        // The two values seen flipping to and from their built-in default.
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
        // Two Default sides, or an alias for a value never seen flipping,
        // are not evidence.
        assert!(!is(
            "Default\\IsServiceRunning = 0x0",
            "Default\\IsServiceRunning = 0x1"
        ));
        let tag = format!("{WD}\\Features\\EcsConfigs\\ETag\\Tag");
        assert!(!is("Default\\Tag = 0x0", &format!("{tag} = 0x1")));
        // Unlisted: a sibling, the same leaf elsewhere, ProductAppDataPath.
        let sibling = format!("{WD}\\Diagnostics\\Other");
        assert!(!is(
            &format!("{sibling} = 0x0"),
            &format!("{sibling} = 0x1")
        ));
        let elsewhere = format!("{WD}\\Other\\IsServiceRunning");
        assert!(!is(
            &format!("{elsewhere} = 0x0"),
            &format!("{elsewhere} = 0x1")
        ));
        assert!(!is(
            "Default\\ProductAppDataPath = C:\\x",
            &format!("{WD}\\ProductAppDataPath = C:\\y")
        ));
        // Between two listed values, a creation, a removal: judged as before.
        assert!(!is(&format!("{running} = 0x0"), &format!("{states} = 0x0")));
        assert!(!is("", &format!("{running} = 0x1")));
        assert!(!is(&format!("{running} = 0x1"), ""));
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
    fn tamper_protection_on_is_five_as_the_hosts_write_it() {
        // Seen on the hosts 2026-12-15: switching it on writes 0x0 to 0x5.
        let tp = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\TamperProtection";
        let (off, on) = (format!("{tp} = 0x0"), format!("{tp} = 0x5"));
        assert!(matches!(judge(&off, &on), Change::Changed(_)));
        assert!(matches!(judge(&on, &off), Change::Weakened(_)));
    }

    #[test]
    fn weakening() {
        let on = format!("{RT} = 0x0");
        let off = format!("{RT} = 0x1");
        let key = RT.to_ascii_lowercase();
        assert_eq!(judge(&on, &off), Change::Weakened(format!("{key} = 1")));
        assert_eq!(judge(&off, &on), Change::Changed(format!("{key} = 0")));
        assert_eq!(judge(&on, ""), Change::Weakened(format!("removed {key}")));
        assert_eq!(judge(&off, ""), Change::Changed(format!("removed {key}")));
        let asr = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules\\d4f940ab-401b-4efc-aadc-ad5f3c50688a";
        assert!(matches!(
            judge("", &format!("{asr} = 2")),
            Change::Weakened(_)
        ));
        assert!(matches!(
            judge("", &format!("{asr} = 1")),
            Change::Changed(_)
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
        let a = FirewallOperation::Changed.threat(Fields(&[("RuleId", "r"), ("Action", "3")]));
        let b = FirewallOperation::Changed.threat(Fields(&[("RuleId", "r"), ("Action", "2")]));
        assert!(a.starts_with("rule r ") && a != b);
        assert_eq!(
            FirewallOperation::Deleted.threat(Fields(&[])),
            "defect: RuleId missing"
        );
        assert_eq!(
            FirewallOperation::Profile.threat(Fields(&[("Profiles", "2")])),
            "profile [[\"2\"],[],[],[]]"
        );
        assert_eq!(
            FirewallOperation::from_id(2097),
            Some(FirewallOperation::Added)
        );
        assert_eq!(FirewallOperation::from_id(2007), None);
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
        assert_ne!(
            FirewallOperation::Changed.threat(Fields(&original)),
            FirewallOperation::Changed.threat(Fields(&changed))
        );
        assert_eq!(
            FirewallOperation::Changed.threat(Fields(&original)),
            FirewallOperation::Changed.threat(Fields(&reordered))
        );
    }
}
