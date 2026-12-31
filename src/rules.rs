//! Requirements R2 and R3: what each committed record alerts on, and how
//! badly.
//!
//! The decisions are made once, by the writer, when a record is committed,
//! and are written into the record ([`crate::record`]) beside ingest's: each
//! new event's [`Kind`] and R5 threat, and each heartbeat's [`StateFinding`]s
//! with the host's Defender expectation of that moment baked in. Replay and
//! every later reader take them as facts, so a restart, a config edit or a
//! later table never re-judges a stored post.
//!
//! [`occurrences`] lists what a committed frame alerts on, each with its
//! severity, subject and R5 dedup key ([`crate::dedup`]), and [`shown`]
//! which of them the frame's stored dedup decisions let through, plus the
//! windows it reports. Both come from the stored decisions alone, including
//! the dead-man's (R4, [`crate::deadman`]): a stored silence alerts at
//! critical, and a heartbeat stored as ending one is "back", at info.
//! Neither holds any prose: the owner-facing words are [`crate::text`]'s,
//! so the commit path, which needs only the keys, never renders.

pub(crate) mod loss;
pub(crate) mod tail;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    asr,
    config::Defender,
    content::{Endpoint, EventFacts, Problem},
    contract,
    contract::channels::{
        APPLICATION, AUDITING_PROVIDER, DEFENDER_CHANNEL, DEFENDER_PROVIDER, EVENTLOG_PROVIDER,
        FIREWALL_CHANNEL, FIREWALL_PROVIDER, SCM_PROVIDER, SECURITY, SENDER, SYSMON_CHANNEL,
        SYSMON_PROVIDER, SYSTEM,
    },
    dedup,
    defect::DefectReason,
    record::{
        Claim, Clearing, Detail, Effect, Enrollment, Frame, Key, Observation, Outcome, Page,
        PeerRefusal, Post, Principal, Record, Silence, Verdict, What, Window,
    },
    settings::{self, Change, FirewallFamily, FirewallOperation, RuleOperation},
    site::HostRules,
    sqlstop,
    storage::{Filesystem, Level, ONLINE, Pool, Storage},
    sysmon,
    time::{TICKS_PER_HOUR, Ticks},
};

pub(crate) const DEFENDER_ACTION_TAKEN: u64 = 1117;
/// Security 4778: a session reconnected, a logon notice like 4624 type 10.
pub(crate) const RECONNECT: u64 = 4778;
pub(crate) const DEFENDER_ACTION_FAILED: u64 = 1118;

/// Signatures later than arrival by more than this alert
/// (`reference/protocol.md`, "POST heartbeat").
const FUTURE: Ticks = TICKS_PER_HOUR;

/// Declared worst first: `Ord` ranks Critical lowest, so the worst of a set
/// is its `min`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Severity {
    Critical,
    Warning,
    /// News, not trouble: an interactive logon (requirements, point 11).
    Notice,
    /// Good news: a silent host is back (R4).
    Info,
}

crate::record::stored_codes! {
/// What a new event was recognised as, by (channel, provider, id) at
/// commit. Codes are stored; never renumber one. Severity is a fixed
/// property of the kind. The kind names a family; the event's own ID says
/// which member, so a renderer never calls an action failure a detection.
enum Kind: u8, inventory KINDS {
    /// A Defender malware detection, suspicious behaviour or action.
    DefenderThreat = 1,
    /// Defender protection or scanning was disabled.
    ProtectionDisabled = 2,
    /// An event log was cleared.
    LogCleared = 3,
    /// The sender reported a continuity failure (`kvakk-sender` 1), an
    /// unreadable channel (2) or an unreadable event (5, kvakk#64).
    CollectionGap = 4,
    /// Defender blocked an action under an attack surface reduction rule.
    /// Its stored threat is the rule (kvakk#46), and under the LSASS rule
    /// the program and user too, and a service in `svchost.exe`
    /// ([`crate::asr`], kvakk#56); blocks stored before keep the threat they
    /// were stored with.
    AsrBlock = 5,
    /// Anything else: critical, so a trigger added on the sender side is
    /// never quiet.
    Unrecognised = 6,
    /// Security 4624 of logon type 2, 10 or 11 ([`crate::logins`]): a
    /// notice, never folded by R5, each its own message.
    Logon = 7,
    /// Such a logon by an excluded account: stored, never alerted or
    /// counted.
    LogonExcluded = 8,
    /// A 4624 the contract does not select, or whose `LogonType` cannot be
    /// read: a sender defect, critical.
    LogonUnexpected = 9,
    /// Sysmon 1 ([`crate::sysmon`]): a process the sender selected (a
    /// web-server child or a build tool). Critical.
    ProcessStart = 10,
    /// Sysmon 11: a file the sender selected (a ransomware extension).
    /// Critical.
    FileDrop = 11,
    /// `kvakk-sender` 3: the sender's report that one process created many
    /// files, or files named `README.md` in many directories. Critical.
    FileBurst = 12,
    /// System 7036 from the Service Control Manager: the sender sends one
    /// only when its `Binary` names SQL Server (the default instance or a
    /// named one) stopping, so on the wire it means that. A 7036 the
    /// sender cannot read comes as [`Kind::SqlStopCheckFailed`] instead.
    /// Warning. One a restart of the host explains is another kind
    /// ([`crate::sqlstop`]).
    SqlServerStopped = 13,
    /// Defender 5007 ([`crate::settings`]) adding an exclusion, or moving or
    /// removing a protective setting the contract's table knows into a weak
    /// state. Critical.
    DefenderWeakened = 14,
    /// Any other well-formed Defender 5007. Warning.
    DefenderChanged = 15,
    /// Defender 5013: Tamper Protection blocked a change. Critical.
    TamperBlocked = 16,
    /// Security 4719: the audit policy changed. Critical.
    AuditPolicyChanged = 17,
    /// A Windows Firewall setting or rule changed, all rules of a store
    /// were deleted, or the firewall was reset. Warning.
    FirewallChanged = 18,
    /// A Defender 5007 whose `Old Value` or `New Value` kvakk cannot read.
    /// Critical.
    DefenderChangeUnreadable = 19,
    /// `kvakk-sender` 4: a System 7036 whose `Binary` the sender could not
    /// read, so it cannot tell whether SQL Server stopped. Critical, like
    /// a collection gap: a stop may have gone unrecognised. Its own kind,
    /// so it never shares an R5 bucket with a stop.
    SqlStopCheckFailed = 20,
    /// A firewall rule added, changed or deleted by IPBan itself, on a host
    /// configured as running it, in one of its block rules: IPBan rewrites
    /// them on every ban, so they are counted, never alerted. Since
    /// kvakk#13 also IPBan, as SYSTEM, refreshing its Emerging Threats
    /// blocklist rules ([`crate::settings::ipban_emerging_threats_rule`]);
    /// such events stored before keep their decision. IPBan's
    /// allow-list rules and any other process stay [`Kind::FirewallChanged`].
    IpBanBlockRule = 21,
    /// A Defender 5007 changing, creating or removing one of its own
    /// housekeeping values ([`crate::settings`], owner's rulings,
    /// 2026-12-15, widened by kvakk#8): counted, never alerted. Records
    /// stored before the widening keep their narrower decision.
    DefenderBookkeeping = 22,
    /// A firewall rule event by IPBan itself on another of its rules (an
    /// allow-list), with a well-formed `RuleId`, whose property hash this
    /// host has not stored for that rule before: a warning. The store's
    /// index decides, at commit, that a hash it has stored for that rule is
    /// [`Kind::IpBanRewrite`] instead (owner's ruling, 2026-12-15).
    IpBanRuleChanged = 23,
    /// Such an IPBan event whose hash was already stored for that rule
    /// (IPBan rewrites its allow-list unchanged every few minutes): stored
    /// only. A return to an earlier hash is stored only as well, as ruled:
    /// "already stored", not "unchanged".
    IpBanRewrite = 24,
    /// A firewall rule added or deleted by the Windows Firewall service
    /// (`svchost.exe` as one exact service SID), which writes Windows' own
    /// per-app and per-session rules (owner's rulings, 2026-12-15):
    /// counted, never alerted, whatever the rule. A change, or any other
    /// actor, is [`Kind::FirewallChanged`]. Until the second ruling the
    /// kind covered only the "Usermode Font Driver Host" rules, by any
    /// service SID; records stored then keep that decision. Also that
    /// service emptying a store of its own at each start
    /// ([`crate::settings::service_store_cleared`]).
    WindowsSessionRule = 25,
    /// A logon or reconnect by a staff account configured for that host
    /// ([`crate::logins`], owner's ruling, 2026-12-15): counted in the
    /// digest per account, never notified. Its stored threat is the
    /// matched config entry as written, the digest's row label, never used
    /// as an R5 key.
    StaffLogon = 26,
    /// A Sysmon 1 matching a process the config lists as known on its host
    /// ([`crate::sysmon::KnownProcess`]): counted, never alerted; anything
    /// else stays [`Kind::ProcessStart`].
    KnownProcess = 27,
    /// A Defender 5007 setting `InstallLocation` to a new platform folder:
    /// Defender updating itself (kvakk#8). Counted, never alerted; its
    /// stored threat is the folder's name, which the digest shows.
    DefenderPlatformUpdate = 28,
    /// Edge's installer, run by Edge Update as SYSTEM, adding Edge's mDNS
    /// rule ([`crate::settings::edge_mdns_rule`], kvakk#11): counted, never
    /// alerted. Edge warnings stored before keep their decision.
    EdgeMdnsRule = 29,
    /// A ZED event ([`crate::linux`]): a vdev changing to any state but
    /// `ONLINE`, or a ZFS error report. Critical.
    ZfsFault = 30,
    /// A ZED scrub or resilver finishing, or a vdev back `ONLINE`: counted.
    ZfsRoutine = 31,
    /// smartd: the device's SMART health says it is failing, or the health
    /// command itself failed. Critical.
    SmartFailing = 32,
    /// smartd: any other documented fail type. Warning.
    SmartWarning = 33,
    /// smartd's test message: counted.
    SmartTest = 34,
    /// A Linux source, ZED class or smartd fail type kvakk does not know:
    /// critical, so a hook sending something new is never quiet.
    LinuxUnrecognised = 35,
    /// Defender's engine, as SYSTEM, deleting a firewall rule, or adding or
    /// changing one of its WinDefend rules
    /// ([`crate::settings::defender_firewall_rule`], kvakk#13): it rewrites
    /// them on every platform update. Counted, never alerted.
    DefenderFirewallRule = 36,
    /// A `kvakk-sender` 2 naming a channel, held under the collection-gap
    /// grace ([`crate::timing::Timing::gap_grace`], kvakk#13): stored only.
    /// The hold it opened or joined ([`crate::dedup`]) decides what the
    /// owner hears: a page at critical once the grace ends, or a digest line
    /// if the channel was read again in time.
    CollectionGapHeld = 37,
    /// A Defender 5007 setting `NIS\Consumers\IPS\DisableBmNetworkSensor`
    /// to a non-zero number ([`crate::settings::update_flag`]) within two
    /// minutes, by the sender's event times, of a platform update
    /// ([`Kind::DefenderPlatformUpdate`]) on the same host that the store
    /// already holds or the same post carries (kvakk#15): Defender's own
    /// flag while it swaps platforms. Decided by the ledger at commit,
    /// never by the rules; counted, never alerted. Without that update it
    /// is held ([`Kind::DefenderUpdateFlagHeld`]) on a server, and stays
    /// [`Kind::DefenderChanged`] anywhere else.
    DefenderUpdateFlag = 38,
    /// The same network sensor flag set on a server with no platform update
    /// to match yet, held on its warning's own key for a short fixed span
    /// ([`crate::dedup`], kvakk#15): stored only. The hold it opened or
    /// joined decides what the owner hears: a digest count beside the
    /// update if one follows that matches every flag it holds, or the
    /// warning when its deadline passes.
    DefenderUpdateFlagHeld = 39,
    /// A browser's updater, as SYSTEM, adding, changing or deleting that
    /// browser's own firewall rule as it installs a new version
    /// ([`crate::settings::browser_updater_rule`], kvakk#17): counted,
    /// never alerted. Such warnings stored before keep their decision, and
    /// Edge's mDNS add stays [`Kind::EdgeMdnsRule`].
    BrowserUpdaterRule = 40,
    /// Security 4719 only adding auditing ([`crate::settings::audit_added`],
    /// kvakk#20): counted, never alerted; the digest lists each with its
    /// subject, subcategory and changes. A removal, an unknown token or a
    /// malformed event stays [`Kind::AuditPolicyChanged`], as do such
    /// events stored before.
    AuditPolicyAdded = 41,
    /// `svchost.exe` as SYSTEM adding a rule for a program inside a known
    /// app package, Teams, which adds its rules on every update
    /// ([`crate::settings::package_rule`], kvakk#21): counted, never
    /// alerted. Such warnings stored before keep their decision.
    PackageRule = 42,
    /// Office's Integrator, as SYSTEM, adding or changing a firewall rule
    /// for a program in its own Office root, as it does on every Office
    /// update ([`crate::settings::office_rule`], kvakk#24): counted, never
    /// alerted. A delete by it still warns. Such warnings stored before
    /// keep their decision.
    OfficeRule = 43,
    /// `svchost.exe` as SYSTEM deleting a rule whose ID only ever named a
    /// [`Kind::PackageRule`] add, Teams removing the old version's rules on
    /// an update (kvakk#27): counted, never alerted. Decided by the ledger
    /// from the stored adds, since a delete names no program. Such warnings
    /// stored before keep their decision.
    PackageRuleDeleted = 44,
    /// A Defender 5007 moving a protective setting along one of the
    /// transitions [`crate::settings`] knows to strengthen it, such as an
    /// ASR rule from audit to block (kvakk#43), from off to audit
    /// (kvakk#45) or from unset to block (kvakk#47): counted in the
    /// digest, never alerted. Such alerts stored before keep their decision.
    DefenderStrengthened = 45,
    /// The other token of an interactive logon already handled (kvakk#41).
    LinkedLogon = 46,
    /// A Remote Desktop logon, or a reconnect with an unlock to back it
    /// ([`crate::unlocks`]), by an account the config lists for that host
    /// with the address it came from (kvakk#51), or a logon a program asked
    /// for that the config lists there by account, program and caller
    /// (kvakk#55): counted in the digest, never notified. Its stored threat
    /// is `DOMAIN\name from address` or `DOMAIN\name by "program" as
    /// DOMAIN\caller`, the digest's row label, never an R5 key.
    KnownLogon = 47,
    /// A 4624 of type 7 from such an account and address: evidence for its
    /// reconnect, with the same label. Stored only.
    KnownUnlock = 48,
    /// A 4624 of type 7 by an account with no such entry on its host. Stored
    /// only; its reconnect's 4778 notifies.
    Unlock = 49,
    /// A 4624 of type 2 or 11 a program asked for itself, by an account
    /// neither excluded nor staff ([`crate::logins::by_program`]), its
    /// account, program and caller all readable and not listed together for
    /// the host ([`Kind::KnownLogon`]): a notice like
    /// [`Kind::Logon`], but folded by R5 per those three, its threat. Those
    /// stored before kvakk#54, or for type 11 before kvakk#66, are
    /// [`Kind::Logon`].
    ProgramLogon = 50,
    /// A block under the ASR rule that guards LSASS, of a program and user
    /// the config lists for that host ([`crate::asr`], kvakk#56): counted in
    /// the digest, never alerted, with the threat its [`Kind::AsrBlock`]
    /// would have. An entry may cover only one command line, or only the
    /// minutes after a boot (kvakk#61). Any other block, and those stored
    /// before, stay that.
    KnownLsassAccess = 51,
    /// A firewall rule last reported as an inbound allow being deleted, or
    /// disabled with nothing else changed, by whatever program (kvakk#63):
    /// access only closed. Counted, never alerted. Decided by the ledger
    /// from the stored events ([`crate::firewall`]), as is the next kind.
    /// Such warnings stored before keep their decision.
    FirewallNarrowed = 52,
    /// A firewall rule added as SYSTEM by the program that deleted the same
    /// rule at most ten minutes before, every reported property but its ID
    /// as it was (kvakk#53): what an installer or a service that rebuilds
    /// its rules leaves. Counted, never alerted.
    FirewallRestored = 53,
    /// A SQL Server stop that the host's shutdown explains, held on a server
    /// until the service runs again after the boot ([`crate::sqlstop`],
    /// kvakk#62): stored only. The hold ([`crate::dedup`]) decides what the
    /// owner hears: the warning, or nothing and a digest count as the next
    /// kind. Decided by the ledger, as the next is.
    SqlServerStopHeld = 54,
    /// Such a stop with the service's return in the same post: counted,
    /// never alerted.
    SqlServerRestarted = 55,
    /// Application 17147: SQL Server says that a shutdown of Windows ends
    /// it. Stored only, as evidence.
    SqlServerShutdown = 56,
    /// `kvakk-sender` 6: SQL Server reached the running state. Stored only,
    /// as evidence. Its threat is the name Windows logged the start under,
    /// which need not be the stop's.
    SqlServerRunning = 57,
    /// The Windows Firewall service saying that the profile in use is
    /// another, as when a network comes or goes
    /// ([`crate::settings::network_profile`]). Stored only.
    FirewallNetworkProfile = 58,
    /// A continuity failure (`kvakk-sender` 1) whose fields show that an
    /// unclean stop took the end of the log ([`tail`], kvakk#71). Warning:
    /// likely, never proven, and records may be lost for good. Any doubt is a
    /// [`Kind::CollectionGap`], as is every one stored before.
    LogTailLost = 59,
    /// A firewall rule's delete by SYSTEM that would warn, held on a server
    /// for the rule to be added again in a later post ([`crate::firewall`],
    /// kvakk#75): stored only. The hold ([`crate::dedup`]) decides what the
    /// owner hears: the warning, or nothing and a digest count as the next
    /// kind. Decided by the ledger, as the next two are.
    FirewallDeleteHeld = 60,
    /// Such a delete, or one on any host, with the add that answers it in the
    /// same post: counted, never alerted. The add is a
    /// [`Kind::FirewallRestored`], or the next kind, which warns for both.
    FirewallUndone = 61,
    /// A firewall rule added as SYSTEM by the program that deleted one of the
    /// same name at most ten minutes before, of which kvakk had no report, so
    /// that nothing says what it was (kvakk#75): the warning covers a same-post
    /// or held delete. An earlier immediate warning stands separately.
    FirewallReplaced = 62,
}
}

crate::record::stored_codes! {
/// A host's role (`reference/requirements.md`, point 15): a server is judged
/// as every host always was; a client is a machine that is often off, with a
/// long absence instead of the dead-man and warnings and notices counted
/// instead of alerted ([`quieted`]). Codes are stored; never renumber one.
enum Class: u8, inventory CLASSES {
    Server = 1,
    Client = 2,
}
}

/// The client filter (`reference/requirements.md`, point 17): whether an
/// event or state finding the rules decided at `severity` is counted in the
/// digest instead of alerted on a host of `class`. Critical stays critical
/// on every host. A stored client post means exactly this, so it is never
/// changed: a kind or rule keeps its severity for good, a new meaning takes
/// a new code. Content, envelope, identity, liveness and kvakk's own health
/// never pass through it.
pub(crate) const fn quieted(class: Class, severity: Severity) -> bool {
    matches!(class, Class::Client) && matches!(severity, Severity::Warning | Severity::Notice)
}

/// What becomes of a new event of a kind: the one decision both the alert
/// path and the digest read, so neither can disagree with the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposition {
    /// Alerted at this severity, and counted in the digest.
    Alert(Severity),
    /// Counted in the digest, never alerted and never given an R5 key.
    Count,
    /// Stored only: neither alerted nor counted.
    Store,
}

impl Kind {
    /// Part of the stored kind code: changing it requires a new code.
    pub(crate) const fn disposition(self) -> Disposition {
        match self {
            Self::LogonExcluded
            | Self::LinkedLogon
            | Self::KnownUnlock
            | Self::Unlock
            | Self::IpBanRewrite
            | Self::CollectionGapHeld
            | Self::SqlServerStopHeld
            | Self::FirewallDeleteHeld
            | Self::SqlServerShutdown
            | Self::SqlServerRunning
            | Self::FirewallNetworkProfile
            | Self::DefenderUpdateFlagHeld => Disposition::Store,
            Self::IpBanBlockRule
            | Self::DefenderFirewallRule
            | Self::DefenderBookkeeping
            | Self::DefenderPlatformUpdate
            | Self::DefenderUpdateFlag
            | Self::WindowsSessionRule
            | Self::StaffLogon
            | Self::KnownLogon
            | Self::KnownProcess
            | Self::KnownLsassAccess
            | Self::EdgeMdnsRule
            | Self::BrowserUpdaterRule
            | Self::AuditPolicyAdded
            | Self::PackageRule
            | Self::PackageRuleDeleted
            | Self::FirewallNarrowed
            | Self::FirewallRestored
            | Self::FirewallUndone
            | Self::SqlServerRestarted
            | Self::OfficeRule
            | Self::DefenderStrengthened
            | Self::ZfsRoutine
            | Self::SmartTest => Disposition::Count,
            Self::AsrBlock
            | Self::SqlServerStopped
            | Self::DefenderChanged
            | Self::FirewallChanged
            | Self::FirewallReplaced
            | Self::IpBanRuleChanged
            | Self::LogTailLost
            | Self::SmartWarning => Disposition::Alert(Severity::Warning),
            Self::Logon | Self::ProgramLogon => Disposition::Alert(Severity::Notice),
            Self::DefenderThreat
            | Self::ProtectionDisabled
            | Self::LogCleared
            | Self::CollectionGap
            | Self::Unrecognised
            | Self::LogonUnexpected
            | Self::ProcessStart
            | Self::FileDrop
            | Self::FileBurst
            | Self::DefenderWeakened
            | Self::TamperBlocked
            | Self::AuditPolicyChanged
            | Self::DefenderChangeUnreadable
            | Self::SqlStopCheckFailed
            | Self::ZfsFault
            | Self::SmartFailing
            | Self::LinuxUnrecognised => Disposition::Alert(Severity::Critical),
        }
    }
}

/// A kind that may hold an R5 window: it alerts, and is not
/// [`Kind::Logon`] (every such logon notifies on its own). The event arm of a key holds one, and a
/// stored key naming any other kind does not decode, so a counted or
/// stored-only event can never reach a summary, and a key's severity
/// needs no fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AlertKind {
    kind: Kind,
    severity: Severity,
}

impl AlertKind {
    pub(crate) const fn new(kind: Kind) -> Option<Self> {
        match kind.disposition() {
            Disposition::Alert(severity) if !matches!(kind, Kind::Logon) => {
                Some(Self { kind, severity })
            }
            _ => None,
        }
    }

    pub(crate) const fn kind(self) -> Kind {
        self.kind
    }

    pub(crate) const fn severity(self) -> Severity {
        self.severity
    }
}

/// The ordered XML field pairs. Each caller chooses how to handle repeated
/// names; only the event family knows how to word a uniqueness defect.
#[derive(Clone, Copy)]
pub(crate) struct Fields<'a>(pub(crate) &'a [(&'a str, &'a str)]);

impl<'a> Fields<'a> {
    pub(crate) fn all(self, name: &str) -> impl Iterator<Item = &'a str> {
        named_values(self.0.iter().copied(), name)
    }

    pub(crate) fn first(self, name: &str) -> Option<&'a str> {
        self.all(name).next()
    }

    pub(crate) fn one(self, name: &str) -> Result<&'a str, DefectReason> {
        let mut values = self.all(name);
        let value = values.next().ok_or(DefectReason::Missing)?;
        if values.next().is_some() {
            Err(DefectReason::Repeated)
        } else {
            Ok(value)
        }
    }
}

fn named_values<'a>(
    pairs: impl Iterator<Item = (&'a str, &'a str)>,
    name: &str,
) -> impl Iterator<Item = &'a str> {
    pairs.filter_map(move |(n, v)| (n == name).then_some(v))
}

/// What an event is recognised as, by itself.
pub(crate) struct Recognised {
    pub(crate) kind: Kind,
    pub(crate) threat: Option<String>,
    /// It is about one firewall rule and no rule here matched it. It warns
    /// ([`Kind::FirewallChanged`]) for want of anything else, and the history
    /// of the host's firewall rules ([`crate::firewall`], and which rules are
    /// a package's) may still count it. Every other verdict on a firewall
    /// event is the last word, a warning of the same kind too: the kind alone
    /// does not tell them apart.
    pub(crate) unmatched: bool,
}

/// Recognises an event (R2, the contract's "Log-cleared events" and
/// "Logons") and decides its R5 threat, from the event itself and `rules`,
/// what the config says of the host that sent it ([`crate::site`]).
/// `since_boot` is how long after that host's boot it was, where its post
/// tells: an LSASS access may be known only then (kvakk#61).
pub(crate) fn recognise(
    channel: &str,
    provider: &str,
    id: u64,
    fields: &[(&str, &str)],
    rules: &HostRules,
    since_boot: Option<Ticks>,
) -> Recognised {
    let fields = Fields(fields);
    let (kind, threat, unmatched) = match FirewallOperation::from_id(id) {
        Some(operation) if (channel, provider) == (FIREWALL_CHANNEL, FIREWALL_PROVIDER) => {
            let matched = firewall_event(operation, fields, rules.ipban());
            let kind = matched.unwrap_or(Kind::FirewallChanged);
            (kind, Some(operation.threat(fields)), matched.is_none())
        }
        _ => {
            let (kind, threat) = classify_fields(channel, provider, id, fields, rules, since_boot);
            (kind, threat, false)
        }
    };
    // A logon's stored value is a label from the config, bounded at load,
    // and the digest's row label: never shortened to a hash.
    if matches!(
        kind,
        Kind::StaffLogon | Kind::KnownLogon | Kind::KnownUnlock | Kind::Logon
    ) {
        return Recognised {
            kind,
            threat,
            unmatched,
        };
    }
    Recognised {
        kind,
        threat: threat.map(bounded_threat),
        unmatched,
    }
}

/// [`recognise`], for what a test asks of it: what is stored, of an event
/// whose host's boot is not known.
#[cfg(test)]
pub(crate) fn classify(
    channel: &str,
    provider: &str,
    id: u64,
    fields: &[(&str, &str)],
    rules: &HostRules,
) -> (Kind, Option<String>) {
    let r = recognise(channel, provider, id, fields, rules, None);
    (r.kind, r.threat)
}

pub(crate) const THREAT_MAX_BYTES: usize = 1024;
const THREAT_HASH_PREFIX: &str = "sha256:";

pub(crate) fn bounded_threat(threat: String) -> String {
    // Reserve the hash prefix even for raw sender values, so a literal
    // cannot occupy the same bucket as a shortened threat.
    if threat.len() > THREAT_MAX_BYTES || threat.starts_with(THREAT_HASH_PREFIX) {
        let mut out = String::from(THREAT_HASH_PREFIX);
        for byte in Sha256::digest(threat.as_bytes()) {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    } else {
        threat
    }
}

fn classify_fields(
    channel: &str,
    provider: &str,
    id: u64,
    fields: Fields<'_>,
    rules: &HostRules,
    since_boot: Option<Ticks>,
) -> (Kind, Option<String>) {
    let logins = rules.logins();
    if (channel, provider, id) == (SECURITY, AUDITING_PROVIDER, 4624) {
        return logins.judge(fields);
    }
    if (channel, provider, id) == (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5007) {
        return match settings::defender_change(fields) {
            Change::Weakened(t) => (Kind::DefenderWeakened, Some(t)),
            Change::Changed(t) => (Kind::DefenderChanged, Some(t)),
            Change::Strengthened(t) => (Kind::DefenderStrengthened, Some(t)),
            Change::Unreadable(t) => (Kind::DefenderChangeUnreadable, Some(t)),
            Change::Bookkeeping(t) => (Kind::DefenderBookkeeping, Some(t)),
            Change::PlatformUpdate(v) => (Kind::DefenderPlatformUpdate, Some(v)),
        };
    }
    if (channel, provider, id) == (SECURITY, AUDITING_PROVIDER, RECONNECT) {
        return logins.judge_reconnect(fields);
    }
    let kind = match fixed_event(channel, provider, id) {
        Some((Kind::AuditPolicyChanged, _)) if settings::audit_added(fields) => {
            Kind::AuditPolicyAdded
        }
        Some((Kind::CollectionGap, _)) if id == 1 && tail::lost_to_a_stop(fields) => {
            Kind::LogTailLost
        }
        Some((kind, _)) => kind,
        None => Kind::Unrecognised,
    };
    let threat = threat(kind, id, fields);
    if kind == Kind::ProcessStart && id == 1 && rules.processes().iter().any(|p| p.matches(fields))
    {
        return (Kind::KnownProcess, threat);
    }
    if kind == Kind::AsrBlock
        && threat
            .as_deref()
            .is_some_and(|t| rules.knows_lsass_access(t, fields, since_boot))
    {
        return (Kind::KnownLsassAccess, threat);
    }
    (kind, threat)
}

/// What a firewall event is, none for a rule event that nothing here matches.
/// `ipban` is where the host's config says IPBan is.
fn firewall_event(
    operation: FirewallOperation,
    fields: Fields<'_>,
    ipban: Option<&str>,
) -> Option<Kind> {
    Some(match operation {
        FirewallOperation::Rule(operation) => return firewall_rule(operation, fields, ipban),
        FirewallOperation::AllDeleted if settings::service_store_cleared(fields) => {
            Kind::WindowsSessionRule
        }
        FirewallOperation::Global if settings::network_profile(fields) => {
            Kind::FirewallNetworkProfile
        }
        FirewallOperation::Profile
        | FirewallOperation::Global
        | FirewallOperation::AllDeleted
        | FirewallOperation::Reset => Kind::FirewallChanged,
    })
}

/// What becomes of an event about one firewall rule. One of a family with a
/// rule of its own is matched even where that rule does not count it: it
/// warns, whatever the rule's history.
fn firewall_rule(
    operation: RuleOperation,
    fields: Fields<'_>,
    ipban: Option<&str>,
) -> Option<Kind> {
    let family = FirewallFamily::of(operation, fields);
    Some(if settings::defender_firewall_rule(operation, fields) {
        Kind::DefenderFirewallRule
    } else if family == Some(FirewallFamily::EmergingThreats)
        && ipban.is_some_and(|a| settings::ipban_emerging_threats_rule(operation, fields, a))
    {
        Kind::IpBanBlockRule
    } else if family.is_some() {
        Kind::FirewallChanged
    } else if ipban.is_some_and(|a| settings::ipban_block_rule(fields, a)) {
        Kind::IpBanBlockRule
    } else if settings::windows_service_rule(operation, fields) {
        Kind::WindowsSessionRule
    } else if settings::edge_mdns_rule(operation, fields) {
        Kind::EdgeMdnsRule
    } else if settings::browser_updater_rule(operation, fields) {
        Kind::BrowserUpdaterRule
    } else if settings::office_rule(operation, fields) {
        Kind::OfficeRule
    } else if settings::package_rule(operation, fields) {
        Kind::PackageRule
    } else if ipban.is_some_and(|a| settings::ipban_rule(fields, a)) {
        Kind::IpBanRuleChanged
    } else {
        return None;
    })
}

/// Events whose kind and description are both fixed by their source and ID.
/// The description rides in the one table that recognises the event, so
/// [`crate::text`] reads it from here rather than repeating the match.
pub(crate) fn fixed_event(channel: &str, provider: &str, id: u64) -> Option<(Kind, &'static str)> {
    Some(match (channel, provider, id) {
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 1006 | 1116) => {
            (Kind::DefenderThreat, "malware detected")
        }
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 1015) => {
            (Kind::DefenderThreat, "suspicious behaviour detected")
        }
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, DEFENDER_ACTION_TAKEN) => {
            (Kind::DefenderThreat, "action taken against malware")
        }
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, DEFENDER_ACTION_FAILED) => {
            (Kind::DefenderThreat, "action against malware failed")
        }
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 1119) => (
            Kind::DefenderThreat,
            "critical failure acting against malware",
        ),
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5001) => {
            (Kind::ProtectionDisabled, "real-time protection disabled")
        }
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5010) => {
            (Kind::ProtectionDisabled, "antispyware scanning disabled")
        }
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5012) => {
            (Kind::ProtectionDisabled, "antivirus scanning disabled")
        }
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 1121) => {
            (Kind::AsrBlock, "attack surface reduction block")
        }
        (SECURITY, EVENTLOG_PROVIDER, 1102) | (SYSTEM, EVENTLOG_PROVIDER, 104) => {
            (Kind::LogCleared, "log cleared")
        }
        (SENDER, SENDER, 1) => (
            Kind::CollectionGap,
            "collection gap: the continuity check failed",
        ),
        (SENDER, SENDER, 2) => (
            Kind::CollectionGap,
            "collection gap: a channel could not be read",
        ),
        (SENDER, SENDER, 3) => (Kind::FileBurst, "mass file activity"),
        (SENDER, SENDER, 4) => (
            Kind::SqlStopCheckFailed,
            "the sender could not tell whether a service change was a SQL Server stop",
        ),
        // Never held under the grace, as a 2 is: the sender has moved past
        // the record, so no later read brings it back.
        (SENDER, SENDER, 5) => (
            Kind::CollectionGap,
            "collection gap: an event could not be read",
        ),
        (SENDER, SENDER, sqlstop::RUNNING_ID) => (Kind::SqlServerRunning, "SQL Server running"),
        (APPLICATION, service, sqlstop::SHUTDOWN_ID) if sqlstop::is_service(service) => (
            Kind::SqlServerShutdown,
            "SQL Server ended by a shutdown of Windows",
        ),
        (SYSMON_CHANNEL, SYSMON_PROVIDER, 1) => (Kind::ProcessStart, "suspicious process started"),
        (SYSMON_CHANNEL, SYSMON_PROVIDER, 11) => (Kind::FileDrop, "ransomware file created"),
        (SYSTEM, SCM_PROVIDER, 7036) => (Kind::SqlServerStopped, "SQL Server stopped"),
        (DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5013) => {
            (Kind::TamperBlocked, "Tamper Protection blocked a change")
        }
        (SECURITY, AUDITING_PROVIDER, 4719) => (Kind::AuditPolicyChanged, "audit policy changed"),
        _ => return None,
    })
}

/// The contract's R5 threat: for a recognised 104, the first field named
/// `Channel` if not empty, else none; for a recognised 1102, always none;
/// for a collection gap, the first field named `channel` (the log the gap
/// is in) if not empty, else none; for an unrecognised event, always none;
/// otherwise the first field named `Threat ID`, else the first named
/// `Threat Name`, else none. Only those `Channel` and `channel` fields treat
/// empty as absent. Decided here, stored with the event, and used as is by
/// dedup ([`crate::dedup`]). A 4624's is [`crate::logins`]'; Sysmon events,
/// file-activity reports and SQL Server stops take [`crate::sysmon`]'s; a
/// failed stop check has none; an ASR block's is [`crate::asr`]'s;
/// security settings changes [`crate::settings`]', a 5007's decided in
/// [`recognise`].
fn threat(kind: Kind, id: u64, fields: Fields<'_>) -> Option<String> {
    let named = |name: &str| {
        fields
            .first(name)
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
    };
    match kind {
        Kind::LogCleared if id == 104 => return named("Channel"),
        // Security 1102 already identifies the cleared log by its event ID.
        Kind::LogCleared => return None,
        Kind::CollectionGap | Kind::LogTailLost => return named("channel"),
        Kind::ProcessStart => return sysmon::process_threat(fields),
        Kind::FileDrop => return sysmon::file_threat(fields),
        Kind::FileBurst => return Some(sysmon::burst_threat(fields)),
        Kind::SqlServerStopped | Kind::SqlServerRunning => return sysmon::service_threat(fields),
        Kind::SqlServerShutdown => return None,
        // One bucket per host: a failing stop check pages once, whatever
        // service or record it was reading.
        Kind::SqlStopCheckFailed => return None,
        Kind::AsrBlock => return Some(asr::threat(fields)),
        Kind::TamperBlocked => return Some(settings::tamper_threat(fields)),
        Kind::AuditPolicyChanged | Kind::AuditPolicyAdded => {
            return Some(settings::audit_threat(fields));
        }
        // An unknown schema's `Threat ID` or `Threat Name` is arbitrary
        // sender text: no threat, so nothing of it reaches a key, an alert
        // headline or a summary. Its bucket is host, source and event ID.
        Kind::Unrecognised => return None,
        _ => {}
    }
    fields
        .first("Threat ID")
        .or_else(|| fields.first("Threat Name"))
        .map(str::to_owned)
}

/// A heartbeat's `defender` object as content read it: a unit, so a
/// malformed object is never half used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reading {
    Absent,
    /// Broke the contract; content's finding alerts, rules read nothing.
    Malformed,
    Error,
    State {
        realtime: bool,
        behavior: bool,
        tamper: bool,
        signatures: Ticks,
        threats: u64,
    },
}

/// A heartbeat's values as rules judge them, each usable on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sample {
    /// Used by the ledger to compare current heartbeats and by recovery
    /// to require a usable queue reading.
    pub(crate) queue: Option<u64>,
    pub(crate) rejected: Option<u64>,
    pub(crate) defender: Reading,
    /// The watcher's mail path; none when absent or malformed.
    pub(crate) mail: Option<contract::Mail>,
    /// The watcher's `mail_failed`: failures it observed and no receiver
    /// has yet acknowledged storing; none of either when absent or
    /// malformed.
    pub(crate) mail_failed: MailFailed,
    /// A Linux reporter's ZFS pools; none when absent or malformed.
    pub(crate) pools: Option<Vec<Pool>>,
    /// Why `pools` is absent or not whole, where the reporter says so.
    pub(crate) pools_error: Option<String>,
    /// A Linux reporter's watched filesystems; empty when absent or
    /// malformed.
    pub(crate) filesystems: Vec<Filesystem>,
}

/// Which kinds a heartbeat's `mail_failed` lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct MailFailed {
    pub(crate) check: bool,
    pub(crate) send: bool,
}

/// An R3 state rule that fired, with what the alert shows. Codes are
/// stored; never renumber one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StateFinding {
    RealtimeOff,
    BehaviorOff,
    /// Only decided on a host configured to require Tamper Protection.
    TamperOff,
    Threats(u64),
    /// No `defender` object from a host configured with Defender.
    DefenderAbsent,
    DefenderError,
    /// The signatures' time.
    SignaturesStale(Ticks),
    /// The signatures' time.
    SignaturesFuture(Ticks),
    Rejected(u64),
    /// The queue grew between two current heartbeats. No longer decided
    /// (kvakk#25): one post waiting one run paged. Stored ones keep their
    /// meaning, and an episode open from one still clears as it did.
    QueueGrowing {
        from: u64,
        to: u64,
    },
    /// The queue held posts at two current heartbeats running, `from` at
    /// the earlier and `to` at this one, whether it grew, held or shrank
    /// (kvakk#25): posts waited more than one run. Only a current heartbeat
    /// reporting an empty queue ends it.
    QueueBacklog {
        from: u64,
        to: u64,
    },
    /// The watcher's last login check failed.
    MailCheckFailed,
    /// The watcher's last send failed.
    MailSendFailed,
    /// The watcher reported a login check that failed at some point before
    /// this heartbeat, whatever `mail` says now. History, not state: it
    /// never recovers and is not current state.
    MailCheckReported,
    /// As [`Self::MailCheckReported`], for a send.
    MailSendReported,
    /// A ZFS pool whose `health` is not `ONLINE`, keyed by its `guid`.
    PoolUnhealthy {
        guid: String,
        name: String,
        health: String,
    },
    /// A pool at or above a fill threshold, keyed by its `guid`. `level` is
    /// the episode's: a current reading at warning while the pool's
    /// critical episode is open stays critical, so stepping down pages
    /// nothing; `used` is what this heartbeat reported.
    PoolFill {
        guid: String,
        name: String,
        level: Level,
        used: u8,
    },
    /// As [`Self::PoolFill`], for a filesystem keyed by its `mount`.
    FilesystemFill {
        mount: String,
        level: Level,
        used: u8,
    },
    /// The reporter could not list the host's pools, or not all of them.
    PoolsUnread(String),
    /// A pool listed without its fill, keyed by its `guid`. Its health is
    /// judged all the same.
    PoolFillUnread {
        guid: String,
        name: String,
        error: String,
    },
    /// A watched filesystem that could not be read, one not mounted
    /// included, keyed by its `mount`.
    FilesystemUnread {
        mount: String,
        error: String,
    },
}

crate::record::stored_codes! {
    /// A heartbeat state rule without the values from one observation.
    /// Declaration order is the order in which a heartbeat closes windows.
    enum StateRule: u8, inventory STATE_RULES, cfg(all()) {
        RealtimeOff = 1,
        BehaviorOff = 2,
        TamperOff = 3,
        Threats = 4,
        SignaturesStale = 7,
        SignaturesFuture = 8,
        DefenderAbsent = 5,
        DefenderError = 6,
        Rejected = 9,
        QueueGrowing = 10,
        MailCheckFailed = 11,
        MailSendFailed = 12,
        MailCheckReported = 13,
        MailSendReported = 14,
        PoolUnhealthy = 15,
        PoolFillWarning = 16,
        PoolFillCritical = 17,
        FilesystemFillWarning = 18,
        FilesystemFillCritical = 19,
        QueueBacklog = 20,
        PoolsUnread = 21,
        PoolFillUnread = 22,
        FilesystemUnread = 23,
    }
}

// A stored rule code fixes its severity and key shape, including whether
// it is historical or names a resource. Use a new code for a new meaning.
impl StateRule {
    /// A report of something past rather than of a condition: it alerts
    /// once per R5 window, keyed apart from whether its heartbeat became
    /// current, never recovers, and is never current state.
    pub(crate) const fn historical(self) -> bool {
        matches!(self, Self::MailCheckReported | Self::MailSendReported)
    }

    /// Whether a heartbeat can show the condition gone, so an alert on it
    /// begins an episode that ends in a clearing ([`crate::dedup`]).
    pub(crate) const fn recovers(self) -> bool {
        !self.historical()
    }

    /// A rule held once per pool or filesystem: its key names the
    /// resource ([`What::Resource`]).
    pub(crate) const fn per_resource(self) -> bool {
        self.of_filesystem()
            || matches!(
                self,
                Self::PoolUnhealthy
                    | Self::PoolFillWarning
                    | Self::PoolFillCritical
                    | Self::PoolFillUnread
            )
    }

    /// A per-resource rule whose resource is a filesystem's `mount` rather
    /// than a pool's `guid`.
    pub(crate) const fn of_filesystem(self) -> bool {
        matches!(
            self,
            Self::FilesystemFillWarning | Self::FilesystemFillCritical | Self::FilesystemUnread
        )
    }

    /// Whether a host expected to have `defender` can alert on this rule.
    /// Only two depend on it: no Defender at all, and Tamper Protection off.
    /// Whatever else a `defender` that is there or gives an error shows is
    /// judged on every host ([`state`]).
    pub(crate) const fn applies(self, defender: Defender) -> bool {
        match self {
            Self::DefenderAbsent => matches!(defender, Defender::Present { .. }),
            Self::TamperOff => matches!(defender, Defender::Present { tamper: true }),
            _ => true,
        }
    }

    pub(crate) const fn severity(self) -> Severity {
        match self {
            Self::SignaturesStale
            | Self::SignaturesFuture
            | Self::Rejected
            | Self::QueueGrowing
            | Self::QueueBacklog
            | Self::PoolFillWarning
            | Self::FilesystemFillWarning => Severity::Warning,
            Self::RealtimeOff
            | Self::BehaviorOff
            | Self::TamperOff
            | Self::Threats
            | Self::DefenderAbsent
            | Self::DefenderError
            // The watcher's mail is the only path that reports receiver
            // itself failing.
            | Self::MailCheckFailed
            | Self::MailSendFailed
            // Even a short failure may have hidden a receiver incident.
            | Self::MailCheckReported
            | Self::MailSendReported
            | Self::PoolUnhealthy
            | Self::PoolFillCritical
            | Self::FilesystemFillCritical
            // Each may hide one of the critical ones above.
            | Self::PoolsUnread
            | Self::PoolFillUnread
            | Self::FilesystemUnread => Severity::Critical,
        }
    }

    /// Whether a current heartbeat shows the rule over. `baseline` is the
    /// queue of the current heartbeat before it, if there is one.
    fn is_recovered(
        self,
        sample: &Sample,
        findings: &[StateFinding],
        baseline: Option<u64>,
    ) -> bool {
        let absent = || !findings.iter().any(|finding| finding.rule() == self);
        match self {
            Self::RealtimeOff => matches!(sample.defender, Reading::State { realtime: true, .. }),
            Self::BehaviorOff => matches!(sample.defender, Reading::State { behavior: true, .. }),
            Self::TamperOff => matches!(sample.defender, Reading::State { tamper: true, .. }),
            Self::Threats => matches!(sample.defender, Reading::State { threats: 0, .. }),
            Self::DefenderAbsent | Self::DefenderError => {
                matches!(sample.defender, Reading::State { .. })
            }
            Self::SignaturesStale | Self::SignaturesFuture => {
                matches!(sample.defender, Reading::State { .. }) && absent()
            }
            Self::Rejected => sample.rejected == Some(0),
            // Growth was decided only between current heartbeats, so this
            // is the test the absence of its finding once stood for.
            Self::QueueGrowing => {
                baseline.is_some_and(|from| sample.queue.is_some_and(|to| to <= from))
            }
            Self::QueueBacklog => sample.queue == Some(0),
            Self::PoolsUnread => sample.pools.is_some() && sample.pools_error.is_none(),
            // Positive evidence of the kind that failed: a passing check
            // ends a failed check, only a send ends a failed send. A send
            // failing says nothing of the check, so it ends neither.
            Self::MailCheckFailed => matches!(
                sample.mail,
                Some(contract::Mail::Ok | contract::Mail::CheckOk)
            ),
            Self::MailSendFailed => sample.mail == Some(contract::Mail::Ok),
            // Per resource: see [`recovered`].
            Self::MailCheckReported
            | Self::MailSendReported
            | Self::PoolUnhealthy
            | Self::PoolFillWarning
            | Self::PoolFillCritical
            | Self::PoolFillUnread
            | Self::FilesystemFillWarning
            | Self::FilesystemFillCritical
            | Self::FilesystemUnread => false,
        }
    }
}

impl StateFinding {
    pub(crate) const fn rule(&self) -> StateRule {
        match self {
            Self::RealtimeOff => StateRule::RealtimeOff,
            Self::BehaviorOff => StateRule::BehaviorOff,
            Self::TamperOff => StateRule::TamperOff,
            Self::Threats(_) => StateRule::Threats,
            Self::DefenderAbsent => StateRule::DefenderAbsent,
            Self::DefenderError => StateRule::DefenderError,
            Self::SignaturesStale(_) => StateRule::SignaturesStale,
            Self::SignaturesFuture(_) => StateRule::SignaturesFuture,
            Self::Rejected(_) => StateRule::Rejected,
            Self::QueueGrowing { .. } => StateRule::QueueGrowing,
            Self::QueueBacklog { .. } => StateRule::QueueBacklog,
            Self::MailCheckFailed => StateRule::MailCheckFailed,
            Self::MailSendFailed => StateRule::MailSendFailed,
            Self::MailCheckReported => StateRule::MailCheckReported,
            Self::MailSendReported => StateRule::MailSendReported,
            Self::PoolUnhealthy { .. } => StateRule::PoolUnhealthy,
            Self::PoolFill {
                level: Level::Warning,
                ..
            } => StateRule::PoolFillWarning,
            Self::PoolFill {
                level: Level::Critical,
                ..
            } => StateRule::PoolFillCritical,
            Self::FilesystemFill {
                level: Level::Warning,
                ..
            } => StateRule::FilesystemFillWarning,
            Self::FilesystemFill {
                level: Level::Critical,
                ..
            } => StateRule::FilesystemFillCritical,
            Self::PoolsUnread(_) => StateRule::PoolsUnread,
            Self::PoolFillUnread { .. } => StateRule::PoolFillUnread,
            Self::FilesystemUnread { .. } => StateRule::FilesystemUnread,
        }
    }

    /// The pool's `guid` or the filesystem's `mount` a per-resource
    /// finding is about.
    pub(crate) fn resource(&self) -> Option<&str> {
        match self {
            Self::PoolUnhealthy { guid, .. }
            | Self::PoolFill { guid, .. }
            | Self::PoolFillUnread { guid, .. } => Some(guid),
            Self::FilesystemFill { mount, .. } | Self::FilesystemUnread { mount, .. } => {
                Some(mount)
            }
            _ => None,
        }
    }

    /// What a finding about a pool calls it.
    pub(crate) fn pool_name(&self) -> Option<&str> {
        match self {
            Self::PoolUnhealthy { name, .. }
            | Self::PoolFill { name, .. }
            | Self::PoolFillUnread { name, .. } => Some(name),
            _ => None,
        }
    }

    /// Whether this finding of a current heartbeat shows how it stands with
    /// what a live alert was about: the same rule on the same resource, or
    /// the other fill level, since a resource has one fill. Nothing else
    /// does: a fill that could not be read says nothing of the fill.
    pub(crate) fn shows(&self, what: &What) -> bool {
        const fn level(rule: StateRule) -> StateRule {
            match rule {
                StateRule::PoolFillWarning => StateRule::PoolFillCritical,
                StateRule::FilesystemFillWarning => StateRule::FilesystemFillCritical,
                rule => rule,
            }
        }
        match (self.what(true), what) {
            (
                What::Resource { rule, resource, .. },
                What::Resource {
                    rule: of,
                    resource: about,
                    live: true,
                },
            ) => resource == *about && level(rule) == level(*of),
            (own, what) => own == *what,
        }
    }

    /// The finding's R5 key, `live` when its heartbeat became current.
    pub(crate) fn what(&self, live: bool) -> What {
        let rule = self.rule();
        match self.resource() {
            Some(resource) => What::Resource {
                rule,
                resource: resource.to_owned(),
                live,
            },
            None => What::State { rule, live },
        }
    }

    /// A fill finding at warning, raised to critical: what a current
    /// reading at warning becomes while its resource's critical episode is
    /// open. None for anything else.
    pub(crate) fn raised(&self) -> Option<Self> {
        match self {
            Self::PoolFill {
                guid,
                name,
                level: Level::Warning,
                used,
            } => Some(Self::PoolFill {
                guid: guid.clone(),
                name: name.clone(),
                level: Level::Critical,
                used: *used,
            }),
            Self::FilesystemFill {
                mount,
                level: Level::Warning,
                used,
            } => Some(Self::FilesystemFill {
                mount: mount.clone(),
                level: Level::Critical,
                used: *used,
            }),
            _ => None,
        }
    }
}

/// R3 and the contract's further heartbeat rules, for every heartbeat
/// stored, fresh or not. Queue growth is decided by the caller, which owns
/// current state. Signatures older than `stale` before `arrival` alert
/// (`reference/requirements.md`, R3; configured,
/// [`crate::timing::Timing::signatures_stale`]).
pub(crate) fn state(
    sample: &Sample,
    defender: Defender,
    arrival: Ticks,
    thresholds: (Ticks, Storage),
) -> Vec<StateFinding> {
    let (stale, storage) = thresholds;
    let mut out = Vec::new();
    match (sample.defender, defender) {
        (Reading::Absent, Defender::Present { .. }) => out.push(StateFinding::DefenderAbsent),
        (Reading::Error, _) => out.push(StateFinding::DefenderError),
        (
            Reading::State {
                realtime,
                behavior,
                tamper,
                signatures,
                threats,
            },
            _,
        ) => {
            if !realtime {
                out.push(StateFinding::RealtimeOff);
            }
            if !behavior {
                out.push(StateFinding::BehaviorOff);
            }
            if !tamper && defender == (Defender::Present { tamper: true }) {
                out.push(StateFinding::TamperOff);
            }
            if threats > 0 {
                out.push(StateFinding::Threats(threats));
            }
            let delta = signatures - arrival;
            if delta < -stale {
                out.push(StateFinding::SignaturesStale(signatures));
            } else if delta > FUTURE {
                out.push(StateFinding::SignaturesFuture(signatures));
            }
        }
        (Reading::Absent | Reading::Malformed, _) => {}
    }
    if let Some(n) = sample.rejected.filter(|n| *n > 0) {
        out.push(StateFinding::Rejected(n));
    }
    match sample.mail {
        Some(contract::Mail::CheckFailed) => out.push(StateFinding::MailCheckFailed),
        Some(contract::Mail::SendFailed) => out.push(StateFinding::MailSendFailed),
        Some(contract::Mail::Ok | contract::Mail::CheckOk) | None => {}
    }
    // A reported failure of the kind `mail` reports failing now is the live
    // rule's to count (perhaps a different failure of that kind: the two
    // are coalesced, as R5 coalesces repeats).
    if sample.mail_failed.check && sample.mail != Some(contract::Mail::CheckFailed) {
        out.push(StateFinding::MailCheckReported);
    }
    if sample.mail_failed.send && sample.mail != Some(contract::Mail::SendFailed) {
        out.push(StateFinding::MailSendReported);
    }
    if let Some(error) = &sample.pools_error {
        out.push(StateFinding::PoolsUnread(error.clone()));
    }
    for p in sample.pools.iter().flatten() {
        if p.health != ONLINE {
            out.push(StateFinding::PoolUnhealthy {
                guid: p.guid.clone(),
                name: p.name.clone(),
                health: p.health.clone(),
            });
        }
        out.extend(match &p.fill {
            Ok(used) => storage.level(*used).map(|level| StateFinding::PoolFill {
                guid: p.guid.clone(),
                name: p.name.clone(),
                level,
                used: *used,
            }),
            Err(error) => Some(StateFinding::PoolFillUnread {
                guid: p.guid.clone(),
                name: p.name.clone(),
                error: error.clone(),
            }),
        });
    }
    for f in &sample.filesystems {
        let mount = f.mount.clone();
        out.extend(match &f.fill {
            Ok(used) => storage
                .level(*used)
                .map(|level| StateFinding::FilesystemFill {
                    mount,
                    level,
                    used: *used,
                }),
            Err(error) => Some(StateFinding::FilesystemUnread {
                mount,
                error: error.clone(),
            }),
        });
    }
    out
}

/// What one alert is about, as decided: the facts [`crate::text`] words.
/// A post's facts carry no copy of its endpoint, id or body; the renderer
/// reads them from the frame's post.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Fact<'a> {
    PathRefused(Option<&'a str>),
    HostRefused {
        endpoint: Endpoint,
        claimed: Option<&'a Claim>,
    },
    /// A tailnet peer refused at step 1.
    PeerRefused {
        why: PeerRefusal,
        name: Option<&'a str>,
    },
    /// The envelope broke the contract; the post has no accepted id.
    Envelope(&'a [Problem]),
    /// The post's id was reused for a different body.
    Reused,
    /// Content that breaks the contract, in the occurrence's event if any.
    Content(Problem),
    /// A fresh heartbeat that ends a silence.
    Back,
    State(&'a StateFinding),
    /// A new event, at the occurrence's position in the post's `events`.
    Event(&'a EventFacts),
    Silence(&'a Silence),
    /// A node enrolled by the post: "new host", or enrolled again.
    Enrolled(&'a Enrollment),
    /// A class observation that alerts: a drop, or a pin disagreement.
    Observed(&'a Observation),
    /// A hold that ended unresolved.
    GapPage(&'a Page),
    /// An R5 window's summary of repeats up to its deadline.
    Window(&'a Window),
    /// An alerted live state rule a current heartbeat showed over, with
    /// the repeats its still open window counted, if one was.
    Cleared(&'a Clearing),
}

/// One alert a committed frame raises: its severity, who it is about, its
/// R5 key where dedup counts it, and the fact it reports.
#[derive(Debug, Clone)]
pub(crate) struct Occurrence<'a> {
    pub(crate) severity: Severity,
    pub(crate) subject: Principal,
    /// The position in the post's `events`, for an event or content alert.
    pub(crate) event: Option<u32>,
    pub(crate) key: Option<Key>,
    /// A logon: published as a message of its own, never grouped.
    pub(crate) alone: bool,
    pub(crate) fact: Fact<'a>,
}

/// What a committed frame shows: its occurrences as R5 dedup decided them
/// at commit ([`crate::dedup`]), in order, then the windows it reports
/// (repeats before a recovery, then a summary's).
pub(crate) fn shown(frame: &Frame) -> Vec<Occurrence<'_>> {
    let all = occurrences(frame);
    let show = {
        let keys: Vec<Option<&Key>> = all.iter().map(|o| o.key.as_ref()).collect();
        dedup::shown(&frame.dedup, &keys)
    };
    let mut out: Vec<Occurrence<'_>> = all
        .into_iter()
        .zip(show)
        .filter_map(|(o, s)| s.then_some(o))
        .collect();
    // A clearing is good news at Info, like "back", and every one is
    // reported, whether or not its window was still open or counted
    // anything, so the owner hears that every alerted rule cleared. A
    // deadline summary keeps the rule's severity, since the condition may
    // still hold.
    let report = |key: &Key, severity, fact| Occurrence {
        severity,
        subject: key.subject().clone(),
        event: None,
        key: None,
        alone: false,
        fact,
    };
    for c in &frame.dedup.cleared {
        out.push(report(&c.key, Severity::Info, Fact::Cleared(c)));
    }
    if let Record::Summaries(windows) = &frame.record {
        out.extend(
            windows
                .iter()
                .map(|w| report(&w.key, key_severity(w.key.what()), Fact::Window(w))),
        );
    }
    out
}

/// Every alert a committed frame's record raises, before dedup, each with
/// its R5 key where dedup counts it. Ingest's own alerts (refusals, reused
/// ids, content that breaks the contract) are critical. The holds a post
/// ended page first, so one it brings under the same key repeats the page.
/// The order is [`Frame::mark_keys`]'s, so nothing here renders.
pub(crate) fn occurrences(frame: &Frame) -> Vec<Occurrence<'_>> {
    let ended = frame.dedup.ended.iter().map(page_occurrence);
    ended.chain(record_occurrences(frame)).collect()
}

/// A page alerts under the held key itself, at that key's severity
/// (critical for a channel, warning for a network sensor flag or a SQL
/// Server stop), so it opens the window and episode an unheld alert would
/// have.
fn page_occurrence(p: &Page) -> Occurrence<'_> {
    Occurrence {
        severity: key_severity(p.key.what()),
        subject: p.key.subject().clone(),
        event: None,
        key: Some(p.key.clone()),
        alone: false,
        fact: Fact::GapPage(p),
    }
}

/// [`occurrences`] of the frame's record alone.
fn record_occurrences(frame: &Frame) -> Vec<Occurrence<'_>> {
    let critical = |subject: Principal, fact, key| Occurrence {
        severity: Severity::Critical,
        subject,
        event: None,
        key,
        alone: false,
        fact,
    };
    match &frame.record {
        Record::PathRefused(who, path) => {
            let key = Key::new(who.clone(), What::PathRefused);
            vec![critical(
                who.clone(),
                Fact::PathRefused(path.as_deref()),
                Some(key),
            )]
        }
        Record::HostRefused {
            host,
            endpoint,
            claimed,
        } => {
            let what = What::HostRefused {
                endpoint: *endpoint,
                claim: claimed.as_ref().map(|c| c.digest),
            };
            let who = Principal::Host(host.clone());
            let fact = Fact::HostRefused {
                endpoint: *endpoint,
                claimed: claimed.as_ref(),
            };
            vec![critical(who.clone(), fact, Some(Key::new(who, what)))]
        }
        Record::PeerRefused { peer, why, name } => {
            let fact = Fact::PeerRefused {
                why: *why,
                name: name.as_deref(),
            };
            // A watched host's node with no class counts in the bucket its
            // drop opened.
            let what = if *why == PeerRefusal::Unclassed {
                What::Unclassed
            } else {
                What::PeerRefused
            };
            let key = Key::new(peer.clone(), what);
            vec![critical(peer.clone(), fact, Some(key))]
        }
        Record::Post(p) => post_occurrences(p),
        // Outside the client filter: identity is never quieted. A drop to
        // no class opens the node's refusal bucket; a rise is the digest's.
        Record::Observed(o) => match o.effect {
            Effect::DropNone => {
                let node = Principal::Node(o.node.clone());
                let key = Key::new(node.clone(), What::Unclassed);
                vec![critical(node, Fact::Observed(o), Some(key))]
            }
            Effect::Drop | Effect::Disagree => vec![Occurrence {
                severity: Severity::Warning,
                ..critical(Principal::Host(o.host.clone()), Fact::Observed(o), None)
            }],
            Effect::Nothing | Effect::Rise => Vec::new(),
        },
        // A digest is published on its own terms (crate::text), not as an
        // alert.
        // A note is published by its own rendering ([`crate::publish`]).
        Record::Watch(_)
        | Record::Summaries(_)
        | Record::Identity(_)
        | Record::Digest(_)
        | Record::Note(_) => Vec::new(),
        // A client's long absence warns (requirements, point 17); a
        // server's silence, or an absence escalated by a promotion, is
        // critical.
        Record::Silence(s) => vec![Occurrence {
            severity: match s.class {
                Class::Server => Severity::Critical,
                Class::Client => Severity::Warning,
            },
            ..critical(Principal::Host(s.host.clone()), Fact::Silence(s), None)
        }],
        Record::GapPages(pages) => pages.iter().map(page_occurrence).collect(),
    }
}

fn post_occurrences(p: &Post) -> Vec<Occurrence<'_>> {
    let class = p.class();
    let mut out = Vec::new();
    let mut put = |severity, event, fact, what: Option<What>, alone| {
        out.push(Occurrence {
            severity,
            subject: Principal::Host(p.host.clone()),
            event,
            key: what.map(|what| Key::new(Principal::Host(p.host.clone()), what)),
            alone,
            fact,
        });
    };
    // Enrollment is identity, outside the client filter.
    if let Some(e) = &p.enrolled {
        put(Severity::Warning, None, Fact::Enrolled(e), None, false);
    }
    let (reused, findings, detail) = match &p.outcome {
        Outcome::Refused(problems) => {
            put(
                Severity::Critical,
                None,
                Fact::Envelope(problems),
                None,
                false,
            );
            return out;
        }
        Outcome::Accepted {
            reused,
            findings,
            detail,
            ..
        } => (*reused, findings, &**detail),
    };
    if reused {
        put(Severity::Critical, None, Fact::Reused, None, false);
    }
    for f in findings {
        let what = What::Content {
            endpoint: p.endpoint,
            problem: f.problem,
        };
        put(
            Severity::Critical,
            f.event,
            Fact::Content(f.problem),
            Some(what),
            false,
        );
    }
    match detail {
        Detail::Heartbeat {
            findings,
            back,
            current,
            ..
        } => {
            if *back {
                put(Severity::Info, None, Fact::Back, None, false);
            }
            for f in findings {
                let rule = f.rule();
                // A client's warnings are counted, never alerted: no
                // occurrence, so no key, window, episode or clearing.
                if quieted(class, rule.severity()) {
                    continue;
                }
                // A report of the past is one bucket whatever its
                // heartbeat's standing: a retry that became current
                // must not page again.
                let what = f.what(*current && !rule.historical());
                put(rule.severity(), None, Fact::State(f), Some(what), false);
            }
        }
        Detail::Events(verdicts) => {
            for (i, v) in verdicts.iter().enumerate() {
                let Verdict::New(e) = v else { continue };
                // Counted and stored-only kinds make no occurrence at all:
                // an occurrence without a key would still notify.
                let Disposition::Alert(severity) = e.kind.disposition() else {
                    continue;
                };
                // Counted on a client, in the digest's own count.
                if quieted(class, severity) {
                    continue;
                }
                // The body cap keeps a post far below u32::MAX events, so
                // the fallback is unreachable; it would only misnumber.
                let at = u32::try_from(i).unwrap_or(u32::MAX);
                // Every logon notifies (the owner's ruling): no R5 key, and
                // AlertKind refuses one. Every other alerting kind has one,
                // a program's logon too, though a message of its own.
                let logon = matches!(e.kind, Kind::Logon | Kind::ProgramLogon);
                let what = AlertKind::new(e.kind).map(|kind| event_what(e, kind));
                put(severity, Some(at), Fact::Event(e), what, logon);
            }
        }
    }
    out
}

/// A new event's R5 key, from its stored facts.
pub(crate) fn event_what(e: &EventFacts, kind: AlertKind) -> What {
    What::Event {
        kind,
        channel: e.channel.clone(),
        provider: e.provider.clone(),
        id: e.id,
        threat: e.threat.clone(),
    }
}

/// A key's severity: fixed by its kind or code, as its alerts' are.
pub(crate) const fn key_severity(what: &What) -> Severity {
    match what {
        What::Event { kind, .. } => kind.severity(),
        What::State { rule, .. } | What::Resource { rule, .. } => rule.severity(),
        What::Content { .. }
        | What::PathRefused
        | What::HostRefused { .. }
        | What::PeerRefused
        | What::Unclassed => Severity::Critical,
    }
}

/// The live state rules a heartbeat that became current shows to be over:
/// positive evidence only. A usable `defender` reading ends the rules it
/// rules out (signatures by what this heartbeat found), an `error` or
/// absent or malformed one ends none; `rejected` of 0 ends `rejected`;
/// `mail` `ok` ends both mail rules, `check-ok` the failed check only, and
/// an absent or malformed `mail` none.
/// An empty queue ends a backlog, whatever came before it. A growth, no
/// longer decided, ends only against `baseline`, the previous current
/// heartbeat's queue: a queue no larger than it. `tamper` false ends
/// nothing, whether or not the host still requires Tamper Protection: a
/// host reconfigured from `tamper = true` to false keeps an open live
/// Tamper Protection off window until its deadline. Considered and kept:
/// no further heartbeat yields that finding there, so the window counts
/// nothing more and only expires.
///
/// A pool or filesystem is over only where this heartbeat's conforming
/// array lists it with no finding of that family: health `ONLINE` ends its
/// health rule, fill below `warn_percent` both fill levels, any fill the
/// want of one. One listed without its fill ends no fill level, and one the
/// array leaves out ends nothing. A conforming `pools` without a
/// `pools_error` is whole, even empty, and ends the failure to list them.
pub(crate) fn recovered(
    sample: &Sample,
    findings: &[StateFinding],
    baseline: Option<u64>,
) -> Vec<What> {
    let live = |rule| What::State { rule, live: true };
    let mut out: Vec<What> = STATE_RULES
        .iter()
        .copied()
        .filter(|rule| !rule.per_resource())
        .filter(|rule| rule.is_recovered(sample, findings, baseline))
        .map(live)
        .collect();
    let held = |resource: &str, rules: &[StateRule]| {
        findings
            .iter()
            .any(|f| f.resource() == Some(resource) && rules.contains(&f.rule()))
    };
    let mut over = |resource: &str, rules: &[StateRule]| {
        if !held(resource, rules) {
            out.extend(rules.iter().map(|&rule| What::Resource {
                rule,
                resource: resource.to_owned(),
                live: true,
            }));
        }
    };
    for p in sample.pools.iter().flatten() {
        over(&p.guid, &[StateRule::PoolUnhealthy]);
        if p.fill.is_ok() {
            over(
                &p.guid,
                &[StateRule::PoolFillWarning, StateRule::PoolFillCritical],
            );
            over(&p.guid, &[StateRule::PoolFillUnread]);
        }
    }
    for f in &sample.filesystems {
        if f.fill.is_ok() {
            over(
                &f.mount,
                &[
                    StateRule::FilesystemFillWarning,
                    StateRule::FilesystemFillCritical,
                ],
            );
            over(&f.mount, &[StateRule::FilesystemUnread]);
        }
    }
    out
}

/// The first value of the field `name` in a stored event.
pub(crate) fn field<'a>(event: &'a Value, name: &str) -> Option<&'a str> {
    named_values(event_fields(event), name).next()
}

/// A stored event's `fields` pairs, in order, skipping any that are not
/// a pair of strings.
pub(crate) fn event_fields(event: &Value) -> impl Iterator<Item = (&str, &str)> {
    event
        .get("fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(field_pair)
}

pub(crate) fn field_pair(pair: &Value) -> Option<(&str, &str)> {
    match pair.as_array()?.as_slice() {
        [Value::String(name), Value::String(value)] => Some((name.as_str(), value.as_str())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::TICKS_PER_DAY as DAY;

    /// The state rules under the default signature age.
    fn state(sample: &Sample, defender: Defender, arrival: Ticks) -> Vec<StateFinding> {
        super::state(
            sample,
            defender,
            arrival,
            (
                crate::timing::DEFAULT.signatures_stale,
                crate::storage::DEFAULT,
            ),
        )
    }

    #[test]
    fn the_signature_age_is_configured() {
        let s = sample(true, 0);
        let d = Defender::Present { tamper: true };
        assert!(super::state(&s, d, DAY, (DAY, crate::storage::DEFAULT)).is_empty());
        assert_eq!(
            super::state(&s, d, DAY + 1, (DAY, crate::storage::DEFAULT)),
            vec![StateFinding::SignaturesStale(0)]
        );
    }

    #[test]
    fn only_ipban_as_system_refreshing_its_emerging_threats_blocks_is_counted() {
        const APP: &str = "C:\\Program Files\\IPBan\\Example.IPBan.exe";
        const SVC: &str = "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052";
        let rules = HostRules::with(crate::logins::Logins::default(), Vec::new(), Some(APP));
        let rule = |id, pairs: &[(&str, &str)]| {
            let mut fields = vec![("RuleId", "{r}")];
            fields.extend_from_slice(pairs);
            classify(FIREWALL_CHANNEL, FIREWALL_PROVIDER, id, &fields, &rules).0
        };
        let name = ("RuleName", "IPBan_EmergingThreats_1000");
        let by = ("ModifyingApplication", APP);
        let system = ("ModifyingUser", "S-1-5-18");
        for id in [2004, 2005, 2071, 2073, 2097, 2099] {
            assert_eq!(
                rule(id, &[name, by, system, ("Action", "2")]),
                Kind::IpBanBlockRule,
                "{id}"
            );
            // An allow rule, or no single action, warns.
            assert_eq!(
                rule(id, &[name, by, system, ("Action", "3")]),
                Kind::FirewallChanged
            );
            assert_eq!(rule(id, &[name, by, system]), Kind::FirewallChanged);
        }
        for id in [2006, 2052] {
            assert_eq!(rule(id, &[name, by, system]), Kind::IpBanBlockRule, "{id}");
        }
        let block = ("Action", "2");
        // Another user, another writer, the Windows Firewall service, or a
        // repeated name warns, and never reaches IPBan's hash memory.
        assert_eq!(
            rule(2097, &[name, by, ("ModifyingUser", "S-1-5-20"), block]),
            Kind::FirewallChanged
        );
        assert_eq!(rule(2097, &[name, by, block]), Kind::FirewallChanged);
        assert_eq!(
            rule(
                2097,
                &[name, ("ModifyingApplication", "C:\\x.exe"), system, block]
            ),
            Kind::FirewallChanged
        );
        assert_eq!(
            rule(
                2097,
                &[
                    name,
                    ("ModifyingApplication", crate::settings::SVCHOST),
                    ("ModifyingUser", SVC),
                    block
                ]
            ),
            Kind::FirewallChanged
        );
        assert_eq!(
            rule(2097, &[name, ("RuleName", "x"), by, system, block]),
            Kind::FirewallChanged
        );
        // A host not configured as running IPBan.
        let off = HostRules::default();
        let fields = [("RuleId", "{r}"), name, by, system, block];
        assert_eq!(
            classify(FIREWALL_CHANNEL, FIREWALL_PROVIDER, 2097, &fields, &off).0,
            Kind::FirewallChanged
        );
    }

    #[test]
    fn only_ipban_itself_rewriting_a_block_rule_is_counted() {
        const APP: &str = "C:\\Program Files\\IPBan\\Example.IPBan.exe";
        let rules = HostRules::with(crate::logins::Logins::default(), Vec::new(), Some(APP));
        let classify_on = |rules: &HostRules, id, pairs: &[(&str, &str)]| {
            let mut fields = vec![("RuleId", "{r}")];
            fields.extend_from_slice(pairs);
            classify(FIREWALL_CHANNEL, FIREWALL_PROVIDER, id, &fields, rules).0
        };
        let rule = |id, pairs: &[(&str, &str)]| classify_on(&rules, id, pairs);
        let block = [("RuleName", "IPBan_Block_0"), ("ModifyingApplication", APP)];
        for id in [2004, 2099, 2006, 2052, 2097, 2071, 2073] {
            assert_eq!(rule(id, &block), Kind::IpBanBlockRule, "{id}");
        }
        // A host not configured as running IPBan judges the same events as
        // any rule event.
        let off = HostRules::default();
        assert_eq!(classify_on(&off, 2099, &block), Kind::FirewallChanged);
        let allow = [
            ("RuleName", "IPBan_GlobalWhitelist_0"),
            ("ModifyingApplication", APP),
        ];
        assert_eq!(classify_on(&off, 2099, &allow), Kind::FirewallChanged);
        // IPBan elsewhere is IPBan only where the config says so.
        let moved = HostRules::with(
            crate::logins::Logins::default(),
            Vec::new(),
            Some("D:\\IPBan\\Example.IPBan.exe"),
        );
        assert_eq!(classify_on(&moved, 2099, &block), Kind::FirewallChanged);
        // The allow-list keeps alerting.
        let allow = [
            ("RuleName", "IPBan_GlobalWhitelist_0"),
            ("ModifyingApplication", APP),
        ];
        assert_eq!(rule(2099, &allow), Kind::IpBanRuleChanged);
        // Another process, a case variant of the path, or of the prefix.
        let other = [
            ("RuleName", "IPBan_Block_0"),
            ("ModifyingApplication", "C:\\x.exe"),
        ];
        assert_eq!(rule(2099, &other), Kind::FirewallChanged);
        let cased = [
            ("RuleName", "IPBan_Block_0"),
            (
                "ModifyingApplication",
                "c:\\program files\\ipban\\Example.IPBan.exe",
            ),
        ];
        assert_eq!(rule(2099, &cased), Kind::FirewallChanged);
        let prefix = [("RuleName", "ipban_block_0"), ("ModifyingApplication", APP)];
        assert_eq!(rule(2099, &prefix), Kind::FirewallChanged);
        // A missing or repeated field is not evidence.
        assert_eq!(
            rule(2099, &[("RuleName", "IPBan_Block_0")]),
            Kind::FirewallChanged
        );
        let twice = [
            ("RuleName", "IPBan_Block_0"),
            ("ModifyingApplication", APP),
            ("ModifyingApplication", APP),
        ];
        assert_eq!(rule(2099, &twice), Kind::FirewallChanged);
        // A profile setting is never a block rule.
        assert_eq!(rule(2003, &block), Kind::FirewallChanged);
    }

    #[test]
    fn only_the_firewall_service_adding_or_deleting_a_rule_is_counted() {
        let logins = HostRules::default();
        const SERVICE: &str = "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052";
        let rule = |id, name: &str, app: &str, user: &str| {
            classify(
                FIREWALL_CHANNEL,
                FIREWALL_PROVIDER,
                id,
                &[
                    ("RuleId", "{r}"),
                    ("RuleName", name),
                    ("ModifyingUser", user),
                    ("ModifyingApplication", app),
                ],
                &logins,
            )
            .0
        };
        let name = "Usermode Font Driver Host";
        let svchost = "C:\\Windows\\System32\\svchost.exe";
        for id in [2004, 2071, 2097, 2006, 2052] {
            assert_eq!(
                rule(id, name, svchost, SERVICE),
                Kind::WindowsSessionRule,
                "{id}"
            );
        }
        // Whatever the rule's name: per-app rules too.
        for other in [
            "1_https___addin.insights.static.microsoft",
            "Adobe Acrobat Reader Protected Mode",
            "OICE_16_974FA576_32C1D314_1",
        ] {
            assert_eq!(
                rule(2097, other, svchost, SERVICE),
                Kind::WindowsSessionRule
            );
        }
        // A modify, another program, another service SID, or not a service.
        let fw = Kind::FirewallChanged;
        assert_eq!(rule(2099, name, svchost, SERVICE), fw);
        assert_eq!(rule(2005, name, svchost, SERVICE), fw);
        assert_eq!(rule(2073, name, svchost, SERVICE), fw);
        assert_eq!(rule(2097, name, "C:\\x.exe", SERVICE), fw);
        assert_eq!(rule(2097, name, svchost, "S-1-5-18"), fw);
        assert_eq!(rule(2097, name, svchost, "S-1-5-80-0"), fw);
        // The font driver rule by another, well-formed service SID warns now.
        assert_eq!(rule(2097, name, svchost, "S-1-5-80-1-2-3-4-5"), fw);
        assert_eq!(rule(2097, name, svchost, &SERVICE.to_lowercase()), fw);
    }

    /// The Windows Firewall service empties store 12 at each start and tells
    /// of each network change; anyone or anything else warns.
    #[test]
    fn the_firewall_services_own_store_and_network_changes_are_quiet() {
        const SERVICE: &str = "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052";
        const ENGINE: &str =
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26100.4-0\\MsMpEng.exe";
        let svchost = settings::SVCHOST;
        let kind = |id, what: (&str, &str), user: &str, app: &str| {
            let fields = [what, ("ModifyingUser", user), ("ModifyingApplication", app)];
            firewall_kind(id, &fields)
        };
        let fw = Kind::FirewallChanged;
        for id in [2033, 2059] {
            let cleared = |store, user, app| kind(id, ("Store Type", store), user, app);
            assert_eq!(cleared("12", SERVICE, svchost), Kind::WindowsSessionRule);
            assert_eq!(cleared("2", SERVICE, svchost), fw);
            assert_eq!(cleared("12", "S-1-5-18", svchost), fw);
            assert_eq!(cleared("12", SERVICE, "C:\\x.exe"), fw);
            assert_eq!(cleared("2", "S-1-5-18", ENGINE), fw);
        }
        for id in [2002, 2083] {
            let set = |setting, user| kind(id, ("SettingType", setting), user, "");
            assert_eq!(set("2", SERVICE), Kind::FirewallNetworkProfile);
            assert_eq!(set("2", "S-1-5-18"), fw);
            assert_eq!(set("3", SERVICE), fw);
        }
        for id in [2032, 2060] {
            let none = ("Store Type", "12");
            assert_eq!(kind(id, none, SERVICE, svchost), fw);
        }
    }

    /// The kind of a warning does not say whether the rule's history may
    /// still count the event: the classification does.
    #[test]
    fn only_a_rule_event_nothing_matches_is_left_to_the_history() {
        let teams = r"C:\Program Files\WindowsApps\MSTeams_25290.205.3863.3390_x64__8wekyb3d8bbwe\ms-teams.exe";
        let named = |name| vec![("RuleId", "{r}"), ("RuleName", name)];
        let mut defender = named("x");
        defender.push(("ServiceName", "WinDefend"));
        let mut package = named("x");
        package.extend([
            ("ApplicationPath", teams),
            ("ModifyingUser", settings::SYSTEM_SID),
            ("ModifyingApplication", settings::SVCHOST),
        ]);
        let fw = Kind::FirewallChanged;
        for (id, fields, kind, unmatched) in [
            (2097, named("x"), fw, true),
            (2099, named("x"), fw, true),
            (2052, named("x"), fw, true),
            // One of IPBan's others has no rule of its own here.
            (2052, named("IPBan_Block_0"), fw, true),
            (2097, defender.clone(), fw, false),
            (2099, defender.clone(), fw, false),
            // A delete says nothing of the service.
            (2052, defender, fw, true),
            (2099, named("IPBan_EmergingThreats_0"), fw, false),
            (2052, named("IPBan_EmergingThreats_0"), fw, false),
            (2097, package, Kind::PackageRule, false),
            (2003, Vec::new(), fw, false),
            (2002, Vec::new(), fw, false),
            (2033, Vec::new(), fw, false),
            (2032, Vec::new(), fw, false),
        ] {
            let site = HostRules::default();
            let r = recognise(
                FIREWALL_CHANNEL,
                FIREWALL_PROVIDER,
                id,
                &fields,
                &site,
                None,
            );
            assert_eq!((r.kind, r.unmatched), (kind, unmatched), "{id} {fields:?}");
        }
        let site = HostRules::default();
        assert!(!recognise("Other", FIREWALL_PROVIDER, 2097, &[], &site, None).unmatched);
    }

    #[test]
    fn defenders_engine_rewriting_its_rules_is_counted_before_any_other_rule() {
        const ENGINE: &str =
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26100.4-0\\MsMpEng.exe";
        const SERVICE: &str = "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052";
        let ipban = HostRules::with(
            crate::logins::Logins::default(),
            Vec::new(),
            Some("C:\\Program Files\\IPBan\\DigitalRuby.IPBan.exe"),
        );
        let kind = |id, fields: &[(&str, &str)]| {
            classify(FIREWALL_CHANNEL, FIREWALL_PROVIDER, id, fields, &ipban).0
        };
        let by = |app, user, name, service: Option<&'static str>| {
            let mut f = vec![
                ("RuleId", "{r}"),
                ("RuleName", name),
                ("ModifyingApplication", app),
                ("ModifyingUser", user),
            ];
            if let Some(s) = service {
                f.push(("ServiceName", s));
            }
            f
        };
        let counted = Kind::DefenderFirewallRule;
        // Every delete by the engine as SYSTEM, whatever the rule's name,
        // even one IPBan's Emerging Threats rule would otherwise judge.
        for name in ["WinDefend Outbound for TCP", "IPBan_EmergingThreats_0", ""] {
            for id in [2006, 2052] {
                assert_eq!(kind(id, &by(ENGINE, "S-1-5-18", name, None)), counted);
            }
        }
        // An add or change of a WinDefend rule by it.
        for id in [2004, 2071, 2097, 2005, 2073, 2099] {
            let f = by(ENGINE, "S-1-5-18", "Begrensningsregel", Some("WinDefend"));
            assert_eq!(kind(id, &f), counted, "{id}");
        }
        // A WinDefend rule written by anyone else warns, even the Windows
        // Firewall service, whose adds are otherwise counted.
        let fw = Kind::FirewallChanged;
        let svchost = settings::SVCHOST;
        assert_eq!(
            kind(2004, &by(svchost, SERVICE, "x", Some("WinDefend"))),
            fw
        );
        assert_eq!(
            kind(2004, &by(svchost, SERVICE, "x", None)),
            Kind::WindowsSessionRule
        );
        assert_eq!(
            kind(2004, &by(ENGINE, "S-1-5-19", "x", Some("WinDefend"))),
            fw
        );
        // The engine adding another service's rule is judged as before.
        assert_eq!(kind(2004, &by(ENGINE, "S-1-5-18", "x", Some("Other"))), fw);
        assert_eq!(counted.disposition(), Disposition::Count);
        assert_eq!(Kind::CollectionGapHeld.disposition(), Disposition::Store);
    }

    #[test]
    fn only_edges_installer_adding_its_mdns_rule_is_counted() {
        let logins = HostRules::default();
        const SETUP: &str = "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\{F3C4FE00-EFD5-403B-9569-398A20F1BA4A}\\EDGEMITMP_1.tmp\\setup.exe";
        let base = [
            ("RuleId", "{r}"),
            ("RuleName", "Microsoft Edge (mDNS-In)"),
            ("LocalPorts", "5353"),
            ("ModifyingUser", "S-1-5-18"),
            ("ModifyingApplication", SETUP),
        ];
        let kind = |id, fields: &[(&str, &str)]| {
            classify(FIREWALL_CHANNEL, FIREWALL_PROVIDER, id, fields, &logins).0
        };
        fn replaced<'a>(
            base: &[(&'a str, &'a str)],
            name: &str,
            value: &'a str,
        ) -> Vec<(&'a str, &'a str)> {
            base.iter()
                .map(|&(n, v)| (n, if n == name { value } else { v }))
                .collect()
        }
        let with = |name: &str, value: &'static str| replaced(&base, name, value);
        for id in [2004, 2071, 2097] {
            assert_eq!(kind(id, &base), Kind::EdgeMdnsRule, "{id}");
        }
        assert_eq!(
            kind(2097, &with("RuleName", "Microsoft Edge mDNS-In")),
            Kind::EdgeMdnsRule
        );
        let lower = SETUP.to_ascii_lowercase();
        assert_eq!(
            kind(2097, &replaced(&base, "ModifyingApplication", &lower)),
            Kind::EdgeMdnsRule
        );
        let fw = Kind::FirewallChanged;
        // A change, never; a delete by Edge Update is a browser updater's
        // (kvakk#17), and a change naming no program of Edge's warns.
        for id in [2099, 2005] {
            assert_eq!(kind(id, &base), fw, "{id}");
        }
        for id in [2006, 2052] {
            assert_eq!(kind(id, &base), Kind::BrowserUpdaterRule, "{id}");
        }
        for (name, value) in [
            ("ModifyingUser", "S-1-5-19"),
            ("RuleName", "Microsoft Edge (mDNS-In) 2"),
            ("RuleName", "microsoft edge (mdns-in)"),
            ("LocalPorts", "5353,443"),
            ("LocalPorts", "*"),
            ("RuleId", ""),
            // No folder between Install and setup.exe.
            (
                "ModifyingApplication",
                "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\setup.exe",
            ),
            (
                "ModifyingApplication",
                "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\..\\x\\setup.exe",
            ),
            (
                "ModifyingApplication",
                "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\a\\\\setup.exe",
            ),
            (
                "ModifyingApplication",
                "C:\\Temp\\EdgeUpdate\\Install\\a\\setup.exe",
            ),
            (
                "ModifyingApplication",
                "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\a\\setup.exe",
            ),
            (
                "ModifyingApplication",
                "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\a\\other.exe",
            ),
        ] {
            assert_eq!(kind(2097, &with(name, value)), fw, "{name} {value}");
        }
        // A repeated field is not evidence, even when both say 5353.
        let mut twice = base.to_vec();
        twice.push(("LocalPorts", "5353"));
        assert_eq!(kind(2097, &twice), fw);
        assert_eq!(Kind::EdgeMdnsRule.disposition(), Disposition::Count);
    }

    #[test]
    fn only_a_browsers_updater_rewriting_that_browsers_own_rule_is_counted() {
        let logins = HostRules::default();
        // kvakk#17: Brave Update changing, deleting and re-adding Brave's
        // mDNS rule. The report cut the writer's path short; the file below
        // its GUID folder stands in for it.
        const BRAVE_UPDATE: &str = "C:\\Program Files (x86)\\BraveSoftware\\Update\\Install\\{53DEEF01-0000-0000-0000-000000000000}\\CR_1A2B3.tmp\\setup.exe";
        const BRAVE: &str =
            "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe";
        let kind = |id, fields: &[(&str, &str)]| {
            classify(FIREWALL_CHANNEL, FIREWALL_PROVIDER, id, fields, &logins).0
        };
        let rule = |writer: &'static str, program: Option<&'static str>| {
            let mut f = vec![
                ("RuleId", "e4f076fd-ca3c-446c-9676-90a204038b1d"),
                ("RuleName", "Brave (mDNS-Inn)"),
                ("LocalPorts", "5353"),
                ("RemoteAddresses", "*"),
                ("ModifyingUser", "S-1-5-18"),
                ("ModifyingApplication", writer),
            ];
            if let Some(p) = program {
                f.push(("ApplicationPath", p));
            }
            f
        };
        let counted = Kind::BrowserUpdaterRule;
        let fw = Kind::FirewallChanged;
        for id in [2004, 2071, 2097, 2005, 2073, 2099] {
            assert_eq!(kind(id, &rule(BRAVE_UPDATE, Some(BRAVE))), counted, "{id}");
        }
        // A delete names no program: the writer is the match.
        for id in [2006, 2052] {
            assert_eq!(kind(id, &rule(BRAVE_UPDATE, None)), counted, "{id}");
        }
        assert_eq!(kind(2003, &rule(BRAVE_UPDATE, Some(BRAVE))), fw);

        // Chrome in either Program Files folder, Edge in its own.
        const GOOGLE_UPDATE: &str =
            "C:\\Program Files (x86)\\Google\\Update\\Install\\{G}\\CR_1.tmp\\setup.exe";
        const EDGE_UPDATE: &str = "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\{E}\\EDGEMITMP_1.tmp\\setup.exe";
        for program in [
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "c:\\program files (x86)\\google\\chrome\\application\\chrome.exe",
        ] {
            assert_eq!(kind(2099, &rule(GOOGLE_UPDATE, Some(program))), counted);
        }
        let edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
        assert_eq!(kind(2099, &rule(EDGE_UPDATE, Some(edge))), counted);

        // Each updater only for its own browser's program.
        assert_eq!(kind(2099, &rule(GOOGLE_UPDATE, Some(BRAVE))), fw);
        assert_eq!(kind(2099, &rule(BRAVE_UPDATE, Some(edge))), fw);
        for program in [
            "C:\\Windows\\System32\\svchost.exe",
            "C:\\Program Files\\BraveSoftware\\Brave-Browser\\brave.exe",
            "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application",
            "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\..\\x.exe",
            "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\\\x.exe",
            "D:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
            "",
        ] {
            assert_eq!(
                kind(2097, &rule(BRAVE_UPDATE, Some(program))),
                fw,
                "{program}"
            );
        }
        // An add or change naming no program, or one twice.
        assert_eq!(kind(2097, &rule(BRAVE_UPDATE, None)), fw);
        let mut twice = rule(BRAVE_UPDATE, Some(BRAVE));
        twice.push(("ApplicationPath", BRAVE));
        assert_eq!(kind(2097, &twice), fw);

        // Any other writer or user, even for Brave's own program.
        for writer in [
            "C:\\Program Files (x86)\\BraveSoftware\\Update\\Install\\setup.exe",
            "C:\\Program Files (x86)\\BraveSoftware\\Update\\BraveUpdate.exe",
            "C:\\Program Files (x86)\\BraveSoftware\\Update\\Install\\..\\x\\setup.exe",
            "C:\\Temp\\BraveSoftware\\Update\\Install\\{G}\\setup.exe",
            "C:\\Windows\\System32\\netsh.exe",
            BRAVE,
        ] {
            assert_eq!(kind(2097, &rule(writer, Some(BRAVE))), fw, "{writer}");
            assert_eq!(kind(2052, &rule(writer, None)), fw, "{writer}");
        }
        let swap = |name: &str, value: &'static str| {
            rule(BRAVE_UPDATE, Some(BRAVE))
                .into_iter()
                .map(|(n, v)| (n, if n == name { value } else { v }))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            kind(2097, &swap("ModifyingUser", "S-1-5-21-1-2-3-1001")),
            fw
        );
        assert_eq!(kind(2097, &swap("RuleId", "")), fw);
        assert_eq!(counted.disposition(), Disposition::Count);
        // A forward slash in a component is a separator to Windows.
        assert_eq!(
            kind(
                2097,
                &rule(
                    BRAVE_UPDATE,
                    Some("C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\../x.exe")
                )
            ),
            fw
        );
    }

    #[test]
    fn svchost_as_system_adding_a_rule_for_a_teams_package_program_is_counted() {
        let logins = HostRules::default();
        // kvakk#21: eight such adds on every Teams update, on each RDP server.
        const TEAMS: &str = "C:\\Program Files\\WindowsApps\\MSTeams_25290.205.3863.3390_x64__8wekyb3d8bbwe\\ms-teams.exe";
        let kind = |id, fields: &[(&str, &str)]| {
            classify(FIREWALL_CHANNEL, FIREWALL_PROVIDER, id, fields, &logins).0
        };
        let rule = |program: &'static str| {
            vec![
                ("RuleId", "{TEAMS-1}"),
                ("RuleName", "Microsoft Teams"),
                ("ApplicationPath", program),
                ("ModifyingUser", "S-1-5-18"),
                ("ModifyingApplication", "C:\\Windows\\System32\\svchost.exe"),
            ]
        };
        let counted = Kind::PackageRule;
        let fw = Kind::FirewallChanged;
        for id in [2004, 2071, 2097] {
            assert_eq!(kind(id, &rule(TEAMS)), counted, "{id}");
        }
        // Never a change or a delete.
        for id in [2005, 2073, 2099, 2006, 2052, 2003] {
            assert_eq!(kind(id, &rule(TEAMS)), fw, "{id}");
        }
        for program in [
            "c:\\program files\\windowsapps\\msteams_1.0.0.0_X64__8WEKYB3D8BBWE\\sub\\x.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_65535.0.0.0_x64__8wekyb3d8bbwe\\a.b.exe",
            // Not device names: no port, port 0, two digits.
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\COM.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\com0.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\LPT10.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\console.exe",
        ] {
            assert_eq!(kind(2097, &rule(program)), counted, "{program}");
        }
        for program in [
            // The package folder itself, or no file below it.
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\",
            // Not a package version, architecture, resource or publisher.
            "C:\\Program Files\\WindowsApps\\MSTeams_65536.0.0.0_x64__8wekyb3d8bbwe\\x.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0_x64__8wekyb3d8bbwe\\x.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.+1_x64__8wekyb3d8bbwe\\x.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_arm64__8wekyb3d8bbwe\\x.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64_res_8wekyb3d8bbwe\\x.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__0000000000000\\x.exe",
            "C:\\Program Files\\WindowsApps\\MSTeamsX_1.0.0.0_x64__8wekyb3d8bbwe\\x.exe",
            "C:\\Program Files\\WindowsApps\\Other_1.0.0.0_x64__8wekyb3d8bbwe\\x.exe",
            // Not an ordinary file name below it.
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\NUL.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\com1",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\COM\u{b9}.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\lpt\u{b2}.txt",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\aux .exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\x.exe.",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\x:y.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\..\\x.exe",
            "C:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\../x.exe",
            // Elsewhere.
            "D:\\Program Files\\WindowsApps\\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe\\x.exe",
            "C:\\Program Files\\Microsoft\\Teams\\ms-teams.exe",
            "",
        ] {
            assert_eq!(kind(2097, &rule(program)), fw, "{program}");
        }
        let swap = |name: &str, value: &'static str| {
            rule(TEAMS)
                .into_iter()
                .map(|(n, v)| (n, if n == name { value } else { v }))
                .collect::<Vec<_>>()
        };
        for (name, value) in [
            ("ModifyingUser", "S-1-5-21-1-2-3-1001"),
            ("ModifyingUser", "S-1-5-19"),
            ("ModifyingApplication", "C:\\Windows\\System32\\netsh.exe"),
            ("ModifyingApplication", "c:\\windows\\system32\\svchost.exe"),
            ("RuleId", ""),
        ] {
            assert_eq!(kind(2097, &swap(name, value)), fw, "{name} {value}");
        }
        let mut twice = rule(TEAMS);
        twice.push(("ApplicationPath", TEAMS));
        assert_eq!(kind(2097, &twice), fw);
        assert_eq!(counted.disposition(), Disposition::Count);
    }

    // kvakk#24: Lync and UcMapi rules re-added on an Office update.
    const INTEGRATOR: &str =
        "C:\\Program Files\\Microsoft Office\\root\\Integration\\Integrator.exe";
    const LYNC: &str = "C:\\Program Files\\Microsoft Office\\root\\Office16\\Lync.exe";
    const X86_INTEGRATOR: &str =
        "C:\\Program Files (x86)\\Microsoft Office\\root\\Integration\\Integrator.exe";
    const X86_LYNC: &str = "C:\\Program Files (x86)\\Microsoft Office\\root\\Office16\\Lync.exe";

    /// The kind of a firewall event `id` with `fields`, on a host with no
    /// site rules.
    fn firewall_kind(id: u64, fields: &[(&str, &str)]) -> Kind {
        classify(
            FIREWALL_CHANNEL,
            FIREWALL_PROVIDER,
            id,
            fields,
            &HostRules::default(),
        )
        .0
    }

    /// An Office rule event as SYSTEM by `writer`, naming `program`.
    fn office_event(
        writer: &'static str,
        program: Option<&'static str>,
    ) -> Vec<(&'static str, &'static str)> {
        let mut f = vec![
            ("RuleId", "{LYNC-1}"),
            ("RuleName", "Microsoft Lync"),
            ("LocalPorts", "*"),
            ("RemoteAddresses", "*"),
            ("ModifyingUser", "S-1-5-18"),
            ("ModifyingApplication", writer),
        ];
        if let Some(p) = program {
            f.push(("ApplicationPath", p));
        }
        f
    }

    #[test]
    fn office_integrator_writing_a_rule_for_an_office_program_is_counted() {
        let kind = firewall_kind;
        let rule = office_event;
        let counted = Kind::OfficeRule;
        // Adds and changes, from either root for its own programs.
        for id in [2004, 2071, 2097, 2005, 2073, 2099] {
            assert_eq!(kind(id, &rule(INTEGRATOR, Some(LYNC))), counted, "{id}");
            assert_eq!(
                kind(id, &rule(X86_INTEGRATOR, Some(X86_LYNC))),
                counted,
                "{id}"
            );
        }
        for program in [
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\UcMapi.exe",
            "c:\\program files\\microsoft office\\ROOT\\office16\\lync.exe",
            "C:\\Program Files\\Microsoft Office\\root\\Integration\\Integrator.exe",
            "C:\\Program Files\\Microsoft Office\\root\\x.exe",
        ] {
            assert_eq!(
                kind(2097, &rule(INTEGRATOR, Some(program))),
                counted,
                "{program}"
            );
        }
        assert_eq!(
            kind(
                2097,
                &rule(
                    "c:\\PROGRAM FILES\\microsoft office\\root\\integration\\INTEGRATOR.EXE",
                    Some(LYNC)
                )
            ),
            counted
        );
        assert_eq!(counted.disposition(), Disposition::Count);
    }

    #[test]
    fn office_integrator_writing_anything_else_still_warns() {
        let kind = firewall_kind;
        let rule = office_event;
        let fw = Kind::FirewallChanged;
        // Never a delete, which names no program, nor a profile event.
        for id in [2006, 2052] {
            assert_eq!(kind(id, &rule(INTEGRATOR, None)), fw, "{id}");
            assert_eq!(kind(id, &rule(INTEGRATOR, Some(LYNC))), fw, "{id}");
        }
        assert_eq!(kind(2003, &rule(INTEGRATOR, Some(LYNC))), fw);
        // A program outside the writer's own root, or no Office program.
        for program in [
            X86_LYNC,
            "C:\\Program Files\\Microsoft Office\\root",
            "C:\\Program Files\\Microsoft Office\\root\\",
            "C:\\Program Files\\Microsoft Office\\Office16\\Lync.exe",
            "C:\\Program Files\\Microsoft Office\\root\\..\\x.exe",
            "C:\\Program Files\\Microsoft Office\\root\\Office16/../../x.exe",
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\NUL.exe",
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\x.exe:ads",
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\x.exe.",
            "D:\\Program Files\\Microsoft Office\\root\\Office16\\Lync.exe",
            "C:\\Windows\\System32\\svchost.exe",
            "",
        ] {
            assert_eq!(
                kind(2097, &rule(INTEGRATOR, Some(program))),
                fw,
                "{program}"
            );
        }
        assert_eq!(kind(2097, &rule(X86_INTEGRATOR, Some(LYNC))), fw);
        assert_eq!(kind(2097, &rule(INTEGRATOR, None)), fw);
        let mut twice = rule(INTEGRATOR, Some(LYNC));
        twice.push(("ApplicationPath", LYNC));
        assert_eq!(kind(2097, &twice), fw);
        // Any other writer, even for Office's own program.
        for writer in [
            "C:\\Program Files\\Microsoft Office\\root\\Integration\\Other.exe",
            "C:\\Program Files\\Microsoft Office\\root\\Integrator.exe",
            "C:\\Program Files\\Microsoft Office\\root\\Integration\\x\\Integrator.exe",
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\..\\Integration\\Integrator.exe",
            "C:\\Program Files\\Microsoft Office\\Integration\\Integrator.exe",
            "C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeClickToRun.exe",
            "C:\\Windows\\System32\\svchost.exe",
            LYNC,
        ] {
            assert_eq!(kind(2097, &rule(writer, Some(LYNC))), fw, "{writer}");
        }
        let swap = |name: &str, value: &'static str| {
            rule(INTEGRATOR, Some(LYNC))
                .into_iter()
                .map(|(n, v)| (n, if n == name { value } else { v }))
                .collect::<Vec<_>>()
        };
        for (name, value) in [
            ("ModifyingUser", "S-1-5-21-1-2-3-1001"),
            ("ModifyingUser", "S-1-5-19"),
            ("RuleId", ""),
        ] {
            assert_eq!(kind(2097, &swap(name, value)), fw, "{name} {value}");
        }
        // The WinDefend and Emerging Threats guards are judged first.
        let mut windefend = rule(INTEGRATOR, Some(LYNC));
        windefend.push(("ServiceName", "WinDefend"));
        assert_eq!(kind(2097, &windefend), fw);
        assert_eq!(kind(2097, &swap("RuleName", "IPBan_EmergingThreats_1")), fw);
    }

    #[test]
    fn a_4719_only_adding_auditing_is_counted_and_anything_else_stays_critical() {
        let logins = HostRules::default();
        let judge =
            |fields: &[(&str, &str)]| classify(SECURITY, AUDITING_PROVIDER, 4719, fields, &logins);
        let event = |changes: &'static str| {
            vec![
                ("SubjectUserName", "Administrator"),
                ("SubjectDomainName", "DB"),
                ("SubcategoryGuid", "{0CCE9224-69AE-11D9-BED3-505054503030}"),
                ("AuditPolicyChanges", changes),
            ]
        };
        let added = Kind::AuditPolicyAdded;
        let critical = Kind::AuditPolicyChanged;
        // kvakk#20: File Share auditing turned on for a day.
        let (kind, threat) = judge(&event("%%8449, %%8451"));
        assert_eq!(kind, added);
        // The threat reads as for any 4719.
        assert_eq!(
            threat.as_deref(),
            Some("0cce9224-69ae-11d9-bed3-505054503030 %%8449,%%8451")
        );
        for changes in ["%%8449", "%%8451", " %%8451 ,%%8449", "%%8449,%%8449"] {
            assert_eq!(judge(&event(changes)).0, added, "{changes}");
        }
        // Any removal, alone or beside an addition, an unknown token, an
        // empty element or list: critical.
        for changes in [
            "%%8448",
            "%%8450",
            "%%8448, %%8451",
            "%%8449, %%8450",
            "%%8449, %%9999",
            "%%8449,,",
            "%%8449, ",
            ",%%8449",
            "",
            " ",
            "success added",
        ] {
            assert_eq!(judge(&event(changes)).0, critical, "{changes:?}");
        }
        let swap = |name: &str, value: &'static str| {
            event("%%8449")
                .into_iter()
                .map(|(n, v)| (n, if n == name { value } else { v }))
                .collect::<Vec<_>>()
        };
        for (name, value) in [
            ("SubjectUserName", ""),
            ("SubjectUserName", "  "),
            ("SubjectDomainName", ""),
            ("SubcategoryGuid", "{00000000-0000-0000-0000-000000000000}"),
            ("SubcategoryGuid", "File Share"),
        ] {
            assert_eq!(judge(&swap(name, value)).0, critical, "{name} {value:?}");
        }
        // Each field missing, or twice.
        for name in crate::settings::AUDIT_FIELDS {
            let without: Vec<_> = event("%%8449")
                .into_iter()
                .filter(|(n, _)| *n != name)
                .collect();
            assert_eq!(judge(&without).0, critical, "{name} missing");
            let mut twice = event("%%8449");
            let again = twice.iter().find(|(n, _)| *n == name).copied();
            twice.extend(again);
            assert_eq!(judge(&twice).0, critical, "{name} twice");
        }
        assert_eq!(added.disposition(), Disposition::Count);
        assert_eq!(
            critical.disposition(),
            Disposition::Alert(Severity::Critical)
        );
    }

    #[test]
    fn a_reconnect_is_a_logon_notice_unless_its_account_is_excluded() {
        let logins = HostRules::with(
            crate::logins::tests::rules(&["DOM\\svc-import"], &["DOM\\userb"]),
            Vec::new(),
            None,
        );
        let reconnect = |pairs: &[(&str, &str)]| {
            classify(SECURITY, AUDITING_PROVIDER, RECONNECT, pairs, &logins)
        };
        let account = |name| [("AccountDomain", "DOM"), ("AccountName", name)];
        assert_eq!(reconnect(&account("Administrator")), (Kind::Logon, None));
        assert_eq!(
            reconnect(&account("svc-import")),
            (Kind::LogonExcluded, None)
        );
        assert_eq!(
            reconnect(&account("userb")),
            (Kind::StaffLogon, Some("DOM\\userb".to_owned()))
        );
        // Missing, empty or repeated: no evidence for a list, so it notifies.
        assert_eq!(reconnect(&[]).0, Kind::Logon);
        assert_eq!(
            reconnect(&[("AccountDomain", "DOM"), ("AccountName", "")]).0,
            Kind::Logon
        );
        let twice = [
            ("AccountDomain", "DOM"),
            ("AccountName", "svc-import"),
            ("AccountName", "svc-import"),
        ];
        assert_eq!(reconnect(&twice).0, Kind::Logon);
        assert!(AlertKind::new(Kind::Logon).is_none());
    }

    #[test]
    fn only_defenders_own_housekeeping_values_are_bookkeeping() {
        let logins = HostRules::default();
        const HASH: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\CoreService\\WdConfigHash";
        let change = |old: &str, new: &str| {
            classify(
                DEFENDER_CHANNEL,
                DEFENDER_PROVIDER,
                5007,
                &[("Old Value", old), ("New Value", new)],
                &logins,
            )
            .0
        };
        let old = format!("{HASH} = 0x757B5A69");
        let new = format!("{HASH} = 0x72F25FDF");
        assert_eq!(change(&old, &new), Kind::DefenderBookkeeping);
        let lower = new.to_ascii_lowercase();
        assert_eq!(change(&old, &lower), Kind::DefenderBookkeeping);
        // Defender creates and removes them as well (kvakk#8).
        assert_eq!(change("", &new), Kind::DefenderBookkeeping);
        assert_eq!(change(&old, ""), Kind::DefenderBookkeeping);
        for flag in [417, 381, 277, 418, 203] {
            let old = format!(
                "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\Controls\\{flag} = 0x1"
            );
            assert_eq!(change(&old, ""), Kind::DefenderBookkeeping, "{flag}");
        }
        // A change from another key keeps its judgment.
        let other = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\CoreService\\Other = 0x1";
        assert_eq!(change(other, &new), Kind::DefenderChanged);
        // The toast flag is bookkeeping too; a move between two listed keys
        // is not, nor is another UX Configuration value.
        let ux = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\UX Configuration";
        let toast = |v| format!("{ux}\\ToastOrSsoTrigger = {v}");
        assert_eq!(
            change(&toast("0x1"), &toast("0x0")),
            Kind::DefenderBookkeeping
        );
        assert_eq!(change(&old, &toast("0x0")), Kind::DefenderChanged);
        assert_eq!(change(&toast("0x1"), &new), Kind::DefenderChanged);
        let quiet = |v| format!("{ux}\\Notification_Suppress = {v}");
        assert_eq!(change(&quiet("0x0"), &quiet("0x1")), Kind::DefenderChanged);
        // A platform update is its own counted kind, its threat the version.
        let install = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\InstallLocation";
        let new = format!(
            "{install} = C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.3.4-0\\"
        );
        let (kind, threat) = classify(
            DEFENDER_CHANNEL,
            DEFENDER_PROVIDER,
            5007,
            &[("Old Value", ""), ("New Value", new.as_str())],
            &logins,
        );
        assert_eq!(kind, Kind::DefenderPlatformUpdate);
        assert_eq!(threat.as_deref(), Some("4.18.3.4-0"));
        assert_eq!(kind.disposition(), Disposition::Count);
        // A weakening still alerts.
        let rt = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring";
        assert_eq!(
            change(&format!("{rt} = 0x0"), &format!("{rt} = 0x1")),
            Kind::DefenderWeakened
        );
        // Turning it back on is counted (kvakk#43), never alerted.
        let back = change(&format!("{rt} = 0x1"), &format!("{rt} = 0x0"));
        assert_eq!(back, Kind::DefenderStrengthened);
        assert_eq!(back.disposition(), Disposition::Count);
        assert!(crate::rules::AlertKind::new(back).is_none());
    }

    #[test]
    fn a_configured_known_process_is_counted_on_its_host_and_nothing_else_is() {
        let process = crate::sysmon::KnownProcess::new(
            "w3wp.exe",
            "IIS APPPOOL\\Pool".to_owned(),
            "C:\\Windows\\System32\\cmd.exe".to_owned(),
            "\"cmd.exe\" /c NET SHARE Pool".to_owned(),
        )
        .expect("valid");
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            crate::config::HostKey::from_name("server-01"),
            crate::site::HostSite {
                processes: vec![process],
                ..Default::default()
            },
        );
        let site = crate::site::SiteRules::new(crate::logins::LoginRules::default(), hosts);
        let host = |name: &str| site.for_host(&crate::config::HostKey::from_name(name));
        let known = [
            ("ParentImage", "C:\\Windows\\System32\\inetsrv\\w3wp.exe"),
            ("User", "IIS APPPOOL\\Pool"),
            ("Image", "C:\\Windows\\System32\\cmd.exe"),
            ("CommandLine", "\"cmd.exe\" /c NET SHARE Pool"),
        ];
        let kind = |on: &str, fields: &[(&str, &str)]| {
            classify(SYSMON_CHANNEL, SYSMON_PROVIDER, 1, fields, &host(on)).0
        };
        assert_eq!(kind("server-01", &known), Kind::KnownProcess);
        assert_eq!(kind("SERVER-01", &known), Kind::KnownProcess);
        // Only on the host it is configured for.
        assert_eq!(kind("server-02", &known), Kind::ProcessStart);
        assert_eq!(
            classify(
                SYSMON_CHANNEL,
                SYSMON_PROVIDER,
                1,
                &known,
                &HostRules::default()
            )
            .0,
            Kind::ProcessStart
        );
        // Only a Sysmon 1: the same fields under another source or ID are
        // judged as their own.
        assert_eq!(
            classify(
                SYSMON_CHANNEL,
                SYSMON_PROVIDER,
                11,
                &known,
                &host("server-01")
            )
            .0,
            Kind::FileDrop
        );
        assert_eq!(
            classify("Other", SYSMON_PROVIDER, 1, &known, &host("server-01")).0,
            Kind::Unrecognised
        );
        // Any other command line, user, image or parent stays critical.
        let with = |name: &str, value: &'static str| {
            let mut f = known.to_vec();
            for pair in &mut f {
                if pair.0 == name {
                    pair.1 = value;
                }
            }
            f
        };
        for (name, value) in [
            ("CommandLine", "\"cmd.exe\" /c NET SHARE Pool /delete"),
            ("CommandLine", "\"cmd.exe\" /c net share Pool"),
            ("User", "IIS APPPOOL\\Other"),
            ("Image", "C:\\Windows\\System32\\cmd2.exe"),
            ("ParentImage", "C:\\x\\notw3wp.exe"),
            ("ParentImage", "C:\\x\\w3wp.exe\\"),
        ] {
            assert_eq!(
                kind("server-01", &with(name, value)),
                Kind::ProcessStart,
                "{value}"
            );
        }
        // A repeated or missing field is not evidence.
        let mut twice = known.to_vec();
        twice.push(("CommandLine", "\"cmd.exe\" /c NET SHARE Pool"));
        assert_eq!(kind("server-01", &twice), Kind::ProcessStart);
        let mut twice = known.to_vec();
        twice.push(("ParentImage", "C:\\Windows\\System32\\inetsrv\\w3wp.exe"));
        assert_eq!(kind("server-01", &twice), Kind::ProcessStart);
        assert_eq!(kind("server-01", &known[1..]), Kind::ProcessStart);
        // The parent is matched by file name, case-insensitively.
        assert_eq!(
            kind("server-01", &with("ParentImage", "D:\\iis\\W3WP.EXE")),
            Kind::KnownProcess
        );
    }

    #[test]
    fn a_failed_stop_check_has_no_threat_and_a_stop_keys_on_its_service() {
        let logins = HostRules::default();
        let check = |name| {
            classify(
                SENDER,
                SENDER,
                4,
                &[
                    ("record", "77"),
                    ("reason", "undecodable"),
                    ("param1", name),
                    ("param2", "running"),
                    ("Threat ID", "x"),
                ],
                &logins,
            )
        };
        assert_eq!(
            check("SQL Server (SQLEXPRESS)"),
            (Kind::SqlStopCheckFailed, None)
        );
        assert_eq!(check("Print Spooler"), (Kind::SqlStopCheckFailed, None));
        let stop = classify(
            SYSTEM,
            SCM_PROVIDER,
            7036,
            &[("param1", "SQL Server (SQLEXPRESS)"), ("param2", "stopped")],
            &logins,
        );
        assert_eq!(
            stop,
            (
                Kind::SqlServerStopped,
                Some("SQL Server (SQLEXPRESS)".to_owned())
            )
        );
    }

    #[test]
    fn class_codes_are_pinned_and_only_a_client_quiets_warnings_and_notices() {
        assert_eq!(CLASSES.iter().map(|c| c.code()).collect::<Vec<_>>(), [1, 2]);
        for c in CLASSES {
            assert_eq!(Class::from_code(c.code()), Some(*c));
        }
        for severity in [
            Severity::Critical,
            Severity::Warning,
            Severity::Notice,
            Severity::Info,
        ] {
            assert!(!quieted(Class::Server, severity));
            assert_eq!(
                quieted(Class::Client, severity),
                matches!(severity, Severity::Warning | Severity::Notice)
            );
        }
    }

    #[test]
    fn severity_by_kind() {
        let k = |c, p, i| classify(c, p, i, &[], &HostRules::default()).0;
        assert_eq!(
            k(DEFENDER_CHANNEL, DEFENDER_PROVIDER, 1118),
            Kind::DefenderThreat
        );
        assert_eq!(k(DEFENDER_CHANNEL, DEFENDER_PROVIDER, 1121), Kind::AsrBlock);
        let alert = Disposition::Alert;
        assert_eq!(Kind::AsrBlock.disposition(), alert(Severity::Warning));
        assert_eq!(k(SYSTEM, EVENTLOG_PROVIDER, 104), Kind::LogCleared);
        assert_eq!(k(SYSTEM, "Other", 104), Kind::Unrecognised);
        assert_eq!(k(SECURITY, EVENTLOG_PROVIDER, 104), Kind::Unrecognised);
        assert_eq!(k(SENDER, SENDER, 2), Kind::CollectionGap);
        assert_eq!(k(SENDER, SENDER, 3), Kind::FileBurst);
        assert_eq!(k(SYSMON_CHANNEL, SYSMON_PROVIDER, 1), Kind::ProcessStart);
        assert_eq!(k(SYSMON_CHANNEL, SYSMON_PROVIDER, 11), Kind::FileDrop);
        assert_eq!(k(SYSMON_CHANNEL, SYSMON_PROVIDER, 25), Kind::Unrecognised);
        assert_eq!(k(SYSTEM, SCM_PROVIDER, 7036), Kind::SqlServerStopped);
        assert_eq!(
            Kind::SqlServerStopped.disposition(),
            alert(Severity::Warning)
        );
        assert_eq!(k(SENDER, SENDER, 4), Kind::SqlStopCheckFailed);
        assert_eq!(k(SENDER, SENDER, 5), Kind::CollectionGap);
        assert_eq!(k(SENDER, SENDER, 6), Kind::SqlServerRunning);
        assert_eq!(k(SENDER, SENDER, 7), Kind::Unrecognised);
        assert_eq!(k(APPLICATION, "mssql$a", 17147), Kind::SqlServerShutdown);
        for other in ["MSSQL$", "SQLAgent$a", SCM_PROVIDER] {
            assert_eq!(k(APPLICATION, other, 17147), Kind::Unrecognised);
        }
        assert_eq!(
            Kind::SqlStopCheckFailed.disposition(),
            alert(Severity::Critical)
        );
        assert_eq!(
            k(DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5007),
            Kind::DefenderChangeUnreadable
        );
        assert_eq!(
            k(DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5013),
            Kind::TamperBlocked
        );
        assert_eq!(
            k(SECURITY, AUDITING_PROVIDER, 4719),
            Kind::AuditPolicyChanged
        );
        let fw = |i| k(FIREWALL_CHANNEL, FIREWALL_PROVIDER, i);
        assert_eq!(fw(2099), Kind::FirewallChanged);
        assert_eq!(fw(2082), Kind::FirewallChanged);
        for id in [2002, 2083, 2032, 2060, 2033, 2059] {
            assert_eq!(fw(id), Kind::FirewallChanged, "{id}");
        }
        assert_eq!(fw(2101), Kind::Unrecognised);
        assert_eq!(
            Kind::FirewallNetworkProfile.disposition(),
            Disposition::Store
        );
        assert_eq!(
            Kind::FirewallChanged.disposition(),
            alert(Severity::Warning)
        );
        assert_eq!(
            Kind::DefenderWeakened.disposition(),
            alert(Severity::Critical)
        );
        assert_eq!(Kind::Unrecognised.disposition(), alert(Severity::Critical));
        assert_eq!(Kind::LogonExcluded.disposition(), Disposition::Store);
        assert_eq!(Kind::IpBanBlockRule.disposition(), Disposition::Count);
        assert_eq!(Kind::DefenderBookkeeping.disposition(), Disposition::Count);
        // Only alerting kinds other than a logon may hold an R5 key.
        for &kind in KINDS {
            let keyed = AlertKind::new(kind).is_some();
            let alerts = matches!(kind.disposition(), Disposition::Alert(_));
            assert_eq!(keyed, alerts && kind != Kind::Logon, "{kind:?}");
        }
        assert_eq!(Kind::from_code(0), None);
        for &kind in KINDS {
            assert_eq!(Kind::from_code(kind.code()), Some(kind));
        }
    }

    #[test]
    fn threat_follows_the_contract() {
        let f = [("Channel", ""), ("Channel", SECURITY), ("Threat ID", "42")];
        assert_eq!(threat(Kind::LogCleared, 104, Fields(&f)), None);
        let f = [("Channel", SECURITY)];
        assert_eq!(
            threat(Kind::LogCleared, 104, Fields(&f)).as_deref(),
            Some(SECURITY)
        );
        let f = [("Threat Name", "n"), ("Threat ID", "")];
        assert_eq!(
            threat(Kind::DefenderThreat, 1116, Fields(&f)).as_deref(),
            Some("")
        );
        let f = [("Threat Name", "n")];
        assert_eq!(
            threat(Kind::DefenderThreat, 1116, Fields(&f)).as_deref(),
            Some("n")
        );
        let f = [
            ("Channel", "Other"),
            ("Threat ID", "42"),
            ("Threat Name", "n"),
        ];
        assert_eq!(threat(Kind::LogCleared, 1102, Fields(&f)), None);
        let f = [("channel", SECURITY), ("Threat ID", "1")];
        assert_eq!(
            threat(Kind::CollectionGap, 1, Fields(&f)).as_deref(),
            Some(SECURITY)
        );
        assert_eq!(
            threat(Kind::CollectionGap, 2, Fields(&[("channel", "")])),
            None
        );
    }

    #[test]
    fn long_event_threats_are_bounded_after_classification() {
        let prefix = "x".repeat(1024 * 1024 - 4096);
        let guid = "0cce922b-69ae-11d9-bed3-505054503030";
        let logins = HostRules::default();
        let classify_long = |suffix| {
            let raw = format!("{prefix}{suffix}");
            let file = format!("file.{raw}");
            let setting = format!("{raw} = 1");
            let log = |channel, provider, id, name, value| {
                classify(channel, provider, id, &[(name, value)], &logins)
            };
            [
                log(
                    DEFENDER_CHANNEL,
                    DEFENDER_PROVIDER,
                    1116,
                    "Threat ID",
                    raw.as_str(),
                ),
                log(
                    DEFENDER_CHANNEL,
                    DEFENDER_PROVIDER,
                    1116,
                    "Threat Name",
                    &raw,
                ),
                log(SYSMON_CHANNEL, SYSMON_PROVIDER, 1, "Image", &raw),
                log(SYSMON_CHANNEL, SYSMON_PROVIDER, 11, "TargetFilename", &file),
                log(SYSTEM, SCM_PROVIDER, 7036, "param1", &raw),
                log(DEFENDER_CHANNEL, DEFENDER_PROVIDER, 5013, "Value", &raw),
                classify(
                    DEFENDER_CHANNEL,
                    DEFENDER_PROVIDER,
                    5007,
                    &[("Old Value", ""), ("New Value", &setting)],
                    &logins,
                ),
                classify(
                    SECURITY,
                    AUDITING_PROVIDER,
                    4719,
                    &[("SubcategoryGuid", guid), ("AuditPolicyChanges", &raw)],
                    &logins,
                ),
                log(
                    FIREWALL_CHANNEL,
                    FIREWALL_PROVIDER,
                    2003,
                    "SettingValueString",
                    &raw,
                ),
                log(FIREWALL_CHANNEL, FIREWALL_PROVIDER, 2004, "RuleId", &raw),
                log(SYSTEM, EVENTLOG_PROVIDER, 104, "Channel", &raw),
                log(SENDER, SENDER, 1, "channel", &raw),
            ]
        };
        let left = classify_long("a");
        assert_eq!(left, classify_long("a"));
        for ((kind, a), (other_kind, b)) in left.into_iter().zip(classify_long("b")) {
            assert_eq!(kind, other_kind);
            assert_ne!(a, b);
            assert!(a.is_some_and(|t| t.starts_with("sha256:") && t.len() == 71));
        }
    }

    #[test]
    fn threat_bound_counts_utf8_bytes_and_reserves_hash_prefix() {
        let exact = "\u{e9}".repeat(THREAT_MAX_BYTES / 2);
        assert_eq!(bounded_threat(exact.clone()), exact);
        let hashed = bounded_threat(format!("{exact}x"));
        assert!(hashed.starts_with(THREAT_HASH_PREFIX));
        assert_ne!(bounded_threat(hashed.clone()), hashed);
    }

    const fn live(rule: StateRule) -> What {
        What::State { rule, live: true }
    }

    fn sample(tamper: bool, signatures: Ticks) -> Sample {
        Sample {
            queue: Some(0),
            rejected: Some(0),
            defender: Reading::State {
                realtime: true,
                behavior: true,
                tamper,
                signatures,
                threats: 0,
            },
            mail: None,
            mail_failed: MailFailed::default(),
            pools: None,
            pools_error: None,
            filesystems: Vec::new(),
        }
    }

    #[test]
    fn mail_faults_alert_by_kind_and_only_their_own_success_ends_them() {
        let with = |mail| Sample {
            queue: Some(0),
            rejected: Some(0),
            defender: Reading::Absent,
            mail,
            mail_failed: MailFailed::default(),
            pools: None,
            pools_error: None,
            filesystems: Vec::new(),
        };
        let none = Defender::Absent;
        assert_eq!(
            state(&with(Some(contract::Mail::CheckFailed)), none, 0),
            vec![StateFinding::MailCheckFailed]
        );
        assert_eq!(
            state(&with(Some(contract::Mail::SendFailed)), none, 0),
            vec![StateFinding::MailSendFailed]
        );
        assert!(state(&with(Some(contract::Mail::Ok)), none, 0).is_empty());
        assert!(state(&with(None), none, 0).is_empty());
        let ended = |mail| recovered(&with(mail), &state(&with(mail), none, 0), Some(0));
        let both = [
            live(StateRule::MailCheckFailed),
            live(StateRule::MailSendFailed),
        ];
        assert!(
            both.iter()
                .all(|r| ended(Some(contract::Mail::Ok)).contains(r))
        );
        for mail in [
            None,
            Some(contract::Mail::CheckFailed),
            Some(contract::Mail::SendFailed),
        ] {
            assert!(both.iter().all(|r| !ended(mail).contains(r)), "{mail:?}");
        }
        // A passing check proves the login, never a send.
        let check_ok = Some(contract::Mail::CheckOk);
        assert!(state(&with(check_ok), none, 0).is_empty());
        assert!(ended(check_ok).contains(&live(StateRule::MailCheckFailed)));
        assert!(!ended(check_ok).contains(&live(StateRule::MailSendFailed)));
        assert_eq!(StateRule::MailCheckFailed.severity(), Severity::Critical);
        assert_eq!(StateRule::MailSendFailed.severity(), Severity::Critical);
    }

    #[test]
    fn reported_mail_failures_alert_unless_mail_reports_the_kind_failing() {
        let with = |mail, check, send| Sample {
            queue: Some(0),
            rejected: Some(0),
            defender: Reading::Absent,
            mail,
            mail_failed: MailFailed { check, send },
            pools: None,
            pools_error: None,
            filesystems: Vec::new(),
        };
        let none = Defender::Absent;
        assert_eq!(
            state(&with(Some(contract::Mail::Ok), true, true), none, 0),
            vec![
                StateFinding::MailCheckReported,
                StateFinding::MailSendReported
            ]
        );
        // A check failing now covers a reported check, never a send.
        assert_eq!(
            state(
                &with(Some(contract::Mail::CheckFailed), true, true),
                none,
                0
            ),
            vec![
                StateFinding::MailCheckFailed,
                StateFinding::MailSendReported
            ]
        );
        let s = with(None, true, true);
        let found = state(&s, none, 0);
        let ended = recovered(&s, &found, Some(0));
        assert!(!ended.contains(&live(StateRule::MailCheckReported)));
        assert!(!ended.contains(&live(StateRule::MailSendReported)));
        assert!(!StateRule::MailCheckReported.recovers());
        assert_eq!(StateRule::MailSendReported.severity(), Severity::Critical);
    }

    #[test]
    fn a_backlog_ends_only_on_an_empty_queue_and_a_growth_only_on_no_growth() {
        let at = |queue| Sample {
            queue,
            ..sample(true, 0)
        };
        let ended = |queue, baseline| recovered(&at(queue), &[], baseline);
        let backlog = live(StateRule::QueueBacklog);
        let growing = live(StateRule::QueueGrowing);
        // Kvakk#25: an empty queue ends a backlog, with a baseline or not.
        assert!(ended(Some(0), None).contains(&backlog));
        assert!(ended(Some(0), Some(5)).contains(&backlog));
        // A shrinking backlog is still one.
        assert!(!ended(Some(3), Some(5)).contains(&backlog));
        assert!(!ended(None, Some(5)).contains(&backlog));
        // A growth stored before ends where the queue did not grow, which
        // needs both readings.
        assert!(ended(Some(3), Some(5)).contains(&growing));
        assert!(ended(Some(5), Some(5)).contains(&growing));
        assert!(!ended(Some(6), Some(5)).contains(&growing));
        assert!(!ended(Some(0), None).contains(&growing));
        assert!(!ended(None, Some(5)).contains(&growing));
        assert_eq!(StateRule::QueueBacklog.severity(), Severity::Warning);
        assert!(StateRule::QueueBacklog.recovers());
        assert!(!StateRule::QueueBacklog.per_resource());
    }

    #[test]
    fn a_reading_not_taken_alerts_and_ends_no_fill() {
        let pool = |health: &str, fill| Pool {
            name: "tank".to_owned(),
            guid: "7".to_owned(),
            health: health.to_owned(),
            fill,
        };
        let filesystem = |fill| Filesystem {
            mount: "/srv".to_owned(),
            fill,
        };
        let why = || "why".to_owned();
        let with = |pools, pools_error, filesystems| Sample {
            pools,
            pools_error,
            filesystems,
            ..sample(true, 0)
        };
        let judge = |s: &Sample| {
            let found = state(s, Defender::Absent, 0);
            let ended = recovered(s, &found, None);
            let rules: Vec<StateRule> = found.iter().map(StateFinding::rule).collect();
            let ends = |rule: StateRule, resource: Option<&str>| {
                ended.contains(&resource.map_or(live(rule), |r| What::Resource {
                    rule,
                    resource: r.to_owned(),
                    live: true,
                }))
            };
            let storage = [
                (StateRule::PoolsUnread, None),
                (StateRule::PoolUnhealthy, Some("7")),
                (StateRule::PoolFillCritical, Some("7")),
                (StateRule::PoolFillUnread, Some("7")),
                (StateRule::FilesystemFillWarning, Some("/srv")),
                (StateRule::FilesystemUnread, Some("/srv")),
            ];
            (rules, storage.map(|(rule, resource)| ends(rule, resource)))
        };
        // A pool that cannot be opened: the health it has is judged.
        let s = with(
            Some(vec![pool("FAULTED", Err(why()))]),
            None,
            vec![filesystem(Err(why()))],
        );
        assert_eq!(
            judge(&s),
            (
                vec![
                    StateRule::PoolUnhealthy,
                    StateRule::PoolFillUnread,
                    StateRule::FilesystemUnread
                ],
                [true, false, false, false, false, false]
            )
        );
        // Health back without a fill ends the health alert alone.
        let s = with(
            Some(vec![pool(ONLINE, Err(why()))]),
            Some(why()),
            Vec::new(),
        );
        assert_eq!(
            judge(&s),
            (
                vec![StateRule::PoolsUnread, StateRule::PoolFillUnread],
                [false, true, false, false, false, false]
            )
        );
        let s = with(
            Some(vec![pool(ONLINE, Ok(5))]),
            None,
            vec![filesystem(Ok(5))],
        );
        assert_eq!(judge(&s), (Vec::new(), [true; 6]));
        // No listing is no evidence; an empty one is whole.
        assert_eq!(
            judge(&with(None, None, Vec::new())),
            (Vec::new(), [false; 6])
        );
        assert!(judge(&with(Some(Vec::new()), None, Vec::new())).1[0]);
        for rule in [
            StateRule::PoolsUnread,
            StateRule::PoolFillUnread,
            StateRule::FilesystemUnread,
        ] {
            assert_eq!(rule.severity(), Severity::Critical);
            assert!(rule.recovers());
        }
    }

    #[test]
    fn tamper_alerts_only_where_required() {
        let required = Defender::Present { tamper: true };
        let ignored = Defender::Present { tamper: false };
        assert_eq!(
            state(&sample(false, 0), required, 0),
            vec![StateFinding::TamperOff]
        );
        assert!(state(&sample(false, 0), ignored, 0).is_empty());
        assert!(state(&sample(true, 0), required, 0).is_empty());
    }

    #[test]
    fn signatures_and_presence() {
        let d = Defender::Present { tamper: true };
        let day = DAY;
        let now = 10 * day;
        assert!(state(&sample(true, now - 3 * day), d, now).is_empty());
        assert_eq!(
            state(&sample(true, now - 3 * day - 1), d, now),
            vec![StateFinding::SignaturesStale(now - 3 * day - 1)]
        );
        let hour = TICKS_PER_HOUR;
        assert!(state(&sample(true, now + hour), d, now).is_empty());
        assert_eq!(
            state(&sample(true, now + hour + 1), d, now),
            vec![StateFinding::SignaturesFuture(now + hour + 1)]
        );
        let absent = Sample {
            queue: Some(0),
            rejected: Some(3),
            defender: Reading::Absent,
            mail: None,
            mail_failed: MailFailed::default(),
            pools: None,
            pools_error: None,
            filesystems: Vec::new(),
        };
        assert_eq!(
            state(&absent, d, now),
            vec![StateFinding::DefenderAbsent, StateFinding::Rejected(3)]
        );
        assert_eq!(
            state(&absent, Defender::Absent, now),
            vec![StateFinding::Rejected(3)]
        );
        let malformed = Sample {
            defender: Reading::Malformed,
            ..absent
        };
        assert_eq!(state(&malformed, d, now), vec![StateFinding::Rejected(3)]);
    }
}
