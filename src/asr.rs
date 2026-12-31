//! Defender 1121, an attack surface reduction (ASR) block: which rule
//! blocked, and for the rule that guards LSASS which program tried to open
//! it (`reference/protocol.md`, "Attack surface reduction blocks", kvakk#56).
//!
//! Microsoft documents neither `Path` nor `Process Name`, and what each holds
//! differs by rule and, for the LSASS rule, by Defender version: older ones
//! write `lsass.exe` as `Path` and the program as `Process Name`, newer ones
//! the reverse. That rule guards one target, so there whichever field is not
//! `lsass.exe` is the program. No other rule says which is which, so their
//! blocks are shown field by field and none can be listed as known.

use crate::{
    logins::{PART, drive_path, readable, stored_whole},
    rules::Fields,
    settings,
    time::{TICKS_PER_MINUTE, Ticks},
};

/// "Block credential stealing from the Windows local security authority
/// subsystem", as [`settings::asr_rule`] writes it.
const LSASS_RULE: &str = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";

/// The one target of [`LSASS_RULE`], compared ASCII case-insensitively.
pub(crate) const LSASS: &str = "C:\\Windows\\System32\\lsass.exe";

/// The fields of a 1121 beside its `ID` that tell one block from another.
pub(crate) const FIELDS: [&str; 3] = ["Path", "Process Name", "User"];

/// The most known LSASS accesses one host may list, and how many a digest
/// lists per host: each is at most one digest row, and the rest are counted.
pub(crate) const KNOWN_MAX: usize = 32;

/// The longest span after a boot an entry may be limited to, in minutes: the
/// services that start with the host, not what runs on it afterwards.
const AFTER_BOOT_MAX: u64 = 15;

/// The field with the command line of the process in `Path` (kvakk#61).
/// Published events show that only for an LSASS block whose `Process Name` is
/// [`LSASS`]. In the older order it might be LSASS's own, the same whoever
/// opens it, so it is not read there.
const COMMAND_LINE: &str = "Target Commandline";

/// Hosts many services, so its path and user do not say who opened LSASS.
const SVCHOST: &str = "svchost.exe";

/// The longest service or group name read from a command line.
const NAME_MAX: usize = 64;

/// A known LSASS access as the config lists it.
#[derive(Clone, Default)]
pub(crate) struct Listed {
    pub(crate) program: String,
    pub(crate) user: String,
    pub(crate) command_line: Option<String>,
    pub(crate) after_boot_minutes: Option<u64>,
}

/// One known LSASS access of a host. It has no `Debug`: a command line can
/// carry credentials.
#[derive(Clone)]
pub(crate) struct Known {
    /// The threat its blocks have.
    threat: String,
    /// Only blocks with this command line are known, byte for byte
    /// (kvakk#61); `None` for any. It can carry credentials, so nothing
    /// shows it.
    command_line: Option<String>,
    /// Only blocks this soon after the host's boot are known (kvakk#61);
    /// `None` for any.
    after_boot: Option<Ticks>,
}

impl Known {
    /// Whether it lists the block with this threat and these fields,
    /// `since_boot` after the boot its post states, if that is known.
    pub(crate) fn covers(
        &self,
        threat: &str,
        fields: Fields<'_>,
        since_boot: Option<Ticks>,
    ) -> bool {
        self.threat == threat
            && self
                .command_line
                .as_deref()
                .is_none_or(|line| command_line(fields) == Some(line))
            && self
                .after_boot
                .is_none_or(|span| since_boot.is_some_and(|t| (0..=span).contains(&t)))
    }
}

/// How many a digest lists across every host, whose number nothing bounds;
/// a row holds a threat of at most a kibibyte.
pub(crate) const KNOWN_TOTAL: usize = 256;

/// Microsoft's names of the ASR rules, by GUID in lower case.
const RULES: [(&str, &str); 19] = [
    (
        "56a863a9-875e-4185-98a7-b882c64b5ce5",
        "Block abuse of exploited vulnerable signed drivers",
    ),
    (
        LSASS_RULE,
        "Block credential stealing from the Windows local security authority subsystem",
    ),
    (
        "e6db77e5-3df2-4cf1-b95a-636979351e5b",
        "Block persistence through WMI event subscription",
    ),
    (
        "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c",
        "Block Adobe Reader from creating child processes",
    ),
    (
        "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
        "Block all Office applications from creating child processes",
    ),
    (
        "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
        "Block executable content from email client and webmail",
    ),
    (
        "01443614-cd74-433a-b99e-2ecdc07bfc25",
        "Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
    ),
    (
        "5beb7efe-fd9a-4556-801d-275e5ffc04cc",
        "Block execution of potentially obfuscated scripts",
    ),
    (
        "d3e037e1-3eb8-44c8-a917-57927947596d",
        "Block JavaScript or VBScript from launching downloaded executable content",
    ),
    (
        "3b576869-a4ec-4529-8536-b80a7769e899",
        "Block Office applications from creating executable content",
    ),
    (
        "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
        "Block Office applications from injecting code into other processes",
    ),
    (
        "26190899-1602-49e8-8b27-eb1d0a1ce869",
        "Block Office communication application from creating child processes",
    ),
    (
        "d1e49aac-8f56-4280-b9ba-993a6d77406c",
        "Block process creations originating from PSExec and WMI commands",
    ),
    (
        "33ddedf1-c6e0-47cb-833e-de6133960387",
        "Block rebooting machine in Safe Mode",
    ),
    (
        "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
        "Block untrusted and unsigned processes that run from USB",
    ),
    (
        "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb",
        "Block use of copied or impersonated system tools",
    ),
    (
        "a8f5898e-1dc8-49a9-9878-85004b8a61e6",
        "Block Webshell creation for Servers",
    ),
    (
        "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b",
        "Block Win32 API calls from Office macros",
    ),
    (
        "c1db55ab-c21a-4637-bb3f-a12568109d35",
        "Use advanced protection against ransomware",
    ),
];

/// Microsoft's name of the rule `guid`, lower case without braces.
pub(crate) fn rule_name(guid: &str) -> Option<&'static str> {
    RULES
        .iter()
        .find(|(g, _)| *g == guid)
        .map(|&(_, name)| name)
}

/// A program opening LSASS under a user, as an R5 threat and as a known
/// access's stored threat, with the [`service`] its command line names, if
/// any. `None` where a part does not say who or what it is, or the whole
/// would be stored as a hash; one that only the service makes too long goes
/// without it.
fn access(program: &str, user: &str, line: Option<&str>) -> Option<String> {
    let barred = [PART, '"'];
    let threat = format!("{LSASS_RULE}{PART}{program}{PART}{user}");
    (drive_path(program)
        && !program.eq_ignore_ascii_case(LSASS)
        && readable(program, &barred)
        && readable(user, &barred)
        && stored_whole(&threat))
    .then(|| {
        line.and_then(|line| service(program, line))
            .map(|service| format!("{threat}{PART}{service}"))
            .filter(|named| stored_whole(named))
            .unwrap_or(threat)
    })
}

/// Whether `program` is a `svchost.exe`, by its file name.
fn hosts_services(program: &str) -> bool {
    program
        .rsplit('\\')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(SVCHOST))
}

/// Which of the services in `svchost.exe` a command line names: `service
/// <name>`, or `group <name>` where it has no `-s`. A command line can carry
/// credentials and changing arguments, so it is never in a threat itself.
/// Only one that reads as Windows starts a service is used, and of it only
/// this name: the program, then `-k <group>`, `-p` and `-s <service>`, each
/// at most once and nothing else. It is what the line says, no proof of who
/// opened LSASS.
fn service(program: &str, line: &str) -> Option<String> {
    let (image, rest) = line.split_at_checked(program.len())?;
    if !hosts_services(program) || !image.eq_ignore_ascii_case(program) || !rest.starts_with(' ') {
        return None;
    }
    let name = |word: Option<&str>| {
        word.filter(|w| {
            w.len() <= NAME_MAX
                && !w.starts_with('-')
                && w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
        .map(str::to_owned)
    };
    let (mut group, mut service, mut policy) = (None, None, false);
    let mut words = rest.split(' ').filter(|w| !w.is_empty());
    while let Some(flag) = words.next() {
        match flag {
            "-k" if group.is_none() => group = Some(name(words.next())?),
            "-s" if service.is_none() => service = Some(name(words.next())?),
            "-p" if !policy => policy = true,
            _ => return None,
        }
    }
    let group = group?;
    Some(service.map_or_else(|| format!("group {group}"), |s| format!("service {s}")))
}

/// The program, the user and any [`service`] of a threat [`access`] made.
pub(crate) fn access_parts(threat: &str) -> Option<(&str, &str, Option<&str>)> {
    let mut parts = threat
        .strip_prefix(LSASS_RULE)?
        .strip_prefix(PART)?
        .split(PART);
    let (program, user, service) = (parts.next()?, parts.next()?, parts.next());
    parts.next().is_none().then_some((program, user, service))
}

/// The R5 threat of a 1121. For the LSASS rule it is the program and the
/// user, whichever way round Defender wrote the fields, and for
/// `svchost.exe` the [`service`] too, so one program's or service's block
/// does not hide another's; a block that does not read so has every
/// value of [`FIELDS`] instead, as JSON after the rule. For any other rule it
/// is the rule (kvakk#46), and for an unreadable `ID` its defect.
pub(crate) fn threat(fields: Fields<'_>) -> String {
    let rule = settings::asr_rule(fields);
    if rule != LSASS_RULE {
        return rule;
    }
    opened(fields).unwrap_or_else(|| {
        let values = FIELDS.map(|name| fields.all(name).collect::<Vec<_>>());
        format!("{LSASS_RULE} {}", serde_json::json!(values))
    })
}

/// The access an LSASS block names: each of [`FIELDS`] once, and exactly one
/// of the two paths [`LSASS`].
fn opened(fields: Fields<'_>) -> Option<String> {
    let [path, process, user] = FIELDS.map(|name| fields.one(name).ok());
    let (path, process) = (path?, process?);
    let program = if path.eq_ignore_ascii_case(LSASS) {
        process
    } else if process.eq_ignore_ascii_case(LSASS) {
        path
    } else {
        return None;
    };
    access(program, user?, command_line(fields))
}

/// The command line of the program an LSASS block names, where the event says
/// it once and it is known to be that program's ([`COMMAND_LINE`]).
fn command_line(fields: Fields<'_>) -> Option<&str> {
    fields
        .one("Process Name")
        .is_ok_and(|p| p.eq_ignore_ascii_case(LSASS))
        .then(|| fields.one(COMMAND_LINE).ok())
        .flatten()
}

/// One host's known LSASS accesses. An error names the entry by its place,
/// never its value.
pub(crate) fn known(entries: &[Listed]) -> Result<Vec<Known>, String> {
    if entries.len() > KNOWN_MAX {
        return Err(format!("more than {KNOWN_MAX} known_lsass_access entries"));
    }
    let mut out: Vec<Known> = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let Listed {
            program,
            user,
            command_line,
            after_boot_minutes,
        } = entry;
        let at = |why: &str| format!("known_lsass_access {}: {why}", i + 1);
        if !drive_path(program) {
            return Err(at(
                "program must be a full path from a drive letter, as the alert shows it",
            ));
        }
        let threat = access(program, user, command_line.as_deref())
            .ok_or_else(|| at("program and user can never match a block"))?;
        if command_line
            .as_ref()
            .is_some_and(|c| matches!(c.trim(), "" | "-"))
        {
            return Err(at("command_line must not be blank or -"));
        }
        if hosts_services(program) && (command_line.is_none() || after_boot_minutes.is_none()) {
            return Err(at(
                "svchost.exe runs many services: give command_line and after_boot_minutes",
            ));
        }
        for other in out.iter().filter(|k| k.threat == threat) {
            if other.command_line == *command_line {
                return Err(at("configured twice"));
            }
            // It would take in all the narrower one leaves out.
            if other.command_line.is_none() || command_line.is_none() {
                return Err(at(
                    "an entry without command_line must be the only one for its program and user",
                ));
            }
        }
        let after_boot = match after_boot_minutes {
            None => None,
            Some(n) => Some(
                Ticks::try_from(*n)
                    .ok()
                    .filter(|_| (1..=AFTER_BOOT_MAX).contains(n))
                    .map(|n| n * TICKS_PER_MINUTE)
                    .ok_or_else(|| {
                        at(&format!(
                            "after_boot_minutes must be from 1 to {AFTER_BOOT_MAX}"
                        ))
                    })?,
            ),
        };
        out.push(Known {
            threat,
            command_line: command_line.clone(),
            after_boot,
        });
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        contract::channels::{DEFENDER_CHANNEL, DEFENDER_PROVIDER},
        rules::{Disposition, Kind, classify},
        site::HostRules,
    };

    pub(crate) const PROGRAM: &str = "C:\\Program Files\\BackupClient\\DeviceLock\\DLPService.exe";
    pub(crate) const USER: &str = "NT AUTHORITY\\SYSTEM";
    /// The reported block (kvakk#56).
    pub(crate) const BLOCK: [(&str, &str); 4] = [
        ("ID", "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"),
        ("Path", PROGRAM),
        ("Process Name", LSASS),
        ("User", USER),
    ];

    /// [`BLOCK`] with one field's value replaced.
    pub(crate) fn block_with<'a>(name: &str, value: &'a str) -> Vec<(&'a str, &'a str)> {
        BLOCK
            .iter()
            .map(|&(n, v)| (n, if n == name { value } else { v }))
            .collect()
    }

    pub(crate) fn listing(entries: &[(&str, &str)]) -> Result<Vec<Known>, String> {
        let owned: Vec<_> = entries
            .iter()
            .map(|&(p, u)| Listed {
                program: p.to_owned(),
                user: u.to_owned(),
                ..Listed::default()
            })
            .collect();
        known(&owned)
    }

    #[test]
    fn a_known_programs_lsass_block_is_counted_and_any_other_block_warns() {
        let rules =
            HostRules::default().with_lsass(listing(&[(PROGRAM, USER)]).expect("valid entry"));
        let judge = |id, fields: &[(&str, &str)], rules: &HostRules| {
            classify(DEFENDER_CHANNEL, DEFENDER_PROVIDER, id, fields, rules)
        };
        let kind = |fields: &[(&str, &str)]| judge(1121, fields, &rules).0;
        let (known, threat) = judge(1121, &BLOCK, &rules);
        assert_eq!(known, Kind::KnownLsassAccess);
        assert_eq!(known.disposition(), Disposition::Count);
        let threat = threat.expect("a threat");
        assert_eq!(access_parts(&threat), Some((PROGRAM, USER, None)));
        // The same block as older Defender versions write it.
        let older = [
            BLOCK[0],
            ("Path", "c:\\windows\\system32\\LSASS.EXE"),
            ("Process Name", PROGRAM),
            BLOCK[3],
        ];
        assert_eq!(judge(1121, &older, &rules), (known, Some(threat.clone())));
        // A host without the entry warns, under the same threat.
        assert_eq!(
            judge(1121, &BLOCK, &HostRules::default()),
            (Kind::AsrBlock, Some(threat))
        );
        for (name, value) in [
            // Another rule, or none that can be read.
            ("ID", "d4f940ab-401b-4efc-aadc-ad5f3c50688a"),
            ("ID", "x"),
            // Another program, in any way.
            ("Path", "C:\\Users\\Public\\DLPService.exe"),
            (
                "Path",
                "c:\\program files\\BackupClient\\DeviceLock\\DLPService.exe",
            ),
            ("Path", ""),
            // Another target.
            ("Process Name", "C:\\Windows\\System32\\winlogon.exe"),
            ("Process Name", "C:\\Temp\\lsass.exe"),
            ("Process Name", "lsass.exe"),
            ("User", "SRV\\Administrator"),
            ("User", "nt authority\\system"),
            ("User", ""),
        ] {
            assert_eq!(kind(&block_with(name, value)), Kind::AsrBlock, "{name}");
        }
        // LSASS as both, a field missing, or one repeated.
        assert_eq!(kind(&block_with("Path", LSASS)), Kind::AsrBlock);
        for (i, field) in BLOCK.into_iter().enumerate() {
            let mut missing = BLOCK.to_vec();
            missing.remove(i);
            assert_eq!(kind(&missing), Kind::AsrBlock);
            let mut twice = BLOCK.to_vec();
            twice.push(field);
            assert_eq!(kind(&twice), Kind::AsrBlock);
        }
        // Only a 1121 is a block.
        assert_eq!(judge(1116, &BLOCK, &rules).0, Kind::DefenderThreat);
    }

    #[test]
    fn an_entry_can_cover_only_the_minutes_after_a_boot() {
        let listed = |minutes| Listed {
            program: PROGRAM.to_owned(),
            user: USER.to_owned(),
            after_boot_minutes: minutes,
            ..Listed::default()
        };
        let entry = |minutes| known(&[listed(minutes)]);
        let block = Fields(&BLOCK);
        let threat = threat(block);
        let five = &entry(Some(5)).expect("valid")[0];
        let any = &entry(None).expect("valid")[0];
        for (since, covered) in [
            (Some(0), true),
            (Some(5 * TICKS_PER_MINUTE), true),
            (Some(5 * TICKS_PER_MINUTE + 1), false),
            (Some(-1), false),
            (None, false),
        ] {
            assert_eq!(five.covers(&threat, block, since), covered, "{since:?}");
            assert!(any.covers(&threat, block, since));
            assert!(!five.covers("other", block, since));
        }
        for bad in [0, 16, u64::MAX] {
            assert_eq!(
                entry(Some(bad)).err().expect("out of range"),
                "known_lsass_access 1: after_boot_minutes must be from 1 to 15"
            );
        }
        // One entry per access, limited or not.
        assert!(known(&[None, Some(5)].map(listed)).is_err());
    }

    /// Two services in svchost.exe under one user, as Defender gives them
    /// (kvakk#61).
    #[test]
    fn an_entry_can_cover_only_one_command_line() {
        const HOST: &str = "C:\\Windows\\System32\\svchost.exe";
        const LINE: &str =
            "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p -s SysMain";
        const GROUP: &str =
            "C:\\Windows\\system32\\svchost.exe -k LocalServiceNoNetworkFirewall -p";
        const SPACED: &str =
            "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p -s SysMain ";
        let listed = |line: Option<&str>, minutes| Listed {
            program: HOST.to_owned(),
            user: USER.to_owned(),
            command_line: line.map(str::to_owned),
            after_boot_minutes: minutes,
        };
        let one = known(&[listed(Some(LINE), Some(5))]).expect("valid");
        let two = known(&[listed(Some(LINE), Some(5)), listed(Some(GROUP), Some(5))]);
        let two = two.expect("one entry per command line");
        let covered = |known: &[Known], rest: &[(&str, &str)]| {
            let mut fields = vec![BLOCK[0], BLOCK[3]];
            fields.extend(rest);
            let block = Fields(&fields);
            let threat = threat(block);
            let (program, user, _) = access_parts(&threat).expect("an access");
            assert_eq!((program, user), (HOST, USER));
            known.iter().any(|k| k.covers(&threat, block, Some(1)))
        };
        let newer = [("Path", HOST), ("Process Name", LSASS)];
        let with = |more: &[(&'static str, &'static str)]| [&newer[..], more].concat();
        assert!(covered(&one, &with(&[(COMMAND_LINE, LINE)])));
        assert!(!covered(&one, &with(&[(COMMAND_LINE, GROUP)])));
        assert!(covered(&two, &with(&[(COMMAND_LINE, GROUP)])));
        // The same service by the name in the threat, but another line.
        assert!(!covered(&two, &with(&[(COMMAND_LINE, SPACED)])));
        for other in [
            with(&[]),
            with(&[(COMMAND_LINE, "")]),
            with(&[(COMMAND_LINE, LINE), (COMMAND_LINE, LINE)]),
            with(&[(COMMAND_LINE, &LINE[1..])]),
            with(&[("Parent Commandline", LINE)]),
            // The older order, where whose command line it is is not known.
            vec![
                ("Path", LSASS),
                ("Process Name", HOST),
                (COMMAND_LINE, LINE),
            ],
        ] {
            assert!(!covered(&two, &other), "{other:?}");
        }
        let refused = |entries: &[Listed]| known(entries).err().expect("refused");
        for bad in ["", " ", "-"] {
            assert_eq!(
                refused(&[listed(Some(bad), Some(5))]),
                "known_lsass_access 1: command_line must not be blank or -"
            );
        }
        for (line, minutes) in [(None, None), (Some(LINE), None), (None, Some(5))] {
            let mut entry = listed(line, minutes);
            for program in [HOST, "c:\\windows\\SysWOW64\\SVCHOST.EXE"] {
                entry.program = program.to_owned();
                assert_eq!(
                    refused(&[entry.clone()]),
                    "known_lsass_access 1: svchost.exe runs many services: give command_line \
                     and after_boot_minutes"
                );
            }
            // Any other program needs neither.
            entry.program = PROGRAM.to_owned();
            assert!(known(&[entry]).is_ok());
        }
        assert_eq!(
            refused(&[listed(Some(LINE), Some(5)), listed(Some(LINE), Some(6))]),
            "known_lsass_access 2: configured twice"
        );
        let own = |line| Listed {
            program: PROGRAM.to_owned(),
            ..listed(line, None)
        };
        for pair in [[own(None), own(Some("x"))], [own(Some("x")), own(None)]] {
            assert_eq!(
                refused(&pair),
                "known_lsass_access 2: an entry without command_line must be the only one for \
                 its program and user"
            );
        }
    }

    #[test]
    fn a_svchost_threat_names_the_service_and_never_holds_the_line() {
        const HOST: &str = "C:\\Windows\\System32\\svchost.exe";
        let of = |program: &str, line: &str| {
            let mut fields = block_with("Path", program);
            fields.push((COMMAND_LINE, line));
            threat(Fields(&fields))
        };
        let named = |rest: &str| {
            let line = format!("C:\\Windows\\system32\\svchost.exe{rest}");
            let threat = of(HOST, &line);
            let (program, user, service) = access_parts(&threat).expect("an access");
            assert_eq!((program, user), (HOST, USER));
            service.map(str::to_owned)
        };
        let long = "x".repeat(NAME_MAX);
        for (rest, service) in [
            (
                " -k LocalSystemNetworkRestricted -p -s SysMain",
                "service SysMain",
            ),
            (" -k netsvcs -s Schedule", "service Schedule"),
            ("  -s a_b-c.1  -k g -p  ", "service a_b-c.1"),
            (
                " -k LocalServiceNoNetworkFirewall -p",
                "group LocalServiceNoNetworkFirewall",
            ),
            (&format!(" -k {long}"), &format!("group {long}")),
        ] {
            assert_eq!(named(rest).as_deref(), Some(service), "{rest}");
        }
        for rest in [
            "",
            " ",
            "-k g",
            " -p",
            " -s a",
            " -k",
            " -k -p",
            " -k g -s",
            " -k g -k h",
            " -k g -s a -s b",
            " -k g -p -p",
            " -K g",
            " -k g -s a password",
            " -k g --token=x",
            " -k g|h",
            " -k \"g\"",
            " -k gr\u{fc}n",
            "\t-k g",
            &format!(" -k {long}x"),
        ] {
            assert_eq!(named(rest), None, "{rest}");
        }
        // A line of another program, and a program that is no svchost.exe.
        let bare = threat(Fields(&block_with("Path", HOST)));
        for line in [
            "svchost.exe -k g",
            "D:\\Windows\\System32\\svchost.exe -k g",
            "\u{fc}",
        ] {
            assert_eq!(of(HOST, line), bare, "{line}");
        }
        assert_eq!(
            of(PROGRAM, &format!("{PROGRAM} -k g")),
            threat(Fields(&BLOCK))
        );
        // The older order, where the line could be that of LSASS.
        let older = [
            BLOCK[0],
            ("Path", LSASS),
            ("Process Name", HOST),
            BLOCK[3],
            (COMMAND_LINE, "C:\\Windows\\System32\\svchost.exe -k g"),
        ];
        assert_eq!(threat(Fields(&older)), bare);
        // Whole without the service only: kept, without it.
        let fixed = access("C:\\x\\svchost.exe", USER, None);
        let room = crate::rules::THREAT_MAX_BYTES - fixed.expect("an access").len();
        let deep = format!("C:\\x{}\\svchost.exe", "y".repeat(room));
        let threat = of(&deep, &format!("{deep} -k g"));
        assert_eq!(threat.len(), crate::rules::THREAT_MAX_BYTES);
        assert_eq!(access_parts(&threat), Some((deep.as_str(), USER, None)));
    }

    #[test]
    fn each_lsass_block_that_differs_has_its_own_threat() {
        let of = |f: &[(&str, &str)]| threat(Fields(f));
        let mut twice = BLOCK.to_vec();
        twice.push(("Path", "C:\\x.exe"));
        let threats = [
            of(&BLOCK),
            of(&block_with("Path", "C:\\x.exe")),
            of(&block_with("User", "SRV\\a")),
            of(&block_with("Process Name", "C:\\y.exe")),
            of(&block_with("Path", LSASS)),
            of(&block_with("Path", "C:\\a|b.exe")),
            of(&BLOCK[..1]),
            of(&twice),
        ];
        for (i, t) in threats.iter().enumerate() {
            assert!(t.starts_with(LSASS_RULE), "{t}");
            assert!(!threats[..i].contains(t), "{t}");
            // Only a block that reads one way names a program.
            assert_eq!(access_parts(t).is_some(), i < 3, "{t}");
        }
        // Another rule's threat stays the rule alone.
        let office = "d4f940ab-401b-4efc-aadc-ad5f3c50688a";
        assert_eq!(of(&block_with("ID", office)), office);
        // Too long to be stored whole: the raw values, which are hashed.
        let long = format!("C:\\{}.exe", "x".repeat(1100));
        assert_eq!(access_parts(&of(&block_with("Path", &long))), None);
    }

    #[test]
    fn bad_known_accesses_are_named_by_place_and_never_shown() {
        let good = (PROGRAM, USER);
        let long = format!("C:\\{}.exe", "x".repeat(1100));
        for (program, user) in [
            ("DLPService.exe", USER),
            ("\\\\srv\\share\\x.exe", USER),
            ("C:/x.exe", USER),
            ("C:\\a\\..\\x.exe", USER),
            ("C:\\a|b.exe", USER),
            ("C:\\a\"b.exe", USER),
            ("c:\\windows\\system32\\lsass.exe", USER),
            (long.as_str(), USER),
            (PROGRAM, ""),
            (PROGRAM, "-"),
        ] {
            let e = listing(&[good, (program, user)]).err().expect(program);
            assert!(e.starts_with("known_lsass_access 2: "), "{e}");
            assert!(!e.contains(".exe") && !e.contains("SYSTEM"), "{e}");
        }
        assert_eq!(
            listing(&[good, good]).err().expect("twice"),
            "known_lsass_access 2: configured twice"
        );
        let paths: Vec<String> = (0..=KNOWN_MAX).map(|i| format!("C:\\{i}.exe")).collect();
        let entries: Vec<_> = paths.iter().map(|p| (p.as_str(), USER)).collect();
        assert!(listing(&entries[1..]).is_ok());
        assert!(listing(&entries).is_err());
    }

    #[test]
    fn rule_names_are_keyed_as_a_block_reads_its_id() {
        for (guid, name) in RULES {
            assert_eq!(settings::asr_rule(Fields(&[("ID", guid)])), guid);
            assert_eq!(rule_name(guid), Some(name));
        }
        assert_eq!(rule_name("00000000-0000-0000-0000-000000000001"), None);
    }
}
