//! The contract's predicates on top of config.json's event IDs ("Logons",
//! "Sysmon and services"). Events without one are selected by their ID
//! alone. Values are compared ordinally, as raw values; file names
//! ASCII-case-insensitively.

use crate::{
    event::{self, Parsed},
    wire::channels::{
        APPLICATION, AUDITING_PROVIDER, FIREWALL_CHANNEL, FIREWALL_PROVIDER, SCM_PROVIDER,
        SECURITY, SYSMON_CHANNEL, SYSMON_PROVIDER, SYSTEM,
    },
};

/// Shells under IIS's worker that select a Sysmon 1, by image name.
const W3WP_SHELLS: [&str; 4] = ["msbuild.exe", "cmd.exe", "powershell.exe", "pwsh.exe"];
/// The same by `OriginalFileName`, compared lowercased.
const W3WP_SHELL_ORIGINALS: [&str; 5] = [
    "msbuild.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.dll",
    "pwsh.exe",
];

/// The provider the contract names for a selected event, if it names one.
fn wanted_provider(channel: &str, id: u32) -> Option<&'static str> {
    if channel == FIREWALL_CHANNEL {
        return Some(FIREWALL_PROVIDER);
    }
    match (channel, id) {
        (SECURITY, 4624 | 4719 | 4778) => Some(AUDITING_PROVIDER),
        (SYSTEM, 7036) => Some(SCM_PROVIDER),
        (SYSMON_CHANNEL, 1 | 11) => Some(SYSMON_PROVIDER),
        _ => None,
    }
}

/// Is the record from the provider the contract names for it, if any? A
/// 17147's is the SQL Server service itself.
pub(crate) fn provider_ok(channel: &str, id: u32, p: &Parsed) -> bool {
    if (channel, id) == (APPLICATION, 17147) {
        return p.provider.as_deref().is_some_and(is_sql_service);
    }
    wanted_provider(channel, id).is_none_or(|want| p.provider.as_deref() == Some(want))
}

/// Lowercase A-Z only: the contract compares ASCII case-insensitively.
pub(crate) fn ascii_lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// A path's final component (after the last `\` or `/`), ASCII-lowercased;
/// `""` for none.
pub(crate) fn final_name(path: Option<&str>) -> String {
    let path = path.unwrap_or_default();
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    ascii_lower(name)
}

/// Is this SQL Server's service name, default or named instance:
/// `mssqlserver` or `mssql$<instance>`, ASCII-case-insensitively?
fn is_sql_service(name: &str) -> bool {
    let name = ascii_lower(name);
    name == "mssqlserver"
        || name
            .strip_prefix("mssql$")
            .is_some_and(|i| !i.is_empty() && !i.contains('/'))
}

/// A SQL Server service reaching a state the contract sends.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SqlChange {
    Stopped,
    Running,
}

/// The service and its change in a decoded 7036: `<service>/1` for stopped,
/// `<service>/4` for running; `None` for any other service or state.
pub(crate) fn sql_change(text: &str) -> Option<(&str, SqlChange)> {
    let (name, state) = text.rsplit_once('/')?;
    let change = match state {
        "1" => SqlChange::Stopped,
        "4" => SqlChange::Running,
        _ => return None,
    };
    is_sql_service(name).then_some((name, change))
}

/// Does the contract select this record, once config.json's IDs have?
pub(crate) fn select(channel: &str, id: u32, p: &Parsed) -> bool {
    if !provider_ok(channel, id, p) {
        return false;
    }
    match (channel, id) {
        (SECURITY, 4624) => {
            // Exactly one LogonType, 2, 7, 10 or 11 by the raw XML value.
            let mut lt = p.fields.iter().filter(|[n, _]| n == "LogonType");
            match (lt.next(), lt.next()) {
                (Some([_, v]), None) => matches!(v.as_str(), "2" | "7" | "10" | "11"),
                _ => false,
            }
        }
        (SYSMON_CHANNEL, 1) => {
            let img = final_name(p.first("Image"));
            let orig = final_name(p.first("OriginalFileName"));
            let parent = final_name(p.first("ParentImage"));
            // MSBuild under any parent; the shells only under w3wp.
            img == "msbuild.exe"
                || orig == "msbuild.exe"
                || (parent == "w3wp.exe"
                    && (W3WP_SHELLS.contains(&img.as_str())
                        || W3WP_SHELL_ORIGINALS.contains(&orig.as_str())))
        }
        (SYSMON_CHANNEL, 11) => final_name(p.first("TargetFilename")).ends_with(".sorry"),
        // A verified SQL Server stop only. Its start is no 7036 on the wire,
        // nor is an unreadable Binary: capture reports them as sender events
        // 6 and 4 instead.
        (SYSTEM, 7036) => event::decode_7036(p.binary.as_deref())
            .is_ok_and(|t| matches!(sql_change(&t), Some((_, SqlChange::Stopped)))),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_names() {
        assert_eq!(final_name(Some("C:\\x\\MSBuild.exe")), "msbuild.exe");
        assert_eq!(final_name(Some("a/b\\C.SORRY")), "c.sorry");
        assert_eq!(final_name(Some("plain")), "plain");
        assert_eq!(final_name(None), "");
    }

    #[test]
    fn sql_changes() {
        use SqlChange::{Running, Stopped};
        for (text, name, change) in [
            ("MSSQLSERVER/1", "MSSQLSERVER", Stopped),
            ("mssql$INST/1", "mssql$INST", Stopped),
            ("MSSQL$a b/4", "MSSQL$a b", Running),
        ] {
            assert_eq!(sql_change(text), Some((name, change)), "{text}");
        }
        for no in [
            "Spooler/1",
            "mssql$/1",
            "mssql$a/b/1",
            "MSSQLSERVER/3",
            "SQLAgent$INST/4",
            "mssqlserver",
        ] {
            assert_eq!(sql_change(no), None, "{no}");
        }
    }
}
