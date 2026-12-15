//! `kvakk deploy`: restart this host's watcher if its unit is `active`,
//! `reloading` or `failed`.
//!
//! A fleet installer can run this as a hook after installing kvakk on
//! each host, so the host
//! decides by its own state, as `brokkr-results-server deploy` does: the
//! declaration is a watcher config at `~/.local/share/kvakk/config.toml`
//! ([`crate::watcher::dir`], the same path the watcher itself opens),
//! found from `HOME` without XDG lookup, so a hook with a stripped
//! environment sees the same file a login shell does. No file is no
//! watcher here, a success that touches nothing. The receiver uses deploy from
//! `current/` and does not need this hook. A file that is there but unreadable, not a
//! valid config, or a receiver config fails, before anything is restarted.
//!
//! The watcher unit is restarted for the calling account, with
//! `XDG_RUNTIME_DIR` taken from an existing absolute value or defaulted to
//! `/run/user/<uid>`. An inactive unit is left stopped, while a failed unit
//! is started again. The unit is `Type=notify`, so success means the new
//! process reported ready. The runbook is in [`crate::watcher`].

use std::{
    ffi::OsString,
    io,
    path::Path,
    process::{Command, Output},
};

use crate::config;

/// The watcher unit installed by the runbook in [`crate::watcher`].
const SERVICE_UNIT: &str = "kvakk.service";

/// Its stdout is a command's output for the install hook to capture (shown only
/// when the hook fails), not a log.
#[allow(clippy::print_stdout)]
pub(crate) fn run() -> Result<(), String> {
    let home = crate::shutdown::home()?;
    let path = crate::watcher::dir(&home).join(config::PATH);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // A fleet installer can capture this line in a fleet report; omit the user's
            // absolute home path.
            // Discovery is per HOME, so this speaks for the account only.
            println!("no watcher config for this account; nothing to deploy");
            return Ok(());
        }
        Err(e) => return Err(format!("cannot inspect watcher config: {e}")),
        Ok(_) => {}
    }
    // Config::load prefixes failures with the path; retain the detail without
    // exposing the user's home in the install hook's captured output.
    let mode = config::Mode::load(&path).map_err(|error| {
        let prefix = format!("{}: ", path.display());
        format!(
            "watcher config: {}",
            error.strip_prefix(&prefix).unwrap_or(error.as_str())
        )
    })?;
    if let config::Mode::Receiver(_) = mode {
        return Err(
            "watcher config is a receiver config; only a watcher is deployed this way".to_owned(),
        );
    }
    let uid = uid();
    if uid == 0 {
        return Err("run as the account that owns the watcher, not root".to_owned());
    }
    // Enablement survives `systemctl stop`. Runtime state distinguishes an
    // intentional stop from a failed process that should recover after install.
    // A watcher config opts this host into the user service: no user manager
    // or no loaded unit is a broken install, not a successful no-op.
    let unit_state = systemctl(
        uid,
        &[
            "show",
            "--property=LoadState,ActiveState,Type",
            SERVICE_UNIT,
        ],
    )
    .map_err(|e| format!("cannot inspect {SERVICE_UNIT}: {e}"))?;
    if !unit_state.status.success() {
        return Err(format!(
            "systemctl --user show {SERVICE_UNIT} failed: {}; see journalctl --user -u {SERVICE_UNIT}",
            unit_state.status
        ));
    }
    let properties = String::from_utf8_lossy(&unit_state.stdout);
    let active_state = parse_active_state(&properties)
        .map_err(|e| format!("cannot inspect {SERVICE_UNIT}: {e}"))?;
    let service_type = parse_service_type(&properties)
        .map_err(|e| format!("cannot inspect {SERVICE_UNIT}: {e}"))?;
    if service_type != "notify" {
        return Err(format!(
            "{SERVICE_UNIT} has Type={service_type}; expected Type=notify"
        ));
    }
    match should_restart(active_state) {
        Some(true) => {}
        Some(false) => {
            println!("{SERVICE_UNIT} is {active_state}; leaving it unchanged");
            return Ok(());
        }
        None => {
            return Err(format!(
                "systemctl returned an unknown ActiveState for {SERVICE_UNIT}: {active_state:?}"
            ));
        }
    }

    let status = systemctl(uid, &["restart", SERVICE_UNIT])
        .map_err(|e| format!("cannot run systemctl: {e}"))?
        .status;
    if !status.success() {
        return Err(format!(
            "systemctl --user restart {SERVICE_UNIT} failed: {status}; see journalctl --user -u {SERVICE_UNIT}"
        ));
    }
    println!("restarted {SERVICE_UNIT}");
    Ok(())
}

/// Extract ActiveState only when systemd found and loaded the unit definition.
fn parse_active_state(properties: &str) -> Result<&str, String> {
    let (mut load_state, mut active_state) = (None, None);
    for line in properties.lines() {
        if let Some(value) = line.strip_prefix("LoadState=") {
            load_state = Some(value.trim());
        } else if let Some(value) = line.strip_prefix("ActiveState=") {
            active_state = Some(value.trim());
        }
    }
    let load_state = load_state.ok_or_else(|| "systemd did not report LoadState".to_owned())?;
    if load_state != "loaded" {
        return Err(format!("systemd reports LoadState={load_state}"));
    }
    active_state.ok_or_else(|| "systemd did not report ActiveState".to_owned())
}

/// Extract the unit type required for systemd to wait for watcher readiness.
fn parse_service_type(properties: &str) -> Result<&str, String> {
    properties
        .lines()
        .find_map(|line| line.strip_prefix("Type=").map(str::trim))
        .ok_or_else(|| "systemd did not report Type".to_owned())
}

/// Whether a runtime state should be restarted, left alone, or rejected.
fn should_restart(active_state: &str) -> Option<bool> {
    match active_state {
        "active" | "reloading" | "failed" => Some(true),
        "inactive" | "activating" | "deactivating" | "maintenance" => Some(false),
        _ => None,
    }
}

/// Run a user-manager command with the runtime directory an install hook may omit.
fn systemctl(uid: u32, args: &[&str]) -> io::Result<Output> {
    // A hook may have PATH=/usr/local/bin:/usr/bin:/bin, including
    // systemctl; resolve it there rather than assuming a distro-specific path.
    Command::new("systemctl")
        .args(["--user"])
        .args(args)
        .env("XDG_RUNTIME_DIR", runtime_dir(uid))
        .output()
}

/// Keep the hook's absolute runtime directory; otherwise use systemd's default.
fn runtime_dir(uid: u32) -> OsString {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|path| Path::new(path).is_absolute())
        .unwrap_or_else(|| format!("/run/user/{uid}").into())
}

/// The effective uid from the operating system, not a parsed procfs report.
fn uid() -> u32 {
    // SAFETY: geteuid has no arguments, pointer requirements, or failure mode.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::{SERVICE_UNIT, should_restart};

    #[test]
    fn service_name_has_one_source_in_code_and_runbook() {
        assert_eq!(include_str!("deploy.rs").matches(SERVICE_UNIT).count(), 1);
        assert_eq!(include_str!("watcher.rs").matches(SERVICE_UNIT).count(), 1);
    }

    #[test]
    fn restart_recovers_failures_and_preserves_stops() {
        assert_eq!(should_restart("failed"), Some(true));
        assert_eq!(should_restart("active"), Some(true));
        assert_eq!(should_restart("inactive"), Some(false));
        assert_eq!(should_restart("deactivating"), Some(false));
        assert_eq!(should_restart("maintenance"), Some(false));
        assert_eq!(should_restart("unknown"), None);
    }

    #[test]
    fn unit_must_exist_before_an_inactive_state_is_accepted() {
        assert_eq!(
            super::parse_active_state("LoadState=loaded\nActiveState=inactive\n"),
            Ok("inactive")
        );
        assert!(super::parse_active_state("LoadState=not-found\nActiveState=inactive\n").is_err());
    }
}
