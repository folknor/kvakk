//! The heartbeat's `defender` (contract "POST heartbeat"): Defender's state
//! from WMI, the classes `Get-MpComputerStatus` and `Get-MpThreat` return
//! (`MSFT_MpComputerStatus`, `MSFT_MpThreat` in
//! `root/Microsoft/Windows/Defender`). `MSFT_MpThreat` holds past threats
//! too; `IsActive` picks the current ones, and no threats is an empty
//! result, not an error.
//!
//! The query runs in a child, this same executable started as
//! `kvakk-sender defender-state`, which the parent kills at its deadline:
//! a stuck provider call cannot be stopped from inside. A failed or hung
//! query, or a missing or malformed property, is the `error` the heartbeat
//! carries instead, never a lost heartbeat. A missing value is always an
//! error, never a silent false that would read as protection off.

use std::{io::Write, process::ExitCode, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    child,
    error::{Error, Result},
    time,
};

#[cfg(not(windows))]
use crate::stand_in as backend;
#[cfg(windows)]
use crate::wmi as backend;

/// The helper's argument.
pub(crate) const HELPER: &str = "defender-state";
/// The parent's deadline for the whole query.
const DEADLINE: Duration = Duration::from_secs(60);

/// `MSFT_MpComputerStatus`'s properties the heartbeat reports, `None` when
/// the provider gave no value.
pub(crate) struct Status {
    pub(crate) realtime: Option<bool>,
    pub(crate) behavior: Option<bool>,
    pub(crate) tamper: Option<bool>,
    /// `AntivirusSignatureLastUpdated`, in UTC ticks.
    pub(crate) signatures: Option<i64>,
}

/// One `MSFT_MpThreat`.
pub(crate) struct Threat {
    /// `ThreatID`, as text for an error message.
    pub(crate) id: String,
    pub(crate) active: Option<bool>,
}

/// The heartbeat's `defender` when the query succeeded.
#[derive(Serialize, Deserialize)]
pub(crate) struct State {
    pub(crate) realtime: bool,
    pub(crate) behavior: bool,
    pub(crate) tamper: bool,
    pub(crate) signatures: String,
    pub(crate) threats: u64,
}

/// The heartbeat's `defender`.
#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum Report {
    State(State),
    Error { error: String },
}

fn missing(name: &str) -> Error {
    Error::new(format!("MSFT_MpComputerStatus.{name} is missing"))
}

/// The query itself, as the helper makes it.
fn query() -> Result<State> {
    let s = backend::defender_status()?;
    let threats = backend::defender_threats()?;
    let realtime = s
        .realtime
        .ok_or_else(|| missing("RealTimeProtectionEnabled"))?;
    let behavior = s
        .behavior
        .ok_or_else(|| missing("BehaviorMonitorEnabled"))?;
    let tamper = s.tamper.ok_or_else(|| missing("IsTamperProtected"))?;
    let signatures = s
        .signatures
        .ok_or_else(|| missing("AntivirusSignatureLastUpdated"))?;
    let mut active = 0_u64;
    for t in &threats {
        match t.active {
            Some(true) => active += 1,
            Some(false) => {}
            None => {
                return Err(Error::new(format!(
                    "MSFT_MpThreat.IsActive is missing on threat {}",
                    t.id
                )));
            }
        }
    }
    Ok(State {
        realtime,
        behavior,
        tamper,
        signatures: time::format_utc(signatures),
        threats: active,
    })
}

/// The helper: the state as JSON on stdout, or the error on stderr and
/// exit 1.
pub(crate) fn helper() -> ExitCode {
    let (mut out, text, code): (Box<dyn Write>, String, u8) =
        match query().and_then(|s| serde_json::to_string(&s).map_err(Error::from)) {
            Ok(json) => (Box::new(std::io::stdout()), json, 0),
            Err(e) => (Box::new(std::io::stderr()), e.to_string(), 1),
        };
    if out
        .write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        return ExitCode::from(1);
    }
    ExitCode::from(code)
}

/// Defender's state for a heartbeat, from the helper.
pub(crate) fn report() -> Report {
    let error = |e: String| Report::Error { error: e };
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return error(format!("the sender's own path is unknown: {e}")),
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg(HELPER);
    let done = match child::run(cmd, DEADLINE) {
        Ok(d) => d,
        Err(e) => return error(format!("the Defender state query did not start: {e}")),
    };
    let Some(status) = done.status else {
        return error(format!(
            "Defender state query timed out after {} s",
            DEADLINE.as_secs()
        ));
    };
    if !status.success() {
        let text = String::from_utf8_lossy(&done.stderr).trim().to_owned();
        return error(if text.is_empty() {
            format!("the Defender state query failed ({status})")
        } else {
            text
        });
    }
    match serde_json::from_slice::<State>(&done.stdout) {
        Ok(s) => Report::State(s),
        Err(_) => error("Defender state unreadable".to_owned()),
    }
}
