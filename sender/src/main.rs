//! kvakk-sender, the compiled Windows reporter: posts security events and a
//! heartbeat from a Windows server to kvakk. Wire contract: kvakk's
//! reference/protocol.md (`/v1/`): "What the sender owes", "Collection
//! gaps", "Logons", "Sysmon and services", "Security settings", "POST
//! heartbeat", "Resending".
//!
//! Run as SYSTEM by two scheduled tasks, both allowing parallel instances
//! (overlapping runs are safe: [`files`]), each a fresh process:
//!
//! ```text
//! kvakk-sender.exe periodic   every 5 min: fresh heartbeat, early drain on a
//!                             definitive answer, capture, drain
//! kvakk-sender.exe events     on an event trigger (subscription.xml):
//!                             capture, drain; no heartbeat
//! --no-send                   queue everything, send nothing (testing)
//! ```
//!
//! The state folder is the PowerShell reference sender's, read and written
//! the same way ([`root`]), so either can take over from the other.
//! Installing the tasks, the folder's ACL and the token is the operator's
//! tooling, not part of this reporter.
//!
//! File activity counting needs Sysmon to log the file creations it counts:
//! the host's Sysmon configuration must include `*.sorry` and `README.md`,
//! and every file creation for the mass file activity count to see an
//! unknown extension. The count is per process within a sliding window
//! (config.json `file_activity`, [`config`]), so a service writing steadily
//! is not a burst.

mod boot;
mod capture;
mod child;
mod config;
mod defender;
mod entropy;
mod error;
mod event;
mod eventlog;
#[cfg(windows)]
mod evt;
mod files;
mod http;
// The receiver's strict JSON object parser: kvakk's answers are held to
// the rule kvakk holds posts to.
#[path = "../../src/json.rs"]
mod json;
mod log;
mod posts;
mod root;
mod run;
mod select;
#[cfg(not(windows))]
mod stand_in;
mod state;
mod sysmon;
mod tail;
mod tailnet;
mod time;
// The wire values the receiver and this sender share. Not every one is
// the sender's to use.
#[path = "../../src/wire.rs"]
#[allow(dead_code, reason = "the receiver's share of the wire values")]
mod wire;
#[cfg(windows)]
mod wmi;

use std::process::ExitCode;

use crate::{log::log, run::Mode};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(defender::HELPER) {
        return defender::helper();
    }
    let Ok(root) = root::Root::from_env() else {
        // No state folder: nowhere to log either.
        return ExitCode::from(1);
    };
    let mut mode = None;
    let mut no_send = false;
    let mut bad = None;
    for a in &args {
        match (a.as_str(), Mode::parse(a)) {
            ("--no-send", _) => no_send = true,
            (_, Some(m)) if mode.is_none() => mode = Some(m),
            _ => bad = Some(a.clone()),
        }
    }
    let mode = mode.unwrap_or(Mode::Periodic);
    log::start(root.file("sender.log"), mode.word());
    if let Some(a) = bad {
        log!("run failed: unknown argument {a}; usage: kvakk-sender periodic|events [--no-send]");
        return ExitCode::from(2);
    }
    let result = run::Run::new(root, no_send).and_then(|run| match mode {
        Mode::Periodic => run.periodic(),
        Mode::Events => run.events(),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log!("run failed: {e}");
            ExitCode::from(1)
        }
    }
}
