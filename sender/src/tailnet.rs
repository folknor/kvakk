//! The installed Tailscale CLI, for the heartbeat's Tailscale version
//! (contract "Heartbeat additions") and the automatic tailnet name (contract
//! "The tailnet listener").
//!
//! With `"tailnet": true` and no `host` in config.json, the sender names
//! itself as kvakk enrolls an unpinned node: the first label of its tailnet
//! name (`tailscale status --json`, `Self.DNSName`), ASCII-lowercased,
//! which must be a host name. Until kvakk has stored a post from it, every
//! run derives the name afresh and keeps the latest in tailnet-host.json,
//! `{"name": "<host>", "confirmed": false}`, falling back to it while the
//! CLI cannot answer; with neither, the run fails at start and captures
//! nothing. The first stored answer confirms the name its post carried, and
//! from then on that name is used and never derived again, so a node
//! renamed in the tailnet keeps its kvakk name, as kvakk does. Posts queued
//! under a candidate kvakk never stored are refused (403) and stop the
//! drain: the owner pins the node on kvakk under that name, or moves those
//! files out of queue\. Moving a node to another receiver or another
//! tailnet identity needs tailnet-host.json deleted first.

use std::{path::PathBuf, process::Command, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    child,
    error::{Error, Result},
    files,
    log::log,
    root::Root,
    select::ascii_lower,
    wire::is_host_name,
};

const NAME_FILE: &str = "tailnet-host.json";
const CLI_DEADLINE: Duration = Duration::from_secs(10);
const QUEUE_LOCK_WAIT: Duration = Duration::from_secs(30);

/// What the installed CLI prints for `args`, or `None` when it is not
/// installed, fails, or overruns its bound, so a stuck CLI never holds up a
/// run.
fn cli(args: &[&str]) -> Option<String> {
    let what = format!("tailscale {}", args.join(" "));
    let files = std::env::var_os("ProgramFiles").filter(|v| !v.is_empty())?;
    let exe: PathBuf = PathBuf::from(files).join("Tailscale").join("tailscale.exe");
    if !exe.is_file() {
        return None;
    }
    let mut cmd = Command::new(exe);
    cmd.args(args);
    match child::run(cmd, CLI_DEADLINE) {
        Err(e) => {
            log!("{what} unavailable: {e}");
            None
        }
        Ok(child::Finished { status: None, .. }) => {
            log!("{what} timed out");
            None
        }
        Ok(child::Finished {
            status: Some(s), ..
        }) if !s.success() => {
            log!(
                "{what} exited {}",
                s.code().map_or_else(|| s.to_string(), |c| c.to_string())
            );
            None
        }
        Ok(done) => Some(String::from_utf8_lossy(&done.stdout).into_owned()),
    }
}

/// Is this a version as "Heartbeat additions" defines one: a dotted
/// decimal of at most 64 bytes, each component at most 2^32 - 1?
fn is_dotted_version(s: &str) -> bool {
    s.len() <= 64
        && s.split('.').all(|c| {
            !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()) && c.parse::<u32>().is_ok()
        })
}

/// The installed Tailscale's version: the first line `tailscale version`
/// prints, if it is a version; otherwise `None` and the heartbeat leaves
/// it out.
pub(crate) fn version() -> Option<String> {
    let out = cli(&["version"])?;
    let first = out.split('\n').next().unwrap_or_default().trim();
    is_dotted_version(first).then(|| first.to_owned())
}

#[derive(Deserialize)]
struct Status {
    #[serde(rename = "Self")]
    me: Option<SelfNode>,
}

#[derive(Deserialize)]
struct SelfNode {
    #[serde(rename = "DNSName")]
    dns_name: Option<String>,
}

/// The name kvakk enrolls this node under, if the CLI gives a usable one.
fn candidate() -> Option<String> {
    let out = cli(&["status", "--json", "--peers=false"])?;
    let Ok(status) = serde_json::from_str::<Status>(&out) else {
        log!("tailscale status: not JSON");
        return None;
    };
    let dns = status.me.and_then(|m| m.dns_name).unwrap_or_default();
    let label = ascii_lower(dns.split('.').next().unwrap_or_default());
    if is_host_name(&label) {
        return Some(label);
    }
    log!("tailscale status: no usable tailnet name in '{dns}'");
    None
}

#[derive(Serialize, Deserialize)]
struct Kept {
    name: String,
    #[serde(default)]
    confirmed: bool,
}

/// tailnet-host.json, or `None` when absent or unusable.
fn read_kept(root: &Root) -> Option<Kept> {
    let path = root.file(NAME_FILE);
    let text = files::read_text(&path).ok()?;
    serde_json::from_str::<Kept>(&text)
        .ok()
        .filter(|k| is_host_name(&k.name))
}

fn write_kept(root: &Root, name: &str, confirmed: bool) -> Result<()> {
    let k = Kept {
        name: name.to_owned(),
        confirmed,
    };
    files::write_durable(&root.file(NAME_FILE), &serde_json::to_vec(&k)?)
}

/// The host for this run when config.json gives none, and whether it is
/// confirmed. A confirmed name is final. Otherwise the freshly derived
/// candidate, kept for later runs, or the kept one when none can be derived
/// now. Written under queue.lock and read again there, so a confirmation
/// another run made meanwhile wins.
pub(crate) fn resolve(root: &Root) -> Result<(String, bool)> {
    let kept = read_kept(root);
    if let Some(k) = kept.as_ref().filter(|k| k.confirmed) {
        return Ok((k.name.clone(), true));
    }
    if let Some(c) = candidate() {
        let lock = files::lock(&root.queue_lock(), QUEUE_LOCK_WAIT)?
            .ok_or_else(|| Error::new("queue.lock not available in 30 s"))?;
        let kept = read_kept(root);
        if let Some(k) = kept.as_ref().filter(|k| k.confirmed) {
            return Ok((k.name.clone(), true));
        }
        if kept.is_none_or(|k| k.name != c) {
            write_kept(root, &c, false)?;
        }
        drop(lock);
        return Ok((c, false));
    }
    if let Some(k) = kept {
        log!(
            "tailnet name not derived; using the kept candidate {}",
            k.name
        );
        return Ok((k.name, false));
    }
    Err(Error::new(
        "no tailnet name: tailscale status gives no usable name and none is kept",
    ))
}

#[derive(Deserialize)]
struct PostHost {
    host: Option<String>,
}

/// kvakk stored a post: the host that post carried is bound to this node,
/// so it becomes the confirmed name, unless one is confirmed already.
/// Returns whether the name is now confirmed.
pub(crate) fn confirm(root: &Root, bytes: &[u8]) -> bool {
    let host = serde_json::from_slice::<PostHost>(bytes)
        .ok()
        .and_then(|p| p.host)
        .filter(|h| is_host_name(h));
    let Some(host) = host else { return false };
    let lock = match files::lock(&root.queue_lock(), QUEUE_LOCK_WAIT) {
        Ok(Some(l)) => l,
        Ok(None) => return false,
        Err(e) => {
            log!("tailnet name not confirmed: {e}");
            return false;
        }
    };
    if !read_kept(root).is_some_and(|k| k.confirmed) {
        if let Err(e) = write_kept(root, &host, true) {
            log!("tailnet name not confirmed: {e}");
            return false;
        }
        log!("tailnet name {host} confirmed");
    }
    drop(lock);
    true
}

#[cfg(test)]
mod tests {
    #[test]
    fn dotted_versions() {
        for yes in ["1.80.3", "1.4294967295", "0", "007.1"] {
            assert!(super::is_dotted_version(yes), "{yes}");
        }
        for no in [
            "1.80.3-t1234",
            "v1.80",
            "1.4294967296",
            "",
            "1..2",
            "1.",
            &"1".repeat(65),
        ] {
            assert!(!super::is_dotted_version(no), "{no}");
        }
    }
}
