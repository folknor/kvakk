//! The installed Tailscale CLI, for the heartbeat's Tailscale version
//! (contract "Heartbeat additions"), and the host name posts carry: the
//! config's, or the automatic tailnet name (contract "The tailnet listener",
//! under **A sender on the tailnet**).
//!
//! With `"tailnet": true` and no `host` in config.json, the sender names
//! itself as kvakk enrolls an unpinned node: the first label of its tailnet
//! name (`tailscale status --json`, `Self.DNSName`), ASCII-lowercased,
//! which must be a host name. The first post published under a name keeps it
//! in tailnet-host.json, `{"name": "<host>", "confirmed": false}`, and from
//! then on it is used and none derived: kvakk may have bound the node to it
//! by a post whose answer was lost, and then refuses every other. Only when
//! kvakk refuses the kept name (403) is a name derived again, and another one
//! kept instead. With none kept and none to derive, the run fails at start and
//! captures nothing.
//!
//! The first stored answer confirms the name its post carried. A confirmed
//! name is final, so a node renamed in the tailnet keeps its kvakk name, as
//! kvakk does. Until the confirmation is on disk the post stays in the queue.
//! Moving a node to another receiver or another tailnet identity needs
//! tailnet-host.json deleted first, and so does one that is damaged: a run
//! fails at start on a file it cannot use, since taking it for absent could
//! replace a confirmed name.

use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::HashSet,
    path::PathBuf,
    process::Command,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    child,
    error::{Error, Result},
    files::{self, Lock},
    log::log,
    posts,
    root::Root,
    select::ascii_lower,
    wire::{HOST_NAME_MAX, is_host_name},
};

const NAME_FILE: &str = "tailnet-host.json";
const CLI_DEADLINE: Duration = Duration::from_secs(10);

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
fn derive() -> Option<String> {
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

/// The host name of a run's posts.
pub(crate) enum Host {
    /// config.json's.
    Given(String),
    /// The automatic tailnet name.
    Automatic(Box<Automatic>),
}

pub(crate) struct Automatic {
    root: Root,
    /// Derived at start where no name was kept, for the first post to keep.
    derived: Option<String>,
    /// The confirmed name, once this run knows one: it never changes.
    confirmed: OnceCell<String>,
    /// Whether this run has derived a name after a refusal.
    asked: Cell<bool>,
    /// The names whose confirmation this run could not write. Each is tried
    /// once a run.
    unwritten: RefCell<HashSet<String>>,
}

impl Host {
    /// The automatic name, which fails when none is kept and none can be
    /// derived.
    pub(crate) fn automatic(root: &Root) -> Result<Self> {
        let auto = Automatic {
            root: root.clone(),
            derived: None,
            confirmed: OnceCell::new(),
            asked: Cell::new(false),
            unwritten: RefCell::default(),
        };
        let auto = match files::patiently(|| auto.kept())? {
            Some(_) => auto,
            None => Automatic {
                derived: Some(derive().ok_or_else(|| {
                    Error::new(
                        "no tailnet name: tailscale status gives no usable name and none is kept",
                    )
                })?),
                ..auto
            },
        };
        Ok(Self::Automatic(Box::new(auto)))
    }

    /// The name, if no other run can change it any more.
    pub(crate) fn settled(&self) -> Option<&str> {
        match self {
            Self::Given(name) => Some(name),
            Self::Automatic(auto) => auto.confirmed.get().map(String::as_str),
        }
    }

    /// The name for a post that is published under this hold of queue.lock,
    /// under which it is also changed: so none is published under a name that
    /// another run has replaced.
    pub(crate) fn name(&self, _held: &Lock) -> Result<String> {
        match self {
            Self::Given(name) => Ok(name.clone()),
            Self::Automatic(auto) => auto.name(),
        }
    }

    /// The name for a post that does not go to the queue.
    pub(crate) fn now(&self, root: &Root) -> Result<String> {
        match self.settled() {
            Some(name) => Ok(name.to_owned()),
            None => self.name(&posts::queue_lock(root)?),
        }
    }

    /// A name at least as long as any this run can give a post.
    pub(crate) fn longest(&self) -> String {
        match self.settled() {
            Some(name) => name.to_owned(),
            None => "x".repeat(HOST_NAME_MAX),
        }
    }

    /// kvakk stored a post that carried `host`. Whether the post may go: an
    /// automatic name must first be confirmed on disk.
    pub(crate) fn stored(&self, host: Option<&str>) -> bool {
        match (self, host) {
            (Self::Automatic(auto), Some(host)) if is_host_name(host) => auto.confirm(host),
            _ => true,
        }
    }

    /// kvakk refused a post that carried `host`.
    pub(crate) fn refused(&self, host: Option<&str>) {
        if let (Self::Automatic(auto), Some(host)) = (self, host)
            && let Err(e) = auto.move_on(host)
        {
            log!("tailnet name not changed: {e}");
        }
    }
}

impl Automatic {
    /// What tailnet-host.json holds, `None` only when there is no such file.
    fn kept(&self) -> Result<Option<Kept>> {
        let bytes = match std::fs::read(self.root.file(NAME_FILE)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::new(format!("{NAME_FILE}: {e}"))),
        };
        let kept = files::text(bytes)
            .and_then(|text| serde_json::from_str::<Kept>(&text).ok())
            .filter(|k| is_host_name(&k.name))
            .ok_or_else(|| Error::new(format!("{NAME_FILE} holds no name")))?;
        if kept.confirmed {
            self.confirmed.set(kept.name.clone()).ok();
        }
        Ok(Some(kept))
    }

    /// Several tries: on Windows another run that is reading the file keeps
    /// it from being replaced.
    fn keep(&self, name: &str, confirmed: bool) -> Result<()> {
        let kept = serde_json::to_vec(&Kept {
            name: name.to_owned(),
            confirmed,
        })?;
        files::patiently(|| files::write_durable(&self.root.file(NAME_FILE), &kept))
    }

    /// Under queue.lock: the kept name, or else the derived one, kept now.
    fn name(&self) -> Result<String> {
        if let Some(name) = self.confirmed.get() {
            return Ok(name.clone());
        }
        if let Some(kept) = self.kept()? {
            return Ok(kept.name);
        }
        let name = self
            .derived
            .clone()
            .ok_or_else(|| Error::new(format!("{NAME_FILE} is gone")))?;
        self.keep(&name, false)?;
        Ok(name)
    }

    /// The node is bound to `host`, so it becomes the confirmed name, unless
    /// one is confirmed already. Whether one is.
    fn confirm(&self, host: &str) -> bool {
        if self.confirmed.get().is_some() {
            return true;
        }
        if self.unwritten.borrow().contains(host) {
            return false;
        }
        let written = posts::queue_lock(&self.root).and_then(|_held| {
            if self.kept()?.is_some_and(|k| k.confirmed) {
                return Ok(());
            }
            self.keep(host, true)?;
            log!("tailnet name {host} confirmed");
            self.confirmed.set(host.to_owned()).ok();
            Ok(())
        });
        if let Err(e) = written {
            log!("tailnet name {host} not confirmed: {e}");
            self.unwritten.borrow_mut().insert(host.to_owned());
            return false;
        }
        true
    }

    /// kvakk refused `host`. If that is the kept name and not confirmed, the
    /// node may have been renamed before kvakk stored a post from it: the name
    /// it has now is kept instead, for the posts from here on. Asked once a
    /// run, without queue.lock, and dropped if another run changed the name
    /// meanwhile.
    fn move_on(&self, host: &str) -> Result<()> {
        if self.asked.get() || !self.holds(&posts::queue_lock(&self.root)?, host)? {
            return Ok(());
        }
        self.asked.set(true);
        let Some(name) = derive().filter(|name| name != host) else {
            return Ok(());
        };
        let held = posts::queue_lock(&self.root)?;
        if self.holds(&held, host)? {
            self.keep(&name, false)?;
            log!("tailnet name {host} refused by kvakk; {name} from here on");
        }
        Ok(())
    }

    /// Whether `host` is the kept name, and not confirmed.
    fn holds(&self, _held: &Lock, host: &str) -> Result<bool> {
        Ok(self
            .kept()?
            .is_some_and(|k| !k.confirmed && k.name.eq_ignore_ascii_case(host)))
    }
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
