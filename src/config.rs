//! The receiver's configuration: `config.toml` at the receiver's root, a
//! deploy `config_files` entry (deploy runs kvakk in `current/`, the
//! receiver's root; [`crate::data::Root`]). It names the configured hosts,
//! each with its token, its pinned tailnet node or both, the tailnet
//! listener if there is one, and the token of the ntfy subscriber (the owner's
//! phone, which reads alerts with it; `reference/delivery.md`).
//! A log archiver has no token and posts nothing to kvakk. Every log-cleared
//! event alerts, a log archiver's clears included (`reference/requirements.md`,
//! point 8). The config is read at startup. A change takes a restart.
//!
//! The file holds secrets, so no diagnostic ever prints a value from it:
//! a parse error is reported by position only (the toml crate's messages
//! can quote the offending value), and a validation error names the field
//! and the rule it breaks.
//!
//! One binary, two configs (requirements R9): a file with a top-level
//! `[watcher]` table is a watcher config ([`Watcher`]),
//! anything else a receiver config ([`Config`]). Each
//! refuses fields it does not know, so neither is ever read as the other.
//! The command line names the role, and a config of the other role is
//! refused rather than run.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::Path,
};

use bifrost_smtp::{Address, message::Mailbox};
use serde::Deserialize;

use crate::{
    content::Endpoint,
    contract::API_PREFIX,
    logins::{HostLogins, LoginRules},
    publish::{RawOutbox, Retention},
    rules::Class,
    settings::SVCHOST,
    site::{HostSite, SiteRules},
    storage::{RawStorage, Storage},
    sysmon::KnownProcess,
    timing::{RawTiming, Timing},
};

/// The config's name under a role's root ([`crate::data::Root::config`]).
pub(crate) const PATH: &str = "config.toml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    host: Vec<RawHost>,
    #[serde(default)]
    machine: Vec<RawMachine>,
    /// The older name of the same table.
    #[serde(default)]
    agent: Vec<RawMachine>,
    ntfy: RawToken,
    #[serde(default)]
    logins: RawLogins,
    #[serde(default)]
    timing: RawTiming,
    #[serde(default)]
    outbox: RawOutbox,
    #[serde(default)]
    storage: RawStorage,
    tailnet: Option<RawTailnet>,
}

/// The tailnet listener (`reference/protocol.md`, "The tailnet listener").
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTailnet {
    listen: String,
    socket: Option<String>,
    /// The login whose untagged devices take a class by OS.
    owner: Option<String>,
    /// Stable IDs of retired nodes.
    #[serde(default)]
    forget: Vec<String>,
    /// Tailnet tags to classes.
    #[serde(default)]
    classes: HashMap<String, RawClass>,
    /// OS names to classes, for the owner's untagged devices.
    #[serde(default)]
    owner_classes: HashMap<String, RawClass>,
}

/// Accounts, exact `DOMAIN\name`, whose interactive logons are stored only
/// on every host, on top of the built-in Windows identities, which are
/// matched by SID ([`crate::logins`]).
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawLogins {
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHost {
    name: String,
    /// Optional when `node` is given: a host needs one or both.
    token: Option<String>,
    /// The stable ID of the tailnet node this host is, if it posts over
    /// the tailnet listener.
    node: Option<String>,
    #[serde(default = "defender_default")]
    defender: bool,
    /// The host's role (`reference/requirements.md`, point 15): `server`
    /// (the default, so every earlier config keeps its meaning) or
    /// `client`.
    #[serde(default)]
    class: RawClass,
    /// Whether Tamper Protection must be on (kvakk#2): false on a host that
    /// cannot have it or has not had it switched on. Only meaningful with
    /// Defender; default true.
    tamper: Option<bool>,
    /// Staff accounts, exact `DOMAIN\name`, whose logons and reconnects on
    /// this host are counted in the digest per account and never notify.
    #[serde(default)]
    staff: Vec<String>,
    /// Where IPBan is installed on this host, as the firewall logs its
    /// `ModifyingApplication`, byte for byte. Absent: the host does not run
    /// IPBan, and IPBan's rule events are judged as any rule event.
    ipban: Option<String>,
    /// Processes known to run on this host, counted instead of alerted
    /// ([`crate::sysmon::KnownProcess`]).
    #[serde(default)]
    known_process: Vec<RawKnownProcess>,
    /// Accounts and an address each is expected from, whose Remote Desktop
    /// logons and reconnects from it are counted instead of notified
    /// (kvakk#51). An account with several addresses has an entry for each.
    #[serde(default)]
    known_logon: Vec<RawKnownLogon>,
    /// Programs expected to log an account on to this host themselves, such
    /// as a service checking a password, counted instead of notified
    /// (kvakk#55).
    #[serde(default)]
    known_program_logon: Vec<RawKnownProgramLogon>,
    /// Programs known to try to open LSASS on this host, whose blocks by the
    /// ASR rule that guards it are counted instead of alerted
    /// ([`crate::asr`], kvakk#56).
    #[serde(default)]
    known_lsass_access: Vec<RawKnownLsassAccess>,
}

/// A machine that may publish notes and, if allowed, use the claims
/// (`reference/protocol.md`, "Machines and notes").
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMachine {
    name: String,
    /// The stable ID of the tailnet node it posts from: its only
    /// credential.
    node: String,
    /// Whether it may read the open alerts, claim and resolve them.
    #[serde(default)]
    claims: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKnownLogon {
    account: String,
    source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKnownProgramLogon {
    account: String,
    program: String,
    caller: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKnownLsassAccess {
    program: String,
    user: String,
    /// Only with this command line (kvakk#61).
    command_line: Option<String>,
    /// Only in the first minutes after a boot (kvakk#61).
    after_boot_minutes: Option<u64>,
}

impl From<RawKnownLsassAccess> for crate::asr::Listed {
    fn from(k: RawKnownLsassAccess) -> Self {
        Self {
            program: k.program,
            user: k.user,
            command_line: k.command_line,
            after_boot_minutes: k.after_boot_minutes,
        }
    }
}

impl From<RawKnownLogon> for (String, String) {
    fn from(k: RawKnownLogon) -> Self {
        (k.account, k.source)
    }
}

impl From<RawKnownProgramLogon> for [String; 3] {
    fn from(k: RawKnownProgramLogon) -> Self {
        [k.account, k.program, k.caller]
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKnownProcess {
    parent_name: String,
    user: String,
    image: String,
    command_line: String,
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum RawClass {
    #[default]
    Server,
    Client,
}

const fn defender_default() -> bool {
    true
}

/// What kvakk expects of a host's Defender, fixed into every heartbeat's
/// state findings when the heartbeat is committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Defender {
    /// No Defender (for example, on a watcher host): a heartbeat carries no `defender` object.
    Absent,
    /// Defender runs; `tamper` says whether Tamper Protection off alerts.
    /// Server 2019 cannot have it without Defender for Endpoint, and it is
    /// switched on only by hand, so this is per host. Real-time protection
    /// and behaviour monitoring have no such setting: off always alerts.
    Present { tamper: bool },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawToken {
    token: String,
}

/// A bearer token. Opaque: the check at load is a spelling and length guard
/// (see [`Token::parse`]), not proof of randomness, which is the issuer's.
/// Its `Debug` never shows the value.
pub(crate) struct Token(String);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

/// An `Authorization: Bearer` header value. It carries the token, so its
/// `Debug` never shows the value either.
pub(crate) struct Bearer(String);

impl fmt::Debug for Bearer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bearer(..)")
    }
}

impl Bearer {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl Token {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The header value a client sends this token in.
    pub(crate) fn bearer_header(&self) -> Bearer {
        Bearer(format!("Bearer {}", self.0))
    }

    /// The sender contract asks for at least 32 random bytes written as hex
    /// or base64url. All-hex strings are interpreted as hex first, since
    /// hex digits are also base64url characters; this keeps a short hex
    /// token from passing as a longer base64url token. Otherwise, accept
    /// unpadded base64url of at least 43 characters, at a length unpadded
    /// base64url can have (not 1 more than a multiple of 4).
    fn parse(text: String) -> Result<Self, &'static str> {
        let hex = text.bytes().all(crate::contract::is_token_hex_byte);
        let b64 = text.bytes().all(crate::contract::is_base64url_byte);
        let valid = if hex {
            text.len() >= 64
        } else {
            b64 && text.len() >= 43 && text.len() % 4 != 1
        };
        if valid {
            return Ok(Self(text));
        }
        Err("must be at least 64 hex digits or 43+ unpadded base64url chars; all-hex is hex")
    }
}

/// A configured host.
#[derive(Debug)]
pub(crate) struct Host {
    /// As the config spells it; what kvakk shows.
    name: String,
    /// The normalized identity shared by authentication and host views.
    key: HostKey,
    token: Option<Token>,
    node: Option<String>,
    defender: Defender,
    class: Class,
}

/// A host identity folded only across ASCII letters, as the sender contract
/// requires. Configured names are validated before becoming keys; claimed
/// names use the same folding for comparison and refusal deduplication.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct HostKey(String);

impl HostKey {
    pub(crate) fn from_name(name: &str) -> Self {
        Self(name.to_ascii_lowercase())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        self.0.eq_ignore_ascii_case(name)
    }
}

impl Host {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The identity kvakk keys a host by: its name in ASCII lowercase, since
    /// host names compare case-insensitively (the sender contract). Names
    /// are restricted to ASCII, so this folding is unambiguous.
    pub(crate) const fn key(&self) -> &HostKey {
        &self.key
    }

    /// Its bearer token, if it may post to the public endpoint.
    pub(crate) const fn token(&self) -> Option<&Token> {
        self.token.as_ref()
    }

    /// The stable ID of the tailnet node pinned to it, if any.
    pub(crate) fn node(&self) -> Option<&str> {
        self.node.as_deref()
    }

    pub(crate) const fn defender(&self) -> Defender {
        self.defender
    }

    /// Its pinned class.
    pub(crate) const fn class(&self) -> Class {
        self.class
    }
}

/// A pinned machine: no host, a tailnet node whose user, whoever or
/// whatever that is, may publish notes.
#[derive(Debug, Clone)]
pub(crate) struct Machine {
    /// As the config spells it; what the phone shows.
    pub(crate) name: String,
    /// Its name in ASCII lowercase: its retry namespace and R5 principal.
    pub(crate) key: String,
    /// The stable ID of its tailnet node.
    pub(crate) node: String,
    /// Whether it may use the claims ([`crate::claims`]).
    pub(crate) claims: bool,
}

/// The validated receiver configuration.
#[derive(Debug)]
pub(crate) struct Config {
    hosts: Vec<Host>,
    machines: Vec<Machine>,
    ntfy: Token,
    rules: SiteRules,
    timing: Timing,
    retention: Retention,
    storage: Storage,
    tailnet: Option<Box<Tailnet>>,
}

/// The validated `[tailnet]` table: where the tailnet listener binds and
/// where tailscaled's local API socket is.
#[derive(Debug, Clone)]
pub(crate) struct Tailnet {
    pub(crate) listen: std::net::SocketAddr,
    pub(crate) socket: std::path::PathBuf,
    /// The owner's login, compared ASCII case-insensitively.
    pub(crate) owner: Option<String>,
    /// Stable IDs of nodes the owner has retired: refused and unwatched.
    pub(crate) forget: HashSet<String>,
    /// Tailnet tags (exact) to the class each gives.
    pub(crate) classes: HashMap<String, Class>,
    /// OS names (lowercase) to the class the owner's untagged devices
    /// running them take.
    pub(crate) owner_classes: HashMap<String, Class>,
}

impl RawClass {
    const fn class(self) -> Class {
        match self {
            Self::Server => Class::Server,
            Self::Client => Class::Client,
        }
    }
}

/// tailscaled's local API socket where Linux packages put it.
const SOCKET_DEFAULT: &str = "/var/run/tailscale/tailscaled.sock";

impl RawMachine {
    /// Checked on its own; `tailnet` says whether the config has the
    /// listener a machine posts on.
    fn validate(self, tailnet: bool) -> Result<Machine, String> {
        check_host_name(&self.name).map_err(|e| format!("name {e}"))?;
        if !crate::tailnet::is_stable_id(&self.node) {
            return Err(format!(
                "node must be a stable node ID: 1 to {} ASCII letters, digits, hyphens or underscores",
                crate::tailnet::STABLE_ID_MAX
            ));
        }
        if !tailnet {
            return Err(
                "a machine posts on the tailnet listener, which needs a [tailnet] table".to_owned(),
            );
        }
        Ok(Machine {
            key: self.name.to_ascii_lowercase(),
            name: self.name,
            node: self.node,
            claims: self.claims,
        })
    }
}

impl RawTailnet {
    fn validate(self) -> Result<Tailnet, String> {
        let listen: std::net::SocketAddr = self
            .listen
            .parse()
            .map_err(|_| "listen must be an IP address and port".to_owned())?;
        let ip = crate::tailnet::canonical(listen.ip());
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || listen.port() == 0 {
            return Err(
                "listen must be the host's own tailnet address, not a wildcard, loopback or multicast one, with a port"
                    .to_owned(),
            );
        }
        let socket = std::path::PathBuf::from(self.socket.as_deref().unwrap_or(SOCKET_DEFAULT));
        if !socket.is_absolute() {
            return Err("socket must be an absolute path".to_owned());
        }
        if self.owner.as_deref().is_some_and(|o| o.trim().is_empty()) {
            return Err("owner must not be empty".to_owned());
        }
        let mut forget = HashSet::new();
        for (i, id) in self.forget.into_iter().enumerate() {
            if !crate::tailnet::is_stable_id(&id) {
                return Err(format!(
                    "forget entry {} must be a stable node ID: 1 to {} ASCII letters, digits, hyphens or underscores",
                    i + 1,
                    crate::tailnet::STABLE_ID_MAX
                ));
            }
            forget.insert(id);
        }
        if self.classes.keys().any(|tag| tag.trim().is_empty()) {
            return Err("classes must not map an empty tag".to_owned());
        }
        let mut owner_classes = HashMap::new();
        for (os, class) in self.owner_classes {
            let os = os.to_ascii_lowercase();
            if os.trim().is_empty() {
                return Err("owner_classes must not map an empty OS name".to_owned());
            }
            if owner_classes.insert(os, class.class()).is_some() {
                return Err("owner_classes names one OS twice".to_owned());
            }
        }
        Ok(Tailnet {
            listen: std::net::SocketAddr::new(ip, listen.port()),
            socket,
            owner: self.owner,
            forget,
            classes: self
                .classes
                .into_iter()
                .map(|(tag, class)| (tag, class.class()))
                .collect(),
            owner_classes,
        })
    }
}

impl Config {
    /// The tailnet listener's settings, if the config has a `[tailnet]`
    /// table.
    pub(crate) fn tailnet(&self) -> Option<&Tailnet> {
        self.tailnet.as_deref()
    }

    /// The fill thresholds Linux storage is judged against.
    pub(crate) const fn storage(&self) -> Storage {
        self.storage
    }

    /// How long and how many publications stay for replay.
    pub(crate) const fn retention(&self) -> Retention {
        self.retention
    }

    /// The digest slot, dedup window, silence threshold and signature age.
    pub(crate) const fn timing(&self) -> Timing {
        self.timing
    }

    pub(crate) fn hosts(&self) -> &[Host] {
        &self.hosts
    }

    /// The configured machines.
    pub(crate) fn machines(&self) -> &[Machine] {
        &self.machines
    }

    /// The ntfy subscriber's read-only token.
    pub(crate) const fn ntfy(&self) -> &Token {
        &self.ntfy
    }

    /// The site's own classification rules, per host ([`crate::site`]).
    pub(crate) const fn rules(&self) -> &SiteRules {
        &self.rules
    }

    fn parse(text: &str) -> Result<Self, String> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| position(text, &e))?;
        let mut hosts = Vec::with_capacity(raw.host.len());
        let mut listed = Vec::new();
        let mut sites = HashMap::new();
        let tailnet = raw
            .tailnet
            .map(RawTailnet::validate)
            .transpose()
            .map_err(|e| format!("tailnet: {e}"))?
            .map(Box::new);
        for (i, h) in raw.host.into_iter().enumerate() {
            check_host_name(&h.name).map_err(|e| format!("host {}: name {e}", i + 1))?;
            let token = h
                .token
                .map(Token::parse)
                .transpose()
                .map_err(|e| format!("host {}: token {e}", i + 1))?;
            if let Some(node) = &h.node {
                if !crate::tailnet::is_stable_id(node) {
                    return Err(format!(
                        "host {}: node must be a stable node ID: 1 to {} ASCII letters, digits, hyphens or underscores",
                        i + 1,
                        crate::tailnet::STABLE_ID_MAX
                    ));
                }
                if tailnet.is_none() {
                    return Err(format!(
                        "host {}: node set without a [tailnet] table",
                        i + 1
                    ));
                }
            }
            if token.is_none() && h.node.is_none() {
                return Err(format!("host {}: needs a token, a node or both", i + 1));
            }
            let defender = match (h.defender, h.tamper) {
                (true, tamper) => Defender::Present {
                    tamper: tamper.unwrap_or(true),
                },
                (false, None) => Defender::Absent,
                (false, Some(_)) => {
                    return Err(format!("host {}: tamper set without Defender", i + 1));
                }
            };
            let key = HostKey::from_name(&h.name);
            listed.push(HostLogins {
                host: key.clone(),
                place: i + 1,
                staff: h.staff,
                known: h.known_logon.into_iter().map(Into::into).collect(),
                programs: h.known_program_logon.into_iter().map(Into::into).collect(),
            });
            let site = host_site(h.ipban, h.known_process, h.known_lsass_access)
                .map_err(|e| format!("host {}: {e}", i + 1))?;
            sites.insert(key.clone(), site);
            hosts.push(Host {
                name: h.name,
                key,
                token,
                node: h.node,
                defender,
                class: h.class.class(),
            });
        }
        // One list under two names. An error gives the place as the config
        // has it: the table's own name and the count within it.
        let mut machines = Vec::new();
        let mut places = Vec::new();
        for (table, raw) in [("machine", raw.machine), ("agent", raw.agent)] {
            for (i, m) in raw.into_iter().enumerate() {
                let place = format!("{table} {}", i + 1);
                let machine = m
                    .validate(tailnet.is_some())
                    .map_err(|e| format!("{place}: {e}"))?;
                machines.push(machine);
                places.push(place);
            }
        }
        let logins =
            LoginRules::new(&raw.logins.exclude, &listed).map_err(|e| format!("logins: {e}"))?;
        let ntfy = Token::parse(raw.ntfy.token).map_err(|e| format!("ntfy: token {e}"))?;
        let timing = raw.timing.validate().map_err(|e| format!("timing: {e}"))?;
        let retention = raw.outbox.validate().map_err(|e| format!("outbox: {e}"))?;
        let storage = raw
            .storage
            .validate()
            .map_err(|e| format!("storage: {e}"))?;
        let config = Self {
            hosts,
            machines,
            ntfy,
            rules: SiteRules::new(logins, sites),
            timing,
            retention,
            storage,
            tailnet,
        };
        config.check_unique(&places)?;
        Ok(config)
    }

    /// No host is configured twice, and no token opens two principals.
    /// `places` says where each machine is in the config.
    fn check_unique(&self, places: &[String]) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err("no host configured".to_owned());
        }
        let mut keys = HashSet::new();
        for (i, host) in self.hosts.iter().enumerate() {
            if !keys.insert(host.key().clone()) {
                return Err(format!("host {}: name configured twice", i + 1));
            }
        }
        let mut nodes = HashSet::new();
        for (i, host) in self.hosts.iter().enumerate() {
            if let Some(node) = host.node()
                && !nodes.insert(node)
            {
                return Err(format!("host {}: node pinned to two hosts", i + 1));
            }
            // A pinned host cannot be forgotten; unpinning it is the edit.
            if let (Some(node), Some(t)) = (host.node(), &self.tailnet)
                && t.forget.contains(node)
            {
                return Err(format!(
                    "host {}: node is listed in [tailnet] forget; a pinned node cannot be forgotten",
                    i + 1
                ));
            }
        }
        // Machines are a namespace of their own: a machine and a host may share
        // a name, but a node is one principal, never a machine and a host.
        let mut machines = HashSet::new();
        for (machine, place) in self.machines.iter().zip(places) {
            if !machines.insert(machine.key.as_str()) {
                return Err(format!("{place}: name configured twice"));
            }
            if !nodes.insert(machine.node.as_str()) {
                return Err(format!("{place}: node pinned to another host or machine"));
            }
        }
        let mut tokens = HashSet::new();
        let all = self
            .hosts
            .iter()
            .filter_map(|h| h.token.as_ref())
            .chain([&self.ntfy]);
        for t in all {
            if !tokens.insert(t.0.as_str()) {
                return Err("the same token is configured for two principals".to_owned());
            }
        }
        Ok(())
    }
}

/// One host's IPBan path, known processes and known LSASS accesses,
/// validated. An error names the field and the entry's place, never a value.
fn host_site(
    ipban: Option<String>,
    known: Vec<RawKnownProcess>,
    lsass: Vec<RawKnownLsassAccess>,
) -> Result<HostSite, String> {
    if let Some(path) = &ipban {
        // Blank is tested trimmed, but the path is kept as written: it is
        // compared byte for byte.
        if path.trim().is_empty() {
            return Err("ipban must not be empty".to_owned());
        }
        if path.eq_ignore_ascii_case(SVCHOST) {
            return Err("ipban must not name the Windows Firewall service's svchost".to_owned());
        }
    }
    let processes = known
        .into_iter()
        .enumerate()
        .map(|(j, p)| {
            KnownProcess::new(&p.parent_name, p.user, p.image, p.command_line)
                .map_err(|e| format!("known_process {}: {e}", j + 1))
        })
        .collect::<Result<_, _>>()?;
    let lsass: Vec<_> = lsass.into_iter().map(Into::into).collect();
    Ok(HostSite {
        processes,
        ipban,
        lsass: crate::asr::known(&lsass)?,
    })
}

/// What a config file makes this process.
pub(crate) enum Mode {
    Receiver(Config),
    Watcher(Watcher),
}

impl Mode {
    /// Reads the config at `path` and validates it as the mode it declares.
    pub(crate) fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("{}: cannot read: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn parse(text: &str) -> Result<Self, String> {
        let table: toml::Table = toml::from_str(text).map_err(|e| position(text, &e))?;
        if table.contains_key("watcher") {
            Watcher::parse(text).map(Self::Watcher)
        } else {
            Config::parse(text).map(Self::Receiver)
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWatcherConfig {
    watcher: RawWatcher,
    mail: RawMail,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWatcher {
    url: String,
    host: String,
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMail {
    server: String,
    user: String,
    password: String,
    to: String,
}

/// The validated watcher configuration: where the receiver is and who
/// the watcher posts as there, and how mail reaches the owner.
pub(crate) struct Watcher {
    /// The receiver origin, including HTTPS and any configured port.
    origin: String,
    /// The watcher's own configured host name at the receiver.
    host: String,
    token: Token,
    mail: Mail,
}

impl Watcher {
    pub(crate) fn url(&self) -> String {
        format!("{}{API_PREFIX}", self.origin)
    }

    pub(crate) fn heartbeat_url(&self) -> String {
        format!("{}{}", self.origin, Endpoint::Heartbeat.path())
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) const fn token(&self) -> &Token {
        &self.token
    }

    pub(crate) const fn mail(&self) -> &Mail {
        &self.mail
    }

    fn parse(text: &str) -> Result<Self, String> {
        let raw: RawWatcherConfig = toml::from_str(text).map_err(|e| position(text, &e))?;
        let origin = receiver_origin(&raw.watcher.url).map_err(|e| format!("watcher: url {e}"))?;
        check_host_name(&raw.watcher.host).map_err(|e| format!("watcher: host {e}"))?;
        let token = Token::parse(raw.watcher.token).map_err(|e| format!("watcher: token {e}"))?;
        let m = raw.mail;
        check_server(&m.server)?;
        if m.password.is_empty() {
            return Err("mail: password is empty".to_owned());
        }
        // `user` is also the SMTP login, so neither address may have a
        // display name. Keep the parsed mailboxes for the sender to use.
        let from = m
            .user
            .parse::<Address>()
            .map(Mailbox::from)
            .map_err(|_| "mail: user is not a bare mail address".to_owned())?;
        let to =
            m.to.parse::<Address>()
                .map(Mailbox::from)
                .map_err(|_| "mail: to is not a bare mail address".to_owned())?;
        Ok(Self {
            origin: origin.to_owned(),
            host: raw.watcher.host,
            token,
            mail: Mail {
                server: m.server,
                user: m.user,
                password: m.password,
                from,
                to,
            },
        })
    }
}

/// The watcher mails the owner through `server` over implicit TLS, logging
/// in with `user` and `password` and sending from `user` to `to`.
/// Its `Debug`, like a token's, never shows a value.
pub(crate) struct Mail {
    server: String,
    user: String,
    password: String,
    from: Mailbox,
    to: Mailbox,
}

impl fmt::Debug for Mail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mail(..)")
    }
}

impl Mail {
    pub(crate) fn server(&self) -> &str {
        &self.server
    }

    pub(crate) fn user(&self) -> &str {
        &self.user
    }

    pub(crate) fn password(&self) -> &str {
        &self.password
    }

    pub(crate) const fn from(&self) -> &Mailbox {
        &self.from
    }

    pub(crate) const fn to(&self) -> &Mailbox {
        &self.to
    }
}

/// Returns the origin of a valid sender base URL. The whole path must
/// be the API prefix, so the appended endpoint routes on the receiver.
fn receiver_origin(url: &str) -> Result<&str, &'static str> {
    let origin = url
        .strip_suffix(API_PREFIX)
        .ok_or("must use the sender API prefix")?;
    let authority = origin
        .strip_prefix("https://")
        .ok_or("must start with https://")?;
    let ok = !authority.is_empty()
        && !authority.contains(['/', '@', '?', '#'])
        && origin.bytes().all(|b| b.is_ascii_graphic())
        && url.parse::<http::Uri>().is_ok();
    if ok {
        Ok(origin)
    } else {
        Err("must have a valid HTTPS authority with no user, query or fragment")
    }
}

/// Keep the watcher's ASCII limits and check the name as TLS will.
/// Building the SMTP transport alone does not parse its reference name.
pub(crate) fn check_server(server: &str) -> Result<(), &'static str> {
    if server.len() <= 253
        && server.bytes().all(crate::contract::is_server_name_byte)
        && straumr_tls::tls::ReferenceName::parse(server).is_some()
    {
        Ok(())
    } else {
        Err("mail: server must be a host name")
    }
}

/// A configured kvakk host identifier: a DNS label
/// ([`crate::contract::is_host_name`]). Only this check enforces the
/// grammar on configured names (others rely on it having run); a claimed
/// name is accepted only when it matches a configured one.
fn check_host_name(name: &str) -> Result<(), &'static str> {
    if crate::contract::is_host_name(name) {
        Ok(())
    } else {
        Err(
            "must be 1 to 63 ASCII letters, digits or hyphens, not starting or ending with a hyphen",
        )
    }
}

/// A parse error by position only; see the module doc for why.
fn position(text: &str, err: &toml::de::Error) -> String {
    let Some(span) = err.span() else {
        return "not a valid config".to_owned();
    };
    let before = text.get(..span.start).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let column = before.len() - before.rfind('\n').map_or(0, |i| i + 1) + 1;
    format!("not a valid config at line {line}, column {column}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Not all hex digits, or they would be read as hex and need 64.
    const T1: &str = "gggggggggggggggggggggggggggggggggggggggggg1";
    const T2: &str = "gggggggggggggggggggggggggggggggggggggggggg2";
    const T3: &str = "gggggggggggggggggggggggggggggggggggggggggg3";

    fn text(h1: &str, h2: &str, t2: &str) -> String {
        format!(
            "[[host]]\nname = \"{h1}\"\ntoken = \"{T1}\"\n\n\
             [[host]]\nname = \"{h2}\"\ntoken = \"{t2}\"\ndefender = false\n\n\
             [ntfy]\ntoken = \"{T3}\"\n"
        )
    }

    #[test]
    fn accepts_a_valid_config() {
        let c = Config::parse(&text("LAB-02", "watch-01", T2)).expect("valid");
        assert_eq!(c.hosts().len(), 2);
        assert_eq!(c.hosts()[0].key().as_str(), "lab-02");
        assert_eq!(c.hosts()[0].name(), "LAB-02");
        assert_eq!(c.hosts()[0].defender(), Defender::Present { tamper: true });
        assert_eq!(c.hosts()[1].defender(), Defender::Absent);
    }

    #[test]
    fn tamper_is_per_host_and_needs_defender() {
        let one = |extra: &str| {
            Config::parse(&format!(
                "[[host]]\nname = \"qa\"\ntoken = \"{T1}\"\n{extra}\n[ntfy]\ntoken = \"{T3}\"\n"
            ))
        };
        let c = one("tamper = false").expect("valid");
        assert_eq!(c.hosts()[0].defender(), Defender::Present { tamper: false });
        let e = one("defender = false\ntamper = true").expect_err("contradiction");
        assert_eq!(e, "host 1: tamper set without Defender");
    }

    #[test]
    fn class_is_pinned_per_host_and_defaults_to_server() {
        let one = |extra: &str| {
            Config::parse(&format!(
                "[[host]]\nname = \"qa\"\ntoken = \"{T1}\"\n{extra}\n[ntfy]\ntoken = \"{T3}\"\n"
            ))
        };
        assert_eq!(one("").expect("default").hosts()[0].class(), Class::Server);
        assert_eq!(
            one("class = \"server\"").expect("server").hosts()[0].class(),
            Class::Server
        );
        assert_eq!(
            one("class = \"client\"").expect("client").hosts()[0].class(),
            Class::Client
        );
        assert!(one("class = \"laptop\"").is_err());
        assert!(one("class = \"Client\"").is_err());
    }

    #[test]
    fn a_node_pins_a_host_and_makes_its_token_optional() {
        const TAILNET: &str = "[tailnet]\nlisten = \"100.64.0.1:8443\"\n";
        let with = |tailnet: &str, hosts: &str| {
            Config::parse(&format!("{tailnet}{hosts}[ntfy]\ntoken = \"{T3}\"\n"))
        };
        let c = with(
            TAILNET,
            &format!(
                "[[host]]\nname = \"nas\"\nnode = \"nAb1CNTRL\"\n\
                 [[host]]\nname = \"qa\"\ntoken = \"{T1}\"\nnode = \"nCd2CNTRL\"\n"
            ),
        )
        .expect("valid");
        assert_eq!(c.hosts()[0].node(), Some("nAb1CNTRL"));
        assert!(c.hosts()[0].token().is_none());
        assert!(c.hosts()[1].token().is_some());
        let t = c.tailnet().expect("tailnet");
        assert_eq!(t.listen, "100.64.0.1:8443".parse().expect("addr"));
        assert_eq!(t.socket, std::path::Path::new(SOCKET_DEFAULT));
        let e = with(TAILNET, "[[host]]\nname = \"nas\"\n").expect_err("neither");
        assert_eq!(e, "host 1: needs a token, a node or both");
        let e = with("", "[[host]]\nname = \"nas\"\nnode = \"n1\"\n").expect_err("no table");
        assert_eq!(e, "host 1: node set without a [tailnet] table");
        let e = with(TAILNET, "[[host]]\nname = \"nas\"\nnode = \"n 1\"\n").expect_err("id");
        assert!(
            e.starts_with("host 1: node must be a stable node ID"),
            "{e}"
        );
        let e = with(
            TAILNET,
            "[[host]]\nname = \"a\"\nnode = \"n1\"\n[[host]]\nname = \"b\"\nnode = \"n1\"\n",
        )
        .expect_err("twice");
        assert_eq!(e, "host 2: node pinned to two hosts");
        for bad in [
            "0.0.0.0:8443",
            "127.0.0.1:8443",
            "[::]:8443",
            "100.64.0.1:0",
            "x",
        ] {
            let e = with(
                &format!("[tailnet]\nlisten = \"{bad}\"\n"),
                &format!("[[host]]\nname = \"qa\"\ntoken = \"{T1}\"\n"),
            )
            .expect_err(bad);
            assert!(e.starts_with("tailnet: listen must be"), "{e}");
        }
        let e = with(
            "[tailnet]\nlisten = \"100.64.0.1:8443\"\nsocket = \"ts.sock\"\n",
            &format!("[[host]]\nname = \"qa\"\ntoken = \"{T1}\"\n"),
        )
        .expect_err("relative");
        assert_eq!(e, "tailnet: socket must be an absolute path");
        // Unknown keys stay refused.
        assert!(
            with(
                "[tailnet]\nlisten = \"100.64.0.1:8443\"\nowners = \"x\"\n",
                &format!("[[host]]\nname = \"qa\"\ntoken = \"{T1}\"\n"),
            )
            .is_err()
        );
    }

    #[test]
    fn the_tailnet_table_takes_owner_forget_and_class_maps() {
        let qa = format!("[[host]]\nname = \"qa\"\ntoken = \"{T1}\"\n");
        let with = |tailnet: &str, hosts: &str| {
            Config::parse(&format!(
                "[tailnet]\nlisten = \"100.64.0.1:8443\"\n{tailnet}{hosts}[ntfy]\ntoken = \"{T3}\"\n"
            ))
        };
        let c = with(
            "owner = \"me@example.com\"\nforget = [\"nOld1\"]\n\
             [tailnet.classes]\n\"tag:kvakk-server\" = \"server\"\n\
             [tailnet.owner_classes]\nWindows = \"client\"\n",
            &qa,
        )
        .expect("valid");
        let t = c.tailnet().expect("tailnet");
        assert_eq!(t.owner.as_deref(), Some("me@example.com"));
        assert!(t.forget.contains("nOld1"));
        assert_eq!(t.classes.get("tag:kvakk-server"), Some(&Class::Server));
        assert_eq!(t.owner_classes.get("windows"), Some(&Class::Client));
        let e = with("forget = [\"n 1\"]\n", &qa).expect_err("bad id");
        assert!(e.starts_with("tailnet: forget entry 1 must be"), "{e}");
        assert!(with("[tailnet.classes]\n\"t\" = \"laptop\"\n", &qa).is_err());
        let e = with(
            "forget = [\"nAb1\"]\n",
            "[[host]]\nname = \"nas\"\nnode = \"nAb1\"\n",
        )
        .expect_err("pinned and forgotten");
        assert_eq!(
            e,
            "host 1: node is listed in [tailnet] forget; a pinned node cannot be forgotten"
        );
    }

    #[test]
    fn a_machine_is_a_tailnet_node_of_its_own() {
        const TAILNET: &str = "[tailnet]\nlisten = \"100.64.0.1:8443\"\nforget = [\"nOld\"]\n";
        let qa = format!("[[host]]\nname = \"qa\"\ntoken = \"{T1}\"\nnode = \"nQa\"\n");
        let with = |tailnet: &str, machines: &str| {
            Config::parse(&format!(
                "{tailnet}{qa}{machines}[ntfy]\ntoken = \"{T3}\"\n"
            ))
        };
        let c = with(
            TAILNET,
            "[[machine]]\nname = \"Ops\"\nnode = \"nAg1\"\n\
             [[machine]]\nname = \"qa\"\nnode = \"nOld\"\nclaims = true\n",
        )
        .expect("valid");
        assert_eq!(c.machines().len(), 2);
        assert_eq!(c.machines()[0].name, "Ops");
        assert_eq!(c.machines()[0].key, "ops");
        assert_eq!(c.machines()[0].node, "nAg1");
        // Reading and resolving alerts is granted on its own.
        assert!(!c.machines()[0].claims);
        assert!(c.machines()[1].claims);
        assert!(with(TAILNET, "").expect("none").machines().is_empty());
        let e = Config::parse(&format!(
            "[[host]]\nname = \"qa\"\ntoken = \"{T1}\"\n\
             [[machine]]\nname = \"ops\"\nnode = \"nAg1\"\n[ntfy]\ntoken = \"{T3}\"\n"
        ))
        .expect_err("no table");
        assert_eq!(
            e,
            "machine 1: a machine posts on the tailnet listener, which needs a [tailnet] table"
        );
        let e = with(TAILNET, "[[machine]]\nname = \"ops\"\nnode = \"nQa\"\n").expect_err("host");
        assert_eq!(e, "machine 1: node pinned to another host or machine");
        let e = with(
            TAILNET,
            "[[machine]]\nname = \"ops\"\nnode = \"nA\"\n[[machine]]\nname = \"OPS\"\nnode = \"nB\"\n",
        )
        .expect_err("twice");
        assert_eq!(e, "machine 2: name configured twice");
        let e = with(TAILNET, "[[machine]]\nname = \"o.ps\"\nnode = \"nA\"\n").expect_err("name");
        assert!(e.starts_with("machine 1: name must be"), "{e}");
        let e = with(TAILNET, "[[machine]]\nname = \"ops\"\nnode = \"n A\"\n").expect_err("id");
        assert!(
            e.starts_with("machine 1: node must be a stable node ID"),
            "{e}"
        );
        assert!(with(TAILNET, "[[machine]]\nname = \"ops\"\n").is_err());
        // The table's older name is the same table, beside it too, and
        // neither wins over the other.
        let table = |table: &str, name: &str, node: &str| {
            format!("[[{table}]]\nname = \"{name}\"\nnode = \"{node}\"\n")
        };
        let c = with(
            TAILNET,
            &format!(
                "{}claims = true\n{}{}",
                table("agent", "Ops", "nA"),
                table("machine", "qa", "nB"),
                table("agent", "old", "nOld")
            ),
        )
        .expect("both names");
        let shown: Vec<_> = c
            .machines()
            .iter()
            .map(|m| (m.name.as_str(), m.node.as_str(), m.claims))
            .collect();
        assert_eq!(
            shown,
            [
                ("qa", "nB", false),
                ("Ops", "nA", true),
                ("old", "nOld", false)
            ]
        );
        let both = |one: (&str, &str), two: (&str, &str)| {
            let tables = table("agent", one.0, one.1) + &table("machine", two.0, two.1);
            with(TAILNET, &tables).expect_err("one machine twice")
        };
        assert_eq!(
            both(("ops", "nA"), ("OPS", "nB")),
            "agent 1: name configured twice"
        );
        assert_eq!(
            both(("a", "nA"), ("b", "nA")),
            "agent 1: node pinned to another host or machine"
        );
        assert!(
            with(
                TAILNET,
                &format!("[[machine]]\nname = \"ops\"\nnode = \"nA\"\ntoken = \"{T2}\"\n")
            )
            .is_err()
        );
    }

    #[test]
    fn login_exclusions_are_checked_without_showing_them() {
        let with = |extra: &str| Config::parse(&format!("{}\n{extra}", text("qa", "lab-02", T2)));
        let c = with("[logins]\nexclude = [\"DOM\\\\svc-secret\", \"DOM\\\\BackupSecret\"]\n")
            .expect("valid exclusions");
        let debug = format!("{c:?}");
        assert!(!debug.contains("svc-secret"), "{debug}");
        assert!(!debug.to_lowercase().contains("backupsecret"), "{debug}");
        let e = with("[logins]\nexclude = [\"sekrit\"]\n").expect_err("bad");
        assert_eq!(
            e,
            "logins: exclude 1: must be DOMAIN\\name, with exactly one backslash"
        );
    }

    #[test]
    fn staff_lists_belong_to_their_host() {
        let c = Config::parse(&format!(
            "[[host]]\nname = \"srv002\"\ntoken = \"{T1}\"\nstaff = [\"TESTDOMAIN02\\\\userb\"]\n\n\
             [[host]]\nname = \"qa\"\ntoken = \"{T2}\"\n\n[ntfy]\ntoken = \"{T3}\"\n"
        ))
        .expect("valid");
        let fields = [
            ("LogonType", "10"),
            ("TargetDomainName", "TESTDOMAIN02"),
            ("TargetUserName", "userb"),
        ];
        let kind = |host: &str| {
            c.rules()
                .for_host(&HostKey::from_name(host))
                .logins()
                .judge(crate::rules::Fields(&fields))
                .0
        };
        assert_eq!(kind("srv002"), crate::rules::Kind::StaffLogon);
        assert_eq!(kind("qa"), crate::rules::Kind::Logon);
        let e = Config::parse(&format!(
            "[[host]]\nname = \"srv002\"\ntoken = \"{T1}\"\nstaff = [\"userb\"]\n\n\
             [ntfy]\ntoken = \"{T3}\"\n"
        ))
        .expect_err("bare");
        assert!(e.starts_with("logins: host 1: staff 1: "), "{e}");
        assert!(!e.contains("userb"), "{e}");
    }

    #[test]
    fn known_logons_belong_to_their_host() {
        let with = |entry: &str| {
            Config::parse(&format!(
                "[[host]]\nname = \"srv002\"\ntoken = \"{T1}\"\n\n[[host.known_logon]]\n{entry}\n\
                 [[host]]\nname = \"qa\"\ntoken = \"{T2}\"\n\n[ntfy]\ntoken = \"{T3}\"\n"
            ))
        };
        let c = with("account = 'DOM\\adm'\nsource = \"192.0.2.5\"\n").expect("valid");
        let fields = [
            ("LogonType", "10"),
            ("TargetDomainName", "DOM"),
            ("TargetUserName", "adm"),
            ("IpAddress", "192.0.2.5"),
        ];
        let kind = |host: &str| {
            c.rules()
                .for_host(&HostKey::from_name(host))
                .logins()
                .judge(crate::rules::Fields(&fields))
                .0
        };
        assert_eq!(kind("srv002"), crate::rules::Kind::KnownLogon);
        assert_eq!(kind("qa"), crate::rules::Kind::Logon);
        // The table repeated for the account's second address keeps both.
        let c = with(
            "account = 'DOM\\adm'\nsource = \"192.0.2.9\"\n\n\
             [[host.known_logon]]\naccount = 'dom\\ADM'\nsource = \"192.0.2.5\"\n",
        )
        .expect("two addresses");
        let from = |ip| {
            let mut f = fields;
            f[3].1 = ip;
            c.rules()
                .for_host(&HostKey::from_name("srv002"))
                .logins()
                .judge(crate::rules::Fields(&f))
                .0
        };
        assert_eq!(from("192.0.2.5"), crate::rules::Kind::KnownLogon);
        assert_eq!(from("192.0.2.9"), crate::rules::Kind::KnownLogon);
        assert_eq!(from("192.0.2.6"), crate::rules::Kind::Logon);
        // Both keys are required, and no value is shown.
        assert!(with("account = 'DOM\\adm'\n").is_err());
        let e = with("account = 'DOM\\adm'\nsource = \"sekrit\"\n").expect_err("source");
        assert_eq!(
            e,
            "logins: host 1: known_logon 1: source must be one IP address"
        );
    }

    #[test]
    fn known_program_logons_belong_to_their_host() {
        let with = |entry: &str| {
            Config::parse(&format!(
                "[[host]]\nname = \"srv002\"\ntoken = \"{T1}\"\n\n\
                 [[host.known_program_logon]]\n{entry}\n\
                 [[host]]\nname = \"qa\"\ntoken = \"{T2}\"\n\n[ntfy]\ntoken = \"{T3}\"\n"
            ))
        };
        let entry = "account = 'SRV\\Administrator'\n\
                     program = 'C:\\Program Files\\Agent\\svc.exe'\n\
                     caller = 'WORKGROUP\\SRV$'\n";
        let c = with(entry).expect("valid");
        let kind = |host: &str| {
            c.rules()
                .for_host(&HostKey::from_name(host))
                .logins()
                .judge(crate::rules::Fields(&crate::logins::tests::PROGRAM))
                .0
        };
        assert_eq!(kind("srv002"), crate::rules::Kind::KnownLogon);
        assert_eq!(kind("qa"), crate::rules::Kind::ProgramLogon);
        // Every key is required, no other is taken, and no value is shown.
        for line in entry.lines() {
            assert!(with(&entry.replace(line, "")).is_err(), "{line}");
        }
        assert!(with(&format!("{entry}source = \"192.0.2.5\"\n")).is_err());
        let e = with(&entry.replace("C:\\Program Files", "sekrit")).expect_err("program");
        assert_eq!(
            e,
            "logins: host 1: known_program_logon 1: program must be a full path from a drive \
             letter, as ProcessName shows it"
        );
    }

    #[test]
    fn known_lsass_accesses_belong_to_their_host() {
        let with = |entry: &str| {
            Config::parse(&format!(
                "[[host]]\nname = \"srv002\"\ntoken = \"{T1}\"\n\n\
                 [[host.known_lsass_access]]\n{entry}\n\
                 [[host]]\nname = \"qa\"\ntoken = \"{T2}\"\n\n[ntfy]\ntoken = \"{T3}\"\n"
            ))
        };
        let entry = "program = 'C:\\Program Files\\BackupClient\\DeviceLock\\DLPService.exe'\n\
                     user = 'NT AUTHORITY\\SYSTEM'\n";
        let c = with(entry).expect("valid");
        let kind = |host: &str| {
            crate::rules::classify(
                crate::contract::channels::DEFENDER_CHANNEL,
                crate::contract::channels::DEFENDER_PROVIDER,
                1121,
                &crate::asr::tests::BLOCK,
                &c.rules().for_host(&HostKey::from_name(host)),
            )
            .0
        };
        assert_eq!(kind("srv002"), crate::rules::Kind::KnownLsassAccess);
        assert_eq!(kind("qa"), crate::rules::Kind::AsrBlock);
        // Every key is required, no other is taken, and no value is shown.
        for line in entry.lines() {
            assert!(with(&entry.replace(line, "")).is_err(), "{line}");
        }
        assert!(with(&format!("{entry}rule = \"x\"\n")).is_err());
        assert!(with(&format!("{entry}after_boot_minutes = 5\n")).is_ok());
        assert!(with(&format!("{entry}after_boot_minutes = 0\n")).is_err());
        assert!(with(&format!("{entry}command_line = 'x.exe -k'\n")).is_ok());
        assert_eq!(
            with(&format!("{entry}command_line = ''\n")).expect_err("blank"),
            "host 1: known_lsass_access 1: command_line must not be blank or -"
        );
        let e = with(&entry.replace("C:\\Program Files", "sekrit")).expect_err("program");
        assert_eq!(
            e,
            "host 1: known_lsass_access 1: program must be a full path from a drive letter, \
             as the alert shows it"
        );
    }

    #[test]
    fn ipban_and_known_processes_belong_to_their_host() {
        const APP: &str = "C:\\Program Files\\IPBan\\Example.IPBan.exe";
        let process = "[[host.known_process]]\nparent_name = \"w3wp.exe\"\n\
                       user = 'IIS APPPOOL\\Pool'\nimage = 'C:\\Windows\\System32\\cmd.exe'\n\
                       command_line = '\"cmd.exe\" /c NET SHARE Pool'\n";
        let with = |first: &str| {
            Config::parse(&format!(
                "[[host]]\nname = \"server-01\"\ntoken = \"{T1}\"\n{first}\n\
                 [[host]]\nname = \"server-02\"\ntoken = \"{T2}\"\n\n\
                 [ntfy]\ntoken = \"{T3}\"\n"
            ))
        };
        let c = with(&format!("ipban = '{APP}'\n{process}")).expect("valid");
        let on = |h: &str| c.rules().for_host(&HostKey::from_name(h));
        assert_eq!(on("server-01").ipban(), Some(APP));
        assert_eq!(on("server-01").processes().len(), 1);
        assert_eq!(on("server-02").ipban(), None);
        assert!(on("server-02").processes().is_empty());
        let debug = format!("{c:?}");
        assert!(
            !debug.contains("IPBan") && !debug.contains("Pool"),
            "{debug}"
        );
        // Errors name the field and the entry, never a value.
        let e = with("ipban = ' '").expect_err("blank");
        assert_eq!(e, "host 1: ipban must not be empty");
        let e = with("ipban = 'c:\\windows\\system32\\SVCHOST.exe'").expect_err("svchost");
        assert!(e.starts_with("host 1: ipban must not name"), "{e}");
        let e = with(&process.replace("\"w3wp.exe\"", "'C:\\x\\w3wp.exe'")).expect_err("dir");
        assert!(
            e.starts_with("host 1: known_process 1: parent_name "),
            "{e}"
        );
        assert!(!e.contains("w3wp"), "{e}");
        let e = with(&process.replace("'IIS APPPOOL\\Pool'", "''")).expect_err("empty");
        assert_eq!(e, "host 1: known_process 1: user must not be empty");
        // Every field is required.
        assert!(with(&process.replace("image = 'C:\\Windows\\System32\\cmd.exe'\n", "")).is_err());
    }

    #[test]
    fn timing_defaults_and_is_validated() {
        let with = |extra: &str| Config::parse(&format!("{}\n{extra}", text("qa", "lab-02", T2)));
        assert_eq!(with("").expect("valid").timing(), Timing::default());
        let c = with("[timing]\ndigest_at = \"18:30\"\n").expect("valid");
        assert_eq!(
            c.timing().digest_at,
            18 * crate::time::TICKS_PER_HOUR + 30 * crate::time::TICKS_PER_MINUTE
        );
        let e = with("[timing]\nsilent_after_minutes = 5\n").expect_err("floor");
        assert_eq!(e, "timing: silent_after_minutes must be 12 to 1440 minutes");
        assert!(with("[timing]\nnope = 1\n").is_err());
    }

    #[test]
    fn a_whistle_token_is_refused() {
        let with = format!(
            "{}\n[whistle]\ntoken = \"{T1}x\"\n",
            text("qa", "lab-02", T2)
        );
        assert!(Config::parse(&with).is_err());
    }

    #[test]
    fn host_names_collide_case_insensitively() {
        let e = Config::parse(&text("LAB-02", "lab-02", T2)).expect_err("dup");
        assert_eq!(e, "host 2: name configured twice");
    }

    #[test]
    fn a_token_opens_one_principal() {
        let e = Config::parse(&text("qa", "lab-02", T1)).expect_err("dup");
        assert!(e.contains("two principals"), "{e}");
    }

    #[test]
    fn token_guard() {
        assert!(Token::parse("ab".repeat(32)).is_ok());
        assert!(Token::parse("ab".repeat(24)).is_err());
        assert!(Token::parse("x".repeat(43)).is_ok());
        assert!(Token::parse("x".repeat(44)).is_ok());
        assert!(Token::parse("x".repeat(42)).is_err());
        assert!(Token::parse("x".repeat(45)).is_err());
        assert!(Token::parse(format!("{}=", "x".repeat(43))).is_err());
    }

    #[test]
    fn errors_never_show_values() {
        let secret = "sekritsekritsekrit";
        let bad = format!("[[host]]\nname = \"qa\"\ntoken = 5\nnope = \"{secret}\"\n");
        let e = Config::parse(&bad).expect_err("bad");
        assert!(!e.contains(secret), "{e}");
        let short = text("qa", "lab-02", secret);
        let e = Config::parse(&short).expect_err("short");
        assert!(e.starts_with("host 2: token "), "{e}");
        assert!(!e.contains("lab-02"), "{e}");
        assert!(!e.contains(secret), "{e}");
    }

    fn watcher(url: &str, extra: &str) -> String {
        format!(
            "[watcher]\nurl = \"{url}\"\nhost = \"watch-01\"\ntoken = \"{T1}\"\n{extra}\n\
             [mail]\nserver = \"smtp.gmail.com\"\nuser = \"me@example.org\"\n\
             password = \"abcd efgh ijkl mnop\"\nto = \"owner@example.org\"\n"
        )
    }

    #[test]
    fn a_watcher_table_makes_a_watcher_config() {
        let m = Mode::parse(&watcher("https://kvakk.example/v1/", "")).expect("valid");
        let Mode::Watcher(w) = m else {
            panic!("not a watcher");
        };
        assert_eq!(w.url(), "https://kvakk.example/v1/");
        let probe = w.heartbeat_url().parse::<http::Uri>().expect("probe URI");
        assert_eq!(probe.path(), "/v1/heartbeat");
        assert_eq!(
            crate::ingest::route(&http::Method::POST, probe.path()),
            Some(Endpoint::Heartbeat)
        );
        assert_eq!(w.host(), "watch-01");
        assert_eq!(w.mail().server(), "smtp.gmail.com");
        assert!(matches!(
            Mode::parse(&text("qa", "lab-02", T2)),
            Ok(Mode::Receiver(_))
        ));
    }

    #[test]
    fn modes_never_mix() {
        let both = format!(
            "{}\n{}",
            watcher("https://k.example/v1/", ""),
            text("qa", "x", T2)
        );
        assert!(Mode::parse(&both).is_err());
        let e = Mode::parse(&watcher("https://k.example/v1/", "logins = 1"))
            .err()
            .expect("unknown field");
        assert!(e.starts_with("not a valid config"), "{e}");
    }

    #[test]
    fn watcher_mail_server_is_checked_before_deploy() {
        let config = watcher("https://k.example/v1/", "");
        for bad in [
            "smtp..example.org",
            ".example.org",
            "smtp.example.org..",
            "-smtp.example.org",
            "smtp-.example.org",
            "smtp_1.example.org",
            &format!("{}.example.org", "a".repeat(64)),
        ] {
            let error = Mode::parse(&config.replace("smtp.gmail.com", bad))
                .err()
                .expect(bad);
            assert_eq!(error, "mail: server must be a host name");
        }
        for good in ["smtp-1.example.org.", "smtp", "192.0.2.1"] {
            assert!(Mode::parse(&config.replace("smtp.gmail.com", good)).is_ok());
        }
    }

    #[test]
    fn watcher_urls_are_checked_without_showing_them() {
        for bad in [
            "http://k.example/v1/",
            "https://k.example/v2/",
            "https://k.example/nested/v1/",
            "https://u@k.example/v1/",
            "https://k.example/v1/?x",
            "https:///v1/",
        ] {
            let e = Mode::parse(&watcher(bad, "")).err().expect(bad);
            assert!(e.starts_with("watcher: url "), "{e}");
            assert!(!e.contains("k.example"), "{e}");
        }
    }

    #[test]
    fn rejects_bad_host_names() {
        assert!(check_host_name("").is_err());
        assert!(check_host_name("qa.local").is_err());
        assert!(check_host_name("-qa").is_err());
        assert!(check_host_name("qa-").is_err());
        assert!(check_host_name("-").is_err());
        assert!(check_host_name(&"a".repeat(64)).is_err());
        assert!(check_host_name(&"a".repeat(63)).is_ok());
        assert!(check_host_name("a-very-long-hostname").is_ok());
        assert!(check_host_name("LAB-QA2").is_ok());
        assert!(check_host_name("7").is_ok());
        let e = Config::parse(&text("qa-", "lab-02", T2)).expect_err("edge hyphen");
        assert!(e.starts_with("host 1: name must be 1 to 63 "), "{e}");
    }
}
