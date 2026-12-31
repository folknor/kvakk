//! The site's own classification rules from the config, per host: the
//! logon rules ([`crate::logins`]), the processes known to run on a host
//! ([`crate::sysmon::KnownProcess`]), the programs known to open LSASS there
//! ([`crate::asr`]) and where IPBan is installed on a host
//! that runs it ([`crate::settings`]). Nothing here is compiled in for one
//! site: a host without entries gets kvakk's built-in judgment.
//!
//! Like the logon rules, these decide an event's kind once, when its post
//! is prepared; a config edit changes only what arrives afterwards.

use std::{collections::HashMap, fmt};

use crate::{
    asr::Known,
    config::HostKey,
    logins::{LoginRules, Logins},
    rules::Fields,
    sysmon::KnownProcess,
    time::Ticks,
};

/// One host's rules beyond its logons.
#[derive(Clone, Default)]
pub(crate) struct HostSite {
    pub(crate) processes: Vec<KnownProcess>,
    /// IPBan's executable as the firewall logs it, byte for byte; `None`
    /// where the host does not run IPBan (the default).
    pub(crate) ipban: Option<String>,
    /// Known LSASS accesses ([`crate::asr::known`]).
    pub(crate) lsass: Vec<Known>,
}

/// Every host's rules, as the config was read at start. Config values are
/// not printed: `Debug` omits them.
#[derive(Clone, Default)]
pub(crate) struct SiteRules {
    logins: LoginRules,
    hosts: HashMap<HostKey, HostSite>,
}

impl fmt::Debug for SiteRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SiteRules(..)")
    }
}

impl SiteRules {
    pub(crate) const fn new(logins: LoginRules, hosts: HashMap<HostKey, HostSite>) -> Self {
        Self { logins, hosts }
    }

    /// The rules as they apply to posts from `host`. A host without its own
    /// entries keeps the logon exclusions that apply on every host.
    pub(crate) fn for_host(&self, host: &HostKey) -> HostRules {
        let site = self.hosts.get(host).cloned().unwrap_or_default();
        HostRules {
            logins: self.logins.for_host(host),
            processes: site.processes,
            ipban: site.ipban,
            lsass: site.lsass,
        }
    }
}

/// The rules for one authenticated host, which classification reads.
#[derive(Clone, Default)]
pub(crate) struct HostRules {
    logins: Logins,
    processes: Vec<KnownProcess>,
    ipban: Option<String>,
    lsass: Vec<Known>,
}

impl fmt::Debug for HostRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HostRules(..)")
    }
}

impl HostRules {
    pub(crate) const fn logins(&self) -> &Logins {
        &self.logins
    }

    pub(crate) fn processes(&self) -> &[KnownProcess] {
        &self.processes
    }

    pub(crate) fn ipban(&self) -> Option<&str> {
        self.ipban.as_deref()
    }

    /// Whether an ASR block with this threat and these fields is a known
    /// LSASS access on this host, `since_boot` after its boot, where that is
    /// known.
    pub(crate) fn knows_lsass_access(
        &self,
        threat: &str,
        fields: Fields<'_>,
        since_boot: Option<Ticks>,
    ) -> bool {
        self.lsass
            .iter()
            .any(|known| known.covers(threat, fields, since_boot))
    }

    /// Test rules: these with these known LSASS accesses.
    #[cfg(test)]
    pub(crate) fn with_lsass(self, lsass: Vec<Known>) -> Self {
        Self { lsass, ..self }
    }

    /// Test rules: these logon rules, known processes and IPBan path.
    #[cfg(test)]
    pub(crate) fn with(logins: Logins, processes: Vec<KnownProcess>, ipban: Option<&str>) -> Self {
        Self {
            logins,
            processes,
            ipban: ipban.map(str::to_owned),
            lsass: Vec::new(),
        }
    }
}
