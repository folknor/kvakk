//! Interactive logons (the requirements' point 11): every Security 4624
//! with logon type 2, 10 or 11 (console, RDP, cached), and every Security
//! 4778 (a session reconnected), notifies the owner once per logon,
//! unless a 4624's SID identifies a built-in Windows identity,
//! its account is excluded in the
//! config (stored only), or it is a staff account on that host (counted in
//! the digest per account, never notified), or a known logon: an account
//! listed for that host with an address it comes from (kvakk#51), also
//! counted. A 4778 is that only with an unlock beside it ([`crate::unlocks`]).
//!
//! Accounts in the config are exact and domain-qualified, `DOMAIN\name`
//! (owner's ruling, 2026-12-15): a bare name would match across domains,
//! and the same name can be active staff in one domain and an offboarded,
//! blocked account in another, which must notify. Windows writes the
//! NetBIOS domain in a 4624's `TargetDomainName` and a 4778's
//! `AccountDomain`; on a standalone server it is the computer name. Staff
//! lists are per host: a staff member logging on to another server, even
//! in the same domain, still notifies.
//!
//! The decision is made when a post is prepared, from the post's own fields
//! and the config kvakk read at start, and stored as the event's [`Kind`]
//! (a staff logon stores the matched config entry as written, the digest's
//! row label); replay and later readers never judge it again, so editing
//! the config changes only what arrives afterwards.
//!
//! A type 2 or 11 a program asked for itself ([`by_program`], kvakk#54,
//! kvakk#66) notifies too, but R5 folds its repeats per account, program and caller, unless
//! the config lists those three for that host (kvakk#55): then it is a known
//! logon, counted like the others.
//!
//! A 4624 the contract does not select (another logon type, or a `LogonType`
//! missing, repeated or not written canonically) is a sender defect, not a
//! logon: [`Kind::LogonUnexpected`], critical, its R5 threat naming which
//! defect so one cannot hide another.

use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::IpAddr,
};

use crate::{
    config::HostKey,
    defect::{Defect, DefectReason},
    numbers,
    rules::{Fields, Kind},
};

/// A split-token logon can straddle a post boundary or restart. Keep only
/// bounded evidence, even for a sender with very large field values.
#[derive(Clone)]
pub(crate) struct Token {
    own: u64,
    linked: u64,
    time: crate::time::Ticks,
    context: [u8; 32],
}

impl Token {
    /// Whether the two are the halves of one split-token logon.
    pub(crate) fn mates(&self, other: &Self) -> bool {
        self.own == other.linked
            && self.linked == other.own
            && self.context == other.context
            && self.time.abs_diff(other.time) <= crate::time::ticks_from_seconds(1).unsigned_abs()
    }
}

#[derive(Clone, Default)]
pub(crate) struct Links(VecDeque<Token>);

impl Links {
    /// Decides a new token: consume one reciprocal match, or keep it. An
    /// isolated token always stands alone.
    pub(crate) fn pair(&mut self, token: Token) -> bool {
        let linked = self.consume(&token);
        if !linked {
            self.keep(token);
        }
        linked
    }

    /// Takes in a stored token as it was decided, never deciding it again:
    /// two halves an older kvakk counted apart both stay unmatched.
    pub(crate) fn fold(&mut self, token: Token, kind: Kind) {
        if kind == Kind::LinkedLogon {
            self.consume(&token);
        } else {
            self.keep(token);
        }
    }

    fn consume(&mut self, token: &Token) -> bool {
        let mate = self.0.iter().position(|old| old.mates(token));
        mate.and_then(|i| self.0.remove(i)).is_some()
    }

    fn keep(&mut self, token: Token) {
        if self.0.len() == 128 {
            self.0.pop_front();
        }
        self.0.push_back(token);
    }
}

/// Rebuild the same evidence from stored decisions, including second halves.
/// Exact retransmissions never open or consume a pair.
pub(crate) fn tokens(verdicts: &[crate::record::Verdict], body: &[u8]) -> Vec<(usize, Token)> {
    let mut events = None;
    verdicts
        .iter()
        .enumerate()
        .filter_map(|(i, v)| {
            let crate::record::Verdict::New(f) = v else {
                return None;
            };
            if f.id != 4624
                || !matches!(
                    f.kind,
                    Kind::Logon
                        | Kind::ProgramLogon
                        | Kind::StaffLogon
                        | Kind::KnownLogon
                        | Kind::LinkedLogon
                )
            {
                return None;
            }
            let event = events
                .get_or_insert_with(|| crate::rules::event_list(body))
                .get(i)?;
            let pairs: Vec<_> = crate::rules::event_fields(event).collect();
            let time = crate::time::parse(event.get("time")?.as_str()?)?;
            // A program logon's threat is its R5 key, not a label: its half
            // pairs as an unlabelled one, as it is stored once linked.
            let label = f.threat.as_deref().filter(|_| f.kind != Kind::ProgramLogon);
            Some((i, token(Fields(&pairs), time, label)?))
        })
        .collect()
}

/// What a stored decision's label says of the logon. How the config entry
/// was spelled is for the digest alone and never compared: the entry may be
/// respelled between the halves of one logon.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Unlisted,
    Staff,
    Known,
}

impl Standing {
    /// Read from the label, since a [`Kind::LinkedLogon`] no longer says
    /// which it was. A staff label is the event's account in some spelling;
    /// a known logon's goes on after the account.
    fn of(fields: Fields<'_>, label: Option<&str>) -> Self {
        match label {
            None => Self::Unlisted,
            Some(l) if account(fields).is_some_and(|a| a == fold(l)) => Self::Staff,
            Some(_) => Self::Known,
        }
    }
}

/// The account a 4624 logs on, as a comparison key.
pub(crate) fn account(fields: Fields<'_>) -> Option<String> {
    identity(fields, "TargetDomainName", "TargetUserName")
}

/// The one address a field holds, as addresses are compared.
pub(crate) fn address(fields: Fields<'_>, name: &str) -> Option<IpAddr> {
    let address = fields.one(name).ok()?.parse::<IpAddr>().ok()?;
    Some(address.to_canonical())
}

/// `label` is the decision's stored label: a staff entry, a known logon, or
/// none. With the fields compared here, its [`Standing`] names the entry it
/// matched, but for a known program's: that takes the program and the caller
/// too, so a half no entry accepts keeps its own decision.
pub(crate) fn token(
    fields: Fields<'_>,
    time: crate::time::Ticks,
    label: Option<&str>,
) -> Option<Token> {
    let id = |name| {
        let value = fields.one(name).ok()?;
        let hex = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok().filter(|n| *n != 0)
    };
    let own = id("TargetLogonId")?;
    let linked = id("TargetLinkedLogonId")?;
    if own == linked {
        return None;
    }
    let standing = Standing::of(fields, label);
    let mut hash = Sha256::new();
    hash.update([standing as u8]);
    // A known logon of these types is a program's, of any other an address's.
    if standing == Standing::Known && matches!(fields.one("LogonType"), Ok("2" | "11")) {
        let program = fields.one("ProcessName").ok()?;
        let caller = identity(fields, "SubjectDomainName", "SubjectUserName")?;
        for part in [program, &caller] {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part.as_bytes());
        }
    }
    for name in [
        "LogonType",
        "TargetDomainName",
        "TargetUserName",
        "TargetUserSid",
        "IpAddress",
        "WorkstationName",
    ] {
        let mut values = fields.all(name);
        let value = values.next();
        if values.next().is_some()
            || (matches!(name, "TargetDomainName" | "TargetUserName")
                && value.is_none_or(str::is_empty))
        {
            return None;
        }
        if let Some(v) = value {
            hash.update((v.len() as u64).to_le_bytes());
            hash.update(v.as_bytes());
        } else {
            hash.update(u64::MAX.to_le_bytes());
        }
    }
    Some(Token {
        own,
        linked,
        time,
        context: hash.finalize().into(),
    })
}

/// The logon types the contract selects (`reference/protocol.md`,
/// "Logons"), each with what an alert calls it. One table, so the types a
/// 4624 is accepted under and the types an alert can name never disagree.
const TYPES: [(&str, &str); 3] = [("2", "console"), ("10", "RDP"), ("11", "cached")];

/// The logon type of an unlock, which Windows also writes for a session
/// reconnect: evidence for a 4778 ([`crate::unlocks`]), not a logon of its
/// own, unless a known logon's account came from an address not listed for
/// it.
pub(crate) const UNLOCK: &str = "7";

/// The longest account entry kvakk accepts, in bytes. A staff entry is
/// stored as a digest row label as it is, so it is bounded where it is read.
const ACCOUNT_MAX: usize = 256;

/// The most staff accounts one host may list. Each is a digest row, and
/// the digest lists every one, so the roster bounds the digest record.
const STAFF_MAX: usize = 100;

/// The most known logons one host may list, by address and by program
/// together, for the same reason.
const KNOWN_MAX: usize = 100;

/// Windows assigns these SIDs to SYSTEM, LOCAL SERVICE, NETWORK SERVICE,
/// and the per-session Window Manager and Font Driver Host accounts.
/// Ordinary accounts can share their names, so built-in exclusions use
/// only the SID.
fn built_in_sid(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || sid
            .strip_prefix("S-1-5-90-0-")
            .or_else(|| sid.strip_prefix("S-1-5-96-0-"))
            .is_some_and(|rid| numbers::windows_decimal_u32(rid).is_some())
}

/// The project's case-insensitive comparison for account names and
/// domains: each character uppercased on its own where Unicode maps it to
/// one character, else kept, with no trimming or normalisation. It covers
/// the ASCII names Windows domains use; it does not claim Windows'
/// equivalence for every Unicode character.
fn fold(s: &str) -> String {
    s.chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// One configured account: its comparison key, and the entry as written.
#[derive(Clone, PartialEq, Eq)]
struct Account {
    key: String,
    shown: String,
}

impl Account {
    /// `DOMAIN\name`: exactly one backslash, both sides non-empty, no `*`.
    fn parse(entry: &str) -> Result<Self, &'static str> {
        if entry.len() > ACCOUNT_MAX {
            return Err("is longer than 256 bytes");
        }
        let mut parts = entry.split('\\');
        let (Some(domain), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err("must be DOMAIN\\name, with exactly one backslash");
        };
        if domain.is_empty() || name.is_empty() {
            return Err("must name both a domain and an account");
        }
        if entry.contains('*') {
            return Err("must be an exact account, without *");
        }
        Ok(Self {
            key: key(domain, name),
            shown: entry.to_owned(),
        })
    }
}

/// An account expected to log on to a host from an address (kvakk#51). One
/// entry is one accepted pair: an account may have several on a host, each
/// with another address.
#[derive(Clone)]
struct Known {
    key: String,
    source: IpAddr,
    /// `DOMAIN\name from address`: the stored label and the digest's row.
    label: String,
}

impl Known {
    fn parse(account: &str, source: &str) -> Result<Self, &'static str> {
        let account = Account::parse(account)?;
        let source = source
            .parse::<IpAddr>()
            .map_err(|_| "source must be one IP address")?
            .to_canonical();
        if source.is_loopback() || source.is_unspecified() || source.is_multicast() {
            return Err("source must be another machine's own address");
        }
        Ok(Self {
            label: format!("{} from {source}", account.shown),
            key: account.key,
            source,
        })
    }
}

/// A program expected to log an account on to a host itself, run as one
/// caller (kvakk#55).
#[derive(Clone)]
struct KnownProgram {
    account: String,
    /// Byte for byte, as `ProcessName` spells it.
    program: String,
    caller: String,
    /// `DOMAIN\account by "program" as DOMAIN\caller`, as the entry spells
    /// them: the stored label and the digest's row. No part holds a quote,
    /// so no two entries share one, whichever config each came from. The
    /// parts fit a threat stored whole, so it is at most a few bytes longer.
    label: String,
}

impl KnownProgram {
    fn parse([account, program, caller]: &[String; 3]) -> Result<Self, String> {
        let named = |what: &str, entry: &str| {
            let a = Account::parse(entry).map_err(|why| format!("{what} {why}"))?;
            if entry.split('\\').all(|p| readable(p, &[PART, '"'])) {
                Ok(a)
            } else {
                Err(format!("{what} can never match a logon"))
            }
        };
        let (a, c) = (named("account", account)?, named("caller", caller)?);
        if !drive_path(program) || !readable(program, &[PART, '"']) {
            return Err(
                "program must be a full path from a drive letter, as ProcessName shows it"
                    .to_owned(),
            );
        }
        let label = format!("{account} by \"{program}\" as {caller}");
        if !stored_whole(&threat(account, program, caller)) {
            return Err(
                "account, program and caller together can never match a logon: \
                 they are too long, or start with a reserved prefix"
                    .to_owned(),
            );
        }
        Ok(Self {
            account: a.key,
            program: program.clone(),
            caller: c.key,
            label,
        })
    }

    fn same(&self, account: &str, program: &str, caller: &str) -> bool {
        self.account == account && self.program == program && self.caller == caller
    }
}

/// Whether a path is absolute from a drive letter and names something
/// there: no empty, `.` or `..` component, and no forward slash.
pub(crate) fn drive_path(path: &str) -> bool {
    path.split_once('\\').is_some_and(|(drive, rest)| {
        matches!(drive.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic())
            && !rest.contains('/')
            && rest.split('\\').all(|c| !matches!(c, "" | "." | ".."))
    })
}

/// One host's logon rules as the config lists them, with its place there.
pub(crate) struct HostLogins {
    pub(crate) host: HostKey,
    pub(crate) place: usize,
    pub(crate) staff: Vec<String>,
    /// Account and source address.
    pub(crate) known: Vec<(String, String)>,
    /// Account, program and caller.
    pub(crate) programs: Vec<[String; 3]>,
}

/// The account an event names, as a comparison key: exactly one non-empty
/// domain and name.
pub(crate) fn identity(fields: Fields<'_>, domain: &str, name: &str) -> Option<String> {
    match (fields.one(domain), fields.one(name)) {
        (Ok(d), Ok(n)) if !d.is_empty() && !n.is_empty() => Some(key(d, n)),
        _ => None,
    }
}

fn key(domain: &str, name: &str) -> String {
    format!("{}\\{}", fold(domain), fold(name))
}

/// A list of accounts, refusing case-equivalent duplicates.
fn accounts(list: &[String], what: &str) -> Result<Vec<Account>, String> {
    let mut out: Vec<Account> = Vec::with_capacity(list.len());
    for (i, entry) in list.iter().enumerate() {
        let a = Account::parse(entry).map_err(|why| format!("{what} {}: {why}", i + 1))?;
        if out.iter().any(|b| b.key == a.key) {
            return Err(format!("{what} {}: configured twice", i + 1));
        }
        out.push(a);
    }
    Ok(out)
}

/// The config's logon rules: the exclusions, for every host, and each
/// host's staff accounts. Account names are sensitive config, so `Debug`
/// omits them.
#[derive(Clone, Default)]
pub(crate) struct LoginRules {
    exclude: Vec<Account>,
    staff: HashMap<HostKey, Vec<Account>>,
    known: HashMap<HostKey, Vec<Known>>,
    programs: HashMap<HostKey, Vec<KnownProgram>>,
}

impl fmt::Debug for LoginRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginRules(..)")
    }
}

impl LoginRules {
    /// Compile `[logins] exclude` and each host's `staff`. An error names
    /// the entry by its index (and its host by its place in the config),
    /// never its value. An account both excluded and staff on a host is
    /// refused: the two mean different things, and neither may win
    /// silently.
    pub(crate) fn new(exclude: &[String], hosts: &[HostLogins]) -> Result<Self, String> {
        let exclude = accounts(exclude, "exclude")?;
        let mut out = Self {
            exclude,
            staff: HashMap::new(),
            known: HashMap::new(),
            programs: HashMap::new(),
        };
        for HostLogins {
            host,
            place,
            staff,
            known,
            programs,
        } in hosts
        {
            if staff.len() > STAFF_MAX {
                return Err(format!(
                    "host {place}: staff lists more than {STAFF_MAX} accounts"
                ));
            }
            let list = accounts(staff, &format!("host {place}: staff"))?;
            if let Some(i) = list
                .iter()
                .position(|a| out.exclude.iter().any(|e| e.key == a.key))
            {
                return Err(format!("host {place}: staff {}: also excluded", i + 1));
            }
            if known.len().saturating_add(programs.len()) > KNOWN_MAX {
                return Err(format!(
                    "host {place}: more than {KNOWN_MAX} known_logon and known_program_logon entries"
                ));
            }
            let known = out
                .known(known, &list)
                .map_err(|e| format!("host {place}: {e}"))?;
            let programs = out
                .programs(programs, &list)
                .map_err(|e| format!("host {place}: {e}"))?;
            if !known.is_empty() {
                out.known.insert(host.clone(), known);
            }
            if !programs.is_empty() {
                out.programs.insert(host.clone(), programs);
            }
            if !list.is_empty() {
                out.staff.insert(host.clone(), list);
            }
        }
        Ok(out)
    }

    /// One host's known logons. An account that is also staff there or
    /// excluded is refused: either would quiet it from any address. An
    /// account listed again with another address is not: it may have two
    /// workstations, or one the server sees by IPv4 and by IPv6. Refusing
    /// that would not catch a replaced workstation's entry in time either:
    /// it is a risk from when the old address changes hands, whether or not
    /// a new one is ever listed.
    fn known(&self, entries: &[(String, String)], staff: &[Account]) -> Result<Vec<Known>, String> {
        let mut out: Vec<Known> = Vec::with_capacity(entries.len());
        for (i, (account, source)) in entries.iter().enumerate() {
            let at = |why: &str| format!("known_logon {}: {why}", i + 1);
            let k = Known::parse(account, source).map_err(at)?;
            self.quieted_elsewhere(&k.key, staff).map_err(at)?;
            if out.iter().any(|o| o.key == k.key && o.source == k.source) {
                return Err(at("configured twice"));
            }
            out.push(k);
        }
        Ok(out)
    }

    /// One host's known program logons. An account that is also staff there
    /// or excluded is refused: either comes first, so the entry would never
    /// be read.
    fn programs(
        &self,
        entries: &[[String; 3]],
        staff: &[Account],
    ) -> Result<Vec<KnownProgram>, String> {
        let mut out: Vec<KnownProgram> = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            let at = |why: &str| format!("known_program_logon {}: {why}", i + 1);
            let k = KnownProgram::parse(entry).map_err(|why| at(&why))?;
            self.quieted_elsewhere(&k.account, staff).map_err(at)?;
            if out
                .iter()
                .any(|o| o.same(&k.account, &k.program, &k.caller))
            {
                return Err(at("configured twice"));
            }
            out.push(k);
        }
        Ok(out)
    }

    /// Refuses an account the exclusions or this host's staff already hold.
    fn quieted_elsewhere(&self, account: &str, staff: &[Account]) -> Result<(), &'static str> {
        if self.exclude.iter().any(|a| a.key == account) {
            return Err("account also excluded");
        }
        if staff.iter().any(|a| a.key == account) {
            return Err("account also staff");
        }
        Ok(())
    }

    /// The rules as they apply to posts from `host`.
    pub(crate) fn for_host(&self, host: &HostKey) -> Logins {
        Logins {
            exclude: self.exclude.clone(),
            staff: self.staff.get(host).cloned().unwrap_or_default(),
            known: self.known.get(host).cloned().unwrap_or_default(),
            programs: self.programs.get(host).cloned().unwrap_or_default(),
        }
    }
}

/// The logon rules for one authenticated host, which classification
/// reads ([`crate::site::HostRules`]).
#[derive(Clone, Default)]
pub(crate) struct Logins {
    exclude: Vec<Account>,
    staff: Vec<Account>,
    known: Vec<Known>,
    programs: Vec<KnownProgram>,
}

impl fmt::Debug for Logins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Logins(..)")
    }
}

impl Logins {
    /// The kind and R5 threat of a Security 4624, from its fields. A
    /// built-in exclusion needs exactly one matching `TargetUserSid`; the
    /// config's accounts need exactly one non-empty `TargetDomainName` and
    /// `TargetUserName`.
    pub(crate) fn judge(&self, fields: Fields<'_>) -> (Kind, Option<String>) {
        let t = match fields.one("LogonType") {
            Ok(t) => t,
            Err(reason) => return unexpected(Defect::logon_type(reason)),
        };
        let Some(numeric_type) = numbers::windows_decimal_u32(t) else {
            return unexpected(Defect::logon_type(DefectReason::Invalid));
        };
        if t == UNLOCK {
            return self.judge_unlock(fields);
        }
        if type_word(t).is_none() {
            return unexpected(Defect::other_logon_type(numeric_type));
        }
        if fields.one("TargetUserSid").is_ok_and(built_in_sid) {
            return (Kind::LogonExcluded, None);
        }
        let (domain, name) = ("TargetDomainName", "TargetUserName");
        let judged = self.by_account(fields, domain, name);
        if judged.0 == Kind::Logon
            && t == "10"
            && let Some(k) = self.known(identity(fields, domain, name), fields, "IpAddress")
        {
            return (Kind::KnownLogon, Some(k.label.clone()));
        }
        if judged.0 == Kind::Logon
            && let Some(threat) = program_threat(fields)
        {
            return match self.known_program(&threat) {
                Some(k) => (Kind::KnownLogon, Some(k.label.clone())),
                None => (Kind::ProgramLogon, Some(threat)),
            };
        }
        judged
    }

    /// The entry a program logon's threat matches: both accounts by the
    /// project's comparison, the program byte for byte.
    fn known_program(&self, threat: &str) -> Option<&KnownProgram> {
        let [account, program, caller] = program_parts(threat)?;
        let (account, caller) = (fold(account), fold(caller));
        self.programs
            .iter()
            .find(|k| k.same(&account, program, &caller))
    }

    /// The known logon this account and the address in `source` match.
    fn known(&self, account: Option<String>, fields: Fields<'_>, source: &str) -> Option<&Known> {
        let account = account?;
        let source = address(fields, source)?;
        self.known
            .iter()
            .find(|k| k.key == account && k.source == source)
    }

    /// The kind of a 4624 of type 7. For an account with a known logon on
    /// this host, one from any address not listed for it is a notice itself, a
    /// console unlock or unreadable address included, so whatever the 4778
    /// beside it claims, the authentication is heard. An account that cannot
    /// be read may be one of them. Any other account's is stored only.
    fn judge_unlock(&self, fields: Fields<'_>) -> (Kind, Option<String>) {
        let account = account(fields);
        let listed = match &account {
            Some(a) => self.known.iter().any(|k| k.key == *a),
            None => !self.known.is_empty(),
        };
        if !listed {
            return (Kind::Unlock, None);
        }
        match self.known(account, fields, "IpAddress") {
            Some(k) => (Kind::KnownUnlock, Some(k.label.clone())),
            None => (Kind::Logon, None),
        }
    }

    /// The kind of a Security 4778, a session reconnected (owner's ruling,
    /// 2026-12-15, after a reconnect to a disconnected Administrator
    /// session sent nothing): a logon notice, like a 4624 of type 10. It
    /// carries no SID; the config's accounts match on exactly one non-empty
    /// `AccountDomain` and `AccountName`. One whose `ClientAddress` also
    /// matches a known logon is still a notice, with that label as its
    /// threat: a candidate the ledger counts or strips ([`crate::unlocks`]).
    pub(crate) fn judge_reconnect(&self, fields: Fields<'_>) -> (Kind, Option<String>) {
        let (domain, name) = ("AccountDomain", "AccountName");
        let judged = self.by_account(fields, domain, name);
        if judged.0 == Kind::Logon
            && let Some(k) = self.known(identity(fields, domain, name), fields, "ClientAddress")
        {
            return (Kind::Logon, Some(k.label.clone()));
        }
        judged
    }

    /// Excluded (stored only), staff (counted under the entry as written),
    /// or a notice. Missing, empty or repeated identity fields are no
    /// evidence for either list, so the event notifies.
    fn by_account(&self, fields: Fields<'_>, domain: &str, name: &str) -> (Kind, Option<String>) {
        let Some(identity) = identity(fields, domain, name) else {
            return (Kind::Logon, None);
        };
        if self.exclude.iter().any(|a| a.key == identity) {
            return (Kind::LogonExcluded, None);
        }
        match self.staff.iter().find(|a| a.key == identity) {
            Some(a) => (Kind::StaffLogon, Some(a.shown.clone())),
            None => (Kind::Logon, None),
        }
    }
}

fn unexpected(defect: Defect) -> (Kind, Option<String>) {
    (Kind::LogonUnexpected, Some(defect.to_string()))
}

/// Whether a 4624 is a program asking Windows for an interactive logon
/// (kvakk#54), as a service checking a password does: `LogonUser` writes
/// type 2 as a sign-in at the console does, or 11 where Windows accepts
/// credentials it has cached, as with no domain controller in reach
/// (kvakk#66), but `Advapi` as the logon process, where Windows' own
/// sign-in writes `User32`. Windows pads the name with spaces.
pub(crate) fn by_program(fields: Fields<'_>) -> bool {
    matches!(fields.one("LogonType"), Ok("2" | "11"))
        && fields
            .one("LogonProcessName")
            .is_ok_and(|p| p.trim().eq_ignore_ascii_case("Advapi"))
}

/// Between the parts of a program logon's or an LSASS access's threat.
/// Neither a Windows path nor an account name can hold it.
pub(crate) const PART: char = '|';

/// The three parts as one R5 threat.
fn threat(account: &str, program: &str, caller: &str) -> String {
    format!("{account}{PART}{program}{PART}{caller}")
}

/// Whether a threat is stored as it is, not as a hash.
pub(crate) fn stored_whole(threat: &str) -> bool {
    crate::rules::bounded_threat(threat.to_owned()) == threat
}

/// Whether a part of such a threat says who or what it is: not blank or
/// `-`, none of `barred`, and no control or line-separating character. This
/// decides kinds, stored threats and which config entries load, so it stays
/// as it is: other characters that could make a value read as another are
/// escaped where it is shown ([`crate::text`]).
pub(crate) fn readable(v: &str, barred: &[char]) -> bool {
    !matches!(v.trim(), "" | "-")
        && !v.contains(barred)
        && !v.contains(|c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// The R5 threat of a program logon: `DOMAIN\account|program|DOMAIN\caller`,
/// as the event writes them. It leaves out the logon type, so a cached
/// logon repeats one of type 2. `None` where any part is missing, repeated,
/// blank or `-`, holds a separator or a control character, or the whole
/// would not be stored as it is: such a logon notifies on its own. So does
/// one with a source address, which a local call does not have, or not one
/// `TargetUserSid`.
fn program_threat(fields: Fields<'_>) -> Option<String> {
    let part = |name: &str, barred: &[char]| fields.one(name).ok().filter(|v| readable(v, barred));
    let account = |domain: &str, name: &str| {
        Some(format!(
            "{}\\{}",
            part(domain, &[PART, '\\'])?,
            part(name, &[PART])?
        ))
    };
    if !by_program(fields) || fields.one("IpAddress") != Ok("-") {
        return None;
    }
    part("TargetUserSid", &[])?;
    let target = account("TargetDomainName", "TargetUserName")?;
    let program = part("ProcessName", &[PART])?;
    let caller = account("SubjectDomainName", "SubjectUserName")?;
    Some(threat(&target, program, &caller)).filter(|t| stored_whole(t))
}

/// A program logon's stored threat as its account, program and caller.
pub(crate) fn program_parts(threat: &str) -> Option<[&str; 3]> {
    let mut parts = threat.split(PART);
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(account), Some(program), Some(caller), None) => Some([account, program, caller]),
        _ => None,
    }
}

/// What an alert calls a selected logon type, written canonically; `None`
/// for any type the contract does not select as a logon.
pub(crate) fn type_word(t: &str) -> Option<&'static str> {
    TYPES
        .iter()
        .find(|&&(code, _)| code == t)
        .map(|&(_, word)| word)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The rules for one test host, `srv002`, with these exclusions and
    /// staff accounts.
    pub(crate) fn rules(exclude: &[&str], staff: &[&str]) -> Logins {
        let owned = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let host = HostKey::from_name("srv002");
        LoginRules::new(&owned(exclude), &[listed(&host, 1, staff, &[])])
            .expect("valid")
            .for_host(&host)
    }

    fn listed(host: &HostKey, place: usize, staff: &[&str], known: &[(&str, &str)]) -> HostLogins {
        HostLogins {
            host: host.clone(),
            place,
            staff: staff.iter().map(|s| (*s).to_owned()).collect(),
            known: known
                .iter()
                .map(|&(a, s)| (a.to_owned(), s.to_owned()))
                .collect(),
            programs: Vec::new(),
        }
    }

    /// The rules for one test host with these known program logons, each an
    /// account, program and caller, or why they are refused.
    pub(crate) fn programs(
        exclude: &[&str],
        staff: &[&str],
        entries: &[[&str; 3]],
    ) -> Result<Logins, String> {
        let host = HostKey::from_name("qa");
        let exclude: Vec<String> = exclude.iter().map(|s| (*s).to_owned()).collect();
        let list = HostLogins {
            programs: entries.iter().map(|e| e.map(str::to_owned)).collect(),
            ..listed(&host, 2, staff, &[("D\\rdp", "192.0.2.5")])
        };
        LoginRules::new(&exclude, &[list]).map(|r| r.for_host(&host))
    }

    /// The entry that accepts [`PROGRAM`].
    pub(crate) const ACCEPTED: [&str; 3] = [
        "SRV\\Administrator",
        "C:\\Program Files\\Agent\\svc.exe",
        "WORKGROUP\\SRV$",
    ];

    #[test]
    fn a_known_program_logon_needs_its_account_program_and_caller() {
        let l = programs(&[], &[], &[ACCEPTED]).expect("valid");
        let label =
            "SRV\\Administrator by \"C:\\Program Files\\Agent\\svc.exe\" as WORKGROUP\\SRV$";
        let known = (Kind::KnownLogon, Some(label.to_owned()));
        assert_eq!(judge(&l, &PROGRAM), known);
        // Accounts in any case, as every account in the config.
        for (name, value) in [
            ("TargetUserName", "administrator"),
            ("SubjectDomainName", "workgroup"),
        ] {
            assert_eq!(judge(&l, &program_with(name, value)), known, "{name}");
        }
        // Cached credentials accepted: the same logon (kvakk#66). A
        // person's own cached sign-in is not.
        let mut cached = program_with("LogonType", "11");
        assert_eq!(judge(&l, &cached), known);
        for process in ["User32 ", "seclogo"] {
            for f in &mut cached {
                if f.0 == "LogonProcessName" {
                    f.1 = process;
                }
            }
            assert_eq!(judge(&l, &cached), (Kind::Logon, None), "{process}");
        }
        // Another program, account or caller alerts as it did.
        for (name, value) in [
            ("ProcessName", "C:\\Program Files\\Agent\\other.exe"),
            ("ProcessName", "C:\\Program Files\\Agent\\SVC.exe"),
            ("ProcessName", "D:\\Program Files\\Agent\\svc.exe"),
            ("TargetUserName", "backup"),
            ("TargetDomainName", "OTHER"),
            ("SubjectUserName", "someone"),
            ("SubjectDomainName", "SRV"),
        ] {
            let judged = judge(&l, &program_with(name, value));
            assert_eq!(judged.0, Kind::ProgramLogon, "{name} {value}");
        }
        // A logon at the console, or a field in doubt, is an ordinary one.
        for (name, value) in [
            ("LogonProcessName", "User32 "),
            ("LogonProcessName", "seclogo"),
            ("LogonType", "10"),
            ("IpAddress", "192.0.2.5"),
            ("ProcessName", "-"),
            ("SubjectUserName", "-"),
            ("TargetUserSid", ""),
        ] {
            let judged = judge(&l, &program_with(name, value));
            assert_eq!(judged, (Kind::Logon, None), "{name} {value}");
        }
        for (name, value) in PROGRAM {
            let mut twice = PROGRAM.to_vec();
            twice.push((name, value));
            assert_ne!(judge(&l, &twice).0, Kind::KnownLogon, "{name}");
        }
        // Nor does it make the account's unlocks or reconnects known.
        assert_eq!(
            judge(&l, &logon("7", "SRV", "Administrator")).0,
            Kind::Unlock
        );
        let reconnect = [
            ("AccountDomain", "SRV"),
            ("AccountName", "Administrator"),
            ("ClientAddress", "192.0.2.5"),
        ];
        assert_eq!(
            l.judge_reconnect(Fields(&reconnect)),
            (Kind::Logon, None),
            "reconnect"
        );
    }

    #[test]
    fn bad_known_program_logons_are_named_by_index() {
        let [account, program, caller] = ACCEPTED;
        let refused = |entries: &[[&str; 3]]| {
            programs(&["D\\x"], &["D\\y"], entries)
                .map(|_| ())
                .expect_err("refused")
        };
        for path in [
            "svc.exe",
            "Agent\\svc.exe",
            "\\Agent\\svc.exe",
            "C:Agent\\svc.exe",
            "C:\\",
            "C:\\Agent\\",
            "C:\\Agent\\..\\svc.exe",
            "C:\\Agent/svc.exe",
            "\\\\server\\share\\svc.exe",
            "C:\\a|b.exe",
            "C:\\a\"b.exe",
            "C:\\a\tb.exe",
            "",
        ] {
            assert_eq!(
                refused(&[[account, path, caller]]),
                "host 2: known_program_logon 1: program must be a full path from a drive letter, \
                 as ProcessName shows it",
                "{path}"
            );
        }
        assert!(refused(&[["a", program, caller]]).contains("1: account must be DOMAIN"));
        assert!(refused(&[[account, program, "SRV$"]]).contains("1: caller must be DOMAIN"));
        for bad in ["D\\-", "D\\a|b", "D\\a\"b", " \\a"] {
            assert!(
                refused(&[[account, program, bad]]).ends_with("1: caller can never match a logon"),
                "{bad}"
            );
        }
        let long = format!("C:\\{}.exe", "x".repeat(1024));
        for (account, program) in [(account, long.as_str()), ("sha256:D\\a", program)] {
            assert!(
                refused(&[[account, program, caller]])
                    .contains("1: account, program and caller together can never match"),
                "{account}"
            );
        }
        assert!(refused(&[["d\\X", program, caller]]).ends_with("account also excluded"));
        assert!(refused(&[["d\\Y", program, caller]]).ends_with("account also staff"));
        assert!(
            refused(&[ACCEPTED, ["srv\\ADMINISTRATOR", program, "workgroup\\srv$"]])
                .ends_with("known_program_logon 2: configured twice")
        );
        // One limit for both tables: the test host has one known_logon.
        let paths: Vec<String> = (0..KNOWN_MAX).map(|i| format!("C:\\{i}.exe")).collect();
        let many: Vec<_> = paths.iter().map(|p| [account, p, caller]).collect();
        assert!(programs(&[], &[], &many[1..]).is_ok());
        assert!(refused(&many).starts_with("host 2: more than 100 "));
    }

    /// The rules for one test host with these known logons.
    pub(crate) fn known(staff: &[&str], entries: &[(&str, &str)]) -> Logins {
        let host = HostKey::from_name("qa");
        LoginRules::new(&[], &[listed(&host, 1, staff, entries)])
            .expect("valid")
            .for_host(&host)
    }

    fn judge(l: &Logins, fields: &[(&str, &str)]) -> (Kind, Option<String>) {
        l.judge(Fields(fields))
    }

    #[test]
    fn selected_types_and_their_words() {
        assert_eq!(type_word("2"), Some("console"));
        assert_eq!(type_word("10"), Some("RDP"));
        assert_eq!(type_word("11"), Some("cached"));
        assert_eq!(type_word("3"), None);
        assert_eq!(type_word("02"), None);
    }

    fn logon<'a>(t: &'a str, domain: &'a str, name: &'a str) -> [(&'a str, &'a str); 3] {
        [
            ("LogonType", t),
            ("TargetDomainName", domain),
            ("TargetUserName", name),
        ]
    }

    #[test]
    fn built_in_identities_are_excluded_by_sid() {
        let l = Logins::default();
        for sid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-90-0-1",
            "S-1-5-96-0-0",
        ] {
            let fields = [("LogonType", "2"), ("TargetUserSid", sid)];
            assert_eq!(judge(&l, &fields).0, Kind::LogonExcluded);
        }
        for sid in [
            "",
            "S-1-5-90-0",
            "S-1-5-90-0-",
            "S-1-5-96-0-1-2",
            "S-1-5-96-0-4294967296",
        ] {
            let fields = [("LogonType", "2"), ("TargetUserSid", sid)];
            assert_eq!(judge(&l, &fields).0, Kind::Logon);
        }
        let repeated_sid = [
            ("LogonType", "2"),
            ("TargetUserSid", "S-1-5-18"),
            ("TargetUserSid", "S-1-5-18"),
        ];
        assert_eq!(judge(&l, &repeated_sid).0, Kind::Logon);
    }

    #[test]
    fn accounts_match_with_their_domain() {
        let l = rules(
            &["TESTDOMAIN02\\svc-import"],
            &["TESTDOMAIN1\\ux", "TESTDOMAIN02\\userb"],
        );
        let staff = |shown: &str| (Kind::StaffLogon, Some(shown.to_owned()));
        assert_eq!(
            judge(&l, &logon("10", "TESTDOMAIN1", "ux")),
            staff("TESTDOMAIN1\\ux")
        );
        // Case-insensitive, and stored as the config entry spells it.
        assert_eq!(
            judge(&l, &logon("10", "testdomain1", "UX")),
            staff("TESTDOMAIN1\\ux")
        );
        // The same name in another domain notifies.
        assert_eq!(judge(&l, &logon("10", "TESTDOMAIN02", "ux")).0, Kind::Logon);
        assert_eq!(
            judge(&l, &logon("2", "TESTDOMAIN02", "svc-import")).0,
            Kind::LogonExcluded
        );
        assert_eq!(judge(&l, &logon("2", "OTHER", "svc-import")).0, Kind::Logon);
        // A missing, empty or repeated domain or name is no evidence.
        assert_eq!(judge(&l, &logon("10", "", "ux")).0, Kind::Logon);
        assert_eq!(
            judge(&l, &[("LogonType", "10"), ("TargetUserName", "ux")]).0,
            Kind::Logon
        );
        let twice = [
            ("LogonType", "10"),
            ("TargetDomainName", "TESTDOMAIN1"),
            ("TargetDomainName", "TESTDOMAIN1"),
            ("TargetUserName", "ux"),
        ];
        assert_eq!(judge(&l, &twice).0, Kind::Logon);
        // A reconnect matches on its own fields.
        let reconnect = [("AccountDomain", "testdomain02"), ("AccountName", "Userb")];
        assert_eq!(
            l.judge_reconnect(Fields(&reconnect)),
            staff("TESTDOMAIN02\\userb")
        );
    }

    #[test]
    fn staff_lists_are_per_host() {
        let host = |n| HostKey::from_name(n);
        let r = LoginRules::new(
            &[],
            &[listed(&host("srv002"), 1, &["TESTDOMAIN02\\userb"], &[])],
        )
        .expect("valid");
        let fields = logon("10", "TESTDOMAIN02", "userb");
        assert_eq!(
            r.for_host(&host("srv002")).judge(Fields(&fields)).0,
            Kind::StaffLogon
        );
        assert_eq!(
            r.for_host(&host("qa")).judge(Fields(&fields)).0,
            Kind::Logon
        );
    }

    #[test]
    fn other_types_are_unexpected_by_defect() {
        let l = Logins::default();
        let t = |v: &'static str| judge(&l, &[("LogonType", v)]);
        assert_eq!(t("3"), (Kind::LogonUnexpected, Some("type 3".to_owned())));
        assert_eq!(t("02").1.as_deref(), Some("LogonType invalid"));
        assert_eq!(t("x").1.as_deref(), Some("LogonType invalid"));
        assert_eq!(judge(&l, &[]).1.as_deref(), Some("LogonType missing"));
        let two = [("LogonType", "2"), ("LogonType", "2")];
        assert_eq!(judge(&l, &two).1.as_deref(), Some("LogonType repeated"));
    }

    #[test]
    fn a_known_logon_needs_its_account_type_and_observed_address() {
        let l = known(&[], &[("DOM\\adm", "192.0.2.5")]);
        let at = |t, name, ip| {
            let mut f = logon(t, "dom", name).to_vec();
            f.push(("IpAddress", ip));
            judge(&l, &f)
        };
        let label = || Some("DOM\\adm from 192.0.2.5".to_owned());
        assert_eq!(at("10", "ADM", "192.0.2.5"), (Kind::KnownLogon, label()));
        assert_eq!(at("10", "adm", "::ffff:192.0.2.5").0, Kind::KnownLogon);
        for (t, name, ip) in [
            ("10", "adm", "192.0.2.6"),
            ("10", "adm", "-"),
            ("10", "other", "192.0.2.5"),
            ("2", "adm", "192.0.2.5"),
            ("11", "adm", "192.0.2.5"),
            ("7", "adm", "192.0.2.6"),
            ("7", "adm", "127.0.0.1"),
            ("7", "adm", "-"),
        ] {
            assert_eq!(at(t, name, ip), (Kind::Logon, None), "{t} {name} {ip}");
        }
        assert_eq!(at("7", "adm", "192.0.2.5"), (Kind::KnownUnlock, label()));
        assert_eq!(at("7", "other", "192.0.2.6"), (Kind::Unlock, None));
        // An address repeated or missing, or an account that cannot be read.
        let mut twice = logon("7", "DOM", "adm").to_vec();
        assert_eq!(judge(&l, &twice).0, Kind::Logon);
        twice.extend([("IpAddress", "192.0.2.5"); 2]);
        assert_eq!(judge(&l, &twice).0, Kind::Logon);
        assert_eq!(judge(&l, &[("LogonType", "7")]).0, Kind::Logon);
        assert_eq!(
            judge(&Logins::default(), &[("LogonType", "7")]).0,
            Kind::Unlock
        );
        // A client's word alone never quiets a reconnect.
        let reconnect = [
            ("AccountDomain", "DOM"),
            ("AccountName", "adm"),
            ("ClientAddress", "192.0.2.5"),
        ];
        assert_eq!(l.judge_reconnect(Fields(&reconnect)).0, Kind::Logon);
    }

    /// The two addresses of [`two_sources`].
    pub(crate) const SOURCES: [&str; 2] = ["192.0.2.5", "2001:db8::5"];

    /// One account listed at two addresses, its second entry in another case.
    pub(crate) fn two_sources() -> Logins {
        known(&[], &[("DOM\\adm", SOURCES[0]), ("dom\\ADM", SOURCES[1])])
    }

    #[test]
    fn an_account_may_be_known_from_several_addresses() {
        let l = two_sources();
        let at = |t, ip| {
            let mut f = logon(t, "DOM", "adm").to_vec();
            f.push(("IpAddress", ip));
            judge(&l, &f)
        };
        let reconnect = |ip| {
            l.judge_reconnect(Fields(&[
                ("AccountDomain", "DOM"),
                ("AccountName", "adm"),
                ("ClientAddress", ip),
            ]))
        };
        for (ip, label) in [
            (SOURCES[0], "DOM\\adm from 192.0.2.5"),
            (SOURCES[1], "dom\\ADM from 2001:db8::5"),
        ] {
            let label = || Some(label.to_owned());
            assert_eq!(at("10", ip), (Kind::KnownLogon, label()));
            assert_eq!(at("7", ip), (Kind::KnownUnlock, label()));
            assert_eq!(reconnect(ip), (Kind::Logon, label()));
        }
        for judged in [
            at("10", "192.0.2.6"),
            at("7", "192.0.2.6"),
            reconnect("192.0.2.6"),
        ] {
            assert_eq!(judged, (Kind::Logon, None));
        }
        // An address is listed for its own account only.
        let l = known(&[], &[("DOM\\adm", SOURCES[0]), ("DOM\\ops", SOURCES[1])]);
        for t in ["7", "10"] {
            let mut f = logon(t, "DOM", "adm").to_vec();
            f.push(("IpAddress", SOURCES[1]));
            assert_eq!(judge(&l, &f), (Kind::Logon, None), "{t}");
        }
    }

    /// A backup agent's service checking a password, as Windows writes it.
    pub(crate) const PROGRAM: [(&str, &str); 9] = [
        ("SubjectUserName", "SRV$"),
        ("SubjectDomainName", "WORKGROUP"),
        ("TargetUserSid", "S-1-5-21-1-2-3-500"),
        ("TargetUserName", "Administrator"),
        ("TargetDomainName", "SRV"),
        ("LogonType", "2"),
        ("LogonProcessName", "Advapi  "),
        ("ProcessName", "C:\\Program Files\\Agent\\svc.exe"),
        ("IpAddress", "-"),
    ];

    /// [`PROGRAM`] with one field's value replaced.
    pub(crate) fn program_with<'a>(name: &str, value: &'a str) -> Vec<(&'a str, &'a str)> {
        PROGRAM
            .iter()
            .map(|&(n, v)| (n, if n == name { value } else { v }))
            .collect()
    }

    #[test]
    fn a_program_asking_for_a_logon_folds_only_when_fully_named() {
        let l = Logins::default();
        let threat = "SRV\\Administrator|C:\\Program Files\\Agent\\svc.exe|WORKGROUP\\SRV$";
        // Type 2 and 11 share the threat, and so one R5 window.
        for t in ["2", "11"] {
            assert_eq!(
                judge(&l, &program_with("LogonType", t)),
                (Kind::ProgramLogon, Some(threat.to_owned())),
                "{t}"
            );
        }
        assert_eq!(
            program_parts(threat),
            Some([
                "SRV\\Administrator",
                "C:\\Program Files\\Agent\\svc.exe",
                "WORKGROUP\\SRV$"
            ])
        );
        let long = "x".repeat(1024);
        for (name, value) in [
            ("LogonProcessName", "User32 "),
            ("LogonProcessName", "seclogo"),
            ("LogonType", "10"),
            ("IpAddress", "127.0.0.1"),
            ("IpAddress", ""),
            ("ProcessName", "-"),
            ("ProcessName", " "),
            ("ProcessName", "C:\\a|b"),
            ("ProcessName", "C:\\a\tb"),
            ("ProcessName", &long),
            ("SubjectUserName", "-"),
            ("SubjectDomainName", "A\\B"),
            ("TargetDomainName", ""),
            ("TargetUserSid", ""),
        ] {
            assert_eq!(
                judge(&l, &program_with(name, value)),
                (Kind::Logon, None),
                "{name} {value}"
            );
        }
        for (name, value) in PROGRAM {
            let without: Vec<_> = PROGRAM.into_iter().filter(|f| f.0 != name).collect();
            let mut twice = PROGRAM.to_vec();
            twice.push((name, value));
            for f in [without, twice] {
                assert_ne!(judge(&l, &f).0, Kind::ProgramLogon, "{name}");
            }
        }
    }

    #[test]
    fn exclusions_and_staff_come_before_a_program_logon() {
        let kind = |l: &Logins, f: &[(&str, &str)]| judge(l, f).0;
        let account = "SRV\\Administrator";
        assert_eq!(kind(&rules(&[account], &[]), &PROGRAM), Kind::LogonExcluded);
        assert_eq!(kind(&rules(&[], &[account]), &PROGRAM), Kind::StaffLogon);
        assert_eq!(
            kind(
                &Logins::default(),
                &program_with("TargetUserSid", "S-1-5-18")
            ),
            Kind::LogonExcluded
        );
        assert_eq!(
            kind(&known(&[], &[(account, "192.0.2.5")]), &PROGRAM),
            Kind::ProgramLogon
        );
    }

    #[test]
    fn bad_known_logons_are_named_by_index() {
        let host = HostKey::from_name("qa");
        let new = |staff: &[&str], entries: &[(&str, &str)]| {
            LoginRules::new(&["D\\x".to_owned()], &[listed(&host, 2, staff, entries)])
                .map(|_| ())
                .expect_err("refused")
        };
        let ip = "192.0.2.5";
        for source in ["192.0.2.0/24", "pc1", "", "127.0.0.1", "::", "224.0.0.1"] {
            let e = new(&[], &[("D\\a", source)]);
            assert!(
                e.starts_with("host 2: known_logon 1: source must be"),
                "{e}"
            );
        }
        assert!(new(&[], &[("a", ip)]).contains("known_logon 1: must be DOMAIN"));
        assert!(new(&[], &[("d\\X", ip)]).ends_with("also excluded"));
        assert!(new(&["D\\a"], &[("d\\A", ip)]).ends_with("also staff"));
        assert!(
            new(&[], &[("D\\a", ip), ("d\\A", "::ffff:192.0.2.5")])
                .ends_with("known_logon 2: configured twice")
        );
    }

    #[test]
    fn folding_is_per_character() {
        let l = rules(&["ΟΣ\\ΑΣ"], &[]);
        assert_eq!(judge(&l, &logon("2", "ος", "ας")).0, Kind::LogonExcluded);
        assert_eq!(judge(&l, &logon("2", "ος", "ασ")).0, Kind::LogonExcluded);
    }

    #[test]
    fn uncertain_or_conflicting_token_evidence_never_pairs() {
        let fields = [
            ("LogonType", "10"),
            ("TargetDomainName", "DOMAIN"),
            ("TargetUserName", "user"),
            ("TargetLogonId", "0x1"),
            ("TargetLinkedLogonId", "0x2"),
        ];
        let mut other = fields;
        other[3] = ("TargetLogonId", "0x2");
        other[4] = ("TargetLinkedLogonId", "0x1");
        let mut links = Links::default();
        assert!(!links.pair(token(Fields(&fields), 0, None).expect("first token")));
        assert!(!links.pair(token(Fields(&other), 0, Some("DOMAIN\\user")).expect("staff token")));
        for name in ["IpAddress", "WorkstationName", "TargetUserSid"] {
            let mut changed = other.to_vec();
            changed.push((name, "different"));
            assert!(!links.pair(token(Fields(&changed), 0, None).expect("different source")));
            changed.push((name, "different"));
            assert!(token(Fields(&changed), 0, None).is_none());
        }
        assert!(links.pair(token(Fields(&other), 0, None).expect("other token")));
        for bad in ["0x2", "0x0", "0x+1", "0x", "1", "0x10000000000000000"] {
            other[4].1 = bad;
            assert!(token(Fields(&other), 0, None).is_none(), "{bad}");
        }
    }

    /// The two halves of one split token, of these fields each under a label.
    fn halves(a: (&[(&str, &str)], Option<&str>), b: (&[(&str, &str)], Option<&str>)) -> bool {
        let half = |(fields, label): (&[(&str, &str)], Option<&str>), own, linked| {
            let mut fields = fields.to_vec();
            fields.extend([("TargetLogonId", own), ("TargetLinkedLogonId", linked)]);
            token(Fields(&fields), 0, label).expect("token")
        };
        half(a, "0x1", "0x2").mates(&half(b, "0x2", "0x1"))
    }

    #[test]
    fn a_respelled_entry_is_the_same_standing_and_another_is_not() {
        let rdp = [
            ("LogonType", "10"),
            ("TargetDomainName", "Dom"),
            ("TargetUserName", "adm"),
            ("IpAddress", "192.0.2.5"),
        ];
        let label = |l: &Logins, f: &[(&str, &str)]| judge(l, f).1;
        let staff = |s: &str| label(&rules(&[], &[s]), &rdp);
        let source = |s: &str| label(&known(&[], &[(s, "192.0.2.5")]), &rdp);
        let pairs = |a: Option<String>, b: Option<String>| {
            halves((&rdp, a.as_deref()), (&rdp, b.as_deref()))
        };
        assert!(pairs(staff("DOM\\adm"), staff("dom\\ADM")));
        assert!(pairs(source("DOM\\adm"), source("dom\\ADM")));
        assert!(!pairs(staff("DOM\\adm"), source("DOM\\adm")));
        assert!(!pairs(staff("DOM\\adm"), None));
        assert!(!pairs(source("DOM\\adm"), None));

        // A program's entry is its program and caller too, the accounts in
        // any case and the program as it is.
        let [account, program, caller] = ACCEPTED;
        let entry = |e| label(&programs(&[], &[], &[e]).expect("valid"), &PROGRAM);
        let a = entry(ACCEPTED);
        let b = entry(["srv\\administrator", program, "workgroup\\srv$"]);
        assert!(a.is_some() && b.is_some() && a != b);
        assert!(halves((&PROGRAM, a.as_deref()), (&PROGRAM, b.as_deref())));
        for (name, value, e) in [
            (
                "ProcessName",
                "C:\\Program Files\\Agent\\SVC.exe",
                [account, "C:\\Program Files\\Agent\\SVC.exe", caller],
            ),
            (
                "SubjectUserName",
                "other",
                [account, program, "WORKGROUP\\other"],
            ),
        ] {
            let fields = program_with(name, value);
            let c = label(&programs(&[], &[], &[e]).expect("valid"), &fields);
            assert!(c.is_some());
            assert!(
                !halves((&PROGRAM, a.as_deref()), (&fields, c.as_deref())),
                "{name}"
            );
        }
        let lower = program_with("SubjectUserName", "srv$");
        assert!(halves((&PROGRAM, a.as_deref()), (&lower, a.as_deref())));
    }

    #[test]
    fn stored_halves_stay_as_they_were_decided() {
        let token = |own, linked| {
            let fields = [
                ("LogonType", "10"),
                ("TargetDomainName", "D"),
                ("TargetUserName", "a"),
                ("TargetLogonId", own),
                ("TargetLinkedLogonId", linked),
            ];
            token(Fields(&fields), 0, Some("D\\a")).expect("token")
        };
        // Counted apart by an older kvakk: both can still be matched.
        let mut links = Links::default();
        links.fold(token("0x1", "0x2"), Kind::StaffLogon);
        links.fold(token("0x2", "0x1"), Kind::StaffLogon);
        assert!(links.clone().pair(token("0x1", "0x2")));
        assert!(links.clone().pair(token("0x2", "0x1")));
        // Linked: its first half is spent, and it is no candidate itself.
        links.fold(token("0x2", "0x1"), Kind::LinkedLogon);
        assert!(!links.clone().pair(token("0x2", "0x1")));
        assert!(links.pair(token("0x1", "0x2")));
        assert!(!links.pair(token("0x1", "0x2")));
    }

    #[test]
    fn bad_entries_are_named_by_index() {
        let host = HostKey::from_name("srv002");
        let new = |exclude: &[&str], staff: &[&str]| {
            let owned = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
            LoginRules::new(&owned(exclude), &[listed(&host, 3, staff, &[])]).map(|_| ())
        };
        assert_eq!(
            new(&["A\\b", "bare"], &[]).expect_err("bare"),
            "exclude 2: must be DOMAIN\\name, with exactly one backslash"
        );
        assert!(new(&["A\\b\\c"], &[]).is_err());
        assert!(new(&["\\b"], &[]).is_err());
        assert!(new(&["A\\"], &[]).is_err());
        assert!(new(&["A\\svc-*"], &[]).is_err());
        assert!(new(&[&format!("A\\{}", "x".repeat(300))], &[]).is_err());
        assert_eq!(
            new(&[], &["A\\b", "a\\B"]).expect_err("dup"),
            "host 3: staff 2: configured twice"
        );
        assert_eq!(
            new(&["A\\b"], &["X\\y", "a\\B"]).expect_err("overlap"),
            "host 3: staff 2: also excluded"
        );
    }
}
