//! Interactive logons (the requirements' point 11): every Security 4624
//! with logon type 2, 10 or 11 (console, RDP, cached), and every Security
//! 4778 (a session reconnected), notifies the owner once per logon,
//! unless a 4624's SID identifies a built-in Windows identity,
//! its account is excluded in the
//! config (stored only), or it is a staff account on that host (counted in
//! the digest per account, never notified).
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
//! A 4624 the contract does not select (another logon type, or a `LogonType`
//! missing, repeated or not written canonically) is a sender defect, not a
//! logon: [`Kind::LogonUnexpected`], critical, its R5 threat naming which
//! defect so one cannot hide another.

use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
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

#[derive(Clone, Default)]
pub(crate) struct Links(VecDeque<Token>);

impl Links {
    /// Consume one reciprocal match. An isolated token always stands alone.
    pub(crate) fn pair(&mut self, token: Token) -> bool {
        if let Some(i) = self.0.iter().position(|old| {
            old.own == token.linked
                && old.linked == token.own
                && old.context == token.context
                && old.time.abs_diff(token.time)
                    <= crate::time::ticks_from_seconds(1).unsigned_abs()
        }) {
            self.0.remove(i);
            return true;
        }
        if self.0.len() == 128 {
            self.0.pop_front();
        }
        self.0.push_back(token);
        false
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
            if f.id != 4624 || !matches!(f.kind, Kind::Logon | Kind::StaffLogon | Kind::LinkedLogon)
            {
                return None;
            }
            let event = events
                .get_or_insert_with(|| crate::rules::event_list(body))
                .get(i)?;
            let pairs: Vec<_> = crate::rules::event_fields(event).collect();
            let time = crate::time::parse(event.get("time")?.as_str()?)?;
            Some((i, token(Fields(&pairs), time, f.threat.is_some())?))
        })
        .collect()
}

fn token(fields: Fields<'_>, time: crate::time::Ticks, staff: bool) -> Option<Token> {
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
    let mut hash = Sha256::new();
    hash.update([u8::from(staff)]);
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

/// The longest account entry kvakk accepts, in bytes. A staff entry is
/// stored as a digest row label as it is, so it is bounded where it is read.
const ACCOUNT_MAX: usize = 256;

/// The most staff accounts one host may list. Each is a digest row, and
/// the digest lists every one, so the roster bounds the digest record.
const STAFF_MAX: usize = 100;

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
    pub(crate) fn new(
        exclude: &[String],
        staff: &[(HostKey, usize, Vec<String>)],
    ) -> Result<Self, String> {
        let exclude = accounts(exclude, "exclude")?;
        let mut out = Self {
            exclude,
            staff: HashMap::new(),
        };
        for (host, place, list) in staff {
            if list.len() > STAFF_MAX {
                return Err(format!(
                    "host {place}: staff lists more than {STAFF_MAX} accounts"
                ));
            }
            let list = accounts(list, &format!("host {place}: staff"))?;
            if let Some(i) = list
                .iter()
                .position(|a| out.exclude.iter().any(|e| e.key == a.key))
            {
                return Err(format!("host {place}: staff {}: also excluded", i + 1));
            }
            if !list.is_empty() {
                out.staff.insert(host.clone(), list);
            }
        }
        Ok(out)
    }

    /// The rules as they apply to posts from `host`.
    pub(crate) fn for_host(&self, host: &HostKey) -> Logins {
        Logins {
            exclude: self.exclude.clone(),
            staff: self.staff.get(host).cloned().unwrap_or_default(),
        }
    }
}

/// The logon rules for one authenticated host, which classification
/// reads ([`crate::site::HostRules`]).
#[derive(Clone, Default)]
pub(crate) struct Logins {
    exclude: Vec<Account>,
    staff: Vec<Account>,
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
        if type_word(t).is_none() {
            return unexpected(Defect::other_logon_type(numeric_type));
        }
        if fields.one("TargetUserSid").is_ok_and(built_in_sid) {
            return (Kind::LogonExcluded, None);
        }
        self.by_account(fields, "TargetDomainName", "TargetUserName")
    }

    /// The kind of a Security 4778, a session reconnected (owner's ruling,
    /// 2026-12-15, after a reconnect to a disconnected Administrator
    /// session sent nothing): a logon notice, like a 4624 of type 10. It
    /// carries no SID; the config's accounts match on exactly one non-empty
    /// `AccountDomain` and `AccountName`.
    pub(crate) fn judge_reconnect(&self, fields: Fields<'_>) -> (Kind, Option<String>) {
        self.by_account(fields, "AccountDomain", "AccountName")
    }

    /// Excluded (stored only), staff (counted under the entry as written),
    /// or a notice. Missing, empty or repeated identity fields are no
    /// evidence for either list, so the event notifies.
    fn by_account(&self, fields: Fields<'_>, domain: &str, name: &str) -> (Kind, Option<String>) {
        let identity = match (fields.one(domain), fields.one(name)) {
            (Ok(d), Ok(n)) if !d.is_empty() && !n.is_empty() => Some(key(d, n)),
            _ => None,
        };
        let Some(identity) = identity else {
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

/// What an alert calls a selected logon type, written canonically; `None`
/// for any type the contract does not select.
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
        LoginRules::new(&owned(exclude), &[(host.clone(), 1, owned(staff))])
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
            &[(host("srv002"), 1, vec!["TESTDOMAIN02\\userb".to_owned()])],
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
        assert!(!links.pair(token(Fields(&fields), 0, false).expect("first token")));
        assert!(!links.pair(token(Fields(&other), 0, true).expect("staff token")));
        for name in ["IpAddress", "WorkstationName", "TargetUserSid"] {
            let mut changed = other.to_vec();
            changed.push((name, "different"));
            assert!(!links.pair(token(Fields(&changed), 0, false).expect("different source")));
            changed.push((name, "different"));
            assert!(token(Fields(&changed), 0, false).is_none());
        }
        assert!(links.pair(token(Fields(&other), 0, false).expect("other token")));
        for bad in ["0x2", "0x0", "0x+1", "0x", "1", "0x10000000000000000"] {
            other[4].1 = bad;
            assert!(token(Fields(&other), 0, false).is_none(), "{bad}");
        }
    }

    #[test]
    fn bad_entries_are_named_by_index() {
        let host = HostKey::from_name("srv002");
        let new = |exclude: &[&str], staff: &[&str]| {
            let owned = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
            LoginRules::new(&owned(exclude), &[(host.clone(), 3, owned(staff))]).map(|_| ())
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
