//! Every word the owner reads: alert lines, R5 window reports, silences,
//! the daily digest and publication titles.
//!
//! What alerts, about whom, how badly and under which R5 key is decided
//! elsewhere and stored ([`crate::rules`], [`crate::deadman`],
//! [`crate::dedup`], [`crate::digest`]); this module only words those
//! decisions. The dependency runs one way: no decision reads anything from
//! here, so a change of wording never changes what alerts or how
//! publications are identified ([`crate::publish`]).
//!
//! Two kinds of words stay with the tables that decide them, since
//! splitting them would repeat the match: a recognised event's
//! description ([`rules::fixed_event`]), a firewall operation's
//! ([`settings::FirewallOperation::description`]), a logon type's word
//! ([`logins::type_word`]) and a contract problem's
//! ([`crate::content::Problem::text`]).

use serde_json::Value;

use crate::{
    asr,
    content::{Endpoint, EventFacts, Problem},
    defect::DefectReason,
    digest, logins, numbers,
    record::{
        Clearing, Digest, Effect, Enrollment, Frame, HostDigest, Key, Observation, Outcome, Page,
        PeerRefusal, Post, Principal, Record, Silence, What, Window,
    },
    rules::{
        self, Class, DEFENDER_ACTION_FAILED, DEFENDER_ACTION_TAKEN, Disposition, Fact, Fields,
        Kind, Occurrence, RECONNECT, Severity, StateFinding, StateRule,
    },
    settings::{self, FirewallOperation, RuleOperation},
    storage::{self, Level},
    time::{self, TICKS_PER_DAY as DAY, TICKS_PER_MINUTE as MINUTE, Ticks, split_tick_duration},
};

/// Display policy: how long a displayed value may be, in characters
/// (`reference/protocol.md`, "Security settings").
pub(crate) const SHOWN: usize = 200;

// A digest keeps more of a value than an alert shows, so a cut value still
// shows as cut.
const _: () = assert!(SHOWN < digest::KEPT);

/// A sender-controlled value, escaped and cut to [`SHOWN`] characters.
pub(crate) fn shown(s: &str) -> String {
    let cut: String = s.chars().take(SHOWN).collect();
    if cut.len() < s.len() {
        format!("{}...", quoted(&cut))
    } else {
        quoted(&cut)
    }
}

/// A value in quotes as `Debug` escapes it, and [`visible`] for the few
/// characters `Debug` takes for printable that show as nothing.
fn quoted(s: &str) -> String {
    visible(&format!("{s:?}"))
}

/// Whether a character would let a value read as another one: it shows as
/// nothing, as a plain space, or reorders or breaks the text around it.
/// Controls, every whitespace but the space itself, Unicode's
/// `Default_Ignorable_Code_Point` (bidirectional controls, zero-width
/// characters, fillers, variation selectors and tags), interlinear
/// annotation marks and the blank Braille pattern. Letters and combining
/// marks of any script are not among them.
fn deceptive(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// One character of a value as a push shows it in running text: as
/// written, unless it is [`deceptive`], which is escaped so the value stays
/// on its line and reads as what it is. Display only: what a value matches
/// or is stored as never depends on this.
fn unquoted(c: char) -> String {
    if deceptive(c) {
        c.escape_default().collect()
    } else {
        c.to_string()
    }
}

/// A whole value, each character [`unquoted`]: what a terminal may be handed
/// of a line someone else wrote.
pub(crate) fn visible(s: &str) -> String {
    s.chars().map(unquoted).collect()
}

/// JSON as a line for a terminal or a program: what [`deceptive`] finds in its
/// strings is spelled as JSON escapes, so it reads back the same and none of
/// it reaches the terminal.
pub(crate) fn json(value: &Value) -> String {
    let mut out = String::new();
    for c in value.to_string().chars() {
        if deceptive(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A sender-controlled value as a push shows it in running text: no quotes
/// and backslashes as written, so a registry path reads as Windows writes
/// it ([`unquoted`]), cut to its last [`PLAIN`] characters (a registry
/// path's last component names it). The cut counts the value's own
/// characters, so it never splits an escape; an escaped character is
/// longer than one, and the publication's byte bound still holds the line.
pub(crate) fn plain(s: &str) -> String {
    let count = s.chars().count();
    let tail: String = s
        .chars()
        .skip(count.saturating_sub(PLAIN))
        .map(unquoted)
        .collect();
    if count > PLAIN {
        format!("...{tail}")
    } else {
        tail
    }
}

/// [`plain`] keeping the start instead: an account, a rule name or a
/// program reads from its head, and two long names that differ only at the
/// start must not look alike.
pub(crate) fn named(s: &str) -> String {
    unquoted_head(s, PLAIN)
}

fn unquoted_head(s: &str, limit: usize) -> String {
    let head: String = s.chars().take(limit).map(unquoted).collect();
    if s.chars().nth(limit).is_some() {
        format!("{head}...")
    } else {
        head
    }
}

/// Display policy: how many of a value's characters [`plain`] and
/// [`named`] show. A push is one short line; the stored event keeps
/// everything.
pub(crate) const PLAIN: usize = 80;

const fn severity_word(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::Warning => "warning",
        Severity::Notice => "notice",
        Severity::Info => "info",
    }
}

/// What ends a line that `n` identical alerts in one message share:
/// nothing for one, ` (2x)` for two.
pub(crate) fn repeated(n: usize) -> String {
    if n > 1 {
        format!(" ({n}x)")
    } else {
        String::new()
    }
}

/// One alert as the owner reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Alert {
    pub(crate) severity: Severity,
    /// Who it is about; publication groups and ids are keyed by it.
    pub(crate) subject: Principal,
    pub(crate) seq: u64,
    /// The position in the post's `events`, for an event alert.
    pub(crate) event: Option<u32>,
    /// What happened, every sender-controlled value escaped and bounded.
    pub(crate) text: String,
    /// Its R5 dedup key, if it is an occurrence dedup counts.
    pub(crate) key: Option<Key>,
    /// A logon: published as a message of its own, never grouped.
    pub(crate) alone: bool,
    /// An R5 window's summary: it adds a count to an alert already sent, and
    /// has a priority of its own ([`crate::publish::Presentation::priority`]).
    pub(crate) summary: bool,
}

impl Alert {
    /// The alert's line in a publication: its severity, then its text.
    pub(crate) fn line(&self) -> String {
        format!("{}: {}", severity_word(self.severity), self.text)
    }
}

/// A committed frame's alerts, in [`rules::shown`] order. The stored body
/// is read, once, only for supplementary display values.
pub(crate) fn alerts(frame: &Frame) -> Vec<Alert> {
    let post = match &frame.record {
        Record::Post(p) => Some(p),
        _ => None,
    };
    rules::shown(frame)
        .into_iter()
        .map(|o| {
            let text = render(&o, frame.arrival, post);
            let summary = matches!(o.fact, Fact::Window(_));
            Alert {
                summary,
                severity: o.severity,
                subject: o.subject,
                seq: frame.seq,
                event: o.event,
                text,
                key: o.key,
                alone: o.alone,
            }
        })
        .collect()
}

fn render(o: &Occurrence<'_>, arrival: Ticks, post: Option<&Post>) -> String {
    // A post's facts only come from a post record, so the empty fallbacks
    // are unreachable; they would only drop the route from the text.
    let path = post.map(|p| p.endpoint.path()).unwrap_or_default();
    let id = post.map_or("", |p| match &p.outcome {
        Outcome::Accepted { id, .. } => id.as_str(),
        Outcome::Refused(_) => "",
    });
    match o.fact {
        Fact::PathRefused(path) => {
            let reason = path_refusal_text(&o.subject);
            path.map_or_else(
                || reason.to_owned(),
                |path| format!("{reason}: {}", shown(path)),
            )
        }
        Fact::HostRefused { endpoint, claimed } => {
            let target = claimed.map(|c| format!("host {}", shown(&c.shown)));
            host_refusal_text(endpoint, target.as_deref())
        }
        Fact::PeerRefused { why, name } => {
            let reason = peer_refusal_text(why);
            name.map_or_else(
                || reason.to_owned(),
                |name| format!("{reason}, tailnet name {}", shown(name)),
            )
        }
        Fact::Envelope(problems) => format!("{path}: {}", envelope_refusal(problems)),
        Fact::Reused => format!("{path}: id {id} reused for a different body"),
        // The post's id and route stay in the store: the owner reads what
        // happened, and finds the post by host and time (kvakk#8).
        Fact::Content(problem) => content_text(&path, o.event, problem),
        Fact::Back => "back, fresh heartbeats arrive again".to_owned(),
        Fact::State(f) => finding_text(f, arrival),
        Fact::Event(facts) => {
            let event = o
                .event
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| post?.body.events().get(i));
            event_text(facts, event)
        }
        Fact::Silence(s) => silence_text(s, arrival),
        Fact::Enrolled(e) => enrolled_text(e),
        Fact::Observed(o) => observed_text(o),
        Fact::GapPage(p) => page_text(p, arrival),
        Fact::Window(window) => window_text(window),
        Fact::Cleared(clearing) => cleared_text(clearing, post),
    }
}

/// Why a hold of a gap or a flag paged inside its grace: only a change of
/// the watch does that. It says what kvakk was about to do, not what it did:
/// the page is stored before the new watch, which may yet fail.
const UNWATCHED: &str = "when kvakk was about to stop watching this host under this name";

/// A collection-gap page: the channel, how its hold ended (its stored
/// span, a watch about to end, or a clock set back, which proves no time
/// passed), when the
/// sender first reported it, by the sender's clock, and how many reports
/// the hold took in. Includes the error from the opening report when stored.
fn page_text(p: &Page, arrival: Ticks) -> String {
    if p.key.what().is_update_flag() {
        return flag_page_text(p, arrival);
    }
    if p.key.what().is_sql_stop() {
        return sql_page_text(p, arrival);
    }
    if p.key.what().is_firewall_delete() {
        return firewall_page_text(p, arrival);
    }
    let channel = p
        .key
        .what()
        .unreadable_channel()
        .map_or_else(String::new, |c| format!(", {}", shown(c)));
    let when = if arrival > p.deadline {
        format!(
            "not read again within {}",
            duration_text(p.deadline.abs_diff(p.start))
        )
    } else if crate::dedup::runs(p.start, p.deadline, arrival) {
        format!("not reported read again {UNWATCHED}")
    } else {
        "its grace ended when kvakk's clock was set back".to_owned()
    };
    let error = p
        .error
        .as_deref()
        .map_or_else(String::new, |e| format!(", error {}", shown(e)));
    format!(
        "collection gap: a channel could not be read{channel}, {when}, first reported {}, {}{error}",
        time::show(p.since),
        counted(u64::from(p.count), "report", "reports")
    )
}

/// A SQL Server stop a shutdown explained whose service was not seen running
/// again: which, when it stopped, by the host's clock, and why it is told
/// now.
fn sql_page_text(p: &Page, arrival: Ticks) -> String {
    let name = match p.key.what() {
        crate::record::What::Event {
            threat: Some(t), ..
        } => shown(t),
        _ => String::new(),
    };
    let why = if arrival > p.deadline {
        format!(
            "not reported running again within {}",
            duration_text(p.deadline.abs_diff(p.start))
        )
    } else {
        // Whatever ended it: a post that rules its recovery out, more such
        // stops than a host may have held, a watch about to end, or a clock
        // set back.
        "and nothing shows that it came back with the host".to_owned()
    };
    format!(
        "SQL Server stopped, {name}, by a shutdown of the host at {}, {why}",
        time::show(p.since)
    )
}

/// What a page of a firewall rule's delete shows, which its key does not
/// hold: the rule's name and the program that deleted it, as a JSON pair, each
/// cut where [`named`] shows it cut. It is a stored page's error, which replay
/// compares, so its form never changes.
pub(crate) fn firewall_delete_detail(event: &Value) -> String {
    let field = |name| -> String {
        let value = rules::field(event, name).unwrap_or_default();
        value.chars().take(PLAIN + 1).collect()
    };
    serde_json::json!([field("RuleName"), field("ModifyingApplication")]).to_string()
}

/// The most bytes [`firewall_delete_detail`] makes: JSON spells a character
/// in at most six.
pub(crate) const FIREWALL_DETAIL: usize = 2 * 6 * (PLAIN + 1) + 7;

/// A firewall rule deleted and not seen back: which, by what, when, by the
/// host's clock, and why it is told now.
fn firewall_page_text(p: &Page, arrival: Ticks) -> String {
    let [name, writer] = p
        .error
        .as_deref()
        .and_then(|e| serde_json::from_str::<[String; 2]>(e).ok())
        .unwrap_or_default();
    let mut text = "firewall rule deleted".to_owned();
    for (label, value) in [("", name), ("by ", writer)] {
        if !value.is_empty() {
            text.push_str(&format!(", {label}{}", named(&value)));
        }
    }
    let why = if arrival > p.deadline {
        format!(
            "not reported put back within {}",
            duration_text(p.deadline.abs_diff(p.start))
        )
    } else {
        // Its ID named again, more such deletes than a host may have held, a
        // watch about to end, or a clock set back.
        "and nothing shows that it was put back".to_owned()
    };
    text.push_str(&format!(", at {}, {why}", time::show(p.since)));
    text
}

/// A network sensor flag hold that ended with no platform update matching
/// every flag it took in: the setting as stored, how the hold ended, when
/// the first flag was set, by the sender's clock, and how many it held.
fn flag_page_text(p: &Page, arrival: Ticks) -> String {
    let setting = match p.key.what() {
        crate::record::What::Event {
            threat: Some(t), ..
        } => shown(t),
        _ => String::new(),
    };
    let when = if arrival > p.deadline {
        format!(
            "no Defender platform update explained it within {}",
            duration_text(p.deadline.abs_diff(p.start))
        )
    } else if crate::dedup::runs(p.start, p.deadline, arrival) {
        format!("no Defender platform update had explained it {UNWATCHED}")
    } else {
        "its hold ended when kvakk's clock was set back".to_owned()
    };
    format!(
        "Defender setting changed: {setting}, the network sensor turned off, {when}, first set {}, {}",
        time::show(p.since),
        counted(u64::from(p.count), "change", "changes")
    )
}

/// A refused envelope, as the sender's HTTP answer says it and, behind its
/// path, as the owner's alert does.
pub(crate) fn envelope_refusal(problems: &[Problem]) -> String {
    let parts: Vec<&str> = problems.iter().map(|p| p.text()).collect();
    format!("the envelope is invalid: {}", parts.join("; "))
}

fn path_refusal_text(who: &Principal) -> &'static str {
    match who {
        Principal::Ntfy => "the ntfy token was used on a path it may not use",
        // A host's token, or its pinned node on the tailnet listener.
        Principal::Host(_) => "it requested a path it may not use",
        // A pinned machine on any path its pin does not allow.
        Principal::Machine(_) => "the machine requested a path it may not use",
        // Never stored: a path refusal's principal is authenticated.
        Principal::Node(_) | Principal::Address(_) => "a path it may not use",
    }
}

const fn class_name(class: Class) -> &'static str {
    match class {
        Class::Server => "server",
        Class::Client => "client",
    }
}

/// A node enrolled by its first accepted post.
fn enrolled_text(e: &Enrollment) -> String {
    let what = if e.again {
        "enrolled again"
    } else {
        "new host"
    };
    format!(
        "{what} on the tailnet: node {}, class {}, watched from now on",
        shown(&e.node),
        class_name(e.class)
    )
}

/// What a stored class observation alerts on.
fn observed_text(o: &Observation) -> String {
    match (o.effect, o.pin) {
        (Effect::Disagree, Some(pin)) => {
            let other = match pin {
                Class::Server => Class::Client,
                Class::Client => Class::Server,
            };
            format!(
                "tailnet node {} carries a tag mapped to {}, but its config pins it {}; it stays {}",
                shown(&o.node),
                class_name(other),
                class_name(pin),
                class_name(pin)
            )
        }
        (Effect::DropNone, _) => format!(
            "tailnet node {} lost every class; it is refused, and still watched, until it has one again or is forgotten",
            shown(&o.node)
        ),
        _ => format!(
            "tailnet node {} dropped to client; still judged as the higher class until pinned lower or forgotten",
            shown(&o.node)
        ),
    }
}

/// A refused tailnet peer, as the alert and its summary say it.
fn peer_refusal_text(why: PeerRefusal) -> &'static str {
    match why {
        PeerRefusal::NotNode => {
            "refused on the tailnet listener: not a tailnet node (unknown to tailscaled, or a routed or forwarded address)"
        }
        PeerRefusal::Unpinned => "refused on the tailnet listener: a node no configured host pins",
        PeerRefusal::Authorization => {
            "refused on the tailnet listener: it sent Authorization, which belongs to the HTTPS endpoint"
        }
        PeerRefusal::Forgotten => {
            "refused on the tailnet listener: a node the owner listed in [tailnet] forget"
        }
        PeerRefusal::NoClass => {
            "refused on the tailnet listener: a node with no class from its tags or owner"
        }
        PeerRefusal::Unclassed => {
            "refused on the tailnet listener: a watched host's node that has lost every class"
        }
        PeerRefusal::NameTaken => {
            "refused on the tailnet listener: the name it would take is configured, another node's or reserved"
        }
        PeerRefusal::OtherName => "refused on the tailnet listener: it posted for a host it is not",
        PeerRefusal::Unnamed => {
            "refused on the tailnet listener: its tailnet name gives no host name to enroll under"
        }
        PeerRefusal::Path => {
            "refused on the tailnet listener: a node not yet enrolled asked for a path it may not use"
        }
    }
}

/// An occurrence names the claimed host. A summary has only its digest,
/// so it can say whether a name was present.
fn host_refusal_text(endpoint: Endpoint, target: Option<&str>) -> String {
    let path = endpoint.path();
    match target {
        Some(host) => format!("{path}: it posted for {host}"),
        None => format!("{path}: it posted without a host name"),
    }
}

fn content_text(path: &str, event: Option<u32>, problem: Problem) -> String {
    match event {
        Some(i) => format!("{path}: event {i}: {}", problem.text()),
        None => format!("{path}: {}", problem.text()),
    }
}

const fn headline(rule: StateRule) -> &'static str {
    match rule {
        StateRule::RealtimeOff => "real-time protection is off",
        StateRule::BehaviorOff => "behaviour monitoring is off",
        StateRule::TamperOff => "Tamper Protection is off",
        StateRule::Threats => "active threats",
        StateRule::DefenderAbsent => "no Defender state, on a host configured with Defender",
        StateRule::DefenderError => "Defender's state could not be read",
        StateRule::SignaturesStale => "signatures are stale",
        StateRule::SignaturesFuture => "signatures are dated in the future",
        StateRule::Rejected => "posts in the sender's rejected folder",
        StateRule::QueueGrowing => "the sender's queue grew",
        StateRule::QueueBacklog => {
            "the sender's queue held posts at two current heartbeats running"
        }
        StateRule::MailCheckFailed => {
            "the watcher's mail server check failed: connect, TLS, login or NOOP (check its app password)"
        }
        StateRule::MailSendFailed => {
            "the watcher's mail to the owner is failing (check its account and recipient)"
        }
        // Reported without a claim of recovery: `mail` says how it stands.
        StateRule::MailCheckReported => "the watcher reported a failed mail login check",
        StateRule::MailSendReported => "the watcher reported a failed mail send",
        StateRule::PoolUnhealthy => "is not ONLINE",
        StateRule::PoolFillWarning | StateRule::FilesystemFillWarning => {
            "is at or above the warning fill level"
        }
        StateRule::PoolFillCritical | StateRule::FilesystemFillCritical => {
            "reached the critical fill level"
        }
        StateRule::PoolsUnread => "not every ZFS pool could be read",
        StateRule::PoolFillUnread => "gives no fill reading",
        StateRule::FilesystemUnread => "could not be read",
    }
}

/// A pool or filesystem as a line names it.
fn resource_text(rule: StateRule, resource: &str) -> String {
    if rule.of_filesystem() {
        format!("filesystem {}", plain(resource))
    } else {
        format!("pool {}", named(resource))
    }
}

/// A fill reading and the level its episode reached.
fn fill_text(what: &str, level: Level, used: u8) -> String {
    let reached = match level {
        Level::Warning => "at or above the warning level",
        Level::Critical => "critical level reached in this episode",
    };
    format!("{what} is {used}% full, {reached}")
}

/// A state finding; `arrival` is the heartbeat's, for the signatures' age.
fn finding_text(f: &StateFinding, arrival: Ticks) -> String {
    let headline = headline(f.rule());
    match f {
        StateFinding::PoolUnhealthy { name, health, .. } => {
            format!("pool {} is {}", named(name), named(health))
        }
        StateFinding::PoolFill {
            name, level, used, ..
        } => fill_text(&format!("pool {}", named(name)), *level, *used),
        StateFinding::FilesystemFill { mount, level, used } => {
            fill_text(&format!("filesystem {}", plain(mount)), *level, *used)
        }
        StateFinding::PoolsUnread(error) => format!("{headline}: {}", shown(error)),
        StateFinding::PoolFillUnread { name, error, .. } => {
            format!("pool {} {headline}: {}", named(name), shown(error))
        }
        StateFinding::FilesystemUnread { mount, error } => {
            format!("filesystem {} {headline}: {}", plain(mount), shown(error))
        }
        StateFinding::Threats(n) => format!("{n} {headline}"),
        StateFinding::Rejected(n) => format!("{headline}: {n}"),
        StateFinding::SignaturesStale(t) => {
            // Stale means older than arrival; abs_diff keeps a stored
            // extreme from overflowing the subtraction.
            let age = arrival.abs_diff(*t);
            let day = DAY.unsigned_abs();
            // The configured age can be a single day.
            let days = counted(age / day, "day", "days");
            if age % day == 0 {
                format!("signatures are {days} old")
            } else {
                format!("signatures are more than {days} old")
            }
        }
        StateFinding::QueueGrowing { from, to } => format!("{headline} from {from} to {to}"),
        StateFinding::QueueBacklog { from, to } => format!("{headline}: {from}, then {to}"),
        StateFinding::RealtimeOff
        | StateFinding::BehaviorOff
        | StateFinding::TamperOff
        | StateFinding::DefenderAbsent
        | StateFinding::DefenderError
        | StateFinding::SignaturesFuture(_)
        | StateFinding::MailCheckFailed
        | StateFinding::MailSendFailed
        | StateFinding::MailCheckReported
        | StateFinding::MailSendReported => headline.to_owned(),
    }
}

/// What a key is about, without any one occurrence's values.
fn key_text(subject: &Principal, what: &What) -> String {
    match what {
        What::Event {
            kind,
            channel,
            provider,
            id,
            threat,
        } => event_headline(kind.kind(), channel, provider, *id, threat.as_deref()),
        What::State { rule, live } => {
            let historical = rule.historical();
            let rule = headline(*rule);
            if *live || historical {
                rule.to_owned()
            } else {
                format!("{rule} (in heartbeats that were not current state)")
            }
        }
        What::Resource {
            rule,
            resource,
            live,
        } => {
            let text = format!("{} {}", resource_text(*rule, resource), headline(*rule));
            if *live {
                text
            } else {
                format!("{text} (in heartbeats that were not current state)")
            }
        }
        What::Content { endpoint, problem } => {
            format!("{}: {}", endpoint.path(), problem.text())
        }
        What::PathRefused => path_refusal_text(subject).to_owned(),
        What::HostRefused { endpoint, claim } => {
            host_refusal_text(*endpoint, claim.as_ref().map(|_| "another host"))
        }
        What::PeerRefused => "refused on the tailnet listener".to_owned(),
        What::Unclassed => "no class from its tailnet tags or owner".to_owned(),
    }
}

/// A window's summary names its stored span and, where stored, when kvakk
/// received the last repeat, so an old one reads as old (kvakk#76):
/// "received", since the sender can have kept it queued. A clock rollback can
/// put a counted repeat's timestamp before the opening alert.
fn window_text(w: &Window) -> String {
    let what = key_text(w.key.subject(), w.key.what());
    // The stored span, so a late summary or a clock step does not change
    // it; abs_diff holds at the tick range's ends.
    let span = duration_text(w.deadline.abs_diff(w.start));
    let last = w.last.map_or_else(String::new, |at| {
        format!(", last received {}", time::show(at))
    });
    format!("{} more in the window ({span}){last}: {what}", w.count)
}

/// A clearing. The count covers the window still open at the clearing
/// only, never the whole episode: earlier windows had their own summaries.
fn cleared_text(c: &Clearing, post: Option<&Post>) -> String {
    // A channel the sender could not read, shown read again in a pass
    // after its latest failure (crate::ledger).
    let what = match (c.key.what().unreadable_channel(), c.key.what()) {
        (Some(channel), _) => format!("readable again: {}", shown(channel)),
        (None, What::Unclassed) => "has a class again from its tailnet tags or owner".to_owned(),
        // A pool is keyed by its guid; the heartbeat that cleared it names
        // it as it is called now.
        (None, What::Resource { rule, resource, .. })
            if !rule.of_filesystem()
                && let Some(name) = post.and_then(|p| storage::pool_name(&p.body, resource)) =>
        {
            format!(
                "cleared in current state: pool {} {}",
                named(&name),
                headline(*rule)
            )
        }
        _ => format!(
            "cleared in current state: {}",
            key_text(c.key.subject(), c.key.what())
        ),
    };
    match c.held.map_or(0, |h| h.count) {
        0 => what,
        n => format!("{what} ({n} more observations in this window)"),
    }
}

/// What a digest counts events of this kind as.
const fn label(kind: Kind) -> &'static str {
    match kind {
        Kind::DefenderThreat => "Defender detections and actions",
        Kind::ProtectionDisabled => "protection disabled events",
        Kind::LogCleared => "logs cleared",
        Kind::CollectionGap => "collection gaps",
        Kind::LogTailLost => "logs that likely lost their last records to a power loss or crash",
        Kind::AsrBlock => "attack surface reduction blocks",
        Kind::Unrecognised => "unrecognised events",
        Kind::Logon => "interactive logons and session reconnects",
        Kind::LogonExcluded => "excluded logons",
        Kind::LinkedLogon => "linked logon tokens",
        Kind::LogonUnexpected => "logons outside the contract",
        Kind::ProcessStart => "suspicious process starts",
        Kind::FileDrop => "ransomware file drops",
        Kind::FileBurst => "mass file activity reports",
        Kind::SqlServerStopped => "SQL Server stops",
        Kind::SqlStopCheckFailed => "SQL Server stop checks failed",
        Kind::IpBanBlockRule => "IPBan block-rule changes",
        Kind::DefenderBookkeeping => "routine Defender changes",
        Kind::DefenderPlatformUpdate => "Defender platform updates",
        Kind::IpBanRuleChanged => "IPBan rule changes",
        Kind::IpBanRewrite => "IPBan rule rewrites seen before",
        Kind::WindowsSessionRule => "Windows Firewall service rule additions and deletions",
        Kind::EdgeMdnsRule => "Edge mDNS rules added by Edge's installer",
        Kind::BrowserUpdaterRule => "browser firewall rules rewritten by their updaters",
        Kind::AuditPolicyAdded => "audit policy additions",
        Kind::PackageRule => "app package firewall rules added by a system service",
        Kind::PackageRuleDeleted => "app package firewall rules deleted by a system service",
        Kind::FirewallNarrowed => "inbound allow rules disabled or deleted",
        Kind::FirewallRestored => "firewall rules deleted and put back unchanged",
        Kind::FirewallDeleteHeld => "firewall rule deletes held for the rule's return",
        Kind::FirewallUndone => "firewall rule deletes followed by the rule's return",
        Kind::FirewallReplaced => "firewall rules replaced, the old rule not known",
        Kind::SqlServerStopHeld => "SQL Server stops held for the host's boot",
        Kind::SqlServerRestarted => "SQL Server stops by a restart of the host",
        Kind::SqlServerShutdown => "SQL Server notes of a shutdown of Windows",
        Kind::SqlServerRunning => "SQL Server starts",
        Kind::FirewallNetworkProfile => "firewall profile switches with the network",
        Kind::DefenderStrengthened => "Defender settings strengthened",
        Kind::OfficeRule => "Office firewall rules written by its Integrator",
        Kind::StaffLogon => "staff logons and reconnects",
        Kind::KnownLogon => "known logons and reconnects",
        Kind::KnownUnlock => "known unlocks",
        Kind::Unlock => "unlocks",
        Kind::ProgramLogon => "interactive logons requested by a program",
        Kind::KnownProcess => "known process starts",
        Kind::KnownLsassAccess => "blocked attempts by known programs to open LSASS",
        Kind::DefenderWeakened => "Defender settings weakened",
        Kind::DefenderChanged => "Defender settings changed",
        Kind::TamperBlocked => "changes blocked by Tamper Protection",
        Kind::AuditPolicyChanged => "audit policy changes",
        Kind::FirewallChanged => "firewall changes",
        Kind::DefenderChangeUnreadable => "Defender changes kvakk could not read",
        Kind::ZfsFault => "ZFS faults",
        Kind::ZfsRoutine => "routine ZFS events (scrubs and resilvers finished, devices online)",
        Kind::SmartFailing => "SMART failures",
        Kind::SmartWarning => "SMART warnings",
        Kind::SmartTest => "smartd test messages",
        Kind::LinuxUnrecognised => "unrecognised Linux events",
        Kind::DefenderFirewallRule => "firewall rule rewrites by Defender",
        Kind::CollectionGapHeld => "unreadable channel reports held",
        Kind::DefenderUpdateFlag => "network sensor flags set by Defender while updating",
        Kind::DefenderUpdateFlagHeld => "network sensor flags held for an update",
    }
}

/// [`label`] for a count of one.
const fn label_one(kind: Kind) -> &'static str {
    match kind {
        Kind::DefenderThreat => "Defender detection or action",
        Kind::ProtectionDisabled => "protection disabled event",
        Kind::LogCleared => "log cleared",
        Kind::CollectionGap => "collection gap",
        Kind::LogTailLost => "log that likely lost its last records to a power loss or crash",
        Kind::AsrBlock => "attack surface reduction block",
        Kind::Unrecognised => "unrecognised event",
        Kind::Logon => "interactive logon or session reconnect",
        Kind::LogonExcluded => "excluded logon",
        Kind::LinkedLogon => "linked logon token",
        Kind::LogonUnexpected => "logon outside the contract",
        Kind::ProcessStart => "suspicious process start",
        Kind::FileDrop => "ransomware file drop",
        Kind::FileBurst => "mass file activity report",
        Kind::SqlServerStopped => "SQL Server stop",
        Kind::SqlStopCheckFailed => "SQL Server stop check failed",
        Kind::IpBanBlockRule => "IPBan block-rule change",
        Kind::DefenderBookkeeping => "routine Defender change",
        Kind::DefenderPlatformUpdate => "Defender platform update",
        Kind::IpBanRuleChanged => "IPBan rule change",
        Kind::IpBanRewrite => "IPBan rule rewrite seen before",
        Kind::WindowsSessionRule => "Windows Firewall service rule addition or deletion",
        Kind::EdgeMdnsRule => "Edge mDNS rule added by Edge's installer",
        Kind::BrowserUpdaterRule => "browser firewall rule rewritten by its updater",
        Kind::AuditPolicyAdded => "audit policy addition",
        Kind::PackageRule => "app package firewall rule added by a system service",
        Kind::PackageRuleDeleted => "app package firewall rule deleted by a system service",
        Kind::FirewallNarrowed => "inbound allow rule disabled or deleted",
        Kind::FirewallRestored => "firewall rule deleted and put back unchanged",
        Kind::FirewallDeleteHeld => "firewall rule delete held for the rule's return",
        Kind::FirewallUndone => "firewall rule delete followed by the rule's return",
        Kind::FirewallReplaced => "firewall rule replaced, the old rule not known",
        Kind::SqlServerStopHeld => "SQL Server stop held for the host's boot",
        Kind::SqlServerRestarted => "SQL Server stop by a restart of the host",
        Kind::SqlServerShutdown => "SQL Server note of a shutdown of Windows",
        Kind::SqlServerRunning => "SQL Server start",
        Kind::FirewallNetworkProfile => "firewall profile switch with the network",
        Kind::DefenderStrengthened => "Defender setting strengthened",
        Kind::OfficeRule => "Office firewall rule written by its Integrator",
        Kind::StaffLogon => "staff logon or reconnect",
        Kind::KnownLogon => "known logon or reconnect",
        Kind::KnownUnlock => "known unlock",
        Kind::Unlock => "unlock",
        Kind::ProgramLogon => "interactive logon requested by a program",
        Kind::KnownProcess => "known process start",
        Kind::KnownLsassAccess => "blocked attempt by a known program to open LSASS",
        Kind::DefenderWeakened => "Defender setting weakened",
        Kind::DefenderChanged => "Defender setting changed",
        Kind::TamperBlocked => "change blocked by Tamper Protection",
        Kind::AuditPolicyChanged => "audit policy change",
        Kind::FirewallChanged => "firewall change",
        Kind::DefenderChangeUnreadable => "Defender change kvakk could not read",
        Kind::ZfsFault => "ZFS fault",
        Kind::ZfsRoutine => "routine ZFS event",
        Kind::SmartFailing => "SMART failure",
        Kind::SmartWarning => "SMART warning",
        Kind::SmartTest => "smartd test message",
        Kind::LinuxUnrecognised => "unrecognised Linux event",
        Kind::DefenderFirewallRule => "firewall rule rewrite by Defender",
        Kind::CollectionGapHeld => "unreadable channel report held",
        Kind::DefenderUpdateFlag => "network sensor flag set by Defender while updating",
        Kind::DefenderUpdateFlagHeld => "network sensor flag held for an update",
    }
}

/// What a logon a program asked for shows: the program and the account it
/// ran as beside what any logon shows.
const PROGRAM_LOGON: &[&str] = &[
    "TargetDomainName",
    "ProcessName",
    "SubjectDomainName",
    "SubjectUserName",
    "IpAddress",
    "WorkstationName",
];

/// What a log that lost its last records shows: between which records and
/// times something may be missing, and the stop.
const LOST_TAIL: &[&str] = &[
    "channel",
    "survived record",
    "survived time",
    "anchor record",
    "anchor time",
    "read",
    "resumed",
    "unclean stop",
];

/// Which named fields an alert shows, per kind.
const fn shown_fields(kind: Kind, id: u64) -> &'static [&'static str] {
    match kind {
        Kind::DefenderThreat if matches!(id, DEFENDER_ACTION_TAKEN | DEFENDER_ACTION_FAILED) => &[
            "Threat Name",
            "Action Name",
            "Error Description",
            "Path",
            "Process Name",
        ],
        Kind::DefenderThreat => &["Threat Name", "Path", "Process Name"],
        Kind::ProtectionDisabled => &["Product Name", "Product Version"],
        Kind::LogCleared => &["SubjectUserName", "Channel", "BackupPath"],
        // One unreadable event: which one, by its log's record number and ID.
        Kind::CollectionGap if id == 5 => &["channel", "record", "event", "error"],
        Kind::CollectionGap => &[
            "channel",
            "anchor record",
            "anchor time",
            "oldest",
            "newest",
            "error",
        ],
        Kind::LogTailLost => LOST_TAIL,
        Kind::Logon if id == RECONNECT => &[
            "AccountDomain",
            "SessionName",
            "ClientName",
            "ClientAddress",
        ],
        Kind::Logon | Kind::LogonUnexpected => {
            &["TargetDomainName", "IpAddress", "WorkstationName"]
        }
        Kind::ProgramLogon => PROGRAM_LOGON,
        Kind::ProcessStart => &[
            "Image",
            "OriginalFileName",
            "ParentImage",
            "CommandLine",
            "User",
        ],
        Kind::FileDrop => &["Image", "TargetFilename", "User"],
        Kind::FileBurst => &["Image", "User", "first", "record", "target"],
        Kind::SqlServerStopped => &["param1", "param2"],
        Kind::SqlStopCheckFailed => &["record", "reason", "param1", "param2"],
        Kind::DefenderWeakened | Kind::DefenderChanged | Kind::DefenderChangeUnreadable => {
            &["Old Value", "New Value"]
        }
        Kind::TamperBlocked => &["Value", "Changed Type"],
        Kind::AuditPolicyChanged => &[
            "SubjectUserName",
            "SubjectDomainName",
            "SubcategoryGuid",
            "AuditPolicyChanges",
        ],
        // Firewall alerts choose their fields by operation in `event_text`,
        // and ASR blocks have their own words (`asr_block`);
        // counted and stored-only kinds never make an alert.
        Kind::FirewallChanged
        | Kind::FirewallReplaced
        | Kind::AsrBlock
        | Kind::KnownLsassAccess
        | Kind::IpBanRuleChanged
        | Kind::Unrecognised
        | Kind::LogonExcluded
        | Kind::LinkedLogon
        | Kind::IpBanBlockRule
        | Kind::DefenderBookkeeping
        | Kind::DefenderPlatformUpdate
        | Kind::IpBanRewrite
        | Kind::WindowsSessionRule
        | Kind::EdgeMdnsRule
        | Kind::BrowserUpdaterRule
        | Kind::AuditPolicyAdded
        | Kind::PackageRule
        | Kind::PackageRuleDeleted
        | Kind::FirewallNarrowed
        | Kind::FirewallRestored
        | Kind::FirewallDeleteHeld
        | Kind::FirewallUndone
        | Kind::SqlServerStopHeld
        | Kind::SqlServerRestarted
        | Kind::SqlServerShutdown
        | Kind::SqlServerRunning
        | Kind::FirewallNetworkProfile
        | Kind::OfficeRule
        | Kind::DefenderStrengthened
        | Kind::DefenderFirewallRule
        | Kind::DefenderUpdateFlag
        | Kind::DefenderUpdateFlagHeld
        | Kind::CollectionGapHeld
        | Kind::StaffLogon
        | Kind::KnownLogon
        | Kind::KnownUnlock
        | Kind::Unlock
        | Kind::KnownProcess
        // Linux events show their own top-level fields (`linux_details`).
        | Kind::ZfsFault
        | Kind::ZfsRoutine
        | Kind::SmartFailing
        | Kind::SmartWarning
        | Kind::SmartTest
        | Kind::LinuxUnrecognised => &[],
    }
}

fn event_headline(
    kind: Kind,
    channel: &str,
    provider: &str,
    number: u64,
    threat: Option<&str>,
) -> String {
    // The channel and event number of a recognised event are in the store;
    // its description says what happened.
    let mut text = match kind {
        Kind::ZfsFault
        | Kind::ZfsRoutine
        | Kind::SmartFailing
        | Kind::SmartWarning
        | Kind::SmartTest => format!("{} {}", label_one(kind), shown(provider)),
        Kind::LinuxUnrecognised if provider.is_empty() => {
            format!("{} from source {}", label_one(kind), shown(channel))
        }
        Kind::LinuxUnrecognised => format!(
            "{} {} from {}",
            label_one(kind),
            shown(provider),
            shown(channel)
        ),
        Kind::Unrecognised => format!(
            "unrecognised event {} {number} from {}",
            shown(channel),
            shown(provider)
        ),
        _ => description(kind, channel, provider, number).to_owned(),
    };
    match (kind, threat) {
        // Classification gives an unrecognised event no threat; should a
        // record carry one anyway, it is sender text with no reviewed
        // schema, and is not shown.
        (Kind::Unrecognised | Kind::LinuxUnrecognised, _) | (_, None) => {}
        // A 5007's threat is the setting and its new value, in lower case.
        (Kind::DefenderWeakened | Kind::DefenderChanged, Some(t)) => {
            let (removed, rest) = t
                .strip_prefix("removed ")
                .map_or((false, t), |rest| (true, rest));
            let (scope, short) = settings::short_key(rest);
            let gone = if removed { " removed" } else { "" };
            text.push_str(&format!(": {scope}{}{gone}", plain(short)));
        }
        (Kind::DefenderThreat, Some(t)) => text.push_str(&format!(", threat {}", shown(t))),
        // A rule's threat is its id and the hash of its properties; the
        // owner reads the id, and two hashes of one rule are two windows
        // whose summaries read alike (kvakk#11). A profile threat, a
        // defect, or a threat already cut to `sha256:` shows as it is.
        (Kind::FirewallChanged | Kind::FirewallReplaced | Kind::IpBanRuleChanged, Some(t))
            if let Some(rule) = rule_id_of_threat(number, t) =>
        {
            text.push_str(&format!(", rule {}", named(rule)));
        }
        // Whole, so no two programs read alike; the threat is bounded.
        (Kind::ProgramLogon, Some(t)) if let Some(parts) = logins::program_parts(t) => {
            let [account, program, caller] = parts.map(visible);
            text.push_str(&format!(": {account} by {program} as {caller}"));
        }
        (Kind::AsrBlock, Some(t)) => text.push_str(&asr_threat(t)),
        // What the R5 bucket is about (a channel, a rule, an image): a
        // summary has nothing else to tell its buckets apart.
        (_, Some(t)) => text.push_str(&format!(", {}", shown(t))),
    }
    text
}

/// An ASR block's threat ([`asr::threat`]) as a summary says it, after its
/// headline: the program that tried to open LSASS, or the rule and whatever
/// else tells the bucket apart, whole, since the threat is bounded.
fn asr_threat(threat: &str) -> String {
    if let Some(access) = lsass_access(threat) {
        return format!(": {access}");
    }
    let (rule, fields) = threat.split_once(' ').unwrap_or((threat, ""));
    let Some(name) = asr::rule_name(rule) else {
        return format!(", {}", shown(threat));
    };
    let mut text = format!(", rule \"{name}\"");
    if !fields.is_empty() {
        text.push_str(&format!(", {} {}", asr::FIELDS.join(", "), visible(fields)));
    }
    text
}

/// Who tried to open LSASS, each value whole and, unless a character in it
/// had to be escaped, as written, so it can be copied into the config; none
/// holds a quote. A service in `svchost.exe` is what the command line says,
/// and reads so. `None` for a threat that names no program.
fn lsass_access(threat: &str) -> Option<String> {
    let (program, user, service) = asr::access_parts(threat)?;
    let service = service.map_or_else(String::new, |s| {
        format!(" ({} by its command line)", visible(s))
    });
    Some(format!(
        "\"{}\"{service} tried to open \"{}\" as \"{}\"",
        visible(program),
        asr::LSASS,
        visible(user)
    ))
}

/// What an ASR block's own alert says after its headline (kvakk#56). Only
/// the LSASS rule says which field is the program; any other block shows the
/// rule by name, or its `ID` where Microsoft's list has none, and the fields
/// as Defender labels them.
fn asr_block(fields: Fields<'_>) -> String {
    let rule = settings::asr_rule(fields);
    let name = asr::rule_name(&rule);
    let mut text = String::new();
    if let Some(access) = lsass_access(&asr::threat(fields)) {
        text.push_str(&format!(": {access}"));
    }
    let read = !text.is_empty();
    if let Some(name) = name {
        text.push_str(&format!(", rule \"{name}\""));
    }
    let labelled = name.is_none().then_some("ID");
    let others = asr::FIELDS.into_iter().filter(|_| !read);
    for field in labelled.into_iter().chain(others) {
        match fields.one(field) {
            Ok(value) => text.push_str(&format!(", {field} {}", shown(value))),
            Err(DefectReason::Repeated) => text.push_str(&format!(", {field} repeated")),
            Err(_) => {}
        }
    }
    text
}

/// The `RuleId` of a rule event's threat as
/// [`FirewallOperation::threat`] builds it, `rule <RuleId> <64 hex>`,
/// split from the right so an id with spaces survives.
fn rule_id_of_threat(id: u64, threat: &str) -> Option<&str> {
    let Some(FirewallOperation::Rule(_)) = FirewallOperation::from_id(id) else {
        return None;
    };
    let (rule, hash) = threat.strip_prefix("rule ")?.rsplit_once(' ')?;
    let hex = hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    hex.then_some(rule)
}

fn event_text(facts: &EventFacts, event: Option<&Value>) -> String {
    let kind = facts.kind;
    let pairs: Vec<_> = event
        .map(|e| rules::event_fields(e).collect())
        .unwrap_or_default();
    let fields = Fields(&pairs);
    if event.is_some()
        && let Some(text) = defender_change_text(kind, fields)
    {
        return text;
    }
    // An alert shows the event's own fields, so its R5 threat, which is
    // built from them, would only repeat them in a coded form.
    let mut text = event_headline(kind, &facts.channel, &facts.provider, facts.id, None);
    // Only validated events get stored facts, so a missing body entry here
    // indicates an inconsistency in the stored record.
    let Some(event) = event else {
        text.push_str(", stored event details unavailable");
        return text;
    };
    if matches!(
        kind,
        Kind::Logon | Kind::ProgramLogon | Kind::LogonUnexpected
    ) {
        text.push_str(&logon_text(event, kind, facts.id, fields));
    }
    if kind == Kind::Unrecognised {
        append_unrecognised_details(&mut text, event, fields);
    }
    if kind == Kind::AsrBlock {
        text.push_str(&asr_block(fields));
        return text;
    }
    if is_linux(kind) {
        linux_details(&mut text, kind, &facts.channel, event);
        return text;
    }
    // These events can reject repeated fields when building the threat.
    // Report a repetition explicitly instead of presenting its first
    // value as the event's sole reading.
    let mark_repeated = matches!(
        kind,
        Kind::FileBurst
            | Kind::DefenderWeakened
            | Kind::DefenderChanged
            | Kind::DefenderChangeUnreadable
            | Kind::TamperBlocked
            | Kind::AuditPolicyChanged
            | Kind::FirewallChanged
            | Kind::FirewallReplaced
            | Kind::IpBanRuleChanged
    );
    // A readable report leads with what it counted and within what window.
    if kind == Kind::FileBurst
        && let Some(what) = crate::sysmon::burst_text(fields)
    {
        text.push_str(&format!(", {what}"));
    }
    let of_firewall = matches!(
        kind,
        Kind::FirewallChanged | Kind::FirewallReplaced | Kind::IpBanRuleChanged
    );
    let firewall = FirewallOperation::from_id(facts.id).filter(|_| of_firewall);
    let names: &[&str] = if of_firewall {
        match firewall {
            Some(FirewallOperation::Profile) => &[
                "Profiles",
                "SettingType",
                "SettingValue",
                "SettingValueString",
                "ModifyingUser",
                "ModifyingApplication",
            ],
            Some(FirewallOperation::Global) => &settings::GLOBAL_FIELDS,
            Some(FirewallOperation::AllDeleted) => &settings::STORE_FIELDS,
            Some(FirewallOperation::Reset) => &settings::RESET_FIELDS,
            Some(FirewallOperation::Rule(_)) => {
                append_firewall_rule(&mut text, facts.id, fields);
                return text;
            }
            None => &[],
        }
    } else if kind == Kind::Logon && logins::by_program(fields) {
        // Not folded, for a field in doubt, but a program's all the same.
        PROGRAM_LOGON
    } else {
        shown_fields(kind, facts.id)
    };
    for name in names {
        let value = if mark_repeated {
            match fields.one(name) {
                Ok(value) => Some(value),
                Err(DefectReason::Repeated) => {
                    text.push_str(&format!(", {name} repeated"));
                    None
                }
                Err(_) => None,
            }
        } else {
            fields.first(name)
        };
        if let Some(value) = value {
            text.push_str(&format!(", {name} {}", shown_field(kind, name, value)));
            if let Some(word) = firewall.and_then(|o| o.number_name(name, value)) {
                text.push_str(&format!(" ({word})"));
            }
        }
    }
    text
}

/// A Defender 5007 judged weakened or changed, as one line (kvakk#8): what
/// kind of change, the setting below Defender's root (or its policy root),
/// its new value and what it was. The raw sides stay in the store. `None`
/// for any other kind, or for sides that do not read one way, which then
/// show raw like an unreadable change.
fn defender_change_text(kind: Kind, fields: Fields<'_>) -> Option<String> {
    use settings::{DataKind, Side};
    let weakened = match kind {
        Kind::DefenderWeakened => true,
        Kind::DefenderChanged => false,
        _ => return None,
    };
    let old_raw = fields.one("Old Value").ok()?;
    let new_raw = fields.one("New Value").ok()?;
    let (old, old_kind) = settings::display_side(old_raw)?;
    let (new, new_kind) = settings::display_side(new_raw)?;
    let value = |d: &str, kind| {
        if d.is_empty() {
            "empty".to_owned()
        } else if kind == DataKind::Setting
            && let Some(n) = numbers::registry_number(d)
        {
            n.to_string()
        } else {
            plain(d)
        }
    };
    let setting = |k: &str| {
        let (scope, short) = settings::short_key(k);
        format!("{scope}{}", plain(short))
    };
    let was = |key: &str| match old {
        Side::Pair(k, _) if old_kind == DataKind::Entry => format!("was {}", setting(k)),
        Side::Pair(k, d) => {
            let before = value(d, old_kind);
            match settings::form(k, key) {
                settings::Form::Same | settings::Form::NewDefault => format!("was {before}"),
                settings::Form::OldDefault => format!("was {before}, the default"),
                settings::Form::Other => format!("was {} = {before}", setting(k)),
            }
        }
        Side::Empty => "new".to_owned(),
    };
    let act = if weakened {
        "; check who changed it"
    } else {
        ""
    };
    Some(match new {
        Side::Empty => {
            let Side::Pair(key, data) = old else {
                return None;
            };
            let what = if weakened {
                "Defender protective setting removed"
            } else {
                "Defender setting removed"
            };
            if old_kind == DataKind::Entry {
                format!("{what}: {}{act}", setting(key))
            } else {
                format!(
                    "{what}: {} (was {}){act}",
                    setting(key),
                    value(data, old_kind)
                )
            }
        }
        Side::Pair(key, data) => {
            let relation = match old {
                Side::Pair(k, _) => Some(settings::form(k, key)),
                Side::Empty => None,
            };
            // A flip between the full and default forms does not prove an addition.
            let flipped = matches!(
                relation,
                Some(settings::Form::OldDefault | settings::Form::NewDefault)
            );
            let what = match new_kind {
                DataKind::Setting if weakened => "Defender protection weakened",
                DataKind::Setting => "Defender setting changed",
                _ if weakened && !flipped => "Defender exclusion added",
                _ => "Defender exclusion changed",
            };
            if new_kind == DataKind::Entry {
                // The key names the entry. Neither placeholder describes it.
                if relation == Some(settings::Form::Other) {
                    format!("{what}: {} ({}){act}", setting(key), was(key))
                } else {
                    format!("{what}: {}{act}", setting(key))
                }
            } else {
                format!(
                    "{what}: {} = {} ({}){act}",
                    setting(key),
                    value(data, new_kind),
                    was(key)
                )
            }
        }
    })
}

/// A rule event as one short line (kvakk#11): the rule by its name, how an
/// add or a change left it ([`firewall_rule_state`]), what
/// it lets through (program, local ports, remote addresses) and who wrote
/// it. The R5 threat still hashes every property, so a change to one this
/// line leaves out is still a new alert; the store keeps them all. Each
/// field shows once: a repeated one is named as repeated, and its value is
/// in the store. `RuleId` shows only where the name cannot stand for it.
fn append_firewall_rule(text: &mut String, id: u64, fields: Fields<'_>) {
    let mut part = |label: &str, name: &str| firewall_part(text, fields, label, name);
    if !part("", "RuleName") {
        part("rule ", "RuleId");
    }
    text.push_str(&firewall_rule_state(id, fields));
    let mut part = |label: &str, name: &str| firewall_part(text, fields, label, name);
    part("program ", "ApplicationPath");
    part("ports ", "LocalPorts");
    part("remote ", "RemoteAddresses");
    part("by ", "ModifyingApplication");
    part("as ", "ModifyingUser");
}

/// One field of a rule event's line, if it has a value; whether it showed
/// one.
fn firewall_part(text: &mut String, fields: Fields<'_>, label: &str, name: &str) -> bool {
    match fields.one(name) {
        Ok("") | Err(DefectReason::Missing | DefectReason::Invalid) => false,
        Ok(value) => {
            text.push_str(&format!(", {label}{}", named(value)));
            true
        }
        Err(DefectReason::Repeated) => {
            text.push_str(&format!(", {name} repeated"));
            false
        }
    }
}

/// How an add or a change left the rule (kvakk#63): enabled or disabled, its
/// direction and its action. The event does not say what the rule was, so
/// "left disabled" claims no more than that. A value Windows is not known to
/// write shows as it is; that `Active` is missing is said, since the reader
/// asks for it first. Nothing for a delete, which reports none of them.
fn firewall_rule_state(id: u64, fields: Fields<'_>) -> String {
    let left = match FirewallOperation::from_id(id) {
        Some(FirewallOperation::Rule(RuleOperation::Added)) => "",
        Some(FirewallOperation::Rule(RuleOperation::Changed)) => "left ",
        _ => return String::new(),
    };
    let word = |name: &str, known: &[(&str, &str)]| match fields.one(name) {
        Ok(value) => Some(known.iter().find(|(v, _)| *v == value).map_or_else(
            || {
                format!(
                    "{name} {}",
                    if value.is_empty() {
                        "empty".to_owned()
                    } else {
                        named(value)
                    }
                )
            },
            |(_, word)| (*word).to_owned(),
        )),
        Err(DefectReason::Repeated) => Some(format!("{name} repeated")),
        Err(_) => None,
    };
    let enabled = word("Active", &[("0", "disabled"), ("1", "enabled")]).map_or_else(
        || "enabled or not is not said".to_owned(),
        |state| format!("{left}{state}"),
    );
    let direction = word("Direction", &[("1", "inbound"), ("2", "outbound")]);
    let action = word(
        "Action",
        &[
            (settings::ALLOW, "allow"),
            (settings::BLOCK, "block"),
            (settings::ALLOW_BYPASS, "allow with block override"),
        ],
    );
    [Some(enabled), direction, action]
        .into_iter()
        .flatten()
        .map(|part| format!(", {part}"))
        .collect()
}

/// An unknown event has no reviewed schema, so nothing of its content is
/// shown: no rendered message, no field name or value, since any of them
/// may carry a command line or a secret. Only where to find it: the
/// Windows record ID, the event's own time and how many fields it has.
/// Content validated both before the event was stored, so a missing one
/// is simply left out.
fn append_unrecognised_details(text: &mut String, event: &Value, fields: Fields<'_>) {
    if let Some(record) = event.get("record").and_then(Value::as_u64) {
        text.push_str(&format!(", record {record}"));
    }
    if let Some(t) = event.get("time").and_then(Value::as_str) {
        text.push_str(&format!(", at {}", shown(t)));
    }
    text.push_str(&format!(
        ", {}",
        counted(
            u64::try_from(fields.0.len()).unwrap_or(u64::MAX),
            "field",
            "fields"
        )
    ));
}

const fn is_linux(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::ZfsFault
            | Kind::ZfsRoutine
            | Kind::SmartFailing
            | Kind::SmartWarning
            | Kind::SmartTest
            | Kind::LinuxUnrecognised
    )
}

/// A Linux event's own fields, by its source: the pool, vdev and its new
/// state for ZED (a missing state said as unknown, since a vdev changed
/// to something the hook did not name), the device and smartd's message
/// for smartd. A source kvakk does not know has no reviewed schema, so only
/// its time is shown, as for an unknown Windows event.
fn linux_details(text: &mut String, kind: Kind, source: &str, event: &Value) {
    let field = |name: &str| {
        event
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let mut part = |label: &str, name: &str| {
        if let Some(v) = field(name) {
            text.push_str(&format!(", {label}{}", unquoted_head(v, SHOWN)));
        }
    };
    match source {
        crate::linux::ZED if kind != Kind::LinuxUnrecognised => {
            part("pool ", "pool");
            part("vdev ", "vdev_path");
            if field("class") == Some("resource.fs.zfs.statechange")
                && field("vdev_state").is_none()
            {
                text.push_str(", new state unknown");
            } else {
                part("state ", "vdev_state");
            }
        }
        crate::linux::SMARTD if kind != Kind::LinuxUnrecognised => {
            part("device ", "device");
            if let Some(m) = field("message") {
                text.push_str(&format!(": {}", shown(m)));
            }
        }
        _ => {}
    }
    if let Some(t) = field("time") {
        text.push_str(&format!(", at {}", shown(t)));
    }
}

/// A shown field's value. A 4719's changes also appear in words. A long
/// 5007 side shows the end of its key and the start of its data, cut where
/// classification cuts it; a side that cuts no one way is shown as is.
fn shown_field(kind: Kind, name: &str, value: &str) -> String {
    match (kind, name) {
        // A process command line can contain credentials in arbitrary
        // arguments. Keep the field's presence visible without its value.
        (Kind::ProcessStart, "CommandLine") => String::from("redacted"),
        (Kind::AuditPolicyChanged, "AuditPolicyChanges") => {
            format!(
                "{} ({})",
                shown(value),
                shown(&settings::audit_words(value))
            )
        }
        (
            Kind::DefenderWeakened | Kind::DefenderChanged | Kind::DefenderChangeUnreadable,
            "Old Value" | "New Value",
        ) if value.chars().count() > SHOWN => match settings::side(value) {
            Some(settings::Side::Pair(key, data)) => {
                format!("{} = {}", shown_tail(key), shown(data))
            }
            _ => shown(value),
        },
        // Cut from the start: a program is named by its path's end.
        (Kind::Logon | Kind::ProgramLogon, "ProcessName") => plain(value),
        // Logon and firewall values read as Windows writes them (kvakk#11):
        // an account `DOMAIN\user`, a program's path.
        (
            Kind::Logon
            | Kind::ProgramLogon
            | Kind::LogonUnexpected
            | Kind::FirewallChanged
            | Kind::FirewallReplaced
            | Kind::IpBanRuleChanged,
            _,
        ) => named(value),
        _ => shown(value),
    }
}

fn shown_tail(value: &str) -> String {
    match value.char_indices().rev().nth(SHOWN) {
        // The index follows a char, so `get` always succeeds.
        Some((i, c)) => format!(
            "...{}",
            quoted(value.get(i + c.len_utf8()..).unwrap_or(value))
        ),
        None => quoted(value),
    }
}

fn description(kind: Kind, channel: &str, provider: &str, id: u64) -> &'static str {
    match kind {
        Kind::LogonUnexpected => "logon the sender should not have sent",
        Kind::DefenderWeakened => "Defender protective setting weakened or exclusion added",
        Kind::DefenderChanged => "Defender setting changed",
        Kind::DefenderChangeUnreadable => "Defender setting changed, unreadable",
        Kind::FirewallChanged | Kind::IpBanRuleChanged => {
            FirewallOperation::from_id(id).map_or(label_one(kind), FirewallOperation::description)
        }
        Kind::FirewallReplaced => {
            "firewall rule deleted and one of its name added, what the old one did is not known"
        }
        Kind::Logon if id == RECONNECT => "session reconnected",
        Kind::Logon => "interactive logon",
        Kind::LogTailLost => "a power loss or crash likely took a log's last records",
        Kind::LogonExcluded
        | Kind::LinkedLogon
        | Kind::ProgramLogon
        | Kind::Unrecognised
        | Kind::IpBanBlockRule
        | Kind::DefenderBookkeeping
        | Kind::DefenderPlatformUpdate
        | Kind::IpBanRewrite
        | Kind::WindowsSessionRule
        | Kind::EdgeMdnsRule
        | Kind::BrowserUpdaterRule
        | Kind::AuditPolicyAdded
        | Kind::PackageRule
        | Kind::PackageRuleDeleted
        | Kind::OfficeRule
        | Kind::DefenderStrengthened
        | Kind::DefenderFirewallRule
        | Kind::DefenderUpdateFlag
        | Kind::DefenderUpdateFlagHeld
        | Kind::CollectionGapHeld
        | Kind::StaffLogon
        | Kind::KnownLogon
        | Kind::KnownUnlock
        | Kind::Unlock
        | Kind::KnownProcess
        | Kind::KnownLsassAccess
        | Kind::FirewallNarrowed
        | Kind::FirewallRestored
        | Kind::FirewallDeleteHeld
        | Kind::FirewallUndone
        | Kind::SqlServerStopHeld
        | Kind::SqlServerRestarted
        | Kind::SqlServerShutdown
        | Kind::SqlServerRunning
        | Kind::FirewallNetworkProfile
        | Kind::ZfsFault
        | Kind::ZfsRoutine
        | Kind::SmartFailing
        | Kind::SmartWarning
        | Kind::SmartTest
        | Kind::LinuxUnrecognised => label_one(kind),
        Kind::DefenderThreat
        | Kind::ProtectionDisabled
        | Kind::LogCleared
        | Kind::CollectionGap
        | Kind::AsrBlock
        | Kind::ProcessStart
        | Kind::FileDrop
        | Kind::FileBurst
        | Kind::SqlServerStopped
        | Kind::SqlStopCheckFailed
        | Kind::TamperBlocked
        | Kind::AuditPolicyChanged => {
            // Use the stored kind if the source and ID disagree with it.
            rules::fixed_event(channel, provider, id)
                .filter(|&(recognised, _)| recognised == kind)
                .map_or(label_one(kind), |(_, description)| description)
        }
    }
}

/// Display policy: how many repeated `TargetUserName` values a logon alert
/// lists (`reference/protocol.md`, "Logons").
const USERS: usize = 3;

/// A logon's type, its account (every value, if the name repeats, up to
/// [`USERS`]) and the event's own time, since the message's is arrival.
fn logon_text(event: &Value, kind: Kind, id: u64, fields: Fields<'_>) -> String {
    let mut text = String::new();
    // A 4778 (a session reconnected) has no logon type and names its
    // account `AccountName`.
    let account = if id == RECONNECT {
        "AccountName"
    } else {
        let program = logins::by_program(fields);
        if program && kind == Kind::Logon {
            text.push_str(" requested by a program");
        }
        if let Ok(t) = fields.one("LogonType") {
            let word = match t {
                // Not "console": nothing says anyone is at the screen.
                "2" if program => None,
                logins::UNLOCK => Some("unlock or reconnect"),
                _ => Some(logins::type_word(t).unwrap_or("other")),
            };
            if let Some(word) = word {
                text.push_str(&format!(", {word}"));
            }
            text.push_str(&format!(" (LogonType {})", named(t)));
        }
        "TargetUserName"
    };
    let mut users = fields.all(account);
    for u in users.by_ref().take(USERS) {
        text.push_str(&format!(", {account} {}", named(u)));
    }
    let more = users.count();
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    if let Some(t) = event.get("time").and_then(Value::as_str) {
        text.push_str(&format!(", at {}", named(t)));
    }
    text
}

/// A silence alert's text; `at` is the silence frame's arrival.
pub(crate) fn silence_text(s: &Silence, at: Ticks) -> String {
    let since = s.since;
    // A client's long absence is measured in days, a server's silence in
    // minutes.
    let (word, elapsed) = match s.class {
        Class::Server => ("silent", age_text(at.abs_diff(since))),
        Class::Client => ("absent", days_text(at.abs_diff(since))),
    };
    let mut text = if at < since {
        let what = if s.heard {
            "the host's last fresh heartbeat"
        } else {
            "kvakk began watching the host"
        };
        format!(
            "{word}: at detection, kvakk's clock read {elapsed} before {what}; it was set back, and how long the host has been quiet is unknown"
        )
    } else if s.heard {
        format!(
            "{word}: at detection, the last fresh heartbeat was {elapsed} earlier by kvakk's clock"
        )
    } else {
        format!(
            "{word}: no fresh heartbeat since watching began, {elapsed} before detection by kvakk's clock"
        )
    };
    let e = &s.evidence;
    if e.late > 0 {
        let threshold = duration_text(crate::ledger::FRESH.unsigned_abs());
        text.push_str(&format!(
            "; {} arrived with `sent` over {threshold} from arrival",
            counted(u64::from(e.late), "heartbeat", "heartbeats")
        ));
        if let Some(o) = e.offset {
            let dir = if o < 0 { "behind" } else { "ahead of" };
            text.push_str(&format!(
                ", the latest {} {dir} its arrival",
                seconds_text(o.unsigned_abs())
            ));
        }
    }
    if e.other > 0 {
        text.push_str(&format!(
            "; {} arrived with a reused id or content breaking the contract",
            counted(u64::from(e.other), "heartbeat", "heartbeats")
        ));
    }
    // `started` is captured for the process that commits this silence. When
    // it falls after the host's baseline, that is useful evidence kvakk
    // restarted during the silence. The comparison uses the stored detection
    // time, including on replay. A never-fresh host's text names the stored
    // watch baseline; late or faulty arrivals since it are included above.
    if s.started > since && at >= s.started {
        text.push_str(&format!(
            "; kvakk itself started {} before detection by its clock",
            age_text(at.abs_diff(s.started))
        ));
    }
    text
}

/// A count and its label, singular for one.
fn counted(count: u64, singular: &str, plural: &str) -> String {
    let label = if count == 1 { singular } else { plural };
    format!("{count} {label}")
}

/// A descriptive age (how long a host has been silent, how long ago kvakk
/// started) in minutes and whole seconds: the owner reads it on a phone,
/// and the store keeps the exact ticks. A dropped fraction is said as
/// `over`, so the text stays true at a strict cutoff: the first silence
/// one tick past 15 minutes reads `over 15 minutes`, never `15 minutes`.
fn age_text(ticks: u64) -> String {
    let minutes = ticks / MINUTE.unsigned_abs();
    let (seconds, fraction) = split_tick_duration(ticks % MINUTE.unsigned_abs());
    if minutes == 0 && seconds == 0 && fraction > 0 {
        return "less than a second".to_owned();
    }
    let whole = minutes_and_seconds(minutes, counted(seconds, "second", "seconds"), seconds);
    if fraction > 0 {
        format!("over {whole}")
    } else {
        whole
    }
}

/// A long age (a client's absence) in whole days, said as `over` when a
/// part of a day is dropped, and as [`age_text`] below a day.
fn days_text(ticks: u64) -> String {
    let day = crate::time::TICKS_PER_DAY.unsigned_abs();
    let days = ticks / day;
    if days == 0 {
        return age_text(ticks);
    }
    let whole = counted(days, "day", "days");
    if !ticks.is_multiple_of(day) {
        format!("over {whole}")
    } else {
        whole
    }
}

/// A rule value or a bound (the freshness limit, an R5 window's span),
/// exact to the tick: flooring a bound would strengthen the claim made
/// with it.
fn duration_text(ticks: u64) -> String {
    let minutes = ticks / MINUTE.unsigned_abs();
    let rest = ticks % MINUTE.unsigned_abs();
    minutes_and_seconds(minutes, seconds_text(rest), rest)
}

/// `minutes` with `seconds` after it, leaving out whichever part is zero
/// (`rest` is the seconds part's size); zero minutes is the seconds alone.
fn minutes_and_seconds(minutes: u64, seconds: String, rest: u64) -> String {
    if minutes == 0 {
        return seconds;
    }
    let minutes = counted(minutes, "minute", "minutes");
    if rest == 0 {
        minutes
    } else {
        format!("{minutes} {seconds}")
    }
}

/// Seconds exact to the tick, for a clock offset, where a fraction can
/// decide which side of the contract's two minutes a heartbeat fell.
fn seconds_text(ticks: u64) -> String {
    let (seconds, fraction) = split_tick_duration(ticks);
    if fraction == 0 {
        counted(seconds, "second", "seconds")
    } else {
        let fraction = format!("{fraction:07}");
        let fraction = fraction.trim_end_matches('0');
        format!("{seconds}.{fraction} seconds")
    }
}

/// A publication's title: `title`, with its part count when cut in several.
pub(crate) fn part(title: &str, i: usize, of: usize) -> String {
    if of > 1 {
        format!("{title} ({} of {of})", i + 1)
    } else {
        title.to_owned()
    }
}

/// A principal's name as the phone shows it; `name` spells a host key.
pub(crate) fn who(subject: &Principal, name: &impl Fn(&str) -> String) -> String {
    match subject {
        Principal::Host(h) => name(h),
        Principal::Ntfy => "ntfy".to_owned(),
        // A stable ID is checked to be plain ASCII when read.
        Principal::Node(id) => format!("tailnet node {id}"),
        Principal::Address(ip) => format!("tailnet peer {ip}"),
        // A machine key follows the host-name grammar when read.
        Principal::Machine(key) => format!("machine {key}"),
    }
}

/// A note's title: the machine's name behind `note from`, so no note can
/// pass for one of kvakk's own titles, which begin with a host's name (a
/// label, never with a space) or a refused principal's (`machine <name>:
/// critical` for a machine's own path refusal); then the note's own title.
/// Ingest takes no character in it that [`noted`] would escape; it is
/// escaped all the same.
pub(crate) fn note_title(name: &str, title: Option<&str>) -> String {
    match title {
        Some(t) => format!(
            "note from {name}: {}",
            t.chars().map(noted).collect::<String>()
        ),
        None => format!("note from {name}"),
    }
}

/// A note's message as its sender wrote it: ingest takes no character
/// [`noted`] would escape but a newline or a tab, which are kept, so it
/// is published as received; any other is escaped all the same.
pub(crate) fn note_message(message: &str) -> String {
    message
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\t') {
                c.to_string()
            } else {
                noted(c)
            }
        })
        .collect()
}

/// One character of a note: only a control or line-separating one is
/// escaped. A note is its sender's own prose, published as written, and an
/// emoji in it can hold characters [`unquoted`] escapes.
fn noted(c: char) -> String {
    if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
        c.escape_default().collect()
    } else {
        c.to_string()
    }
}

/// The title of a group of alerts about `who`, by its worst severity.
pub(crate) fn group_title(who: &str, worst: Severity) -> String {
    format!("{who}: {}", severity_word(worst))
}

/// The title of a logon's own publication.
pub(crate) fn logon_title(who: &str) -> String {
    format!("{who}: logon")
}

/// A digest as publications: per host its title and lines, then kvakk's
/// own, each with the host key it is about (empty for kvakk's). `at` is
/// the digest frame's arrival; `name` spells a host key.
pub(crate) fn digest(
    d: &Digest,
    at: Ticks,
    name: &impl Fn(&str) -> String,
) -> Vec<(Option<String>, String, Vec<String>)> {
    let mut out: Vec<(Option<String>, String, Vec<String>)> = d
        .hosts
        .iter()
        .map(|h| {
            let title = format!("kvakk daily digest: {}", name(&h.host));
            (Some(h.host.clone()), title, host_lines(h, at))
        })
        .collect();
    let mut own = vec![format!(
        "new alerting events counted by arrival from {} to {}",
        time::show(digest::previous_slot(d.slot)),
        time::show(d.slot)
    )];
    own.push(format!(
        "{} without a known token on the public listener since {} (a restart of kvakk starts this count again)",
        counted(d.unauthorized, "request", "requests"),
        time::show(d.unauthorized_since)
    ));
    if d.skipped > 0 {
        own.push(format!(
            "no digest was recorded for the {} before this one",
            counted(u64::from(d.skipped), "daily slot", "daily slots")
        ));
    }
    out.push((None, "kvakk daily digest".to_owned(), own));
    out
}

fn host_lines(h: &HostDigest, at: Ticks) -> Vec<String> {
    // Counted kinds are routine: they keep their counts but do not break
    // all quiet (kvakk#11). The stored kind's disposition decides, so an
    // alerting event held back by R5 still does. So does an alert not
    // cleared that current state does not show.
    let owed = !h.uncleared.is_empty() || h.more_uncleared > 0;
    let quiet = !h.silent
        && !owed
        && h.state.as_ref().is_some_and(Vec::is_empty)
        && h.events
            .iter()
            .all(|(k, _)| k.disposition() == Disposition::Count);
    // What the client filter counted (requirements, point 17) never breaks
    // it either: it is kept apart from `events`.
    let client = h.class == Class::Client;
    // The overview is one fact per line, fragments like alert lines, with
    // no host name (the title has it). It stays one digest slot, so a
    // digest's parts and their ids hold the same lines whatever its wording.
    let mut head = Vec::new();
    if client {
        head.push("client".to_owned());
    }
    if quiet {
        head.push("all quiet".to_owned());
    }
    head.push(match h.last_fresh {
        Some(t) => format!("last fresh heartbeat {}", time::show(t)),
        None => "no fresh heartbeat on record".to_owned(),
    });
    if h.silent {
        head.push(if client { "ABSENT" } else { "SILENT" }.to_owned());
    }
    match &h.state {
        None => head.push("no current state".to_owned()),
        Some(f) if f.is_empty() => {
            if owed {
                head.push("no findings in the current heartbeat".to_owned());
            } else if !quiet {
                head.push("state ok".to_owned());
            }
        }
        Some(f) => {
            let parts: Vec<String> = f.iter().map(|x| finding_text(x, at)).collect();
            head.push(format!("state: {}", parts.join("; ")));
        }
    }
    // A platform update is named by its version rather than counted; the
    // routine changes around it stay one count.
    // Defender's own firewall rule rewrites go with the update line
    // (kvakk#13), as a count for the window, not claimed for a version, and
    // so does the network sensor flag Defender sets while updating
    // (kvakk#15).
    let versioned = !h.updates.is_empty();
    let beside_update = |k: Kind| {
        matches!(
            k,
            Kind::DefenderPlatformUpdate | Kind::DefenderFirewallRule | Kind::DefenderUpdateFlag
        )
    };
    if versioned {
        let versions: Vec<String> = h.updates.iter().map(String::as_str).map(plain).collect();
        let extras: Vec<String> = h
            .events
            .iter()
            .filter(|(k, _)| matches!(k, Kind::DefenderFirewallRule | Kind::DefenderUpdateFlag))
            .map(|(k, n)| counted(u64::from(*n), label_one(*k), label(*k)))
            .collect();
        let extras = if extras.is_empty() {
            String::new()
        } else {
            format!(", and {}", extras.join(", "))
        };
        head.push(format!(
            "Defender updated to {}{extras}",
            versions.join(", ")
        ));
    }
    let parts: Vec<String> = h
        .events
        .iter()
        .filter(|(k, _)| !(versioned && beside_update(*k)))
        .map(|(k, n)| counted(u64::from(*n), label_one(*k), label(*k)))
        .collect();
    if !parts.is_empty() {
        head.push(format!("received {}", parts.join(", ")));
    }
    head.extend(client_counts(h));
    head.extend(routine_counts(h));
    let mut lines = vec![head.join("\n")];
    lines.extend(uncleared_lines(h));
    lines.extend(staff_line(h));
    // A line each, whole: a label can be long and its end tells it from
    // another, and a line is cut at the publication's byte bound.
    lines.extend(
        h.known
            .iter()
            .map(|k| format!("known logon: {} {}", visible(&k.account), logon_counts(k))),
    );
    lines.extend(gaps_line(h));
    lines.extend(lag_line(&h.lag));
    lines.extend(clear_lines(h));
    lines.extend(audit_lines(h));
    lines.extend(strengthened_lines(h));
    lines.extend(lsass_lines(h));
    lines
}

/// Each log clear the digest lists, then the count beyond them.
fn clear_lines(h: &HostDigest) -> Vec<String> {
    let mut lines = Vec::new();
    for c in &h.clears {
        let mut line = format!("log cleared ({}) received {}", c.id, time::show(c.arrival));
        for (label, v) in [
            ("SubjectUserName", &c.user),
            ("Channel", &c.channel),
            ("BackupPath", &c.backup),
        ] {
            if let Some(v) = v {
                line.push_str(&format!(", {label} {}", shown(v)));
            }
        }
        lines.push(line);
    }
    if h.more_clears > 0 {
        let more = counted(u64::from(h.more_clears), "more log", "more logs");
        lines.push(format!("and {more} cleared"));
    }
    lines
}

/// Each alert not cleared that the host's current state does not show, in the
/// words a summary or a clearing has for it, then the count beyond them. A
/// pool has its `guid` beside the name the alert gave it, since another pool
/// can have that name by now.
fn uncleared_lines(h: &HostDigest) -> Vec<String> {
    let subject = Principal::Host(h.host.clone());
    let mut lines: Vec<String> = h
        .uncleared
        .iter()
        .map(|u| {
            let what = match (&u.what, &u.pool) {
                (What::Resource { rule, resource, .. }, Some(name)) => format!(
                    "pool {} (guid {}) {}",
                    named(name),
                    named(resource),
                    headline(*rule)
                ),
                (what, _) => key_text(&subject, what),
            };
            format!("alerted {} and not cleared: {what}", time::show(u.since))
        })
        .collect();
    if h.more_uncleared > 0 {
        let more = counted(u64::from(h.more_uncleared), "more alert", "more alerts");
        lines.push(format!("and {more} not cleared"));
    }
    lines
}

/// Each known program's blocked attempts to open LSASS (kvakk#56), whole as
/// known logons are, then the count beyond them.
fn lsass_lines(h: &HostDigest) -> Vec<String> {
    let mut lines: Vec<String> = h
        .lsass
        .iter()
        .map(|row| {
            let access = lsass_access(&row.access).unwrap_or_else(|| shown(&row.access));
            format!(
                "known LSASS access blocked ({}): {access}",
                counted(u64::from(row.count), "time", "times")
            )
        })
        .collect();
    if h.more_lsass > 0 {
        let more = counted(u64::from(h.more_lsass), "more attempt", "more attempts");
        lines.push(format!("and {more} by known programs to open LSASS"));
    }
    lines
}

/// Each strengthened Defender setting the digest lists (kvakk#43), as an
/// R5 summary names a 5007's, with how many events set it, then the count
/// beyond them. What Defender logged, never a claim about effective policy.
fn strengthened_lines(h: &HostDigest) -> Vec<String> {
    let mut lines: Vec<String> = h
        .strengthened
        .iter()
        .map(|s| {
            let (scope, short) = settings::short_key(&s.setting);
            format!(
                "Defender setting strengthened ({}): {scope}{}",
                counted(u64::from(s.count), "time", "times"),
                plain(short)
            )
        })
        .collect();
    if h.more_strengthened > 0 {
        let more = counted(u64::from(h.more_strengthened), "more event", "more events");
        lines.push(format!("and {more} strengthening Defender settings"));
    }
    lines
}

/// The host's class rises and queue drains in the window, if any. Neither
/// breaks all quiet: a rise judges the host more strictly, and a drain is
/// a queue back at zero by the next current heartbeat (kvakk#25).
fn routine_counts(h: &HostDigest) -> Vec<String> {
    let mut out = Vec::new();
    if h.rises > 0 {
        out.push(format!(
            "class rose ({}), now {}",
            counted(u64::from(h.rises), "time", "times"),
            class_name(h.class)
        ));
    }
    if h.drains > 0 {
        out.push(format!(
            "sender queue back at zero by the next current heartbeat ({})",
            counted(u64::from(h.drains), "time", "times")
        ));
    }
    out
}

/// Each audit policy addition the digest lists (kvakk#20), then the count
/// beyond them.
fn audit_lines(h: &HostDigest) -> Vec<String> {
    let mut lines: Vec<String> = h
        .audits
        .iter()
        .map(|a| {
            format!(
                "audit policy added received {}, SubjectDomainName {}, SubjectUserName {}, \
                 SubcategoryGuid {}, AuditPolicyChanges {} ({})",
                time::show(a.arrival),
                shown(&a.domain),
                shown(&a.user),
                shown(&a.subcategory),
                shown(&a.changes),
                shown(&settings::audit_words(&a.changes))
            )
        })
        .collect();
    if h.more_audits > 0 {
        let more = counted(u64::from(h.more_audits), "more addition", "more additions");
        lines.push(format!("and {more} to audit policy"));
    }
    lines
}

/// What the client filter counted in the window, if anything: events of
/// alerting kinds per kind, then warning state rules per opening. Routine,
/// like counted kinds.
fn client_counts(h: &HostDigest) -> Vec<String> {
    let mut out = Vec::new();
    if !h.quieted.is_empty() {
        let parts: Vec<String> = h
            .quieted
            .iter()
            .map(|(k, n)| counted(u64::from(*n), label_one(*k), label(*k)))
            .collect();
        out.push(format!("counted on a client: {}", parts.join(", ")));
    }
    if !h.openings.is_empty() {
        let parts: Vec<String> = h
            .openings
            .iter()
            .map(|(rule, n)| {
                format!(
                    "{} {}",
                    opening_text(*rule),
                    counted(u64::from(*n), "time", "times")
                )
            })
            .collect();
        out.push(format!("warnings opened on a client: {}", parts.join(", ")));
    }
    out
}

/// A warning state rule as a client's digest counts its openings: a
/// per-resource rule names what kind of resource it was about.
const fn opening_text(rule: StateRule) -> &'static str {
    match rule {
        StateRule::PoolFillWarning => "a pool at or above the warning fill level",
        StateRule::FilesystemFillWarning => "a filesystem at or above the warning fill level",
        StateRule::PoolUnhealthy => "a pool not ONLINE",
        StateRule::PoolFillCritical => "a pool at the critical fill level",
        StateRule::FilesystemFillCritical => "a filesystem at the critical fill level",
        StateRule::PoolFillUnread => "a pool without a fill reading",
        StateRule::FilesystemUnread => "a filesystem that could not be read",
        _ => headline(rule),
    }
}

/// Each staff account's logons and reconnects, if any staff logged on.
fn staff_line(h: &HostDigest) -> Option<String> {
    if h.staff.is_empty() {
        return None;
    }
    let rows: Vec<String> = h
        .staff
        .iter()
        .map(|s| format!("{} {}", named(&s.account), logon_counts(s)))
        .collect();
    Some(format!("staff: {}", rows.join("; ")))
}

/// A digest row's logons and reconnects, those it has.
fn logon_counts(row: &crate::record::StaffRow) -> String {
    let mut parts = Vec::new();
    if row.logons > 0 {
        parts.push(counted(u64::from(row.logons), "logon", "logons"));
    }
    if row.reconnects > 0 {
        parts.push(counted(
            u64::from(row.reconnects),
            "reconnect",
            "reconnects",
        ));
    }
    parts.join(", ")
}

/// The versions a host's current heartbeat reported below the newest in
/// the fleet (requirements, point 19), if any: routine, never breaking all
/// quiet. Names and versions are shown whole: their grammar keeps them
/// short and needing no escape.
fn lag_line(lag: &crate::lag::Lag) -> Option<String> {
    let mut parts = Vec::new();
    if let Some((name, b)) = &lag.reporter {
        parts.push(format!("reporter {name} {}, newest {}", b.own, b.newest));
    }
    if let Some(b) = &lag.tailscale {
        parts.push(format!("Tailscale {}, newest {}", b.own, b.newest));
    }
    (!parts.is_empty()).then(|| format!("versions behind the fleet: {}", parts.join("; ")))
}

/// Channels read again within the collection-gap grace (kvakk#13), if
/// any: routine, so they never break all quiet. The span is the sender's
/// own, from its first failure report to the read that ended it.
fn gaps_line(h: &HostDigest) -> Option<String> {
    if h.gaps.is_empty() && h.more_gaps == 0 {
        return None;
    }
    let mut rows: Vec<String> = h
        .gaps
        .iter()
        .map(|g| {
            let after = age_text(g.longest.unsigned_abs());
            if g.count == 1 {
                format!("{} readable again after {after}", shown(&g.channel))
            } else {
                format!(
                    "{} {} times, the longest readable again after {after}",
                    shown(&g.channel),
                    g.count
                )
            }
        })
        .collect();
    if h.more_gaps > 0 {
        rows.push(format!("{} more on other channels", h.more_gaps));
    }
    Some(format!("briefly unreadable: {}", rows.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        content::Finding,
        contract::channels::{
            DEFENDER_CHANNEL, DEFENDER_PROVIDER, FIREWALL_CHANNEL, FIREWALL_PROVIDER,
            SYSMON_CHANNEL, SYSMON_PROVIDER,
        },
        deadman::{Deadman, SILENT_AFTER},
        record::{AuditRow, Claim, Clear, Detail, Evidence, Held, Verdict},
        site::HostRules,
        time::{TICKS_PER_HOUR, ticks_from_seconds},
    };

    const M: Ticks = MINUTE;

    fn frame(record: Record) -> Frame {
        Frame {
            seq: 1,
            arrival: 0,
            record,
            dedup: Default::default(),
        }
    }

    #[test]
    fn content_occurrence_and_summary_name_the_route() {
        let post = Post {
            host: "qa".to_owned(),
            endpoint: Endpoint::Events,
            digest: [0; 32],
            outcome: Outcome::Accepted {
                id: "p1".to_owned(),
                reused: false,
                findings: vec![Finding {
                    problem: Problem::EventNotObject,
                    event: Some(0),
                }],
                detail: Box::new(Detail::Events(vec![Verdict::Malformed])),
            },
            body: Vec::new().into(),
            client: None,
            enrolled: None,
        };
        let f = frame(Record::Post(post));
        let occurrences = rules::occurrences(&f);
        let [o] = occurrences.as_slice() else {
            panic!("expected one content occurrence");
        };
        let Record::Post(p) = &f.record else {
            unreachable!()
        };
        assert_eq!(
            render(o, 0, Some(p)),
            "/v1/events: event 0: an event is not an object"
        );
        let Some(key) = &o.key else {
            panic!("expected a content key");
        };
        assert_eq!(
            key_text(key.subject(), key.what()),
            "/v1/events: an event is not an object"
        );
    }

    #[test]
    fn path_refusal_occurrence_shows_the_stored_path() {
        let f = frame(Record::PathRefused(
            Principal::Ntfy,
            Some("/other".to_owned()),
        ));
        let occurrences = rules::occurrences(&f);
        let [o] = occurrences.as_slice() else {
            panic!("expected one path refusal");
        };
        assert_eq!(
            render(o, 0, None),
            "the ntfy token was used on a path it may not use: \"/other\""
        );
        assert_eq!(o.key, Some(Key::new(Principal::Ntfy, What::PathRefused)));
    }

    #[test]
    fn host_refusal_occurrence_and_summary_name_the_route() {
        let f = frame(Record::HostRefused {
            host: "qa".to_owned(),
            endpoint: Endpoint::Heartbeat,
            claimed: Some(Claim {
                shown: "web".to_owned(),
                digest: [0; 32],
            }),
        });
        let occurrences = rules::occurrences(&f);
        let [o] = occurrences.as_slice() else {
            panic!("expected one host refusal");
        };
        assert_eq!(
            render(o, 0, None),
            "/v1/heartbeat: it posted for host \"web\""
        );
        let Some(key) = &o.key else {
            panic!("expected a host refusal key");
        };
        assert_eq!(
            key_text(key.subject(), key.what()),
            "/v1/heartbeat: it posted for another host"
        );
    }

    /// A refused peer is keyed and titled by its stable ID, its tailnet
    /// name escaped in the text.
    #[test]
    fn peer_refusal_names_the_node() {
        let node = Principal::Node("nAb1CNTRL".to_owned());
        let f = frame(Record::PeerRefused {
            peer: node.clone(),
            why: PeerRefusal::Unpinned,
            name: Some("box\".ts.net".to_owned()),
        });
        let occurrences = rules::occurrences(&f);
        let [o] = occurrences.as_slice() else {
            panic!("expected one peer refusal");
        };
        assert_eq!(o.severity, Severity::Critical);
        assert_eq!(o.key, Some(Key::new(node.clone(), What::PeerRefused)));
        let text = render(o, 0, None);
        assert!(
            text.starts_with("refused on the tailnet listener: a node no configured host pins"),
            "{text}"
        );
        assert!(text.ends_with(r#""box\".ts.net""#), "{text}");
        assert_eq!(who(&node, &|h| h.to_owned()), "tailnet node nAb1CNTRL");
    }

    /// A page says the grace elapsed, the watch was about to end, or the
    /// clock was set back, and each only where its times show it.
    #[test]
    fn a_page_tells_how_its_hold_ended() {
        let page = Page {
            key: Key::new(
                Principal::Host("qa".to_owned()),
                What::unreadable("Application".to_owned()).expect("gap key"),
            ),
            start: 100 * M,
            deadline: 110 * M,
            since: 0,
            count: 1,
            error: None,
        };
        for (arrival, told) in [
            (110 * M + 1, "not read again within 10 minutes"),
            (110 * M, UNWATCHED),
            (90 * M, UNWATCHED),
            (90 * M - 1, "kvakk's clock was set back"),
        ] {
            let text = page_text(&page, arrival);
            assert!(text.contains(told), "{arrival}: {text}");
        }
    }

    #[test]
    fn a_summary_states_its_stored_span() {
        let key = Key::new(Principal::Ntfy, What::PathRefused);
        let w = |start, deadline| Window {
            key: key.clone(),
            start,
            deadline,
            count: 2,
            next: None,
            last: None,
        };
        // As stored before kvakk#76: no word of when the last was.
        assert_eq!(
            window_text(&w(0, TICKS_PER_HOUR)),
            "2 more in the window (60 minutes): the ntfy token was used on a path it may not use"
        );
        assert_eq!(
            window_text(&Window {
                last: time::parse("2026-12-30T09:33:50Z"),
                ..w(0, TICKS_PER_HOUR)
            }),
            "2 more in the window (60 minutes), last received 2026-12-30 09:33 UTC: \
             the ntfy token was used on a path it may not use"
        );
        // A fractional stored span is shown exactly, never floored: a
        // floored bound would claim more than the count supports.
        assert!(
            window_text(&w(0, TICKS_PER_HOUR / 7200))
                .starts_with("2 more in the window (0.5 seconds):"),
            "{}",
            window_text(&w(0, TICKS_PER_HOUR / 7200))
        );
        // A stored window may span the tick range's ends.
        assert!(window_text(&w(Ticks::MIN, 0)).starts_with("2 more in the window ("));
    }

    #[test]
    fn a_clearing_counts_only_its_open_window() {
        let key = Key::new(
            Principal::Host("qa".to_owned()),
            What::State {
                rule: StateRule::RealtimeOff,
                live: true,
            },
        );
        let held = |count| Clearing {
            key: key.clone(),
            held: Some(Held {
                start: 0,
                deadline: TICKS_PER_HOUR,
                count,
            }),
        };
        assert_eq!(
            cleared_text(&held(2), None),
            "cleared in current state: real-time protection is off (2 more observations in this window)"
        );
        let plain = "cleared in current state: real-time protection is off";
        assert_eq!(cleared_text(&held(0), None), plain);
        let lapsed = Clearing {
            key: key.clone(),
            held: None,
        };
        assert_eq!(cleared_text(&lapsed, None), plain);
        let channel = Clearing {
            key: Key::new(
                Principal::Host("qa".to_owned()),
                What::unreadable("Application".to_owned()).expect("gap key"),
            ),
            held: Some(Held {
                start: 0,
                deadline: TICKS_PER_HOUR,
                count: 3,
            }),
        };
        assert_eq!(
            cleared_text(&channel, None),
            "readable again: \"Application\" (3 more observations in this window)"
        );
    }

    #[test]
    fn a_reported_mail_failure_reads_the_same_in_any_heartbeat() {
        for live in [true, false] {
            let what = What::State {
                rule: StateRule::MailSendReported,
                live,
            };
            assert_eq!(
                key_text(&Principal::Host("watch-01".to_owned()), &what),
                "the watcher reported a failed mail send"
            );
        }
    }

    #[test]
    fn an_unrecognised_event_shows_no_content() {
        let facts = EventFacts {
            identity: [0; 32],
            kind: Kind::Unrecognised,
            threat: Some("secret threat".to_owned()),
            channel: "Some/Log".to_owned(),
            provider: "P".to_owned(),
            id: 77,
        };
        let event: Value = serde_json::from_str(
            r#"{"record":48213,"time":"2026-12-10T20:14:03Z","message":"password hunter2",
                "fields":[["CommandLine","x -p hunter2"],["Threat Name","secret threat"]]}"#,
        )
        .unwrap_or_default();
        let text = event_text(&facts, Some(&event));
        assert_eq!(
            text,
            format!(
                "unrecognised event {} 77 from {}, record 48213, at {}, 2 fields",
                shown("Some/Log"),
                shown("P"),
                shown("2026-12-10T20:14:03Z")
            )
        );
        assert!(
            !text.contains("hunter2") && !text.contains("secret"),
            "{text}"
        );
    }

    #[test]
    fn an_unrecognised_event_has_no_threat() {
        let fields = [("Threat ID", "1"), ("Threat Name", "n")];
        let logins = HostRules::default();
        let (kind, threat) = rules::classify("Some/Log", "P", 77, &fields, &logins);
        assert_eq!((kind, threat), (Kind::Unrecognised, None));
    }

    #[test]
    fn stale_signatures_text_survives_extreme_ticks() {
        let f = StateFinding::SignaturesStale(Ticks::MIN);
        assert!(finding_text(&f, Ticks::MAX).starts_with("signatures are more than "));
        let f = StateFinding::SignaturesStale(0);
        assert_eq!(finding_text(&f, 3 * DAY), "signatures are 3 days old");
        assert_eq!(
            finding_text(&f, DAY + 1),
            "signatures are more than 1 day old"
        );
    }

    #[test]
    fn event_headline_survives_missing_body_details() {
        let facts = EventFacts {
            identity: [0; 32],
            kind: Kind::DefenderThreat,
            threat: None,
            channel: DEFENDER_CHANNEL.to_owned(),
            provider: DEFENDER_PROVIDER.to_owned(),
            id: 1118,
        };
        assert_eq!(
            event_text(&facts, None),
            "action against malware failed, stored event details unavailable"
        );
    }

    #[test]
    fn firewall_descriptions() {
        assert_eq!(
            description(
                Kind::FirewallChanged,
                FIREWALL_CHANNEL,
                FIREWALL_PROVIDER,
                2052
            ),
            "firewall rule deleted"
        );
        assert_eq!(
            description(
                Kind::FirewallChanged,
                FIREWALL_CHANNEL,
                FIREWALL_PROVIDER,
                2101
            ),
            "firewall change"
        );
    }

    #[test]
    fn a_firewall_profile_change_names_the_setting() {
        let event = serde_json::json!({
            "fields": [
                ["Profiles", "2"],
                ["SettingType", "1"],
                ["SettingValueSize", "4"],
                ["SettingValue", "00000000"],
                ["SettingValueString", "No"],
                ["Origin", "1"],
                ["ModifyingUser", "S-1-5-18"],
                ["ModifyingApplication", "C:\\Windows\\System32\\netsh.exe"],
                ["ErrorCode", "0"]
            ]
        });
        for id in [2003, 2082] {
            let facts = EventFacts {
                identity: [0; 32],
                kind: Kind::FirewallChanged,
                threat: None,
                channel: FIREWALL_CHANNEL.to_owned(),
                provider: FIREWALL_PROVIDER.to_owned(),
                id,
            };
            assert_eq!(
                event_text(&facts, Some(&event)),
                r"firewall profile setting changed, Profiles 2, SettingType 1, SettingValue 00000000, SettingValueString No, ModifyingUser S-1-5-18, ModifyingApplication C:\Windows\System32\netsh.exe"
            );
        }
    }

    /// An event about no one rule shows what it is about and who did it, and
    /// a summary keeps who did it.
    #[test]
    fn a_firewall_event_about_no_one_rule_says_what_and_who() {
        let by = [
            ("ModifyingUser", "S-1-5-21-1-2-3-500"),
            ("ModifyingApplication", r"C:\Windows\System32\netsh.exe"),
        ];
        let setting = [
            ("SettingType", "3"),
            ("SettingValueSize", "4"),
            ("SettingValue", "00000000"),
            ("SettingValueDisplay", "No"),
        ];
        for (id, first, expected) in [
            (
                2059,
                &[("Store Type", "2")][..],
                "all rules of a firewall store deleted, Store Type 2 (local)",
            ),
            (
                2033,
                &[("Store Type", "12")],
                "all rules of a firewall store deleted, Store Type 12",
            ),
            (2032, &[], "firewall reset to its defaults"),
            (
                2083,
                &setting,
                "firewall global setting changed, SettingType 3 (disable stateful FTP), SettingValue 00000000, SettingValueDisplay No",
            ),
        ] {
            let fields = [first, &by].concat();
            let threat = FirewallOperation::from_id(id).map(|o| o.threat(Fields(&fields)));
            let summary = event_headline(
                Kind::FirewallChanged,
                FIREWALL_CHANNEL,
                FIREWALL_PROVIDER,
                id,
                threat.as_deref(),
            );
            assert!(summary.contains("netsh.exe"), "{summary}");
            let facts = EventFacts {
                identity: [0; 32],
                kind: Kind::FirewallChanged,
                threat,
                channel: FIREWALL_CHANNEL.to_owned(),
                provider: FIREWALL_PROVIDER.to_owned(),
                id,
            };
            let event = serde_json::json!({ "fields": fields });
            assert_eq!(
                event_text(&facts, Some(&event)),
                format!(
                    r"{expected}, ModifyingUser S-1-5-21-1-2-3-500, ModifyingApplication C:\Windows\System32\netsh.exe"
                )
            );
        }
    }

    #[test]
    fn a_firewall_rule_change_is_one_short_line() {
        let facts = EventFacts {
            identity: [0; 32],
            kind: Kind::FirewallChanged,
            threat: None,
            channel: FIREWALL_CHANNEL.to_owned(),
            provider: FIREWALL_PROVIDER.to_owned(),
            id: 2097,
        };
        let event = serde_json::json!({
            "fields": [
                ["RuleId", "{abc}"],
                ["RuleName", "Example (TCP-In)"],
                ["Origin", "1"],
                ["ApplicationPath", "C:\\Program Files\\x\\x.exe"],
                ["Direction", "1"],
                ["Action", "3"],
                ["Active", "1"],
                ["LocalPorts", "443"],
                ["EdgeTraversal", "0"],
                ["Profiles", "7"],
                ["ModifyingUser", "S-1-5-18"],
                ["ModifyingApplication", "C:\\Windows\\System32\\netsh.exe"]
            ]
        });
        assert_eq!(
            event_text(&facts, Some(&event)),
            r"firewall rule added, Example (TCP-In), enabled, inbound, allow, program C:\Program Files\x\x.exe, ports 443, by C:\Windows\System32\netsh.exe, as S-1-5-18"
        );
        // No name: the id stands for it; a repeated field is only named.
        let event = serde_json::json!({
            "fields": [
                ["RuleId", "{abc}"],
                ["RuleName", ""],
                ["LocalPorts", "1"],
                ["LocalPorts", "2"]
            ]
        });
        assert_eq!(
            event_text(&facts, Some(&event)),
            "firewall rule added, rule {abc}, enabled or not is not said, LocalPorts repeated"
        );
        let state = |id, fields: &[(&str, &str)]| firewall_rule_state(id, Fields(fields));
        let disabled = [("Active", "0"), ("Direction", "1"), ("Action", "3")];
        assert_eq!(state(2099, &disabled), ", left disabled, inbound, allow");
        assert_eq!(state(2004, &disabled), ", disabled, inbound, allow");
        assert_eq!(state(2006, &disabled), "");
        assert_eq!(
            state(
                2005,
                &[("Active", "1"), ("Direction", "2"), ("Action", "2")]
            ),
            ", left enabled, outbound, block"
        );
        assert_eq!(
            state(2073, &[("Active", ""), ("Direction", "9"), ("Action", "1")]),
            ", left Active empty, Direction 9, allow with block override"
        );
        assert_eq!(
            state(
                2005,
                &[("Active", "0"), ("Active", "0"), ("Action", "\u{202e}")]
            ),
            ", left Active repeated, Action \\u{202e}"
        );
    }

    #[test]
    fn a_programs_logon_names_the_program_and_never_the_console() {
        use crate::logins::tests::{PROGRAM, program_with};
        let text = |fields: &[(&str, &str)]| {
            let (channel, provider) = ("Security", "Microsoft-Windows-Security-Auditing");
            let site = crate::site::HostRules::default();
            let (kind, threat) = rules::classify(channel, provider, 4624, fields, &site);
            let facts = EventFacts {
                identity: [0; 32],
                kind,
                threat,
                channel: channel.to_owned(),
                provider: provider.to_owned(),
                id: 4624,
            };
            let summary = event_headline(kind, channel, provider, 4624, facts.threat.as_deref());
            let event = serde_json::json!({"time": "2026-12-10T20:14:03Z", "fields": fields});
            (event_text(&facts, Some(&event)), summary)
        };
        let (alert, summary) = text(&PROGRAM);
        assert_eq!(
            alert,
            "interactive logon requested by a program (LogonType 2), TargetUserName Administrator, \
             at 2026-12-10T20:14:03Z, TargetDomainName SRV, \
             ProcessName C:\\Program Files\\Agent\\svc.exe, SubjectDomainName WORKGROUP, \
             SubjectUserName SRV$, IpAddress -"
        );
        assert_eq!(
            summary,
            "interactive logon requested by a program: SRV\\Administrator by \
             C:\\Program Files\\Agent\\svc.exe as WORKGROUP\\SRV$"
        );
        // Not folded, but read the same way; a long path keeps its end.
        let long = format!("C:\\{}\\a|b.exe", "x".repeat(100));
        let (alert, _) = text(&program_with("ProcessName", &long));
        assert!(
            alert.starts_with("interactive logon requested by a program (LogonType 2), "),
            "{alert}"
        );
        assert!(alert.contains("\\a|b.exe, SubjectDomainName"), "{alert}");
        // Letters read as they are; what would show as nothing, or turn the
        // text around, is escaped, in the alert and the summary alike.
        for name in [
            "TargetDomainName",
            "TargetUserName",
            "ProcessName",
            "SubjectDomainName",
            "SubjectUserName",
        ] {
            let (alert, summary) = text(&program_with(name, "Blåbær\u{202e}\u{200b}\u{a0}x"));
            for t in [alert, summary] {
                assert!(t.contains(r"Blåbær\u{202e}\u{200b}\u{a0}x"), "{name}: {t}");
                assert!(!t.chars().any(deceptive), "{name}: {t}");
            }
        }
        // A sign-in at the console.
        let (alert, _) = text(&program_with("LogonProcessName", "User32 "));
        assert!(
            alert.starts_with("interactive logon, console (LogonType 2), "),
            "{alert}"
        );
        // Cached credentials (kvakk#66): the same, and it says so, folded or
        // not, as with a source address or no caller.
        let cached = |name: &str, value| {
            let mut fields = program_with("LogonType", "11");
            for f in &mut fields {
                if f.0 == name {
                    f.1 = value;
                }
            }
            text(&fields)
        };
        let (alert, summary) = cached("", "");
        assert_eq!(
            alert,
            "interactive logon requested by a program, cached (LogonType 11), \
             TargetUserName Administrator, at 2026-12-10T20:14:03Z, TargetDomainName SRV, \
             ProcessName C:\\Program Files\\Agent\\svc.exe, SubjectDomainName WORKGROUP, \
             SubjectUserName SRV$, IpAddress -"
        );
        assert_eq!(summary, text(&PROGRAM).1);
        for (name, value) in [("IpAddress", "192.0.2.5"), ("SubjectUserName", "-")] {
            let (alert, summary) = cached(name, value);
            assert!(
                alert.starts_with(
                    "interactive logon requested by a program, cached (LogonType 11), "
                ) && alert.contains("ProcessName C:\\Program Files\\Agent\\svc.exe, "),
                "{alert}"
            );
            assert_eq!(summary, "interactive logon", "not folded");
        }
        // A person's own.
        let (alert, _) = cached("LogonProcessName", "User32 ");
        assert!(
            alert.starts_with("interactive logon, cached (LogonType 11), ")
                && !alert.contains("ProcessName"),
            "{alert}"
        );
    }

    #[test]
    fn a_rule_summary_names_the_rule_without_its_hash() {
        let hash = "0123456789abcdef".repeat(4);
        let head = |id, threat: &str| {
            event_headline(
                Kind::FirewallChanged,
                FIREWALL_CHANNEL,
                FIREWALL_PROVIDER,
                id,
                Some(threat),
            )
        };
        assert_eq!(
            head(2097, &format!("rule a b {hash}")),
            "firewall rule added, rule a b"
        );
        // A profile setting, a defect, a short hash or a cut threat as is.
        for (id, threat) in [
            (2003, "profile [[\"1\"]]".to_owned()),
            (2097, "defect: RuleId missing".to_owned()),
            (2097, "rule a 0123".to_owned()),
            (2097, format!("sha256:{hash}")),
            (2097, format!("rule a {}", hash.to_uppercase())),
        ] {
            assert!(head(id, &threat).ends_with(&shown(&threat)), "{threat}");
        }
    }

    #[test]
    fn named_keeps_the_start_and_never_splits_an_escape() {
        assert_eq!(named(r"DOM\user"), r"DOM\user");
        let long = format!("Head{}", "x".repeat(200));
        let n = named(&long);
        assert!(n.starts_with("Head") && n.ends_with("..."), "{n}");
        assert_eq!(n.chars().count(), PLAIN + 3);
        // The cut falls between characters of the value, not of its escape.
        let nl = format!("{}\n", "x".repeat(PLAIN - 1));
        assert!(named(&nl).ends_with("x\\n"), "{}", named(&nl));
        let tail = format!("\n{}", "x".repeat(PLAIN - 1));
        assert!(plain(&tail).starts_with("\\nx"), "{}", plain(&tail));
    }

    #[test]
    fn long_defender_values_show_the_judged_cut() {
        let key = format!(
            "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\{}\\terminal",
            "\u{e9}".repeat(SHOWN)
        );
        let value = format!("{key} = 0x0");
        let (kind, threat) = rules::classify(
            DEFENDER_CHANNEL,
            DEFENDER_PROVIDER,
            5007,
            &[("Old Value", ""), ("New Value", &value)],
            &HostRules::default(),
        );
        assert_eq!(kind, Kind::DefenderWeakened);
        assert!(shown_field(kind, "New Value", &value).ends_with(r#"\\terminal" = "0x0""#));
        // A summary keeps the end of the setting, as Windows writes it.
        let what = event_headline(kind, DEFENDER_CHANNEL, "", 5007, threat.as_deref());
        assert!(what.ends_with("\\terminal = 0"), "{what}");
        assert!(what.starts_with("Defender protective setting weakened"));

        let value = format!("{key} = literal =");
        assert!(shown_field(kind, "New Value", &value).ends_with(r#" = literal" = """#));

        let ambiguous = format!("{}\\DisableRealtimeMonitoring = 1 =", "x".repeat(SHOWN));
        assert_eq!(
            shown_field(Kind::DefenderChangeUnreadable, "New Value", &ambiguous),
            shown(&ambiguous)
        );
    }

    /// A 5007's alert text as classification and rendering give it.
    fn change_text(old: &str, new: &str) -> String {
        let fields = [("Old Value", old), ("New Value", new)];
        let (kind, threat) = rules::classify(
            DEFENDER_CHANNEL,
            DEFENDER_PROVIDER,
            5007,
            &fields,
            &HostRules::default(),
        );
        let facts = EventFacts {
            identity: [0; 32],
            kind,
            threat,
            channel: DEFENDER_CHANNEL.to_owned(),
            provider: DEFENDER_PROVIDER.to_owned(),
            id: 5007,
        };
        let event = serde_json::json!({ "fields": [["Old Value", old], ["New Value", new]] });
        event_text(&facts, Some(&event))
    }

    #[test]
    fn a_defender_change_is_one_plain_line() {
        let wd = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender";
        let rt = format!("{wd}\\Real-Time Protection\\DisableRealtimeMonitoring");
        assert_eq!(
            change_text(&format!("{rt} = 0x0"), &format!("{rt} = 0x1")),
            "Defender protection weakened: Real-Time Protection\\DisableRealtimeMonitoring = 1 (was 0); check who changed it"
        );
        let scan = format!("{wd}\\Scan\\AvgCPULoadFactor");
        assert_eq!(
            change_text("", &format!("{scan} = 0x32")),
            "Defender setting changed: Scan\\AvgCPULoadFactor = 50 (new)"
        );
        assert_eq!(
            change_text(
                "Default\\Scan\\AvgCPULoadFactor = 0x32",
                &format!("{scan} = 0x14")
            ),
            "Defender setting changed: Scan\\AvgCPULoadFactor = 20 (was 50, the default)"
        );
        assert_eq!(
            change_text(
                &format!("{scan} = 0x14"),
                "Default\\Scan\\AvgCPULoadFactor = 0x32"
            ),
            "Defender setting changed: Default\\Scan\\AvgCPULoadFactor = 50 (was 20)"
        );
        assert_eq!(
            change_text(
                &format!("{wd}\\Scan\\Other = 0x1"),
                &format!("{scan} = 0x14")
            ),
            "Defender setting changed: Scan\\AvgCPULoadFactor = 20 (was Scan\\Other = 1)"
        );
        let policy =
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\work";
        assert_eq!(
            change_text("", &format!("{policy} = 0x0")),
            "Defender exclusion added: policy Exclusions\\Paths\\C:\\work; check who changed it"
        );
        assert_eq!(
            change_text(&format!("{rt} = 0x0"), ""),
            "Defender protective setting removed: Real-Time Protection\\DisableRealtimeMonitoring (was 0); check who changed it"
        );
        // No route, post id, channel, doubled backslash or quote.
        let text = change_text("", &format!("{scan} = 0x32"));
        for noise in ["/v1/", "Operational", "\\\\", "\"", "threat"] {
            assert!(!text.contains(noise), "{text}");
        }
        // A control character in a sender value stays on its line.
        let odd = change_text("", &format!("{scan} = a\nb"));
        assert!(odd.contains("a\\nb") && !odd.contains('\n'), "{odd}");
    }

    #[test]
    fn exclusion_lists_keep_both_values_and_entries_omit_placeholders() {
        let wd = r"HKLM\SOFTWARE\Microsoft\Windows Defender";
        let list = r"Policy Manager\ExcludedExtensions";
        let side = |data: &str| format!(r"{wd}\{list} = {data}");
        let act = "; check who changed it";
        assert_eq!(
            change_text("", &side("001")),
            format!("Defender exclusion added: {list} = 001 (new){act}")
        );
        assert_eq!(
            change_text(&side("abc"), &side("abc|def")),
            format!("Defender exclusion added: {list} = abc|def (was abc){act}")
        );
        assert_eq!(
            change_text(&side("001|abc"), &side("001")),
            format!("Defender exclusion changed: {list} = 001 (was 001|abc)")
        );
        assert_eq!(
            change_text(&side("001"), ""),
            format!("Defender setting removed: {list} (was 001)")
        );
        assert_eq!(
            change_text(&side("001"), &side("")),
            format!("Defender exclusion changed: {list} = empty (was 001)")
        );
        let tail = "x".repeat(PLAIN);
        assert_eq!(
            change_text(&side(&format!("a{tail}")), &side(&format!("b{tail}"))),
            format!("Defender exclusion added: {list} = ...{tail} (was ...{tail}){act}")
        );
        let entry = r"Exclusions\Paths\C:\work";
        let raw = format!(r"{wd}\{entry} = placeholder");
        assert_eq!(
            change_text("", &raw),
            format!("Defender exclusion added: {entry}{act}")
        );
        assert_eq!(
            change_text(&raw, ""),
            format!("Defender setting removed: {entry}")
        );
    }

    #[test]
    fn linux_names_keep_two_hundred_characters_before_escaping() {
        let prefix = "a".repeat(80);
        for suffix in ["b", "c"] {
            let device = format!("{prefix}{suffix}{}\n", "ø".repeat(118));
            let event = serde_json::json!({"device": format!("{device}x")});
            let mut line = String::new();
            linux_details(&mut line, Kind::SmartWarning, crate::linux::SMARTD, &event);
            assert_eq!(line, format!(", device {}...", visible(&device)));
        }
    }

    #[test]
    fn plain_keeps_the_end_of_a_long_value() {
        let long = format!("{}\\Leaf", "x".repeat(200));
        let p = plain(&long);
        assert!(p.starts_with("...") && p.ends_with("\\Leaf"), "{p}");
        assert_eq!(p.chars().count(), PLAIN + 3);
        assert_eq!(plain("C:\\a"), "C:\\a");
    }

    #[test]
    fn process_alert_keeps_image_and_redacts_command_line() {
        let facts = EventFacts {
            identity: [0; 32],
            kind: Kind::ProcessStart,
            threat: Some(String::from("sqlcmd.exe")),
            channel: SYSMON_CHANNEL.to_owned(),
            provider: SYSMON_PROVIDER.to_owned(),
            id: 1,
        };
        let event = serde_json::json!({
            "fields": [
                ["Image", "C:\\bin\\sqlcmd.exe"],
                ["CommandLine", "sqlcmd -P example-secret"],
                ["CommandLine", "sqlcmd -P another-secret"]
            ]
        });
        let text = event_text(&facts, Some(&event));
        let image = shown(r"C:\bin\sqlcmd.exe");
        assert!(text.contains(&format!(", Image {image}")));
        assert!(text.contains(", CommandLine redacted"));
        assert!(!text.contains("secret"));
    }

    #[test]
    fn shown_escapes_and_bounds() {
        assert_eq!(shown("a\"b\n"), "\"a\\\"b\\n\"");
        assert!(shown(&"x".repeat(500)).ends_with("..."));
        // One `Debug` escapes, and one it takes for a letter.
        assert_eq!(shown("å\u{202e}\u{3164}"), r#""å\u{202e}\u{3164}""#);
    }

    #[test]
    fn json_reads_back_and_holds_nothing_deceptive() {
        let value = serde_json::json!({"a": "x\u{9b}2J\u{202e}\u{7f}\n\u{e0001}\u{e6}\u{a0}"});
        let line = json(&value);
        assert_eq!(
            line,
            "{\"a\":\"x\\u009b2J\\u202e\\u007f\\n\\udb40\\udc01\u{e6}\\u00a0\"}"
        );
        assert_eq!(serde_json::from_str::<Value>(&line).expect("JSON"), value);
    }

    #[test]
    fn letters_and_marks_of_any_script_read_as_written() {
        // The last is a decomposed letter: a ring over an a.
        for s in [
            "C:\\Blåbær Øst\\ÆØÅ.exe",
            "Ελλάς",
            "日本語",
            "नमस्ते",
            "a\u{30a}",
        ] {
            assert_eq!(visible(s), s);
        }
        // An emoji's joiner and variation selector stay in a note alone.
        let emoji = "\u{1f468}\u{200d}\u{1f4bb} \u{2764}\u{fe0f}";
        assert_eq!(note_message(emoji), emoji);
        assert_eq!(
            visible(emoji),
            "\u{1f468}\\u{200d}\u{1f4bb} \u{2764}\\u{fe0f}"
        );
    }

    /// A stored threat holds the characters as the event has them; only
    /// what the owner reads escapes them, within a line's bound.
    #[test]
    fn invisible_characters_show_in_every_text_about_an_lsass_block() {
        use asr::tests::block_with;
        let raw = "C:\\Blåbær\\s\u{202e}v\u{200b}c.exe";
        let escaped = r"C:\Blåbær\s\u{202e}v\u{200b}c.exe";
        for (field, value, read) in [
            ("Path", raw, true),
            ("User", raw, true),
            // Another target: the fields as they are, not a program.
            ("Process Name", raw, false),
        ] {
            let block = block_with(field, value);
            let threat = asr::threat(Fields(&block));
            assert_eq!(asr::access_parts(&threat).is_some(), read, "{field}");
            assert!(threat.contains("\u{202e}v\u{200b}c.exe"), "{field}");
            let alert = asr_block(Fields(&block));
            for t in [&alert, &asr_threat(&threat)] {
                assert!(t.contains(r"\u{202e}v\u{200b}c.exe"), "{field}: {t}");
                assert!(t.contains("Blåbær"), "{field}: {t}");
                assert!(!t.chars().any(deceptive), "{field}: {t}");
            }
            assert_eq!(alert.contains(&format!("\"{escaped}\"")), read, "{field}");
        }
        // The longest threat stored whole, of what grows most when escaped
        // among the characters one can hold.
        let long = format!("C:\\{}", "\u{34f}".repeat(460));
        let block = block_with("Path", &long);
        let threat = asr::threat(Fields(&block));
        assert!(asr::access_parts(&threat).is_some());
        for t in [asr_block(Fields(&block)), asr_threat(&threat)] {
            assert!(t.len() < crate::publish::LINE_MAX / 2, "{}", t.len());
        }
    }

    fn keys(v: &[&str]) -> Vec<crate::record::Watched> {
        v.iter()
            .map(|s| crate::record::Watched::legacy(s, Class::Server))
            .collect()
    }

    #[test]
    fn a_long_absence_is_worded_in_days() {
        let s = Silence {
            host: "lap".to_owned(),
            class: Class::Client,
            since: 0,
            heard: true,
            started: 0,
            evidence: crate::record::Evidence::default(),
        };
        assert_eq!(
            silence_text(&s, 14 * DAY + 1),
            "absent: at detection, the last fresh heartbeat was over 14 days earlier by kvakk's clock"
        );
        assert_eq!(
            silence_text(&Silence { heard: false, ..s }, 2 * DAY),
            "absent: no fresh heartbeat since watching began, 2 days before detection by kvakk's clock"
        );
    }

    #[test]
    fn a_rollback_silence_measures_from_the_exact_baseline() {
        let mut d = Deadman::default();
        d.watch(&keys(&["qa"]), Ticks::MIN);
        d.heartbeat(
            "qa",
            Ticks::MAX,
            &crate::deadman::Beat {
                fresh: true,
                sent: Ticks::MAX,
                faulty: false,
            },
        );
        let rollback_boundary = Ticks::MAX - SILENT_AFTER;
        let due = d.due(rollback_boundary - 1, Ticks::MIN);
        // The deadline past the baseline is beyond the tick range; the text
        // still measures the rollback from the exact baseline: one tick past
        // 15 minutes, the strict crossing said as `over`.
        let t = silence_text(&due[0], rollback_boundary - 1);
        assert!(t.contains("read over 15 minutes before"), "{t}");
    }

    #[test]
    fn a_baseline_at_the_minimum_tick_renders_exactly() {
        let s = Silence {
            host: "qa".to_owned(),
            class: Class::Server,
            since: Ticks::MIN,
            heard: true,
            started: Ticks::MIN,
            evidence: Evidence::default(),
        };
        let text = silence_text(&s, Ticks::MIN + SILENT_AFTER);
        assert_eq!(
            text,
            "silent: at detection, the last fresh heartbeat was 15 minutes earlier by kvakk's clock"
        );
    }

    #[test]
    fn a_clock_set_back_names_the_clock() {
        let s = Silence {
            host: "qa".to_owned(),
            class: Class::Server,
            since: 100 * M,
            heard: true,
            started: 0,
            evidence: Evidence::default(),
        };
        let t = silence_text(&s, 84 * M);
        assert!(t.contains("16 minutes before"), "{t}");
        assert!(!t.contains("started"), "{t}");
    }

    #[test]
    fn the_text_names_kvakks_own_start() {
        let s = Silence {
            host: "qa".to_owned(),
            class: Class::Server,
            since: 0,
            heard: true,
            started: 10 * M,
            evidence: Evidence::default(),
        };
        let t = silence_text(&s, 16 * M);
        assert!(t.contains("16 minutes"), "{t}");
        assert!(
            t.contains("kvakk itself started 6 minutes before detection by its clock"),
            "{t}"
        );
    }

    #[test]
    fn silence_ages_read_in_whole_seconds() {
        let s = Silence {
            host: "qa".to_owned(),
            class: Class::Server,
            since: 0,
            heard: false,
            started: ticks_from_seconds(90) + ticks_from_seconds(3) / 10,
            evidence: Evidence::default(),
        };
        let at = 15 * M + ticks_from_seconds(5) + ticks_from_seconds(37) / 100;
        let t = silence_text(&s, at);
        assert!(
            t.contains(
                "watching began, over 15 minutes 5 seconds before detection by kvakk's clock"
            ),
            "{t}"
        );
        assert!(
            t.contains(
                "kvakk itself started over 13 minutes 35 seconds before detection by its clock"
            ),
            "{t}"
        );
    }

    #[test]
    fn an_age_says_over_only_when_it_dropped_a_fraction() {
        let s = |n| ticks_from_seconds(n).unsigned_abs();
        assert_eq!(age_text(0), "0 seconds");
        assert_eq!(age_text(1), "less than a second");
        assert_eq!(age_text(s(1)), "1 second");
        assert_eq!(age_text(s(1) + 1), "over 1 second");
        let quarter = (15 * M).unsigned_abs();
        assert_eq!(age_text(quarter), "15 minutes");
        assert_eq!(age_text(quarter + 1), "over 15 minutes");
        assert_eq!(age_text(quarter + s(5)), "15 minutes 5 seconds");
        assert_eq!(age_text(quarter + s(5) + 1), "over 15 minutes 5 seconds");
    }

    #[test]
    fn a_bound_stays_exact() {
        let s = |n| ticks_from_seconds(n).unsigned_abs();
        assert_eq!(duration_text(s(120)), "2 minutes");
        assert_eq!(duration_text(s(120) + s(9) / 10), "2 minutes 0.9 seconds");
        assert_eq!(duration_text(s(9) / 10), "0.9 seconds");
    }

    #[test]
    fn silence_text_preserves_elapsed_seconds_and_fractional_offsets() {
        let at = 15 * M + ticks_from_seconds(59);
        let s = Silence {
            host: "qa".to_owned(),
            class: Class::Server,
            since: 0,
            heard: true,
            started: at - M,
            evidence: Evidence {
                late: 1,
                offset: Some(-2 * M - ticks_from_seconds(9) / 10),
                other: 1,
            },
        };
        let t = silence_text(&s, at);
        assert!(
            t.contains("the last fresh heartbeat was 15 minutes 59 seconds earlier"),
            "{t}"
        );
        assert!(
            t.contains("1 heartbeat arrived with `sent` over 2 minutes from arrival"),
            "{t}"
        );
        assert!(t.contains("120.9 seconds behind its arrival"), "{t}");
        assert!(t.contains("1 heartbeat arrived with a reused id"), "{t}");
        assert!(
            t.contains("kvakk itself started 1 minute before detection by its clock"),
            "{t}"
        );
        assert_eq!(
            seconds_text(ticks_from_seconds(9).unsigned_abs() / 10),
            "0.9 seconds"
        );
    }

    #[test]
    fn defender_rewrites_and_brief_gaps_stay_quiet() {
        let h = HostDigest {
            host: "qa".to_owned(),
            class: Class::Server,
            quieted: Vec::new(),
            openings: Vec::new(),
            last_fresh: Some(0),
            silent: false,
            state: Some(Vec::new()),
            events: vec![
                (Kind::DefenderPlatformUpdate, 1),
                (Kind::DefenderFirewallRule, 4),
            ],
            clears: Vec::new(),
            more_clears: 0,
            staff: Vec::new(),
            known: Vec::new(),
            updates: vec!["4.18.3.4-0".to_owned()],
            gaps: Vec::new(),
            more_gaps: 0,
            lag: crate::lag::Lag::default(),
            rises: 0,
            audits: Vec::new(),
            more_audits: 0,
            drains: 0,
            strengthened: Vec::new(),
            more_strengthened: 0,
            lsass: Vec::new(),
            more_lsass: 0,
            uncleared: Vec::new(),
            more_uncleared: 0,
        };
        // Defender's own firewall rule rewrites go with the update line.
        let lines = host_lines(&h, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert!(
            lines[0].ends_with(
                "\nDefender updated to 4.18.3.4-0, and 4 firewall rule rewrites by Defender"
            ),
            "{lines:?}"
        );
        assert!(!lines[0].contains("received"), "{lines:?}");
        // So does the network sensor flag Defender sets while updating.
        let flagged = HostDigest {
            events: vec![
                (Kind::DefenderPlatformUpdate, 1),
                (Kind::DefenderFirewallRule, 4),
                (Kind::DefenderUpdateFlag, 1),
            ],
            ..h.clone()
        };
        let lines = host_lines(&flagged, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert!(
            lines[0].contains(
                "Defender updated to 4.18.3.4-0, and 4 firewall rule rewrites by Defender, \
                 1 network sensor flag set by Defender while updating"
            ),
            "{lines:?}"
        );
        assert!(!lines[0].contains("received"), "{lines:?}");
        // Without an update they are an ordinary count.
        let alone = HostDigest {
            events: vec![(Kind::DefenderFirewallRule, 1)],
            updates: Vec::new(),
            ..h.clone()
        };
        let lines = host_lines(&alone, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert!(
            lines[0].ends_with("\nreceived 1 firewall rule rewrite by Defender"),
            "{lines:?}"
        );
        // Brief collection gaps: their own line, still quiet.
        let gapped = HostDigest {
            events: Vec::new(),
            updates: Vec::new(),
            gaps: vec![
                crate::record::GapRow {
                    channel: "Defender/Operational".to_owned(),
                    count: 1,
                    longest: 2 * ticks_from_seconds(1),
                },
                crate::record::GapRow {
                    channel: "System".to_owned(),
                    count: 3,
                    longest: 4 * M + ticks_from_seconds(5),
                },
            ],
            more_gaps: 2,
            ..h
        };
        let lines = host_lines(&gapped, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert_eq!(
            lines[1],
            "briefly unreadable: \"Defender/Operational\" readable again after 2 seconds; \"System\" 3 times, the longest readable again after 4 minutes 5 seconds; 2 more on other channels"
        );
    }

    /// A server heard from with nothing to report.
    fn quiet_host() -> HostDigest {
        HostDigest {
            host: "qa".to_owned(),
            class: Class::Server,
            quieted: Vec::new(),
            openings: Vec::new(),
            last_fresh: Some(0),
            silent: false,
            state: Some(Vec::new()),
            events: Vec::new(),
            clears: Vec::new(),
            more_clears: 0,
            staff: Vec::new(),
            known: Vec::new(),
            updates: Vec::new(),
            gaps: Vec::new(),
            more_gaps: 0,
            lag: crate::lag::Lag::default(),
            rises: 0,
            audits: Vec::new(),
            more_audits: 0,
            drains: 0,
            strengthened: Vec::new(),
            more_strengthened: 0,
            lsass: Vec::new(),
            more_lsass: 0,
            uncleared: Vec::new(),
            more_uncleared: 0,
        }
    }

    #[test]
    fn quiet_hosts_say_so() {
        let h = quiet_host();
        let lines = host_lines(&h, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert_eq!(lines.len(), 1, "{lines:?}");
        // One fact per line, no full stops, no host name: the title has it.
        assert_eq!(
            lines[0],
            format!("all quiet\nlast fresh heartbeat {}", time::show(0))
        );
        // A version lag is its own line and stays quiet.
        let behind = |own: &str, newest: &str| crate::lag::Behind {
            own: own.to_owned(),
            newest: newest.to_owned(),
        };
        let lagging = HostDigest {
            lag: crate::lag::Lag {
                reporter: Some(("kvakk-linux".to_owned(), behind("1.0.0", "1.1"))),
                tailscale: Some(behind("1.76.1", "1.78.0")),
            },
            ..h.clone()
        };
        let lines = host_lines(&lagging, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert_eq!(
            lines[1],
            "versions behind the fleet: reporter kvakk-linux 1.0.0, newest 1.1; Tailscale 1.76.1, newest 1.78.0"
        );
        quiet_clients_say_so(&h);
        // A platform update reads as its version, the routine changes
        // around it as one count.
        quiet_updates_and_staff(&h);
        known_lsass_accesses_are_listed_and_quiet(&h);
    }

    /// A client says so; what its filter counted stays quiet, and its long
    /// absence reads ABSENT and breaks it.
    fn quiet_clients_say_so(h: &HostDigest) {
        let client = HostDigest {
            class: Class::Client,
            quieted: vec![(Kind::AsrBlock, 2), (Kind::Logon, 1)],
            openings: vec![
                (StateRule::SignaturesStale, 1),
                (StateRule::PoolFillWarning, 2),
            ],
            ..h.clone()
        };
        let lines = host_lines(&client, 0);
        assert!(lines[0].starts_with("client\nall quiet\n"), "{lines:?}");
        assert!(
            lines[0].contains(
                "\ncounted on a client: 2 attack surface reduction blocks, 1 interactive logon or session reconnect\n"
            ),
            "{lines:?}"
        );
        assert!(
            lines[0].ends_with("\nwarnings opened on a client: signatures are stale 1 time, a pool at or above the warning fill level 2 times"),
            "{lines:?}"
        );
        let absent = HostDigest {
            silent: true,
            ..client
        };
        let lines = host_lines(&absent, 0);
        assert!(!lines[0].contains("all quiet"), "{lines:?}");
        assert!(lines[0].contains("\nABSENT\n"), "{lines:?}");
    }

    #[test]
    fn an_alert_not_cleared_is_named_and_breaks_all_quiet() {
        let row = |what, pool: Option<&str>| crate::record::Uncleared {
            what,
            since: 0,
            pool: pool.map(str::to_owned),
        };
        let on = |rule, resource: &str| What::Resource {
            rule,
            resource: resource.to_owned(),
            live: true,
        };
        let h = HostDigest {
            uncleared: vec![
                row(on(StateRule::PoolUnhealthy, "77"), Some("tank")),
                row(on(StateRule::FilesystemFillCritical, "/srv"), None),
                row(What::unreadable("Security".to_owned()).expect("gap"), None),
                row(What::Unclassed, None),
            ],
            more_uncleared: 2,
            ..quiet_host()
        };
        let lines = host_lines(&h, 0);
        let at = time::show(0);
        assert_eq!(
            lines,
            [
                format!("last fresh heartbeat {at}\nno findings in the current heartbeat"),
                format!("alerted {at} and not cleared: pool tank (guid 77) is not ONLINE"),
                format!(
                    "alerted {at} and not cleared: filesystem /srv reached the critical fill level"
                ),
                format!(
                    "alerted {at} and not cleared: {}",
                    key_text(&Principal::Ntfy, &h.uncleared[2].what)
                ),
                format!("alerted {at} and not cleared: no class from its tailnet tags or owner"),
                "and 2 more alerts not cleared".to_owned(),
            ]
        );
        assert!(lines[3].contains("Security"), "{lines:?}");
        // The count alone breaks it as well, and so on a host that has no
        // current state.
        let counted = HostDigest {
            uncleared: Vec::new(),
            more_uncleared: 1,
            state: None,
            ..h
        };
        let lines = host_lines(&counted, 0);
        assert!(lines[0].ends_with("\nno current state"), "{lines:?}");
        assert_eq!(lines[1..], ["and 1 more alert not cleared"]);
    }

    fn known_logons_are_listed_and_quiet(h: &HostDigest) {
        // Two programs whose paths differ only at the end.
        let program = |end: &str| {
            format!(
                "SRV\\adm by \"C:\\{}\\{end}.exe\" as WORKGROUP\\SRV$",
                "x".repeat(200)
            )
        };
        let row = |account: String, logons, reconnects| crate::record::StaffRow {
            account,
            logons,
            reconnects,
        };
        let known = HostDigest {
            events: vec![(Kind::KnownLogon, 100)],
            known: vec![
                row(program("a"), 96, 0),
                row(program("b"), 1, 0),
                row("TESTDOMAIN1\\adm from 192.0.2.5".to_owned(), 1, 2),
                row(program("å\u{202e}\u{200b}"), 1, 0),
            ],
            ..h.clone()
        };
        let lines = host_lines(&known, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert_eq!(
            lines[1..5],
            [
                format!("known logon: {} 96 logons", program("a")),
                format!("known logon: {} 1 logon", program("b")),
                r"known logon: TESTDOMAIN1\adm from 192.0.2.5 1 logon, 2 reconnects".to_owned(),
                format!("known logon: {} 1 logon", program(r"å\u{202e}\u{200b}")),
            ]
        );
    }

    fn known_lsass_accesses_are_listed_and_quiet(h: &HostDigest) {
        let known = HostDigest {
            events: vec![(Kind::KnownLsassAccess, 6)],
            lsass: vec![
                crate::record::LsassRow {
                    access: asr::threat(Fields(&asr::tests::BLOCK)),
                    count: 4,
                },
                crate::record::LsassRow {
                    access: asr::threat(Fields(&asr::tests::block_with(
                        "Path",
                        "C:\\Blå\u{202e}\u{200b}.exe",
                    ))),
                    count: 1,
                },
            ],
            more_lsass: 2,
            ..h.clone()
        };
        let lines = host_lines(&known, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert!(
            lines[0].ends_with("\nreceived 6 blocked attempts by known programs to open LSASS"),
            "{lines:?}"
        );
        assert_eq!(
            lines[1..],
            [
                r#"known LSASS access blocked (4 times): "C:\Program Files\BackupClient\DeviceLock\DLPService.exe" tried to open "C:\Windows\System32\lsass.exe" as "NT AUTHORITY\SYSTEM""#,
                r#"known LSASS access blocked (1 time): "C:\Blå\u{202e}\u{200b}.exe" tried to open "C:\Windows\System32\lsass.exe" as "NT AUTHORITY\SYSTEM""#,
                "and 2 more attempts by known programs to open LSASS",
            ]
        );
    }

    #[test]
    fn an_asr_block_names_its_rule_and_only_lsass_blocks_say_who_did_it() {
        use asr::tests::{BLOCK, block_with};
        const OFFICE: &str = "D4F940AB-401B-4EFC-AADC-AD5F3C50688A";
        let alert = |fields: &[(&str, &str)]| asr_block(Fields(fields));
        let summary = |fields: &[(&str, &str)]| asr_threat(&asr::threat(Fields(fields)));
        let who = r#": "C:\Program Files\BackupClient\DeviceLock\DLPService.exe" tried to open "C:\Windows\System32\lsass.exe" as "NT AUTHORITY\SYSTEM""#;
        let rule = ", rule \"Block credential stealing from the Windows local security authority \
                    subsystem\"";
        assert_eq!(alert(&BLOCK), format!("{who}{rule}"));
        assert_eq!(summary(&BLOCK), who);
        // A service is named, and nothing else of its command line.
        let mut service = block_with("Path", "C:\\Windows\\System32\\svchost.exe");
        service.push((
            "Target Commandline",
            "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p -s SysMain",
        ));
        let who = r#": "C:\Windows\System32\svchost.exe" (service SysMain by its command line) tried to open "C:\Windows\System32\lsass.exe" as "NT AUTHORITY\SYSTEM""#;
        assert_eq!(alert(&service), format!("{who}{rule}"));
        assert_eq!(summary(&service), who);
        // Another target under the same rule claims nothing about who did it.
        let other = block_with("Process Name", "C:\\y.exe");
        assert_eq!(
            alert(&other),
            format!(
                "{rule}, Path {:?}, Process Name \"C:\\\\y.exe\", User \"NT AUTHORITY\\\\SYSTEM\"",
                asr::tests::PROGRAM
            )
        );
        let says = summary(&other);
        assert!(
            says.starts_with(&format!("{rule}, Path, Process Name, User [[")),
            "{says}"
        );
        assert!(says.contains("y.exe"), "{says}");
        // Another rule: its name, and the fields as they are labelled.
        let office = block_with("ID", OFFICE);
        let name = ", rule \"Block all Office applications from creating child processes\"";
        assert!(alert(&office).starts_with(&format!("{name}, Path \"")));
        assert_eq!(summary(&office), name);
        // A rule Microsoft's list does not have, or an unreadable ID.
        let unknown = "00000000-0000-0000-0000-000000000001";
        assert!(alert(&block_with("ID", unknown)).starts_with(&format!(", ID \"{unknown}\", ")));
        assert_eq!(
            summary(&block_with("ID", unknown)),
            format!(", \"{unknown}\"")
        );
        let mut twice = BLOCK.to_vec();
        twice.push(BLOCK[0]);
        assert!(alert(&twice).starts_with(", ID repeated, Path "));
        // A window opened before threats named programs.
        assert_eq!(asr_threat("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"), rule);
    }

    fn quiet_updates_and_staff(h: &HostDigest) {
        let updated = HostDigest {
            events: vec![
                (Kind::DefenderBookkeeping, 20),
                (Kind::DefenderPlatformUpdate, 1),
            ],
            updates: vec!["4.18.3.4-0".to_owned()],
            ..h.clone()
        };
        let lines = host_lines(&updated, 0);
        assert!(
            lines[0].ends_with(
                "\nDefender updated to 4.18.3.4-0\nreceived 20 routine Defender changes"
            ),
            "{lines:?}"
        );
        assert!(!lines[0].contains("platform update"), "{lines:?}");
        let staffed = HostDigest {
            events: vec![(Kind::StaffLogon, 4)],
            staff: vec![
                crate::record::StaffRow {
                    account: "TESTDOMAIN1\\reader".to_owned(),
                    logons: 1,
                    reconnects: 2,
                },
                crate::record::StaffRow {
                    account: "TESTDOMAIN1\\ux".to_owned(),
                    logons: 0,
                    reconnects: 1,
                },
            ],
            ..h.clone()
        };
        // Counted routine kinds keep their counts and leave the host quiet.
        let lines = host_lines(&staffed, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert!(!lines[0].contains("state ok"), "{lines:?}");
        assert_eq!(
            lines[1],
            r"staff: TESTDOMAIN1\reader 1 logon, 2 reconnects; TESTDOMAIN1\ux 1 reconnect"
        );
        known_logons_are_listed_and_quiet(h);
        let lines = host_lines(&updated, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        // An alerting kind breaks it, a notice-level logon among them.
        let logon = HostDigest {
            events: vec![(Kind::StaffLogon, 4), (Kind::Logon, 1)],
            ..staffed.clone()
        };
        let lines = host_lines(&logon, 0);
        assert!(!lines[0].contains("all quiet"), "{lines:?}");
        assert!(lines[0].contains("\nstate ok\n"), "{lines:?}");
        let busy = HostDigest {
            events: vec![(Kind::LogCleared, 1), (Kind::Logon, 2)],
            clears: vec![Clear {
                arrival: 0,
                id: 1102,
                user: Some("archive".to_owned()),
                channel: None,
                backup: None,
            }],
            more_clears: 1,
            ..h.clone()
        };
        let lines = host_lines(&busy, 0);
        assert!(
            lines[0].contains("received 1 log cleared, 2 interactive logons"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("SubjectUserName \"archive\""),
            "{lines:?}"
        );
        assert_eq!(lines[2], "and 1 more log cleared");

        // kvakk#20: an addition is counted, leaves the host quiet, and is
        // listed by who, which subcategory and what.
        let audited = HostDigest {
            events: vec![(Kind::AuditPolicyAdded, 2)],
            audits: vec![AuditRow {
                arrival: 0,
                user: "Administrator".to_owned(),
                domain: "DB".to_owned(),
                subcategory: "{0CCE9224-69AE-11D9-BED3-505054503030}".to_owned(),
                changes: "%%8449,%%8451".to_owned(),
            }],
            more_audits: 1,
            ..h.clone()
        };
        let lines = host_lines(&audited, 0);
        assert!(lines[0].starts_with("all quiet\n"), "{lines:?}");
        assert!(
            lines[0].contains("received 2 audit policy additions"),
            "{lines:?}"
        );
        assert_eq!(
            lines[1],
            format!(
                "audit policy added received {}, SubjectDomainName \"DB\", SubjectUserName \
                 \"Administrator\", SubcategoryGuid \
                 \"{{0CCE9224-69AE-11D9-BED3-505054503030}}\", AuditPolicyChanges \
                 \"%%8449,%%8451\" (\"success added, failure added\")",
                time::show(0)
            )
        );
        assert_eq!(lines[2], "and 1 more addition to audit policy");
    }

    #[test]
    fn a_queue_back_at_zero_is_counted_and_stays_quiet() {
        // kvakk#25: a queue back at zero by the next current heartbeat is
        // routine.
        let h = HostDigest {
            host: "qa".to_owned(),
            class: Class::Server,
            quieted: Vec::new(),
            openings: Vec::new(),
            last_fresh: Some(0),
            silent: false,
            state: Some(Vec::new()),
            events: Vec::new(),
            clears: Vec::new(),
            more_clears: 0,
            staff: Vec::new(),
            known: Vec::new(),
            updates: Vec::new(),
            gaps: Vec::new(),
            more_gaps: 0,
            lag: crate::lag::Lag::default(),
            rises: 0,
            audits: Vec::new(),
            more_audits: 0,
            drains: 2,
            strengthened: Vec::new(),
            more_strengthened: 0,
            lsass: Vec::new(),
            more_lsass: 0,
            uncleared: Vec::new(),
            more_uncleared: 0,
        };
        assert_eq!(
            host_lines(&h, 0),
            vec![format!(
                "all quiet\nlast fresh heartbeat {}\nsender queue back at zero by the next current heartbeat (2 times)",
                time::show(0)
            )]
        );
        // kvakk#43: strengthened settings are listed as a summary names a
        // 5007's, policy ones as policy, then the events beyond them.
        let strong = HostDigest {
            events: vec![(Kind::DefenderStrengthened, 5)],
            strengthened: vec![
                crate::record::StrengthRow {
                    setting: "hklm\\software\\microsoft\\windows defender\\windows defender exploit guard\\asr\\rules\\d4f940ab-401b-4efc-aadc-ad5f3c50688a = 1".to_owned(),
                    count: 3,
                },
                crate::record::StrengthRow {
                    setting: "hklm\\software\\policies\\microsoft\\windows defender\\features\\x = 5".to_owned(),
                    count: 1,
                },
            ],
            more_strengthened: 1,
            drains: 0,
            ..h.clone()
        };
        let lines = host_lines(&strong, 0);
        assert!(lines[0].contains("received 5 Defender settings strengthened"));
        assert_eq!(
            lines[1..],
            [
                "Defender setting strengthened (3 times): ...indows defender exploit guard\\asr\\rules\\d4f940ab-401b-4efc-aadc-ad5f3c50688a = 1".to_owned(),
                "Defender setting strengthened (1 time): policy features\\x = 5".to_owned(),
                "and 1 more event strengthening Defender settings".to_owned(),
            ]
        );
        // A backlog in current state is not quiet, and says how it stands.
        let backlog = HostDigest {
            state: Some(vec![StateFinding::QueueBacklog { from: 3, to: 1 }]),
            ..h
        };
        let lines = host_lines(&backlog, 0);
        assert!(
            lines[0].contains(
                "state: the sender's queue held posts at two current heartbeats running: 3, then 1"
            ),
            "{lines:?}"
        );
        assert!(!lines[0].starts_with("all quiet"), "{lines:?}");
    }
}
