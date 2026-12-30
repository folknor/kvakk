//! What one store record holds, and its binary encoding.
//!
//! Every decision ingest makes about a request is made once, when it is
//! committed, and written into the same record as the request's bytes: the
//! envelope's fate, the retry key, whether the `id` was reused, each event's
//! verdict and the identity of each new one, a heartbeat's freshness, and
//! every problem found. Replay after a restart uses the stored decisions
//! without judging the requests again. It reads accepted bodies for what the
//! decisions do not hold and later ones need, as when an event was or what a
//! firewall rule was reported to be ([`crate::ledger`]).
//! The stored bodies also provide details for display and serve as evidence
//! for whoever reads the store later.
//!
//! The payload starts with a format byte. Integers are little-endian.
//! A string is a `u32` length and its UTF-8 bytes. The frame carries rules,
//! liveness, dedup and delivery decisions in the same format.

use crate::{
    config::Defender,
    content::{Endpoint, EventFacts, Finding, Problem},
    lag::{Behind, Lag},
    rules::{AlertKind, Class, Kind, StateFinding, StateRule},
    storage::Level,
    time::Ticks,
};

/// A committed record: its place in the store, kvakk's clock at commit, and
/// the dedup decisions made with it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) seq: u64,
    pub(crate) arrival: Ticks,
    pub(crate) record: Record,
    pub(crate) dedup: Dedup,
}

/// R5's decisions on one frame, made at commit ([`crate::dedup`]).
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub(crate) struct Dedup {
    /// One per distinct key among the frame's alerts.
    pub(crate) marks: Vec<Mark>,
    /// Episodes this frame's recovery evidence ended (a fresh, current
    /// heartbeat showing a live state rule's condition gone, or a channel
    /// read again), state rules first, applied before `marks`.
    pub(crate) cleared: Vec<Clearing>,
    /// Collection-gap holds this frame opened ([`crate::dedup`]), each
    /// with its fixed deadline. Format 10 frames have none.
    pub(crate) holds: Vec<Hold>,
    /// Pending holds this frame's read evidence ended in time.
    pub(crate) resolved: Vec<Resolved>,
    /// Pending holds of SQL Server stops and firewall rule deletes this
    /// events post shows can no longer be resolved, each paging before the post's own alerts: the
    /// page and the evidence for it are one frame. Only a format 12 frame
    /// has any.
    pub(crate) ended: Vec<Page>,
}

/// A collection-gap hold opened: an unreadable channel's key held, not
/// alerted, until `deadline` (the frame's arrival plus the grace then
/// configured). `since` is the sender's `time` of the report that opened
/// it.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Hold {
    pub(crate) key: Key,
    pub(crate) deadline: Ticks,
    pub(crate) since: Ticks,
}

/// A pending hold ended by a heartbeat showing the channel read again by
/// its deadline: counted in the digest, never pushed. `start` and
/// `deadline` are the hold's; `after` is the read's time minus the hold's
/// `since`, both the sender's, at least zero.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Resolved {
    pub(crate) key: Key,
    pub(crate) start: Ticks,
    pub(crate) deadline: Ticks,
    pub(crate) after: Ticks,
}

/// A hold that ended unresolved, at its deadline or with its host's watch
/// ([`Record::GapPages`]), or by what a post showed ([`Dedup::ended`]): it alerts under its key, at
/// that key's severity, as an unheld report would have. `count` is the
/// reports the hold took in.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Page {
    pub(crate) key: Key,
    pub(crate) start: Ticks,
    pub(crate) deadline: Ticks,
    pub(crate) since: Ticks,
    pub(crate) count: u32,
    pub(crate) error: Option<String>,
}

/// One alerted live state rule reported cleared: its key, and the window
/// still open for it then, whose repeats the report carries. None when the
/// window had already lapsed or been summarised: the episode outlives its
/// R5 window ([`crate::dedup`]).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Clearing {
    pub(crate) key: Key,
    pub(crate) held: Option<Held>,
}

/// An open window as a clearing found it.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) struct Held {
    pub(crate) start: Ticks,
    pub(crate) deadline: Ticks,
    pub(crate) count: u32,
}

/// What a frame decided for one key.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Mark {
    pub(crate) key: Key,
    /// The deadline of the window the key's first occurrence here opened,
    /// that occurrence alerting; none if a window was already open.
    pub(crate) opened: Option<Ticks>,
    /// Occurrences added to the window's count rather than alerted.
    pub(crate) counted: u32,
}

/// A window ending by its deadline ([`Record::Summaries`]), with the
/// repeats it counted.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Window {
    pub(crate) key: Key,
    /// When the window began.
    pub(crate) start: Ticks,
    pub(crate) deadline: Ticks,
    pub(crate) count: u32,
    /// For a window ended by its deadline: the next window's deadline, the
    /// next one beginning where this ended; none if that too had passed by
    /// commit, so nothing stays open.
    pub(crate) next: Option<Ticks>,
    /// The arrival of the last repeat counted (kvakk#76). None only in a
    /// summary stored before it was kept.
    pub(crate) last: Option<Ticks>,
}

/// An R5 dedup key: who, and what.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Key {
    subject: Principal,
    what: What,
    canonical: Vec<u8>,
}

impl Key {
    pub(crate) fn new(subject: Principal, what: What) -> Self {
        let canonical = encode_key(&subject, &what);
        Self {
            subject,
            what,
            canonical,
        }
    }

    pub(crate) fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }

    pub(crate) fn subject(&self) -> &Principal {
        &self.subject
    }

    pub(crate) fn what(&self) -> &What {
        &self.what
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum What {
    /// R5's (event ID, threat), refined by kind, channel and provider so
    /// events kvakk tells apart never share a window.
    Event {
        kind: AlertKind,
        channel: String,
        provider: String,
        id: u64,
        threat: Option<String>,
    },
    /// A heartbeat state rule, stored by its code. `live` when the
    /// heartbeat became current state; samples from the queue keep their
    /// own windows, so an old sample cannot hide a live relapse.
    State {
        rule: StateRule,
        live: bool,
    },
    /// A per-resource state rule ([`StateRule::per_resource`]) on one
    /// pool (its `guid`) or filesystem (its `mount`), as bounded at
    /// ingest. `live` as for [`What::State`].
    Resource {
        rule: StateRule,
        resource: String,
        live: bool,
    },
    /// Content breaking the contract.
    Content {
        endpoint: Endpoint,
        problem: Problem,
    },
    PathRefused,
    /// A host refusal, by the digest of the claimed name (none: no name).
    HostRefused {
        endpoint: Endpoint,
        claim: Option<[u8; 32]>,
    },
    /// A tailnet peer refused at step 1, whatever the reason: one bucket
    /// per stable ID or address. Only a peer subject carries it.
    PeerRefused,
    /// A watched host's node that lost every class, by its stable ID: the
    /// drop's alert opens it, the node's refusals count in it, and a class
    /// regained ends its episode. Only a node subject carries it.
    Unclassed,
}

/// The sender event that reports a channel it could not read
/// (`kvakk-sender` 2): the one event key with an episode
/// ([`crate::dedup`]), ended by a heartbeat's `read` evidence.
const UNREADABLE_ID: u64 = 2;

impl What {
    /// The key of `kvakk-sender` 2 for the channel whose stored threat is
    /// `channel` (as classification bounded it).
    pub(crate) fn unreadable(channel: String) -> Option<Self> {
        Some(Self::Event {
            kind: AlertKind::new(Kind::CollectionGap)?,
            channel: crate::contract::channels::SENDER.to_owned(),
            provider: crate::contract::channels::SENDER.to_owned(),
            id: UNREADABLE_ID,
            threat: Some(channel),
        })
    }

    /// The channel (its stored threat) if this is the key of a
    /// `kvakk-sender` 2 naming one; a 2 with no `channel` has no episode,
    /// since no heartbeat evidence can name it.
    pub(crate) fn unreadable_channel(&self) -> Option<&str> {
        match self {
            Self::Event {
                kind,
                channel,
                provider,
                id: UNREADABLE_ID,
                threat: Some(t),
            } if kind.kind() == Kind::CollectionGap
                && channel == crate::contract::channels::SENDER
                && provider == crate::contract::channels::SENDER =>
            {
                Some(t)
            }
            _ => None,
        }
    }

    /// Whether this is the warning key of a Defender 5007 setting the
    /// network sensor flag ([`crate::settings::update_flag_threat`]): the
    /// other key a hold may stand on ([`crate::dedup`], kvakk#15).
    pub(crate) fn is_update_flag(&self) -> bool {
        use crate::contract::channels::{DEFENDER_CHANNEL, DEFENDER_PROVIDER};
        matches!(
            self,
            Self::Event {
                kind,
                channel,
                provider,
                id: crate::settings::DEFENDER_CHANGE_ID,
                threat: Some(t),
            } if kind.kind() == Kind::DefenderChanged
                && channel == DEFENDER_CHANNEL
                && provider == DEFENDER_PROVIDER
                && crate::settings::update_flag_threat(t)
        )
    }

    /// Whether this is the warning key of a SQL Server stop naming its
    /// service: the third key a hold may stand on (kvakk#62).
    pub(crate) fn is_sql_stop(&self) -> bool {
        matches!(
            self,
            Self::Event {
                kind,
                threat: Some(_),
                ..
            } if kind.kind() == Kind::SqlServerStopped
        )
    }

    /// Whether this is the warning key of a firewall rule's delete that names
    /// its rule: the fourth key a hold may stand on (kvakk#75). A threat too
    /// long to be stored whole says no more what it is of.
    pub(crate) fn is_firewall_delete(&self) -> bool {
        use crate::{
            contract::channels::{FIREWALL_CHANNEL, FIREWALL_PROVIDER},
            settings::{FirewallOperation, RuleOperation},
        };
        matches!(
            self,
            Self::Event {
                kind,
                channel,
                provider,
                id,
                threat: Some(t),
            } if kind.kind() == Kind::FirewallChanged
                && channel == FIREWALL_CHANNEL
                && provider == FIREWALL_PROVIDER
                && FirewallOperation::from_id(*id)
                    == Some(FirewallOperation::Rule(RuleOperation::Deleted))
                && t.starts_with("rule ")
        )
    }

    /// Whether alerting on this begins an episode ([`crate::dedup`]): a live
    /// state rule that a heartbeat can show to be over, a sender's report
    /// that it could not read a named channel, which a heartbeat's `read`
    /// evidence shows to be over, or a node's lost class.
    pub(crate) fn episodic(&self) -> bool {
        match self {
            Self::State { rule, live } | Self::Resource { rule, live, .. } => {
                *live && rule.recovers()
            }
            Self::Unclassed => true,
            _ => self.unreadable_channel().is_some(),
        }
    }

    /// Whether this is a rule about a ZFS pool, whose key holds the pool's
    /// `guid`.
    pub(crate) const fn of_pool(&self) -> bool {
        matches!(self, Self::Resource { rule, .. } if !rule.of_filesystem())
    }

    /// Whether this is a warning's key that a hold may stand on, judged by
    /// the held events' own times.
    pub(crate) fn is_held_warning(&self) -> bool {
        self.is_update_flag() || self.is_sql_stop() || self.is_firewall_delete()
    }

    /// The warning key a held network sensor flag set
    /// ([`Kind::DefenderUpdateFlagHeld`]), SQL Server stop
    /// ([`Kind::SqlServerStopHeld`]) or firewall rule's delete
    /// ([`Kind::FirewallDeleteHeld`]) stands for: the key it would have
    /// alerted under. None for any other event.
    pub(crate) fn held_warning(f: &EventFacts) -> Option<Self> {
        let warning = match f.kind {
            Kind::DefenderUpdateFlagHeld => Kind::DefenderChanged,
            Kind::SqlServerStopHeld => Kind::SqlServerStopped,
            Kind::FirewallDeleteHeld => Kind::FirewallChanged,
            _ => return None,
        };
        let what = crate::rules::event_what(f, AlertKind::new(warning)?);
        what.is_held_warning().then_some(what)
    }

    /// The warning key of a SQL Server stop of the service whose stored
    /// threat is `name`.
    pub(crate) fn sql_stop(name: String) -> Option<Self> {
        use crate::contract::channels::{SCM_PROVIDER, SYSTEM};
        Some(Self::Event {
            kind: AlertKind::new(Kind::SqlServerStopped)?,
            channel: SYSTEM.to_owned(),
            provider: SCM_PROVIDER.to_owned(),
            id: 7036,
            threat: Some(name),
        })
    }
}

/// The channel (its stored threat) of a new `kvakk-sender` 2 naming one,
/// alerting ([`Kind::CollectionGap`]) or held under the grace
/// ([`Kind::CollectionGapHeld`]): the one identity both share, so the
/// latest failure time and the hold see every report.
pub(crate) fn unreadable_report(f: &EventFacts) -> Option<&str> {
    let sender = crate::contract::channels::SENDER;
    (matches!(f.kind, Kind::CollectionGap | Kind::CollectionGapHeld)
        && f.id == UNREADABLE_ID
        && f.channel == sender
        && f.provider == sender)
        .then_some(f.threat.as_deref())
        .flatten()
}

/// A claimed host name in a host refusal.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Claim {
    /// A UTF-8 prefix of the claimed name, cut at a character boundary by
    /// ingest, which owns the length. Written by a token holder; escape it
    /// when shown.
    pub(crate) shown: String,
    /// SHA-256 of the whole name, ASCII-lowercased: the dedup key, so two
    /// names sharing the kept prefix are not one.
    pub(crate) digest: [u8; 32],
}

stored_codes! {
/// Why a tailnet peer was refused at step 1 of the tailnet listener.
enum PeerRefusal: u8, inventory PEER_REFUSALS, cfg(test) {
    /// tailscaled knows no node at the peer's address, or names one whose
    /// own addresses do not include it (a subnet-routed or forwarded peer).
    NotNode = 1,
    /// A node no `[[host]]` pinned, before nodes could enroll; kvakk
    /// stores it no more.
    Unpinned = 2,
    /// The request carried `Authorization`: tokens belong to the HTTPS
    /// endpoint.
    Authorization = 3,
    /// A node `[tailnet] forget` lists.
    Forgotten = 4,
    /// An unwatched node with no class: no mapped tag, and not an untagged
    /// device of the owner whose OS has a class.
    NoClass = 5,
    /// A watched host's node that has lost every class: refused under the
    /// key its drop alert opened ([`What::Unclassed`]).
    Unclassed = 6,
    /// The name it would enroll under is configured, bound to another
    /// node, or reserved.
    NameTaken = 7,
    /// It posted for another host than the one it is or would be.
    OtherName = 8,
    /// WhoIs gave it no name kvakk can enroll it under.
    Unnamed = 9,
    /// A node not yet enrolled asked for a path it may not use.
    Path = 10,
}
}

stored_codes! {
/// What a stored class observation ([`Record::Observed`]) decided.
enum Effect: u8, inventory EFFECTS, cfg(test) {
    /// Nothing to tell: the observation only moves the baseline.
    Nothing = 1,
    /// An unpinned host's class rose: judged by it from here on, and named
    /// in the digest.
    Rise = 2,
    /// An unpinned host's class dropped to client: it alerts, and the host
    /// keeps its higher class.
    Drop = 3,
    /// An unpinned host lost every class: it alerts under
    /// [`What::Unclassed`], and the node is refused until it has one again.
    DropNone = 4,
    /// A pinned node carries a tag mapped to another class than its pin.
    Disagree = 5,
}
}

/// What one WhoIs answer says of a node's class, without its pin: which
/// classes its mapped tags give, and the class kvakk resolved from them, or
/// from the owner's untagged devices (`reference/requirements.md`, point
/// 15).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub(crate) struct Seen {
    pub(crate) server: bool,
    pub(crate) client: bool,
    pub(crate) resolved: Option<Class>,
}

/// A node's class observation, stored when it differs from the last one
/// stored for that node, with what it decided.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Observation {
    /// The node's stable ID.
    pub(crate) node: String,
    /// The host key it is bound to.
    pub(crate) host: String,
    /// Its pinned class, if a `[[host]]` pins it.
    pub(crate) pin: Option<Class>,
    pub(crate) seen: Seen,
    pub(crate) effect: Effect,
}

/// A node enrolled by the post that carries this: its binding, the class it
/// is watched at from the post's own arrival, its Defender expectation
/// fixed from its OS, and its first class observation.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Enrollment {
    pub(crate) node: String,
    pub(crate) class: Class,
    pub(crate) defender: Defender,
    /// A node enrolled before, forgotten, and listed no longer.
    pub(crate) again: bool,
    pub(crate) seen: Seen,
}

/// One host of a stored watch.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Watched {
    pub(crate) key: String,
    pub(crate) class: Class,
    /// The tailnet node bound to it, if any.
    pub(crate) node: Option<String>,
    /// Its Defender expectation; none in a watch stored before nodes.
    pub(crate) defender: Option<Defender>,
}

impl Watched {
    /// A host with no node and no stored expectation, as a watch stored
    /// before nodes holds it.
    pub(crate) fn legacy(key: &str, class: Class) -> Self {
        Self {
            key: key.to_owned(),
            class,
            node: None,
            defender: None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Record {
    Post(Post),
    /// Step 2: a known token on a path it may not use. The body is not read.
    PathRefused(Principal, Option<String>),
    /// Step 4: a host token's post naming another host, or none.
    HostRefused {
        host: String,
        endpoint: Endpoint,
        /// What the body's `host` held, if a string. Format 3 and earlier
        /// stored no digest; theirs reads as the digest of the kept prefix.
        claimed: Option<Claim>,
    },
    /// Step 1 on the tailnet listener: a peer refused, by its stable node
    /// ID ([`Principal::Node`]) or, where it is no node, its address
    /// ([`Principal::Address`]).
    PeerRefused {
        peer: Principal,
        why: PeerRefusal,
        /// The node's tailnet name as WhoIs gave it, cut to
        /// [`PEER_NAME_MAX`] bytes; tailnet data, escaped when shown.
        name: Option<String>,
    },
    /// The hosts the dead-man watches from here on, sorted by key, each
    /// with its class, its node and its Defender expectation: every
    /// configured host and every enrolled one not forgotten. Written once
    /// per change, as kvakk starts serving. A watch stored before classes
    /// reads as all servers, one stored before nodes as hosts without.
    Watch(Vec<Watched>),
    /// A node's class observation that differs from the last one stored.
    Observed(Observation),
    /// A watched host went silent (R4).
    Silence(Silence),
    /// R5 windows whose deadline passed with repeats counted.
    Summaries(Vec<Window>),
    /// The store's publication identity: random bytes every ntfy message
    /// id is derived from ([`crate::publish`]), written once, before the
    /// first publication, so ids live and die with the store.
    Identity([u8; 16]),
    /// The daily digest (R6), decided when its slot came due.
    Digest(Digest),
    /// Holds whose grace ended, whose host the watch kvakk was about to store
    /// did not retain, or a host's SQL Server stops or firewall rule deletes
    /// beyond those it may have held: each pages at its key's severity and opens its R5
    /// window, and its episode if it has one, in this frame. In stores of
    /// before [`Dedup::ended`] also a SQL Server stop ended by the post in
    /// the next frame.
    GapPages(Vec<Page>),
    /// A note published from a machine ([`crate::note`]).
    Note(Note),
}

/// A committed note: who published it, under what name, and what the
/// phone is shown, all decided at commit, so a later config or parser
/// never reads it differently; then the body as received.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Note {
    /// The machine's key: its name, lowercased.
    pub(crate) machine: String,
    /// The machine's name as configured when the note was committed.
    pub(crate) name: String,
    /// SHA-256 of `body`, which retries compare.
    pub(crate) digest: [u8; 32],
    pub(crate) note: crate::note::Note,
    pub(crate) body: Vec<u8>,
}

impl Record {
    /// What kind of record this is, for a diagnostic naming it.
    pub(crate) const fn kind(&self) -> &'static str {
        match self {
            Self::Post(_) => "post",
            Self::PathRefused(..) => "path refusal",
            Self::HostRefused { .. } => "host refusal",
            Self::PeerRefused { .. } => "peer refusal",
            Self::Watch(_) => "watch",
            Self::Observed(_) => "class observation",
            Self::Silence(_) => "silence",
            Self::Summaries(_) => "summaries",
            Self::Identity(_) => "identity",
            Self::Digest(_) => "digest",
            Self::GapPages(_) => "gap pages",
            Self::Note(_) => "note",
        }
    }
}

/// A daily digest, every value decided at commit ([`crate::digest`]).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Digest {
    /// The slot this digest is for; events count by arrival in the 24
    /// hours before it.
    pub(crate) slot: Ticks,
    /// Earlier slots with no digest recorded (kvakk not running, a store
    /// that could not be written, a clock step).
    pub(crate) skipped: u32,
    /// Requests without a known token, counted in memory by this process
    /// from `unauthorized_since` until this digest was decided. A restart
    /// starts the count again ([`crate::auth::Unauthorized`]).
    pub(crate) unauthorized: u64,
    pub(crate) unauthorized_since: Ticks,
    /// Every watched host, in the order [`crate::digest`] allocated log
    /// clears: by display name at commit, then key.
    pub(crate) hosts: Vec<HostDigest>,
}

/// One host in a digest.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct HostDigest {
    pub(crate) host: String,
    /// The class the host was judged by when the digest was decided.
    pub(crate) class: Class,
    /// Events of alerting kinds the client filter counted instead
    /// ([`crate::rules::quieted`]), per kind, in code order. Routine: they
    /// never break all quiet.
    pub(crate) quieted: Vec<(Kind, u32)>,
    /// Warning state rules a client's current heartbeat opened, counted
    /// once per opening, per rule, in code order.
    pub(crate) openings: Vec<(StateRule, u32)>,
    /// The last fresh heartbeat's arrival.
    pub(crate) last_fresh: Option<Ticks>,
    pub(crate) silent: bool,
    /// The current heartbeat's findings; none if no heartbeat is current.
    pub(crate) state: Option<Vec<StateFinding>>,
    /// New events received in the window, per kind, in code order.
    pub(crate) events: Vec<(Kind, u32)>,
    /// Log-cleared events received in the window, oldest first, as many as
    /// [`crate::digest`]'s caps allowed. The record does not check them.
    pub(crate) clears: Vec<Clear>,
    /// Log-cleared events in the window beyond those listed.
    pub(crate) more_clears: u32,
    /// Staff logons and reconnects in the window, one row per configured
    /// staff account, in byte order of the account. A window can span
    /// several configs and list more accounts than any one permits.
    pub(crate) staff: Vec<StaffRow>,
    /// Known logons, a listed program's among them, and reconnects in the
    /// window (kvakk#51, kvakk#55), one row per stored label across
    /// all configs in the window. A digest with any is stored under
    /// [`RecordTag::DigestKnownLogons`].
    pub(crate) known: Vec<StaffRow>,
    /// Defender platform versions installed in the window (kvakk#8), each
    /// once, in byte order, at most [`crate::digest::UPDATES_MAX`]. A digest
    /// with none anywhere is stored under [`RecordTag::Digest`], byte for
    /// byte as before; one with any under [`RecordTag::DigestUpdates`].
    pub(crate) updates: Vec<String>,
    /// Channels briefly unreadable in the window: holds resolved in time,
    /// at most [`crate::digest::GAPS_MAX`] channels, in byte order. A
    /// digest with any is stored under [`RecordTag::DigestGaps`].
    pub(crate) gaps: Vec<GapRow>,
    /// Holds resolved in the window on channels beyond those listed.
    pub(crate) more_gaps: u32,
    /// How far the versions its current heartbeat reported lag the fleet
    /// when the digest was decided. A digest with any is stored under
    /// [`RecordTag::DigestVersions`].
    pub(crate) lag: Lag,
    /// Times its class rose in the window (`reference/requirements.md`,
    /// point 16). A digest with any is stored under
    /// [`RecordTag::DigestRises`].
    pub(crate) rises: u32,
    /// Audit policy additions received in the window (kvakk#20), oldest
    /// first, as many as [`crate::digest`]'s caps allowed. A digest with
    /// any, or any beyond them, is stored under [`RecordTag::DigestAudits`].
    pub(crate) audits: Vec<AuditRow>,
    /// Audit policy additions in the window beyond those listed.
    pub(crate) more_audits: u32,
    /// Current heartbeats in the window that found the queue back at zero
    /// after one current heartbeat with posts in it, no queue warning owed
    /// (kvakk#25, [`Detail::Heartbeat`]'s `drained`). A digest with any is
    /// stored under [`RecordTag::DigestDrains`].
    pub(crate) drains: u32,
    /// Defender settings strengthened in the window (kvakk#43): each
    /// setting's stored threat once, in byte order, with how many events
    /// set it, as many as [`crate::digest`]'s caps allowed. A digest with
    /// any, or any beyond them, is stored under
    /// [`RecordTag::DigestStrengthened`].
    pub(crate) strengthened: Vec<StrengthRow>,
    /// Strengthening events in the window beyond the rows listed.
    pub(crate) more_strengthened: u32,
    /// Known programs' blocked attempts to open LSASS in the window
    /// (kvakk#56): each stored threat once, in byte order, with its count,
    /// at most [`crate::asr::KNOWN_MAX`]. A digest with any, or any beyond
    /// them, is stored under [`RecordTag::DigestLsass`].
    pub(crate) lsass: Vec<LsassRow>,
    /// Such blocks in the window beyond the rows listed.
    pub(crate) more_lsass: u32,
    /// Alerts about the host not reported cleared when the digest was
    /// decided, that its current heartbeat shows no finding for: critical
    /// ones first, then in key order, as many as [`crate::digest`]'s caps
    /// allowed. A digest with any, or any beyond them, is stored under
    /// [`RecordTag::DigestUncleared`].
    pub(crate) uncleared: Vec<Uncleared>,
    /// Such alerts beyond the rows listed.
    pub(crate) more_uncleared: u32,
}

/// An alert whose episode is open ([`crate::dedup`]).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Uncleared {
    /// What it is about: only what has an episode ([`What::episodic`]).
    pub(crate) what: What,
    /// The arrival of the record that alerted. For a held collection gap that
    /// is its page.
    pub(crate) since: Ticks,
    /// For a pool, the name that alert gave it: its key holds the `guid`
    /// alone.
    pub(crate) pool: Option<String>,
}

/// One known LSASS access in a digest window.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct LsassRow {
    /// The events' stored threat ([`crate::asr::access_parts`]).
    pub(crate) access: String,
    pub(crate) count: u32,
}

/// One Defender setting strengthened in a digest window.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct StrengthRow {
    /// The event's stored threat, `<key> = <data>`, cut to the digest's
    /// kept length.
    pub(crate) setting: String,
    pub(crate) count: u32,
}

/// One audit policy addition in a digest window: its arrival and the
/// event's fields as the classifier required them, each cut to the
/// digest's kept length.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct AuditRow {
    pub(crate) arrival: Ticks,
    pub(crate) user: String,
    pub(crate) domain: String,
    pub(crate) subcategory: String,
    pub(crate) changes: String,
}

/// One channel's brief collection gaps in a digest window.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct GapRow {
    /// The channel as stored (its key's threat), cut to the digest's kept
    /// length.
    pub(crate) channel: String,
    pub(crate) count: u32,
    /// The longest `after` among them.
    pub(crate) longest: Ticks,
}

/// One staff account's or known logon's activity in a digest window.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct StaffRow {
    /// The config entry as written, `DOMAIN\name`, or a known logon's
    /// stored label ([`Kind::KnownLogon`]).
    pub(crate) account: String,
    /// Security 4624s of a selected type.
    pub(crate) logons: u32,
    /// Security 4778s.
    pub(crate) reconnects: u32,
}

/// What a digest shows of a log-cleared event (the contract's
/// "Log-cleared events"), each value as the body held it.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Clear {
    pub(crate) arrival: Ticks,
    /// 1102 or 104.
    pub(crate) id: u64,
    pub(crate) user: Option<String>,
    pub(crate) channel: Option<String>,
    pub(crate) backup: Option<String>,
}

/// A dead-man decision: no fresh heartbeat from `host` within
/// the configured threshold ([`crate::timing::Timing::silent_after`]) of
/// `since`, decided at the frame's
/// arrival, with what had arrived from it instead since its last fresh
/// heartbeat (or since it was enrolled).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Silence {
    pub(crate) host: String,
    /// The class it was judged by: a server's silence (R4, critical), or a
    /// client's long absence (a warning). A server silence of a host whose
    /// absence was open is the promotion's escalation. Silences stored
    /// before classes are a server's.
    pub(crate) class: Class,
    /// The exact baseline, not the deadline: a deadline past the tick
    /// range would saturate and lose it.
    pub(crate) since: Ticks,
    /// Whether the baseline is a fresh heartbeat's arrival; if not, it is
    /// when the dead-man started watching the host.
    pub(crate) heard: bool,
    /// When this kvakk process started, for telling the reader that kvakk
    /// itself was not running for part of the silence.
    pub(crate) started: Ticks,
    pub(crate) evidence: Evidence,
}

/// Heartbeats that arrived but were not fresh, in two exclusive groups.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub(crate) struct Evidence {
    /// First conforming copies whose `sent` differed from arrival by more
    /// than [`crate::ledger::FRESH`].
    pub(crate) late: u32,
    /// The latest of those, `sent` minus arrival, clamped to the tick range.
    pub(crate) offset: Option<Ticks>,
    /// Reused ids or content that broke the contract.
    pub(crate) other: u32,
}

/// Who a request came from: a known token's owner or a pinned node's host,
/// which authentication gives, or a refused tailnet peer, which only a
/// [`Record::PeerRefused`] and its R5 key name.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Principal {
    /// The host's key: its configured name, lowercased.
    Host(String),
    Ntfy,
    /// A refused tailnet node, by its stable ID.
    Node(String),
    /// A refused tailnet peer that is no node, by its canonical address.
    Address(std::net::IpAddr),
    /// A machine's key: its configured name, lowercased.
    Machine(String),
}

impl Principal {
    /// Whether this names a refused tailnet peer rather than an
    /// authenticated principal.
    pub(crate) const fn is_peer(&self) -> bool {
        matches!(self, Self::Node(_) | Self::Address(_))
    }
}

/// How much of a refused node's tailnet name a refusal keeps, in bytes.
pub(crate) const PEER_NAME_MAX: usize = 64;

/// A stored post: everything past step 4.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Post {
    /// The token's host key.
    pub(crate) host: String,
    pub(crate) endpoint: Endpoint,
    /// SHA-256 of `body`. Retries compare these, not bytes, on SHA-256's
    /// collision resistance.
    pub(crate) digest: [u8; 32],
    pub(crate) outcome: Outcome,
    pub(crate) body: crate::body::Body,
    /// Some for a post from a host the committed watch held as a client:
    /// its warnings and notices are counted, not alerted
    /// ([`crate::rules::quieted`]). None for a server, and for every post
    /// stored before classes.
    pub(crate) client: Option<Quiet>,
    /// The enrollment this post made, its node's first accepted post.
    pub(crate) enrolled: Option<Box<Enrollment>>,
}

impl Post {
    /// The class the post was judged by.
    pub(crate) const fn class(&self) -> Class {
        if self.client.is_some() {
            Class::Client
        } else {
            Class::Server
        }
    }
}

/// A client heartbeat's quiet episodes: the warning state rules (their live
/// keys) whose condition it showed gone, then those it opened, each counted
/// once in the digest. Decided at commit; only a fresh heartbeat that became
/// current holds any.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub(crate) struct Quiet {
    pub(crate) ended: Vec<What>,
    pub(crate) opened: Vec<What>,
}

impl Frame {
    /// The R5 keys of everything this frame alerts on, in occurrence order
    /// ([`crate::rules::occurrences`]), including repeats: the holds it
    /// ended, then its record's own.
    pub(crate) fn mark_keys(&self) -> Vec<Key> {
        let ended = self.dedup.ended.iter().map(|p| p.key.clone());
        ended.chain(self.record.mark_keys()).collect()
    }
}

impl Record {
    /// The R5 keys encoded by this record, in occurrence order, including
    /// repeats. Uses the stored verdicts, class and finding codes.
    fn mark_keys(&self) -> Vec<Key> {
        match self {
            Self::PathRefused(who, _) => vec![Key::new(who.clone(), What::PathRefused)],
            Self::HostRefused {
                host,
                endpoint,
                claimed,
            } => vec![Key::new(
                Principal::Host(host.clone()),
                What::HostRefused {
                    endpoint: *endpoint,
                    claim: claimed.as_ref().map(|c| c.digest),
                },
            )],
            Self::PeerRefused { peer, why, .. } => {
                let what = if *why == PeerRefusal::Unclassed {
                    What::Unclassed
                } else {
                    What::PeerRefused
                };
                vec![Key::new(peer.clone(), what)]
            }
            Self::Observed(o) if o.effect == Effect::DropNone => {
                vec![Key::new(Principal::Node(o.node.clone()), What::Unclassed)]
            }
            Self::GapPages(pages) => pages.iter().map(|p| p.key.clone()).collect(),
            Self::Post(p) => p.mark_keys(),
            Self::Observed(_)
            | Self::Watch(_)
            | Self::Summaries(_)
            | Self::Identity(_)
            | Self::Digest(_)
            | Self::Silence(_)
            | Self::Note(_) => Vec::new(),
        }
    }
}

impl Post {
    fn mark_keys(&self) -> Vec<Key> {
        let Outcome::Accepted {
            findings, detail, ..
        } = &self.outcome
        else {
            return Vec::new();
        };
        let key = |what| Key::new(Principal::Host(self.host.clone()), what);
        let mut keys: Vec<_> = findings
            .iter()
            .map(|f| {
                key(What::Content {
                    endpoint: self.endpoint,
                    problem: f.problem,
                })
            })
            .collect();
        match &**detail {
            Detail::Heartbeat {
                findings, current, ..
            } => {
                keys.extend(findings.iter().filter_map(|f| {
                    let rule = f.rule();
                    (!crate::rules::quieted(self.class(), rule.severity()))
                        .then(|| key(f.what(*current && !rule.historical())))
                }));
            }
            Detail::Events(verdicts) => {
                keys.extend(verdicts.iter().filter_map(|v| {
                    let Verdict::New(e) = v else { return None };
                    let kind = AlertKind::new(e.kind)?;
                    (!crate::rules::quieted(self.class(), kind.severity()))
                        .then(|| key(crate::rules::event_what(e, kind)))
                }));
            }
        }
        keys
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Step 6 refused the envelope; answered 400 and alerted.
    Refused(Vec<Problem>),
    Accepted {
        id: String,
        /// Another body was stored earlier under the same (host, path, id).
        reused: bool,
        findings: Vec<Finding>,
        detail: Box<Detail>,
    },
}

impl Outcome {
    /// What was decided on the content; none for a refused envelope.
    pub(crate) fn detail(&self) -> Option<&Detail> {
        match self {
            Self::Refused(_) => None,
            Self::Accepted { detail, .. } => Some(detail),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Detail {
    Events(Vec<Verdict>),
    Heartbeat {
        fresh: bool,
        /// The heartbeat's `sent`.
        sent: Ticks,
        /// A fresh heartbeat that ended a silence: the "back" message.
        back: bool,
        /// It became the host's current state.
        current: bool,
        /// `queue`, if it conformed.
        queue: Option<u64>,
        /// R3's findings, decided at commit.
        findings: Vec<StateFinding>,
        /// A current heartbeat finding the queue empty where the current
        /// heartbeat before it, which carried no queue finding, held these
        /// posts, with no queue warning owed (kvakk#25): a queue back at
        /// zero by the next current heartbeat, counted in the digest.
        /// Decided at commit; stored under [`DetailTag::HeartbeatDrained`]
        /// exactly when present, and always positive.
        drained: Option<u64>,
    },
}

/// One `events` entry, in the post's order.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Verdict {
    New(EventFacts),
    /// A repeat of an event already stored from this host, or earlier in
    /// this post.
    Known,
    /// Did not conform; its finding says why.
    Malformed,
}

impl Detail {
    /// The `new` and `known` an `events` answer reports.
    pub(crate) fn counts(&self) -> Option<(u32, u32)> {
        let Self::Events(v) = self else {
            return None;
        };
        let n = |want: fn(&Verdict) -> bool| {
            u32::try_from(v.iter().filter(|x| want(x)).count()).unwrap_or(u32::MAX)
        };
        Some((
            n(|x| matches!(x, Verdict::New(_))),
            n(|x| matches!(x, Verdict::Known)),
        ))
    }
}

/// Declares a stored code enum once: the variants with their codes as the
/// discriminants under an explicit `repr`, `code` and `from_code`, and a
/// variant inventory under the given name, built for tests and any
/// additional configuration specified by the caller. Code 0 is reserved.
/// Every stored code namespace is declared through it: the payload's own
/// tags below and those other modules own ([`crate::rules::Kind`],
/// [`crate::rules::StateRule`], [`crate::content::Problem`],
/// [`crate::content::Endpoint`]). This module's tests pin every code, each
/// inventory whole, so a new variant fails them until its code is pinned.
macro_rules! stored_codes {
    (
        $(#[$enum_meta:meta])*
        enum $name:ident: $repr:ident, inventory $all:ident $(, cfg($inventory_cfg:meta))? {
            $( $(#[$meta:meta])* $variant:ident = $code:literal, )+
        }
    ) => {
        $(#[$enum_meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr($repr)]
        pub(crate) enum $name {
            $( $(#[$meta])* $variant = $code, )+
        }

        const _: () = {
            $(assert!($code != 0, "code 0 is reserved");)+
        };

        #[cfg(any(test $(, $inventory_cfg)?))]
        pub(crate) const $all: &[$name] = &[$($name::$variant),+];

        impl $name {
            pub(crate) const fn code(self) -> $repr {
                self as $repr
            }

            pub(crate) const fn from_code(c: $repr) -> Option<Self> {
                match c {
                    $($code => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}
pub(crate) use stored_codes;

// Bump the format when changing the payload layout and update its byte fixture.
// If replay must support another layout, dispatch to its decoder at the
// version byte in Frame::decode so each decoder reads one complete layout.
//
// Format 11 adds the dedup section's collection-gap holds and resolutions
// after its clearings; format 10, which has neither, still decodes, every
// other byte read the same way. Format 12 adds the holds a post ended after
// its resolutions; only a frame with some is stored under it, so every frame
// has one encoding and an older kvakk reads all the others.
const VERSION_ENDED: u8 = 12;
const VERSION: u8 = 11;
const VERSION_NO_HOLDS: u8 = 10;

// Each stored byte has its own namespace. The explicit repr and values are
// part of the payload format; changing one changes replay's meaning. Code 0 is
// reserved in every namespace, so a zero byte at a tag position never decodes.
stored_codes! {
enum RecordTag: u8, inventory RECORD_TAGS {
    Post = 1,
    PathRefused = 2,
    HostRefused = 3,
    Watch = 4,
    Silence = 5,
    Summaries = 6,
    Identity = 7,
    Digest = 8,
    /// A digest whose hosts also list Defender platform updates: the
    /// [`RecordTag::Digest`] layout with each host's updates after its
    /// staff rows.
    DigestUpdates = 9,
    PathRefusedWithPath = 10,
    GapPages = 11,
    /// A digest whose hosts also list brief collection gaps: the
    /// [`RecordTag::DigestUpdates`] layout with each host's gap rows and
    /// the count beyond them after its updates.
    DigestGaps = 12,
    /// Gap pages with an optional opening-report error after each page.
    GapPagesWithErrors = 13,
    /// A watch holding at least one client: the [`RecordTag::Watch`]
    /// layout with each key's class code after it. A watch of servers only
    /// keeps the old tag, byte for byte.
    WatchClasses = 14,
    /// A client's long absence: the [`RecordTag::Silence`] layout.
    Absence = 15,
    /// A post from a client: the [`RecordTag::Post`] layout followed by its
    /// quiet keys, those ended then those opened.
    ClientPost = 16,
    /// A digest naming a client or counting what the client filter counted:
    /// the [`RecordTag::DigestGaps`] layout, each host followed by its class
    /// code, its quieted kinds and its warning openings.
    DigestClasses = 17,
    /// A digest listing a host whose versions lag the fleet: the
    /// [`RecordTag::DigestClasses`] layout, each host followed by its
    /// reporter lag (name, own, newest) and its Tailscale lag (own,
    /// newest), each optional.
    DigestVersions = 18,
    /// A tailnet peer refused at step 1: its principal, the reason's code
    /// and its optional tailnet name.
    PeerRefused = 19,
    /// A watch whose hosts carry their node and Defender expectation: each
    /// key, its class code, its optional stable ID and its expectation's
    /// code. Every watch is stored under it from here on.
    WatchNodes = 20,
    /// A class observation: stable ID, host key, pin (0 or a class code),
    /// tag classes (bit 1 server, bit 2 client), resolved class (0 or a
    /// code) and the effect's code.
    Observed = 21,
    /// A post that enrolls its node: stable ID, class code, Defender code,
    /// whether again, the observation's tag bits and resolved class, then
    /// the post as [`RecordTag::Post`] or [`RecordTag::ClientPost`] stores
    /// it, that tag first.
    EnrollingPost = 22,
    /// A digest naming a class rise: the [`RecordTag::DigestVersions`]
    /// layout, each host followed by its rise count.
    DigestRises = 23,
    /// A digest listing an audit policy addition: the
    /// [`RecordTag::DigestRises`] layout, each host followed by its audit
    /// rows and the count beyond them.
    DigestAudits = 24,
    /// A digest counting a queue back at zero: the
    /// [`RecordTag::DigestAudits`] layout, each host followed by its drain
    /// count.
    DigestDrains = 25,
    /// A digest listing strengthened Defender settings: the
    /// [`RecordTag::DigestDrains`] layout, each host followed by its rows
    /// (setting, count) and the count beyond them.
    DigestStrengthened = 27,
    /// A machine's note: machine key, name, body digest, `id`, optional
    /// title, message, priority, then the body.
    Note = 26,
    /// A digest counting known logons: the
    /// [`RecordTag::DigestStrengthened`] layout, each host followed by its
    /// known logon rows, as staff rows are stored.
    DigestKnownLogons = 28,
    /// A digest counting known LSASS accesses: the
    /// [`RecordTag::DigestKnownLogons`] layout, each host followed by its
    /// rows (threat, count) and the count beyond them.
    DigestLsass = 29,
    /// A digest naming alerts not cleared that current state does not show:
    /// the [`RecordTag::DigestLsass`] layout, each host followed by its rows
    /// (what, as a key holds it after its subject, when it alerted, the
    /// optional pool name) and the count beyond them.
    DigestUncleared = 30,
    /// Summaries that say when each window's last repeat arrived: the
    /// [`RecordTag::Summaries`] layout with that time after each window.
    /// Every new summary is stored under it.
    SummariesTimed = 31,
}
}

/// Which optional sections a stored digest's hosts carry, by its tag.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct DigestLayout {
    updates: bool,
    gaps: bool,
    classes: bool,
    versions: bool,
    rises: bool,
    audits: bool,
    drains: bool,
    strengthened: bool,
    known: bool,
    lsass: bool,
    uncleared: bool,
}

impl DigestLayout {
    /// The one layout `hosts` is stored under. A decoded digest must have
    /// been stored under exactly this, so every digest has one encoding.
    fn needed_for(hosts: &[HostDigest]) -> Self {
        let uncleared = hosts
            .iter()
            .any(|h| !h.uncleared.is_empty() || h.more_uncleared > 0);
        let lsass = uncleared
            || hosts
                .iter()
                .any(|h| !h.lsass.is_empty() || h.more_lsass > 0);
        let known = lsass || hosts.iter().any(|h| !h.known.is_empty());
        let strengthened = known
            || hosts
                .iter()
                .any(|h| !h.strengthened.is_empty() || h.more_strengthened > 0);
        let drains = strengthened || hosts.iter().any(|h| h.drains > 0);
        let audits = drains
            || hosts
                .iter()
                .any(|h| !h.audits.is_empty() || h.more_audits > 0);
        let rises = audits || hosts.iter().any(|h| h.rises > 0);
        let versions = rises || hosts.iter().any(|h| !h.lag.is_empty());
        let classes = versions
            || hosts.iter().any(|h| {
                h.class == Class::Client || !h.quieted.is_empty() || !h.openings.is_empty()
            });
        let gaps = classes || hosts.iter().any(|h| !h.gaps.is_empty() || h.more_gaps > 0);
        let updates = gaps || hosts.iter().any(|h| !h.updates.is_empty());
        Self {
            updates,
            gaps,
            classes,
            versions,
            rises,
            audits,
            drains,
            strengthened,
            known,
            lsass,
            uncleared,
        }
    }

    /// The layout a digest tag stores: each tag carries every section of
    /// the tags before it, in this order. None for a tag that is no digest.
    const fn of(tag: RecordTag) -> Option<Self> {
        let depth = match tag {
            RecordTag::Digest => 0,
            RecordTag::DigestUpdates => 1,
            RecordTag::DigestGaps => 2,
            RecordTag::DigestClasses => 3,
            RecordTag::DigestVersions => 4,
            RecordTag::DigestRises => 5,
            RecordTag::DigestAudits => 6,
            RecordTag::DigestDrains => 7,
            RecordTag::DigestStrengthened => 8,
            RecordTag::DigestKnownLogons => 9,
            RecordTag::DigestLsass => 10,
            RecordTag::DigestUncleared => 11,
            _ => return None,
        };
        Some(Self {
            updates: depth >= 1,
            gaps: depth >= 2,
            classes: depth >= 3,
            versions: depth >= 4,
            rises: depth >= 5,
            audits: depth >= 6,
            drains: depth >= 7,
            strengthened: depth >= 8,
            known: depth >= 9,
            lsass: depth >= 10,
            uncleared: depth >= 11,
        })
    }

    const fn tag(self) -> RecordTag {
        if self.uncleared {
            RecordTag::DigestUncleared
        } else if self.lsass {
            RecordTag::DigestLsass
        } else if self.known {
            RecordTag::DigestKnownLogons
        } else if self.strengthened {
            RecordTag::DigestStrengthened
        } else if self.drains {
            RecordTag::DigestDrains
        } else if self.audits {
            RecordTag::DigestAudits
        } else if self.rises {
            RecordTag::DigestRises
        } else if self.versions {
            RecordTag::DigestVersions
        } else if self.classes {
            RecordTag::DigestClasses
        } else if self.gaps {
            RecordTag::DigestGaps
        } else if self.updates {
            RecordTag::DigestUpdates
        } else {
            RecordTag::Digest
        }
    }
}

stored_codes! {
enum KeyTag: u8, inventory KEY_TAGS {
    Event = 1,
    State = 2,
    Content = 3,
    Path = 4,
    Host = 5,
    Resource = 6,
    Peer = 7,
    Unclassed = 8,
}
}

stored_codes! {
enum OutcomeTag: u8, inventory OUTCOME_TAGS {
    Refused = 1,
    Accepted = 2,
}
}

stored_codes! {
enum DetailTag: u8, inventory DETAIL_TAGS {
    Events = 1,
    Heartbeat = 2,
    /// A heartbeat with a drain: the [`DetailTag::Heartbeat`] layout, then
    /// the posts the queue held. Only a fresh, current heartbeat reporting
    /// an empty queue has one.
    HeartbeatDrained = 3,
}
}

stored_codes! {
enum VerdictTag: u8, inventory VERDICT_TAGS {
    New = 1,
    Known = 2,
    Malformed = 3,
}
}

stored_codes! {
enum PrincipalTag: u8, inventory PRINCIPAL_TAGS {
    Host = 1,
    Ntfy = 2,
    /// A stable node ID, as a string.
    Node = 3,
    /// An IPv4 address: four bytes.
    Ipv4 = 4,
    /// An IPv6 address: sixteen bytes.
    Ipv6 = 5,
    /// A machine's key, as a string.
    Machine = 6,
}
}

const NO_EVENT: u32 = u32::MAX;

/// A Defender expectation's stored code: 1 none, 2 present without Tamper
/// Protection required, 3 present with it. 0 is no expectation stored.
const fn defender_code(d: Defender) -> u8 {
    match d {
        Defender::Absent => 1,
        Defender::Present { tamper: false } => 2,
        Defender::Present { tamper: true } => 3,
    }
}

const fn defender_from_code(c: u8) -> Option<Defender> {
    match c {
        1 => Some(Defender::Absent),
        2 => Some(Defender::Present { tamper: false }),
        3 => Some(Defender::Present { tamper: true }),
        _ => None,
    }
}

impl Dedup {
    /// The one format its frame is stored in.
    const fn format(&self) -> u8 {
        if self.ended.is_empty() {
            VERSION
        } else {
            VERSION_ENDED
        }
    }
}

impl Frame {
    /// Encodes a complete payload if all lengths fit and it stays within
    /// the journal's payload limit.
    pub(crate) fn encode(&self, limit: usize) -> Option<Vec<u8>> {
        let mut e = Enc::new(limit);
        e.u8(self.dedup.format());
        e.u64(self.seq);
        e.bytes(&self.arrival.to_le_bytes());
        match &self.record {
            Record::Post(p) => e.post_record(p),
            Record::Observed(o) => e.observed(o),
            Record::PathRefused(who, path) => e.path_refusal(who, path.as_deref()),
            Record::HostRefused {
                host,
                endpoint,
                claimed,
            } => {
                e.u8(RecordTag::HostRefused.code());
                e.str(host);
                e.u8(endpoint.code());
                match claimed {
                    Some(c) => {
                        e.u8(1);
                        e.str(&c.shown);
                        e.bytes(&c.digest);
                    }
                    None => e.u8(0),
                }
            }
            Record::PeerRefused { peer, why, name } => {
                e.u8(RecordTag::PeerRefused.code());
                e.principal(peer);
                e.u8(why.code());
                e.opt_str(name.as_deref());
            }
            Record::Summaries(windows) => e.summaries(windows)?,
            Record::Identity(bytes) => {
                e.u8(RecordTag::Identity.code());
                e.bytes(bytes);
            }
            Record::Digest(dg) => {
                let layout = DigestLayout::needed_for(&dg.hosts);
                e.u8(layout.tag().code());
                e.digest(dg, layout);
            }
            Record::GapPages(pages) => {
                let errors = pages.iter().any(|p| p.error.is_some());
                let tag = if errors {
                    RecordTag::GapPagesWithErrors
                } else {
                    RecordTag::GapPages
                };
                e.u8(tag.code());
                e.len(pages.len());
                for p in pages {
                    e.page(p);
                    if errors {
                        e.opt_str(p.error.as_deref());
                    }
                }
            }
            Record::Watch(hosts) => e.watch(hosts),
            Record::Note(n) => {
                e.u8(RecordTag::Note.code());
                e.str(&n.machine);
                e.str(&n.name);
                e.bytes(&n.digest);
                e.str(&n.note.id);
                e.opt_str(n.note.title.as_deref());
                e.str(&n.note.message);
                e.u8(n.note.priority);
                e.len(n.body.len());
                e.bytes(&n.body);
            }
            Record::Silence(s) => {
                let tag = match s.class {
                    Class::Server => RecordTag::Silence,
                    Class::Client => RecordTag::Absence,
                };
                e.u8(tag.code());
                e.str(&s.host);
                e.i64(s.since);
                e.u8(u8::from(s.heard));
                e.i64(s.started);
                let ev = &s.evidence;
                e.u32(ev.late);
                match ev.offset {
                    Some(o) => {
                        e.u8(1);
                        e.i64(o);
                    }
                    None => e.u8(0),
                }
                e.u32(ev.other);
            }
        }
        e.dedup(&self.dedup);
        e.finish()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut d = Dec(bytes);
        let (holds, ends) = match d.u8()? {
            VERSION_ENDED => (true, true),
            VERSION => (true, false),
            VERSION_NO_HOLDS => (false, false),
            _ => return None,
        };
        let seq = d.u64()?;
        let arrival = i64::from_le_bytes(d.take(8)?.try_into().ok()?);
        let record = decode_record(&mut d)?;
        let n = d.u32()?;
        let marks = (0..n)
            .map(|_| {
                Some(Mark {
                    key: d.key()?,
                    opened: d.opt_i64()?,
                    counted: d.u32()?,
                })
            })
            .collect::<Option<_>>()?;
        let n = d.u32()?;
        let cleared = (0..n)
            .map(|_| {
                let key = d.key()?;
                let held = match d.u8()? {
                    0 => None,
                    1 => Some(Held {
                        start: d.i64()?,
                        deadline: d.i64()?,
                        count: d.u32()?,
                    }),
                    _ => return None,
                };
                Some(Clearing { key, held })
            })
            .collect::<Option<_>>()?;
        let (holds, resolved) = if holds {
            let n = d.u32()?;
            let holds = (0..n)
                .map(|_| {
                    Some(Hold {
                        key: d.key()?,
                        deadline: d.i64()?,
                        since: d.i64()?,
                    })
                })
                .collect::<Option<_>>()?;
            let n = d.u32()?;
            let resolved = (0..n)
                .map(|_| {
                    Some(Resolved {
                        key: d.key()?,
                        start: d.i64()?,
                        deadline: d.i64()?,
                        after: d.i64()?,
                    })
                })
                .collect::<Option<_>>()?;
            (holds, resolved)
        } else {
            (Vec::new(), Vec::new())
        };
        let ended = if ends {
            let n = d.u32().filter(|&n| n > 0)?;
            (0..n).map(|_| d.page(true)).collect::<Option<_>>()?
        } else {
            Vec::new()
        };
        let dedup = Dedup {
            marks,
            cleared,
            holds,
            resolved,
            ended,
        };
        d.0.is_empty().then_some(Self {
            seq,
            arrival,
            record,
            dedup,
        })
    }
}

/// A refusal's payload under `tag`. A path refusal names an authenticated
/// principal; a peer refusal only a peer, a known reason, and a name
/// within [`PEER_NAME_MAX`].
fn decode_refusal(d: &mut Dec<'_>, tag: RecordTag) -> Option<Record> {
    Some(match tag {
        RecordTag::PathRefused => Record::PathRefused(d.authenticated()?, None),
        RecordTag::PathRefusedWithPath => Record::PathRefused(d.authenticated()?, Some(d.str()?)),
        RecordTag::HostRefused => Record::HostRefused {
            host: d.str()?,
            endpoint: Endpoint::from_code(d.u8()?)?,
            claimed: match d.u8()? {
                0 => None,
                1 => Some(Claim {
                    shown: d.str()?,
                    digest: d.take(32)?.try_into().ok()?,
                }),
                _ => return None,
            },
        },
        RecordTag::PeerRefused => {
            let peer = d.principal().filter(Principal::is_peer)?;
            let why = PeerRefusal::from_code(d.u8()?)?;
            let name = d.opt_str()?;
            if name.as_ref().is_some_and(|n| n.len() > PEER_NAME_MAX) {
                return None;
            }
            // As ingest makes them: no node by its address and without a
            // name, a node by its stable ID.
            let address = matches!(peer, Principal::Address(_));
            if address != (why == PeerRefusal::NotNode) || (address && name.is_some()) {
                return None;
            }
            Record::PeerRefused { peer, why, name }
        }
        _ => return None,
    })
}

/// An enrolling post: its enrollment, then the post under its own tag.
fn decode_enrolling(d: &mut Dec<'_>) -> Option<Post> {
    let node = d.str().filter(|id| crate::tailnet::is_stable_id(id))?;
    let class = Class::from_code(d.u8()?)?;
    let defender = defender_from_code(d.u8()?)?;
    let again = d.flag()?;
    let seen = d.seen()?;
    let mut p = match RecordTag::from_code(d.u8()?)? {
        RecordTag::Post => decode_post(d)?,
        RecordTag::ClientPost => {
            let mut p = decode_post(d)?;
            let ended = d.quiet(&p.host)?;
            let opened = d.quiet(&p.host)?;
            p.client = Some(Quiet { ended, opened });
            p
        }
        _ => return None,
    };
    // An enrolling post is accepted and judged by its class.
    if p.class() != class || !matches!(p.outcome, Outcome::Accepted { .. }) {
        return None;
    }
    p.enrolled = Some(Box::new(Enrollment {
        node,
        class,
        defender,
        again,
        seen,
    }));
    Some(p)
}

fn decode_observed(d: &mut Dec<'_>) -> Option<Observation> {
    let node = d.str().filter(|id| crate::tailnet::is_stable_id(id))?;
    let host = d.str()?;
    let pin = match d.u8()? {
        0 => None,
        c => Some(Class::from_code(c)?),
    };
    Some(Observation {
        node,
        host,
        pin,
        seen: d.seen()?,
        effect: Effect::from_code(d.u8()?)?,
    })
}

/// A watch under `tag`, each in the one encoding it has: servers only
/// under [`RecordTag::Watch`], a client under [`RecordTag::WatchClasses`],
/// a node or an expectation under [`RecordTag::WatchNodes`].
fn decode_watch(d: &mut Dec<'_>, tag: RecordTag) -> Option<Vec<Watched>> {
    let n = d.u32()?;
    let hosts: Vec<Watched> = (0..n)
        .map(|_| {
            let key = d.str()?;
            let class = match tag {
                RecordTag::Watch => Class::Server,
                _ => Class::from_code(d.u8()?)?,
            };
            if tag != RecordTag::WatchNodes {
                return Some(Watched::legacy(&key, class));
            }
            let node = match d.opt_str()? {
                Some(id) if crate::tailnet::is_stable_id(&id) => Some(id),
                Some(_) => return None,
                None => None,
            };
            let defender = match d.u8()? {
                0 => None,
                c => Some(defender_from_code(c)?),
            };
            Some(Watched {
                key,
                class,
                node,
                defender,
            })
        })
        .collect::<Option<_>>()?;
    let nodes = hosts
        .iter()
        .any(|h| h.node.is_some() || h.defender.is_some());
    let clients = hosts.iter().any(|h| h.class == Class::Client);
    let fits = match tag {
        RecordTag::WatchNodes => nodes,
        RecordTag::WatchClasses => clients,
        _ => true,
    };
    fits.then_some(hosts)
}

fn decode_record(d: &mut Dec<'_>) -> Option<Record> {
    let tag = RecordTag::from_code(d.u8()?)?;
    Some(match tag {
        RecordTag::Post => Record::Post(decode_post(d)?),
        RecordTag::ClientPost => {
            let mut p = decode_post(d)?;
            let ended = d.quiet(&p.host)?;
            let opened = d.quiet(&p.host)?;
            p.client = Some(Quiet { ended, opened });
            Record::Post(p)
        }
        RecordTag::PathRefused
        | RecordTag::PathRefusedWithPath
        | RecordTag::HostRefused
        | RecordTag::PeerRefused => decode_refusal(d, tag)?,
        RecordTag::EnrollingPost => Record::Post(decode_enrolling(d)?),
        RecordTag::Observed => Record::Observed(decode_observed(d)?),
        RecordTag::Watch | RecordTag::WatchClasses | RecordTag::WatchNodes => {
            Record::Watch(decode_watch(d, tag)?)
        }
        RecordTag::Summaries | RecordTag::SummariesTimed => {
            let timed = tag == RecordTag::SummariesTimed;
            let n = d.u32()?;
            let windows: Vec<Window> = (0..n).map(|_| d.window(timed)).collect::<Option<_>>()?;
            // Without a window there is no time to store it under this for.
            if timed && windows.is_empty() {
                return None;
            }
            Record::Summaries(windows)
        }
        RecordTag::Identity => Record::Identity(d.take(16)?.try_into().ok()?),
        RecordTag::Note => Record::Note(decode_note(d)?),
        RecordTag::Digest
        | RecordTag::DigestUpdates
        | RecordTag::DigestGaps
        | RecordTag::DigestClasses
        | RecordTag::DigestVersions
        | RecordTag::DigestRises
        | RecordTag::DigestAudits
        | RecordTag::DigestDrains
        | RecordTag::DigestStrengthened
        | RecordTag::DigestKnownLogons
        | RecordTag::DigestLsass
        | RecordTag::DigestUncleared => Record::Digest(d.digest(DigestLayout::of(tag)?)?),
        RecordTag::GapPages | RecordTag::GapPagesWithErrors => {
            let n = d.u32()?;
            let pages: Vec<Page> = (0..n)
                .map(|_| d.page(tag == RecordTag::GapPagesWithErrors))
                .collect::<Option<_>>()?;
            if pages.is_empty() {
                return None;
            }
            Record::GapPages(pages)
        }
        RecordTag::Silence | RecordTag::Absence => Record::Silence(Silence {
            class: if tag == RecordTag::Absence {
                Class::Client
            } else {
                Class::Server
            },
            host: d.str()?,
            since: d.i64()?,
            heard: d.flag()?,
            started: d.i64()?,
            evidence: Evidence {
                late: d.u32()?,
                offset: match d.u8()? {
                    0 => None,
                    1 => Some(d.i64()?),
                    _ => return None,
                },
                other: d.u32()?,
            },
        }),
    })
}

/// A note as [`RecordTag::Note`] stores it, held to what ingest accepts.
fn decode_note(d: &mut Dec<'_>) -> Option<Note> {
    let machine = d.str().filter(|a| crate::note::is_machine_key(a))?;
    let name = d.str().filter(|n| n.eq_ignore_ascii_case(&machine))?;
    let digest: [u8; 32] = d.take(32)?.try_into().ok()?;
    let id = d.str().filter(|id| crate::content::valid_id(id))?;
    let title = d.opt_str()?;
    if title.as_deref().is_some_and(|t| !crate::note::title_ok(t)) {
        return None;
    }
    let message = d.str().filter(|m| crate::note::message_ok(m))?;
    let priority = d.u8().filter(|p| (1..=5).contains(p))?;
    let n = d.u32()?;
    let body = d.take(usize::try_from(n).ok()?)?.to_vec();
    if crate::content::digest(&body) != digest {
        return None;
    }
    // The body is the note ingest read: under the body limit, a note, and
    // the very fields stored beside it.
    let read = (body.len() <= crate::contract::BODY_MAX)
        .then(|| crate::json::parse_object(&body).ok())
        .flatten()
        .and_then(|map| crate::note::read(&map).ok())?;
    if read.id != id || read.title != title || read.message != message || read.priority != priority
    {
        return None;
    }
    Some(Note {
        machine,
        name,
        digest,
        note: crate::note::Note {
            id,
            title,
            message,
            priority,
        },
        body,
    })
}

fn encode_post(e: &mut Enc, p: &Post) {
    e.str(&p.host);
    e.u8(p.endpoint.code());
    e.bytes(&p.digest);
    match &p.outcome {
        Outcome::Refused(problems) => {
            e.u8(OutcomeTag::Refused.code());
            e.len(problems.len());
            for pr in problems {
                e.u16(pr.code());
            }
        }
        Outcome::Accepted {
            id,
            reused,
            findings,
            detail,
        } => {
            e.u8(OutcomeTag::Accepted.code());
            e.str(id);
            e.u8(u8::from(*reused));
            e.len(findings.len());
            for f in findings {
                e.u16(f.problem.code());
                e.u32(f.event.unwrap_or(NO_EVENT));
            }
            encode_detail(e, detail);
        }
    }
    e.len(p.body.len());
    e.bytes(&p.body);
}

fn encode_detail(e: &mut Enc, detail: &Detail) {
    match detail {
        Detail::Events(verdicts) => {
            e.u8(DetailTag::Events.code());
            e.len(verdicts.len());
            for v in verdicts {
                match v {
                    Verdict::New(f) => {
                        e.u8(VerdictTag::New.code());
                        e.bytes(&f.identity);
                        e.u8(f.kind.code());
                        e.opt_str(f.threat.as_deref());
                        e.str(&f.channel);
                        e.str(&f.provider);
                        e.u64(f.id);
                    }
                    Verdict::Known => e.u8(VerdictTag::Known.code()),
                    Verdict::Malformed => e.u8(VerdictTag::Malformed.code()),
                }
            }
        }
        Detail::Heartbeat {
            fresh,
            sent,
            back,
            current,
            queue,
            findings,
            drained,
        } => {
            e.u8(match drained {
                Some(_) => DetailTag::HeartbeatDrained.code(),
                None => DetailTag::Heartbeat.code(),
            });
            e.u8(u8::from(*fresh));
            e.i64(*sent);
            e.u8(u8::from(*back));
            e.u8(u8::from(*current));
            match queue {
                Some(q) => {
                    e.u8(1);
                    e.u64(*q);
                }
                None => e.u8(0),
            }
            e.len(findings.len());
            for f in findings {
                encode_state(e, f);
            }
            if let Some(n) = drained {
                e.u64(*n);
            }
        }
    }
}

fn encode_state(e: &mut Enc, f: &StateFinding) {
    e.u8(f.rule().code());
    match f {
        StateFinding::Threats(n) | StateFinding::Rejected(n) => e.u64(*n),
        StateFinding::SignaturesStale(t) | StateFinding::SignaturesFuture(t) => e.i64(*t),
        StateFinding::QueueGrowing { from, to } | StateFinding::QueueBacklog { from, to } => {
            e.u64(*from);
            e.u64(*to);
        }
        StateFinding::PoolUnhealthy { guid, name, health } => {
            e.str(guid);
            e.str(name);
            e.str(health);
        }
        // The level is the rule's code.
        StateFinding::PoolFill {
            guid, name, used, ..
        } => {
            e.str(guid);
            e.str(name);
            e.u8(*used);
        }
        StateFinding::FilesystemFill { mount, used, .. } => {
            e.str(mount);
            e.u8(*used);
        }
        StateFinding::PoolsUnread(error) => e.str(error),
        StateFinding::PoolFillUnread { guid, name, error } => {
            e.str(guid);
            e.str(name);
            e.str(error);
        }
        StateFinding::FilesystemUnread { mount, error } => {
            e.str(mount);
            e.str(error);
        }
        StateFinding::RealtimeOff
        | StateFinding::BehaviorOff
        | StateFinding::TamperOff
        | StateFinding::DefenderAbsent
        | StateFinding::DefenderError
        | StateFinding::MailCheckFailed
        | StateFinding::MailSendFailed
        | StateFinding::MailCheckReported
        | StateFinding::MailSendReported => {}
    }
}

fn decode_state(d: &mut Dec<'_>) -> Option<StateFinding> {
    Some(match StateRule::from_code(d.u8()?)? {
        StateRule::RealtimeOff => StateFinding::RealtimeOff,
        StateRule::BehaviorOff => StateFinding::BehaviorOff,
        StateRule::TamperOff => StateFinding::TamperOff,
        StateRule::Threats => StateFinding::Threats(d.u64()?),
        StateRule::DefenderAbsent => StateFinding::DefenderAbsent,
        StateRule::DefenderError => StateFinding::DefenderError,
        StateRule::SignaturesStale => StateFinding::SignaturesStale(d.i64()?),
        StateRule::SignaturesFuture => StateFinding::SignaturesFuture(d.i64()?),
        StateRule::Rejected => StateFinding::Rejected(d.u64()?),
        StateRule::QueueGrowing => StateFinding::QueueGrowing {
            from: d.u64()?,
            to: d.u64()?,
        },
        StateRule::QueueBacklog => StateFinding::QueueBacklog {
            from: d.u64()?,
            to: d.u64()?,
        },
        StateRule::MailCheckFailed => StateFinding::MailCheckFailed,
        StateRule::MailSendFailed => StateFinding::MailSendFailed,
        StateRule::MailCheckReported => StateFinding::MailCheckReported,
        StateRule::MailSendReported => StateFinding::MailSendReported,
        StateRule::PoolUnhealthy => StateFinding::PoolUnhealthy {
            guid: d.str()?,
            name: d.str()?,
            health: d.str()?,
        },
        StateRule::PoolFillWarning => pool_fill(d, Level::Warning)?,
        StateRule::PoolFillCritical => pool_fill(d, Level::Critical)?,
        StateRule::FilesystemFillWarning => filesystem_fill(d, Level::Warning)?,
        StateRule::FilesystemFillCritical => filesystem_fill(d, Level::Critical)?,
        StateRule::PoolsUnread => StateFinding::PoolsUnread(d.str()?),
        StateRule::PoolFillUnread => StateFinding::PoolFillUnread {
            guid: d.str()?,
            name: d.str()?,
            error: d.str()?,
        },
        StateRule::FilesystemUnread => StateFinding::FilesystemUnread {
            mount: d.str()?,
            error: d.str()?,
        },
    })
}

fn pool_fill(d: &mut Dec<'_>, level: Level) -> Option<StateFinding> {
    Some(StateFinding::PoolFill {
        guid: d.str()?,
        name: d.str()?,
        level,
        used: d.u8()?,
    })
}

fn filesystem_fill(d: &mut Dec<'_>, level: Level) -> Option<StateFinding> {
    Some(StateFinding::FilesystemFill {
        mount: d.str()?,
        level,
        used: d.u8()?,
    })
}

fn decode_post(d: &mut Dec<'_>) -> Option<Post> {
    let host = d.str()?;
    let endpoint = Endpoint::from_code(d.u8()?)?;
    let digest = d.take(32)?.try_into().ok()?;
    let outcome = match OutcomeTag::from_code(d.u8()?)? {
        OutcomeTag::Refused => {
            let n = d.u32()?;
            let problems = (0..n)
                .map(|_| Problem::from_code(d.u16()?))
                .collect::<Option<_>>()?;
            Outcome::Refused(problems)
        }
        OutcomeTag::Accepted => Outcome::Accepted {
            id: d.str()?,
            reused: d.flag()?,
            findings: decode_findings(d)?,
            detail: Box::new(decode_detail(d)?),
        },
    };
    let n = d.u32()?;
    let body = d.take(usize::try_from(n).ok()?)?.to_vec().into();
    Some(Post {
        host,
        endpoint,
        digest,
        outcome,
        body,
        client: None,
        enrolled: None,
    })
}

fn decode_findings(d: &mut Dec<'_>) -> Option<Vec<Finding>> {
    let n = d.u32()?;
    (0..n)
        .map(|_| {
            let problem = Problem::from_code(d.u16()?)?;
            let event = d.u32()?;
            Some(Finding {
                problem,
                event: (event != NO_EVENT).then_some(event),
            })
        })
        .collect()
}

fn decode_detail(d: &mut Dec<'_>) -> Option<Detail> {
    match DetailTag::from_code(d.u8()?)? {
        DetailTag::Events => {
            let n = d.u32()?;
            let verdicts = (0..n)
                .map(|_| match VerdictTag::from_code(d.u8()?)? {
                    VerdictTag::New => Some(Verdict::New(decode_new(d)?)),
                    VerdictTag::Known => Some(Verdict::Known),
                    VerdictTag::Malformed => Some(Verdict::Malformed),
                })
                .collect::<Option<_>>()?;
            Some(Detail::Events(verdicts))
        }
        tag @ (DetailTag::Heartbeat | DetailTag::HeartbeatDrained) => {
            let fresh = d.flag()?;
            let sent = d.i64()?;
            let back = d.flag()?;
            let current = d.flag()?;
            let queue = match d.u8()? {
                0 => None,
                1 => Some(d.u64()?),
                _ => return None,
            };
            let n = d.u32()?;
            let findings = (0..n).map(|_| decode_state(d)).collect::<Option<_>>()?;
            // One encoding: a drain is only ever stored positive, on a
            // fresh current heartbeat that found the queue empty.
            let drained = match tag {
                DetailTag::HeartbeatDrained => {
                    let n = d.u64()?;
                    (n > 0 && fresh && current && queue == Some(0)).then_some(())?;
                    Some(n)
                }
                _ => None,
            };
            Some(Detail::Heartbeat {
                fresh,
                sent,
                back,
                current,
                queue,
                findings,
                drained,
            })
        }
    }
}

fn decode_new(d: &mut Dec<'_>) -> Option<EventFacts> {
    Some(EventFacts {
        identity: d.take(32)?.try_into().ok()?,
        kind: Kind::from_code(d.u8()?)?,
        threat: d.opt_str()?,
        channel: d.str()?,
        provider: d.str()?,
        id: d.u64()?,
    })
}

pub(crate) struct Enc {
    buf: Vec<u8>,
    limit: usize,
    too_large: bool,
}

impl Enc {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            too_large: false,
        }
    }

    pub(crate) fn finish(self) -> Option<Vec<u8>> {
        (!self.too_large).then_some(self.buf)
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        if bytes.len() > self.limit - self.buf.len() {
            self.too_large = true;
        }
        if !self.too_large {
            self.buf.extend_from_slice(bytes);
        }
    }

    pub(crate) fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }
    fn u16(&mut self, v: u16) {
        self.bytes(&v.to_le_bytes());
    }
    pub(crate) fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
    pub(crate) fn i64(&mut self, v: i64) {
        self.bytes(&v.to_le_bytes());
    }
    /// A count or length that cannot be represented invalidates the whole
    /// encoding. The decoder must see the exact number of items or bytes.
    pub(crate) fn len(&mut self, n: usize) {
        match u32::try_from(n) {
            Ok(n) => self.u32(n),
            Err(_) => self.too_large = true,
        }
    }
    pub(crate) fn str(&mut self, s: &str) {
        self.len(s.len());
        self.bytes(s.as_bytes());
    }
    fn path_refusal(&mut self, who: &Principal, path: Option<&str>) {
        let tag = if path.is_some() {
            RecordTag::PathRefusedWithPath
        } else {
            RecordTag::PathRefused
        };
        self.u8(tag.code());
        self.principal(who);
        if let Some(path) = path {
            self.str(path);
        }
    }
    pub(crate) fn opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(s) => {
                self.u8(1);
                self.str(s);
            }
            None => self.u8(0),
        }
    }
    fn opt_i64(&mut self, v: Option<i64>) {
        match v {
            Some(v) => {
                self.u8(1);
                self.i64(v);
            }
            None => self.u8(0),
        }
    }
    fn principal(&mut self, p: &Principal) {
        match p {
            Principal::Host(h) => {
                self.u8(PrincipalTag::Host.code());
                self.str(h);
            }
            Principal::Ntfy => self.u8(PrincipalTag::Ntfy.code()),
            Principal::Node(id) => {
                self.u8(PrincipalTag::Node.code());
                self.str(id);
            }
            Principal::Address(std::net::IpAddr::V4(a)) => {
                self.u8(PrincipalTag::Ipv4.code());
                self.bytes(&a.octets());
            }
            Principal::Address(std::net::IpAddr::V6(a)) => {
                self.u8(PrincipalTag::Ipv6.code());
                self.bytes(&a.octets());
            }
            Principal::Machine(key) => {
                self.u8(PrincipalTag::Machine.code());
                self.str(key);
            }
        }
    }
    fn key(&mut self, k: &Key) {
        // A stored key is its canonical bytes, written unframed, so the
        // payload and the key's identity stay byte-for-byte the same.
        self.bytes(k.canonical_bytes());
    }
    fn what(&mut self, what: &What) {
        match what {
            What::Event {
                kind,
                channel,
                provider,
                id,
                threat,
            } => {
                self.u8(KeyTag::Event.code());
                self.u8(kind.kind().code());
                self.str(channel);
                self.str(provider);
                self.u64(*id);
                self.opt_str(threat.as_deref());
            }
            What::State { rule, live } => {
                self.u8(KeyTag::State.code());
                self.u8(rule.code());
                self.u8(u8::from(*live));
            }
            What::Resource {
                rule,
                resource,
                live,
            } => {
                self.u8(KeyTag::Resource.code());
                self.u8(rule.code());
                self.str(resource);
                self.u8(u8::from(*live));
            }
            What::Content { endpoint, problem } => {
                self.u8(KeyTag::Content.code());
                self.u8(endpoint.code());
                self.u16(problem.code());
            }
            What::PathRefused => self.u8(KeyTag::Path.code()),
            What::HostRefused { endpoint, claim } => {
                self.u8(KeyTag::Host.code());
                self.u8(endpoint.code());
                match claim {
                    Some(c) => {
                        self.u8(1);
                        self.bytes(c);
                    }
                    None => self.u8(0),
                }
            }
            What::PeerRefused => self.u8(KeyTag::Peer.code()),
            What::Unclassed => self.u8(KeyTag::Unclassed.code()),
        }
    }
    /// Summaries, their tag first. All or none of them have the last repeat's
    /// arrival: a mix has no encoding, and is none.
    fn summaries(&mut self, windows: &[Window]) -> Option<()> {
        let timed = windows.iter().any(|w| w.last.is_some());
        let tag = if timed {
            RecordTag::SummariesTimed
        } else {
            RecordTag::Summaries
        };
        self.u8(tag.code());
        self.len(windows.len());
        for w in windows {
            self.window(w);
            if timed {
                self.i64(w.last?);
            }
        }
        Some(())
    }
    fn window(&mut self, w: &Window) {
        self.key(&w.key);
        self.i64(w.start);
        self.i64(w.deadline);
        self.u32(w.count);
        self.opt_i64(w.next);
    }
    fn dedup(&mut self, d: &Dedup) {
        self.len(d.marks.len());
        for m in &d.marks {
            self.key(&m.key);
            self.opt_i64(m.opened);
            self.u32(m.counted);
        }
        self.len(d.cleared.len());
        for c in &d.cleared {
            self.key(&c.key);
            match c.held {
                Some(h) => {
                    self.u8(1);
                    self.i64(h.start);
                    self.i64(h.deadline);
                    self.u32(h.count);
                }
                None => self.u8(0),
            }
        }
        self.len(d.holds.len());
        for h in &d.holds {
            self.key(&h.key);
            self.i64(h.deadline);
            self.i64(h.since);
        }
        self.len(d.resolved.len());
        for r in &d.resolved {
            self.key(&r.key);
            self.i64(r.start);
            self.i64(r.deadline);
            self.i64(r.after);
        }
        if !d.ended.is_empty() {
            self.len(d.ended.len());
            for p in &d.ended {
                self.page(p);
                self.opt_str(p.error.as_deref());
            }
        }
    }
    fn page(&mut self, p: &Page) {
        self.key(&p.key);
        self.i64(p.start);
        self.i64(p.deadline);
        self.i64(p.since);
        self.u32(p.count);
    }
    fn digest(&mut self, d: &Digest, layout: DigestLayout) {
        let DigestLayout {
            updates,
            gaps,
            classes,
            versions,
            rises,
            audits,
            drains,
            strengthened,
            known,
            lsass,
            uncleared,
        } = layout;
        self.i64(d.slot);
        self.u32(d.skipped);
        self.u64(d.unauthorized);
        self.i64(d.unauthorized_since);
        self.len(d.hosts.len());
        for h in &d.hosts {
            self.str(&h.host);
            self.opt_i64(h.last_fresh);
            self.u8(u8::from(h.silent));
            match &h.state {
                Some(findings) => {
                    self.u8(1);
                    self.len(findings.len());
                    for f in findings {
                        encode_state(self, f);
                    }
                }
                None => self.u8(0),
            }
            self.len(h.events.len());
            for (kind, n) in &h.events {
                self.u8(kind.code());
                self.u32(*n);
            }
            self.len(h.clears.len());
            for c in &h.clears {
                self.i64(c.arrival);
                self.u64(c.id);
                self.opt_str(c.user.as_deref());
                self.opt_str(c.channel.as_deref());
                self.opt_str(c.backup.as_deref());
            }
            self.u32(h.more_clears);
            self.staff_rows(&h.staff);
            if updates {
                self.len(h.updates.len());
                for u in &h.updates {
                    self.str(u);
                }
            }
            if gaps {
                self.len(h.gaps.len());
                for g in &h.gaps {
                    self.str(&g.channel);
                    self.u32(g.count);
                    self.i64(g.longest);
                }
                self.u32(h.more_gaps);
            }
            if classes {
                self.u8(h.class.code());
                self.len(h.quieted.len());
                for (kind, n) in &h.quieted {
                    self.u8(kind.code());
                    self.u32(*n);
                }
                self.len(h.openings.len());
                for (rule, n) in &h.openings {
                    self.u8(rule.code());
                    self.u32(*n);
                }
            }
            if versions {
                self.lag(&h.lag);
            }
            if rises {
                self.u32(h.rises);
            }
            if audits {
                self.audits(h);
            }
            if drains {
                self.u32(h.drains);
            }
            if strengthened {
                self.strength_rows(h);
            }
            if known {
                self.staff_rows(&h.known);
            }
            if lsass {
                self.lsass_rows(h);
            }
            if uncleared {
                self.uncleared_rows(h);
            }
        }
    }
    /// A host's alerts not cleared and the count beyond them.
    fn uncleared_rows(&mut self, h: &HostDigest) {
        self.len(h.uncleared.len());
        for row in &h.uncleared {
            self.what(&row.what);
            self.i64(row.since);
            self.opt_str(row.pool.as_deref());
        }
        self.u32(h.more_uncleared);
    }
    /// A host's strengthened Defender settings and the count beyond them.
    fn strength_rows(&mut self, h: &HostDigest) {
        self.len(h.strengthened.len());
        for s in &h.strengthened {
            self.str(&s.setting);
            self.u32(s.count);
        }
        self.u32(h.more_strengthened);
    }
    /// A host's known LSASS accesses and the count beyond them.
    fn lsass_rows(&mut self, h: &HostDigest) {
        self.len(h.lsass.len());
        for row in &h.lsass {
            self.str(&row.access);
            self.u32(row.count);
        }
        self.u32(h.more_lsass);
    }
    fn staff_rows(&mut self, rows: &[StaffRow]) {
        self.len(rows.len());
        for s in rows {
            self.str(&s.account);
            self.u32(s.logons);
            self.u32(s.reconnects);
        }
    }
    /// A host's version lag: each row's presence, then the row.
    fn lag(&mut self, lag: &Lag) {
        match &lag.reporter {
            Some((name, b)) => {
                self.u8(1);
                self.str(name);
                self.str(&b.own);
                self.str(&b.newest);
            }
            None => self.u8(0),
        }
        match &lag.tailscale {
            Some(b) => {
                self.u8(1);
                self.str(&b.own);
                self.str(&b.newest);
            }
            None => self.u8(0),
        }
    }
    /// A host's audit rows and the count beyond them, its last section.
    fn audits(&mut self, h: &HostDigest) {
        self.len(h.audits.len());
        for a in &h.audits {
            self.i64(a.arrival);
            self.str(&a.user);
            self.str(&a.domain);
            self.str(&a.subcategory);
            self.str(&a.changes);
        }
        self.u32(h.more_audits);
    }
    /// A watch, its tag first: [`RecordTag::WatchNodes`] once any host has
    /// an expectation (every watch kvakk stores now), else the older tags a
    /// watch read from a store before nodes keeps.
    fn watch(&mut self, hosts: &[Watched]) {
        if hosts
            .iter()
            .any(|h| h.defender.is_some() || h.node.is_some())
        {
            self.u8(RecordTag::WatchNodes.code());
            self.len(hosts.len());
            for h in hosts {
                self.str(&h.key);
                self.u8(h.class.code());
                self.opt_str(h.node.as_deref());
                self.u8(h.defender.map_or(0, defender_code));
            }
            return;
        }
        let classes = hosts.iter().any(|h| h.class == Class::Client);
        let tag = if classes {
            RecordTag::WatchClasses
        } else {
            RecordTag::Watch
        };
        self.u8(tag.code());
        self.len(hosts.len());
        for h in hosts {
            self.str(&h.key);
            if classes {
                self.u8(h.class.code());
            }
        }
    }
    /// A post, its tag first: an enrolling post's enrollment, then the
    /// post as a server's or a client's.
    fn post_record(&mut self, p: &Post) {
        if let Some(en) = &p.enrolled {
            self.u8(RecordTag::EnrollingPost.code());
            self.str(&en.node);
            self.u8(en.class.code());
            self.u8(defender_code(en.defender));
            self.u8(u8::from(en.again));
            self.seen(en.seen);
        }
        match &p.client {
            None => {
                self.u8(RecordTag::Post.code());
                encode_post(self, p);
            }
            Some(q) => {
                self.u8(RecordTag::ClientPost.code());
                encode_post(self, p);
                self.quiet(&p.host, &q.ended);
                self.quiet(&p.host, &q.opened);
            }
        }
    }
    fn observed(&mut self, o: &Observation) {
        self.u8(RecordTag::Observed.code());
        self.str(&o.node);
        self.str(&o.host);
        self.u8(o.pin.map_or(0, Class::code));
        self.seen(o.seen);
        self.u8(o.effect.code());
    }
    /// A class observation's tag bits and resolved class.
    fn seen(&mut self, s: Seen) {
        self.u8(u8::from(s.server) | (u8::from(s.client) << 1));
        self.u8(s.resolved.map_or(0, Class::code));
    }
    /// A post's host's quiet keys, each as a whole stored key.
    fn quiet(&mut self, host: &str, whats: &[What]) {
        self.len(whats.len());
        for w in whats {
            self.key(&Key::new(Principal::Host(host.to_owned()), w.clone()));
        }
    }
}

pub(crate) struct Dec<'a>(pub(crate) &'a [u8]);

impl<'a> Dec<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    pub(crate) fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    pub(crate) fn str(&mut self) -> Option<String> {
        let n = usize::try_from(self.u32()?).ok()?;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    pub(crate) fn opt_str(&mut self) -> Option<Option<String>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.str()?)),
            _ => None,
        }
    }
    fn opt_i64(&mut self) -> Option<Option<i64>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.i64()?)),
            _ => None,
        }
    }
    fn principal(&mut self) -> Option<Principal> {
        match PrincipalTag::from_code(self.u8()?)? {
            PrincipalTag::Host => Some(Principal::Host(self.str()?)),
            PrincipalTag::Ntfy => Some(Principal::Ntfy),
            PrincipalTag::Node => Some(Principal::Node(
                self.str().filter(|id| crate::tailnet::is_stable_id(id))?,
            )),
            PrincipalTag::Ipv4 => {
                let octets: [u8; 4] = self.take(4)?.try_into().ok()?;
                Some(Principal::Address(std::net::Ipv4Addr::from(octets).into()))
            }
            PrincipalTag::Ipv6 => {
                let octets: [u8; 16] = self.take(16)?.try_into().ok()?;
                let ip = std::net::IpAddr::from(std::net::Ipv6Addr::from(octets));
                // Addresses are stored canonical: a mapped IPv4 is IPv4.
                (crate::tailnet::canonical(ip) == ip).then_some(Principal::Address(ip))
            }
            PrincipalTag::Machine => Some(Principal::Machine(
                self.str().filter(|k| crate::note::is_machine_key(k))?,
            )),
        }
    }
    /// An authenticated principal: never a refused peer.
    fn authenticated(&mut self) -> Option<Principal> {
        self.principal().filter(|p| !p.is_peer())
    }
    fn key(&mut self) -> Option<Key> {
        let subject = self.principal()?;
        let what = self.what()?;
        // A peer subject carries only a peer refusal or a lost class, and
        // those only a peer subject; a lost class only a node's.
        let peer_what = matches!(what, What::PeerRefused | What::Unclassed);
        if subject.is_peer() != peer_what
            || (what == What::Unclassed && !matches!(subject, Principal::Node(_)))
        {
            return None;
        }
        // A machine's only alert is a path refusal.
        if matches!(subject, Principal::Machine(_)) && what != What::PathRefused {
            return None;
        }
        Some(Key::new(subject, what))
    }
    /// What a key is about, without its subject.
    fn what(&mut self) -> Option<What> {
        Some(match KeyTag::from_code(self.u8()?)? {
            // A key naming a kind that never alerts, or a logon, is not one
            // kvakk writes: a corrupt store, refused like any bad code.
            KeyTag::Event => What::Event {
                kind: AlertKind::new(Kind::from_code(self.u8()?)?)?,
                channel: self.str()?,
                provider: self.str()?,
                id: self.u64()?,
                threat: self.opt_str()?,
            },
            // Each rule has one key shape: a per-resource rule never
            // decodes without its resource, nor another rule with one.
            KeyTag::State => What::State {
                rule: StateRule::from_code(self.u8()?).filter(|r| !r.per_resource())?,
                live: self.flag()?,
            },
            KeyTag::Resource => What::Resource {
                rule: StateRule::from_code(self.u8()?).filter(|r| r.per_resource())?,
                resource: self.str()?,
                live: self.flag()?,
            },
            KeyTag::Content => What::Content {
                endpoint: Endpoint::from_code(self.u8()?)?,
                problem: Problem::from_code(self.u16()?)?,
            },
            KeyTag::Path => What::PathRefused,
            KeyTag::Host => What::HostRefused {
                endpoint: Endpoint::from_code(self.u8()?)?,
                claim: match self.u8()? {
                    0 => None,
                    1 => Some(self.take(32)?.try_into().ok()?),
                    _ => return None,
                },
            },
            KeyTag::Peer => What::PeerRefused,
            KeyTag::Unclassed => What::Unclassed,
        })
    }
    /// A host's alerts not cleared and the count beyond them: each about
    /// something that has an episode, none twice, a name on a pool's alone.
    /// How long their values are is not checked, as nowhere in a digest:
    /// refusing a row an earlier kvakk stored would refuse every start.
    fn uncleared_rows(&mut self) -> Option<(Vec<Uncleared>, u32)> {
        let n = self.u32()?;
        let mut rows: Vec<Uncleared> = Vec::new();
        for _ in 0..n {
            let row = Uncleared {
                what: self.what()?,
                since: self.i64()?,
                pool: self.opt_str()?,
            };
            if !row.what.episodic()
                || (row.pool.is_some() && !row.what.of_pool())
                || rows.iter().any(|r| r.what == row.what)
            {
                return None;
            }
            rows.push(row);
        }
        Some((rows, self.u32()?))
    }
    /// A class observation's tag bits and resolved class.
    fn seen(&mut self) -> Option<Seen> {
        let bits = self.u8()?;
        if bits > 3 {
            return None;
        }
        let resolved = match self.u8()? {
            0 => None,
            c => Some(Class::from_code(c)?),
        };
        Some(Seen {
            server: bits & 1 != 0,
            client: bits & 2 != 0,
            resolved,
        })
    }
    /// A post's quiet keys: each a live warning state key of `host`, none
    /// twice, as [`Enc::quiet`] wrote them.
    fn quiet(&mut self, host: &str) -> Option<Vec<What>> {
        let n = self.u32()?;
        let mut out: Vec<What> = Vec::new();
        for _ in 0..n {
            let key = self.key()?;
            if *key.subject() != Principal::Host(host.to_owned()) {
                return None;
            }
            let what = key.what().clone();
            let warning_live = match &what {
                What::State { rule, live } | What::Resource { rule, live, .. } => {
                    *live && rule.severity() == crate::rules::Severity::Warning
                }
                _ => false,
            };
            if !warning_live || out.contains(&what) {
                return None;
            }
            out.push(what);
        }
        Some(out)
    }
    fn window(&mut self, timed: bool) -> Option<Window> {
        Some(Window {
            key: self.key()?,
            start: self.i64()?,
            deadline: self.i64()?,
            count: self.u32()?,
            next: self.opt_i64()?,
            last: if timed { Some(self.i64()?) } else { None },
        })
    }
    fn page(&mut self, errors: bool) -> Option<Page> {
        Some(Page {
            key: self.key()?,
            start: self.i64()?,
            deadline: self.i64()?,
            since: self.i64()?,
            count: self.u32()?,
            error: if errors { self.opt_str()? } else { None },
        })
    }
    /// A digest stored under `layout`, which must be the one layout its
    /// hosts need ([`DigestLayout::needed_for`]), so every digest has one
    /// encoding: [`RecordTag::DigestUpdates`] lists an update,
    /// [`RecordTag::DigestGaps`] a gap, [`RecordTag::DigestClasses`] a
    /// client or a client count and [`RecordTag::DigestVersions`] a lag,
    /// each carrying the earlier sections whether or not they have rows.
    fn digest(&mut self, layout: DigestLayout) -> Option<Digest> {
        let slot = self.i64()?;
        let skipped = self.u32()?;
        let unauthorized = self.u64()?;
        let unauthorized_since = self.i64()?;
        let n = self.u32()?;
        let hosts: Vec<HostDigest> = (0..n)
            .map(|_| {
                let mut h = self.host_digest(layout)?;
                // The last section of each host.
                if layout.versions {
                    h.lag = self.lag()?;
                }
                if layout.rises {
                    h.rises = self.u32()?;
                }
                if layout.audits {
                    let n = self.u32()?;
                    h.audits = (0..n)
                        .map(|_| {
                            Some(AuditRow {
                                arrival: self.i64()?,
                                user: self.str()?,
                                domain: self.str()?,
                                subcategory: self.str()?,
                                changes: self.str()?,
                            })
                        })
                        .collect::<Option<_>>()?;
                    h.more_audits = self.u32()?;
                }
                if layout.drains {
                    h.drains = self.u32()?;
                }
                if layout.strengthened {
                    let n = self.u32()?;
                    h.strengthened = (0..n)
                        .map(|_| {
                            Some(StrengthRow {
                                setting: self.str()?,
                                count: self.u32()?,
                            })
                        })
                        .collect::<Option<_>>()?;
                    h.more_strengthened = self.u32()?;
                }
                if layout.known {
                    h.known = self.staff_rows()?;
                }
                if layout.lsass {
                    let n = self.u32()?;
                    h.lsass = (0..n)
                        .map(|_| {
                            Some(LsassRow {
                                access: self.str()?,
                                count: self.u32()?,
                            })
                        })
                        .collect::<Option<_>>()?;
                    h.more_lsass = self.u32()?;
                }
                if layout.uncleared {
                    (h.uncleared, h.more_uncleared) = self.uncleared_rows()?;
                }
                Some(h)
            })
            .collect::<Option<_>>()?;
        if DigestLayout::needed_for(&hosts) != layout {
            return None;
        }
        Some(Digest {
            slot,
            skipped,
            unauthorized,
            unauthorized_since,
            hosts,
        })
    }
    /// A host's version lag: each row present or not, and every row one
    /// the comparison could have made.
    fn lag(&mut self) -> Option<Lag> {
        let reporter = match self.u8()? {
            0 => None,
            1 => Some((self.str()?, self.behind()?)),
            _ => return None,
        };
        let tailscale = match self.u8()? {
            0 => None,
            1 => Some(self.behind()?),
            _ => return None,
        };
        let lag = Lag {
            reporter,
            tailscale,
        };
        lag.valid().then_some(lag)
    }
    fn behind(&mut self) -> Option<Behind> {
        Some(Behind {
            own: self.str()?,
            newest: self.str()?,
        })
    }
    /// A host's gap rows and the count beyond them.
    fn gap_rows(&mut self) -> Option<(Vec<GapRow>, u32)> {
        let n = self.u32()?;
        let rows = (0..n)
            .map(|_| {
                Some(GapRow {
                    channel: self.str()?,
                    count: self.u32()?,
                    longest: self.i64()?,
                })
            })
            .collect::<Option<_>>()?;
        Some((rows, self.u32()?))
    }
    fn staff_rows(&mut self) -> Option<Vec<StaffRow>> {
        let n = self.u32()?;
        (0..n)
            .map(|_| {
                Some(StaffRow {
                    account: self.str()?,
                    logons: self.u32()?,
                    reconnects: self.u32()?,
                })
            })
            .collect()
    }
    fn host_digest(&mut self, layout: DigestLayout) -> Option<HostDigest> {
        let DigestLayout {
            updates,
            gaps,
            classes,
            ..
        } = layout;
        let host = self.str()?;
        let last_fresh = self.opt_i64()?;
        let silent = self.flag()?;
        let state = match self.u8()? {
            0 => None,
            1 => {
                let n = self.u32()?;
                Some((0..n).map(|_| decode_state(self)).collect::<Option<_>>()?)
            }
            _ => return None,
        };
        let n = self.u32()?;
        let events = (0..n)
            .map(|_| Some((Kind::from_code(self.u8()?)?, self.u32()?)))
            .collect::<Option<_>>()?;
        let n = self.u32()?;
        let clears = (0..n)
            .map(|_| {
                Some(Clear {
                    arrival: self.i64()?,
                    id: self.u64()?,
                    user: self.opt_str()?,
                    channel: self.opt_str()?,
                    backup: self.opt_str()?,
                })
            })
            .collect::<Option<_>>()?;
        let more_clears = self.u32()?;
        let staff = self.staff_rows()?;
        let updates = if updates {
            let n = self.u32()?;
            (0..n).map(|_| self.str()).collect::<Option<_>>()?
        } else {
            Vec::new()
        };
        let (gaps, more_gaps) = if gaps {
            self.gap_rows()?
        } else {
            (Vec::new(), 0)
        };
        let (class, quieted, openings) = if classes {
            let class = Class::from_code(self.u8()?)?;
            let n = self.u32()?;
            let quieted = (0..n)
                .map(|_| Some((Kind::from_code(self.u8()?)?, self.u32()?)))
                .collect::<Option<_>>()?;
            let n = self.u32()?;
            let openings = (0..n)
                .map(|_| Some((StateRule::from_code(self.u8()?)?, self.u32()?)))
                .collect::<Option<_>>()?;
            (class, quieted, openings)
        } else {
            (Class::Server, Vec::new(), Vec::new())
        };
        Some(HostDigest {
            lag: Lag::default(),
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
            class,
            quieted,
            openings,
            gaps,
            more_gaps,
            host,
            last_fresh,
            silent,
            state,
            events,
            clears,
            more_clears,
            staff,
            known: Vec::new(),
            updates,
        })
    }
}

/// The bytes a key owns for dedup ordering, lookup, sizing and encoding.
pub(crate) fn key_bytes(k: &Key) -> &[u8] {
    k.canonical_bytes()
}

fn encode_key(subject: &Principal, what: &What) -> Vec<u8> {
    let mut e = Enc::new(usize::MAX);
    e.principal(subject);
    e.what(what);
    e.finish().expect("key fields fit the length format")
}

/// How many bytes a window adds to a frame, for bounding a batch.
pub(crate) fn window_size(w: &Window) -> usize {
    let mut e = Enc::new(usize::MAX);
    e.window(w);
    if let Some(last) = w.last {
        e.i64(last);
    }
    e.finish()
        .expect("window fields fit the length format")
        .len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool_unhealthy() -> StateFinding {
        StateFinding::PoolUnhealthy {
            guid: "1234".to_owned(),
            name: "tank".to_owned(),
            health: "DEGRADED".to_owned(),
        }
    }

    fn pool_fill(level: Level) -> StateFinding {
        StateFinding::PoolFill {
            guid: "1234".to_owned(),
            name: "tank".to_owned(),
            level,
            used: 91,
        }
    }

    fn filesystem_fill(level: Level) -> StateFinding {
        StateFinding::FilesystemFill {
            mount: "/srv".to_owned(),
            level,
            used: 85,
        }
    }

    #[test]
    fn a_state_key_and_its_rule_agree_on_a_resource() {
        let host = Principal::Host("qa".to_owned());
        let per = Key::new(
            host.clone(),
            What::Resource {
                rule: StateRule::PoolUnhealthy,
                resource: "1".to_owned(),
                live: false,
            },
        );
        assert_eq!(Dec(per.canonical_bytes()).key(), Some(per.clone()));
        // Host principal: tag, u32 length, "qa"; then the key tag, then the rule.
        let at = 1 + 4 + 2 + 1;
        let mut bytes = per.canonical_bytes().to_vec();
        bytes[at] = StateRule::Rejected.code();
        assert_eq!(Dec(&bytes).key(), None);
        let plain = Key::new(
            host,
            What::State {
                rule: StateRule::Rejected,
                live: true,
            },
        );
        let mut bytes = plain.canonical_bytes().to_vec();
        bytes[at] = StateRule::PoolUnhealthy.code();
        assert_eq!(Dec(&bytes).key(), None);
    }

    fn every_key() -> Vec<Key> {
        let host = Principal::Host("qa".to_owned());
        let whats = [
            What::Event {
                kind: AlertKind::new(Kind::LogCleared).expect("log clears alert"),
                channel: "System".to_owned(),
                provider: "P".to_owned(),
                id: 104,
                threat: Some("Security".to_owned()),
            },
            What::State {
                rule: StateRule::QueueGrowing,
                live: true,
            },
            What::Content {
                endpoint: Endpoint::Heartbeat,
                problem: Problem::Queue,
            },
            What::PathRefused,
            What::HostRefused {
                endpoint: Endpoint::Events,
                claim: Some([3; 32]),
            },
            What::HostRefused {
                endpoint: Endpoint::Events,
                claim: None,
            },
            What::Resource {
                rule: StateRule::FilesystemFillCritical,
                resource: "/srv".to_owned(),
                live: true,
            },
        ];
        let mut keys: Vec<Key> = whats
            .into_iter()
            .map(|what| Key::new(host.clone(), what))
            .collect();
        keys.push(Key::new(Principal::Ntfy, What::PathRefused));
        keys.push(Key::new(
            Principal::Node("nAbC123CNTRL".to_owned()),
            What::PeerRefused,
        ));
        keys.push(Key::new(
            Principal::Address(std::net::Ipv4Addr::new(100, 64, 0, 7).into()),
            What::PeerRefused,
        ));
        keys.push(Key::new(
            Principal::Address("fd7a::7".parse().expect("ip")),
            What::PeerRefused,
        ));
        keys.push(Key::new(
            Principal::Machine("ops".to_owned()),
            What::PathRefused,
        ));
        keys.push(Key::new(
            Principal::Node("nAbC123CNTRL".to_owned()),
            What::Unclassed,
        ));
        keys
    }

    fn window(key: Key, next: Option<Ticks>) -> Window {
        Window {
            key,
            start: -9,
            deadline: 5,
            count: 4,
            next,
            last: Some(3),
        }
    }

    fn record_tag(record: &Record) -> u8 {
        match record {
            Record::Post(p) if p.enrolled.is_some() => 22,
            Record::Post(p) if p.client.is_some() => 16,
            Record::Post(_) => 1,
            Record::PathRefused(_, None) => 2,
            Record::PathRefused(_, Some(_)) => 10,
            Record::HostRefused { .. } => 3,
            Record::PeerRefused { .. } => 19,
            Record::Observed(_) => 21,
            Record::Watch(hosts)
                if hosts
                    .iter()
                    .any(|h| h.node.is_some() || h.defender.is_some()) =>
            {
                20
            }
            Record::Watch(hosts) if hosts.iter().any(|h| h.class == Class::Client) => 14,
            Record::Watch(_) => 4,
            Record::Digest(d)
                if d.hosts
                    .iter()
                    .any(|h| !h.uncleared.is_empty() || h.more_uncleared > 0) =>
            {
                30
            }
            Record::Digest(d)
                if d.hosts
                    .iter()
                    .any(|h| !h.lsass.is_empty() || h.more_lsass > 0) =>
            {
                29
            }
            Record::Digest(d) if d.hosts.iter().any(|h| !h.known.is_empty()) => 28,
            Record::Digest(d)
                if d.hosts
                    .iter()
                    .any(|h| !h.strengthened.is_empty() || h.more_strengthened > 0) =>
            {
                27
            }
            Record::Digest(d) if d.hosts.iter().any(|h| h.drains > 0) => 25,
            Record::Digest(d)
                if d.hosts
                    .iter()
                    .any(|h| !h.audits.is_empty() || h.more_audits > 0) =>
            {
                24
            }
            Record::Digest(d) if d.hosts.iter().any(|h| h.rises > 0) => 23,
            Record::Silence(s) if s.class == Class::Client => 15,
            Record::Silence(_) => 5,
            Record::Summaries(w) if w.iter().any(|w| w.last.is_some()) => 31,
            Record::Summaries(_) => 6,
            Record::Identity(_) => 7,
            Record::Digest(d) if d.hosts.iter().any(|h| !h.lag.is_empty()) => 18,
            Record::Digest(d)
                if d.hosts.iter().any(|h| {
                    h.class == Class::Client || !h.quieted.is_empty() || !h.openings.is_empty()
                }) =>
            {
                17
            }
            Record::Digest(d)
                if d.hosts
                    .iter()
                    .any(|h| !h.gaps.is_empty() || h.more_gaps > 0) =>
            {
                12
            }
            Record::Digest(d) if d.hosts.iter().any(|h| !h.updates.is_empty()) => 9,
            Record::Digest(_) => 8,
            Record::GapPages(_) => 11,
            Record::Note(_) => 26,
        }
    }

    fn round_trip(record: Record) {
        let tag = record_tag(&record);
        let keys = every_key();
        let f = Frame {
            seq: 7,
            arrival: -3,
            record,
            dedup: Dedup {
                marks: keys
                    .iter()
                    .enumerate()
                    .map(|(i, k)| Mark {
                        key: k.clone(),
                        opened: (i % 2 == 0).then_some(8),
                        counted: 2,
                    })
                    .collect(),
                cleared: vec![
                    Clearing {
                        key: keys[1].clone(),
                        held: Some(Held {
                            start: -9,
                            deadline: 11,
                            count: 3,
                        }),
                    },
                    Clearing {
                        key: keys[2].clone(),
                        held: None,
                    },
                ],
                holds: vec![Hold {
                    key: keys[0].clone(),
                    deadline: 12,
                    since: -20,
                }],
                resolved: vec![Resolved {
                    key: keys[3].clone(),
                    start: -1,
                    deadline: 6,
                    after: 2,
                }],
                ended: Vec::new(),
            },
        };
        let bytes = f.encode(usize::MAX).expect("encode");
        assert_eq!(bytes[17], tag);
        // An enrolling post's own layout starts after its enrollment.
        if let Record::Post(post) = &f.record
            && post.enrolled.is_none()
        {
            assert_eq!(bytes[24], post.endpoint.code());
            let outcome = match &post.outcome {
                Outcome::Refused(_) => 1,
                Outcome::Accepted { .. } => 2,
            };
            assert_eq!(bytes[57], outcome);
        }
        assert_eq!(Frame::decode(&bytes), Some(f));
    }

    #[test]
    fn an_event_key_naming_a_kind_that_never_alerts_does_not_decode() {
        let key = every_key().remove(0);
        let mut bytes = key.canonical_bytes().to_vec();
        assert_eq!(Dec(&bytes).key(), Some(key));
        // Host principal: tag, u32 length, "qa"; then the key tag, then the kind.
        let at = 1 + 4 + 2 + 1;
        assert_eq!(bytes[at], Kind::LogCleared.code());
        for kind in [
            Kind::IpBanBlockRule,
            Kind::DefenderBookkeeping,
            Kind::LogonExcluded,
            Kind::Logon,
            Kind::IpBanRewrite,
            Kind::WindowsSessionRule,
            Kind::StaffLogon,
            Kind::KnownProcess,
            Kind::DefenderPlatformUpdate,
            Kind::EdgeMdnsRule,
            Kind::ZfsRoutine,
            Kind::SmartTest,
            Kind::DefenderFirewallRule,
            Kind::CollectionGapHeld,
            Kind::DefenderUpdateFlag,
            Kind::DefenderUpdateFlagHeld,
            Kind::BrowserUpdaterRule,
            Kind::AuditPolicyAdded,
            Kind::PackageRule,
            Kind::OfficeRule,
            Kind::PackageRuleDeleted,
            Kind::DefenderStrengthened,
            Kind::LinkedLogon,
            Kind::KnownLogon,
            Kind::KnownUnlock,
            Kind::Unlock,
            Kind::KnownLsassAccess,
            Kind::FirewallNarrowed,
            Kind::FirewallRestored,
            Kind::SqlServerStopHeld,
            Kind::FirewallDeleteHeld,
            Kind::FirewallUndone,
            Kind::SqlServerRestarted,
            Kind::SqlServerShutdown,
            Kind::SqlServerRunning,
            Kind::FirewallNetworkProfile,
        ] {
            bytes[at] = kind.code();
            assert_eq!(Dec(&bytes).key(), None, "{kind:?}");
        }
    }

    #[test]
    fn path_refusal_layouts_round_trip() {
        round_trip(Record::HostRefused {
            host: "qa".to_owned(),
            endpoint: Endpoint::Heartbeat,
            claimed: Some(Claim {
                shown: "other".to_owned(),
                digest: [5; 32],
            }),
        });
        round_trip(Record::PathRefused(Principal::Ntfy, None));
        round_trip(Record::PeerRefused {
            peer: Principal::Node("nAbC123CNTRL".to_owned()),
            why: PeerRefusal::Unpinned,
            name: Some("laptop.tail-net.ts.net".to_owned()),
        });
        round_trip(Record::PeerRefused {
            peer: Principal::Address("fd7a::7".parse().expect("ip")),
            why: PeerRefusal::NotNode,
            name: None,
        });
        round_trip(Record::PathRefused(
            Principal::Ntfy,
            Some("/other%20topic".to_owned()),
        ));
        round_trip(Record::PathRefused(
            Principal::Machine("ops".to_owned()),
            Some("/v1/heartbeat".to_owned()),
        ));
    }

    fn note(title: Option<&str>) -> Note {
        let titled = title.map_or_else(String::new, |t| format!(r#","title":"{t}""#));
        let body = format!(
            r#"{{"id":"n-1","sent":"2026-12-18T10:00:00Z","sender":"ops 1","message":"This is spam,\nfixing it now","priority":4{titled}}}"#
        )
        .into_bytes();
        Note {
            machine: "ops".to_owned(),
            name: "Ops".to_owned(),
            digest: crate::content::digest(&body),
            note: crate::note::Note {
                id: "n-1".to_owned(),
                title: title.map(str::to_owned),
                message: "This is spam,\nfixing it now".to_owned(),
                priority: 4,
            },
            body,
        }
    }

    #[test]
    fn notes_round_trip_and_decode_only_as_ingest_makes_them() {
        round_trip(Record::Note(note(None)));
        round_trip(Record::Note(note(Some("verdict"))));
        let encoded = |n: Note| {
            Frame {
                seq: 1,
                arrival: 2,
                record: Record::Note(n),
                dedup: Dedup::default(),
            }
            .encode(usize::MAX)
            .expect("encode")
        };
        let mut bad = note(None);
        bad.note.priority = 6;
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.name = "other".to_owned();
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.note.message = "x".repeat(crate::note::MESSAGE_MAX + 1);
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.note.id = "not an id".to_owned();
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.digest = [6; 32];
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.machine = "Ops".to_owned();
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.note.title = Some(" ".to_owned());
        assert_eq!(Frame::decode(&encoded(bad)), None);
        // The stored fields are the body's own.
        let mut bad = note(None);
        bad.note.message = "fine".to_owned();
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.note.title = Some("verdict".to_owned());
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.body = b"{}".to_vec();
        bad.digest = crate::content::digest(&bad.body);
        assert_eq!(Frame::decode(&encoded(bad)), None);
        let mut bad = note(None);
        bad.note.message = "a\u{0}b".to_owned();
        assert_eq!(Frame::decode(&encoded(bad)), None);
        // A machine's only stored key is its path refusal.
        let mut key = Enc::new(usize::MAX);
        key.principal(&Principal::Machine("ops".to_owned()));
        key.u8(KeyTag::State.code());
        key.u8(StateRule::QueueGrowing.code());
        key.u8(1);
        let bytes = key.finish().expect("encode");
        assert_eq!(Dec(&bytes).key(), None);
    }

    #[test]
    fn collection_gap_records_round_trip_and_format_10_still_decodes() {
        let host = |name: &str, gaps: Vec<GapRow>, more_gaps: u32| HostDigest {
            host: name.to_owned(),
            class: Class::Server,
            quieted: Vec::new(),
            openings: Vec::new(),
            last_fresh: None,
            silent: false,
            state: None,
            events: Vec::new(),
            clears: Vec::new(),
            more_clears: 0,
            staff: Vec::new(),
            known: Vec::new(),
            updates: Vec::new(),
            gaps,
            more_gaps,
            lag: Lag::default(),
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
        let row = GapRow {
            channel: "Microsoft-Windows-Windows Defender/Operational".to_owned(),
            count: 2,
            longest: 20_000_000,
        };
        round_trip(Record::Digest(Digest {
            slot: 1,
            skipped: 0,
            unauthorized: 0,
            unauthorized_since: 0,
            hosts: vec![host("qa", vec![row], 0), host("srv002", Vec::new(), 3)],
        }));
        round_trip(Record::GapPages(vec![Page {
            key: every_key().remove(0),
            start: 1,
            deadline: 2,
            since: -3,
            count: 4,
            error: None,
        }]));
        // A format 10 frame: no holds or resolutions after the clearings.
        let f = Frame {
            seq: 2,
            arrival: 5,
            record: Record::Identity([1; 16]),
            dedup: Dedup::default(),
        };
        let mut bytes = f.encode(usize::MAX).expect("encodes");
        assert_eq!(bytes[0], VERSION);
        bytes[0] = VERSION_NO_HOLDS;
        bytes.truncate(bytes.len() - 8);
        assert_eq!(Frame::decode(&bytes), Some(f));
        // Format 10 with the lists appended does not decode.
        bytes.extend_from_slice(&[0; 8]);
        assert_eq!(Frame::decode(&bytes), None);
    }

    /// A frame that ended holds is format 12, and no other frame is.
    #[test]
    fn a_frame_that_ended_holds_takes_its_own_format_with_one_encoding() {
        let page = |key: Key, error: Option<&str>| Page {
            key,
            start: 1,
            deadline: 2,
            since: -3,
            count: 4,
            error: error.map(str::to_owned),
        };
        let keys = every_key();
        let mut f = Frame {
            seq: 2,
            arrival: 5,
            record: Record::Identity([1; 16]),
            dedup: Dedup::default(),
        };
        let plain = f.encode(usize::MAX).expect("encodes");
        assert_eq!(plain[0], 11);
        f.dedup.ended = vec![
            page(keys[0].clone(), None),
            page(keys[1].clone(), Some("e")),
        ];
        assert_eq!(f.mark_keys(), keys[..2]);
        let bytes = f.encode(usize::MAX).expect("encodes");
        // The same bytes but for the format, then the pages: the key, start,
        // deadline, since, count and the optional error.
        let mut want = plain.clone();
        want[0] = 12;
        want.extend_from_slice(&2u32.to_le_bytes());
        for (key, error) in [(&keys[0], &b"\0"[..]), (&keys[1], &b"\x01\x01\0\0\0e"[..])] {
            want.extend_from_slice(key.canonical_bytes());
            for t in [1i64, 2, -3] {
                want.extend_from_slice(&t.to_le_bytes());
            }
            want.extend_from_slice(&4u32.to_le_bytes());
            want.extend_from_slice(error);
        }
        assert_eq!(bytes, want);
        assert_eq!(Frame::decode(&bytes), Some(f));
        // None ended under format 12, or some under 11.
        let mut none = plain;
        none[0] = 12;
        assert_eq!(Frame::decode(&none), None);
        none.extend_from_slice(&[0; 4]);
        assert_eq!(Frame::decode(&none), None);
        want[0] = 11;
        assert_eq!(Frame::decode(&want), None);
    }

    /// A refused peer is never an authenticated principal, and a peer
    /// refusal names only a peer, in a record or in a key.
    #[test]
    fn peers_and_principals_never_mix() {
        let decodes = |record, keys: Vec<Key>| {
            let f = Frame {
                seq: 1,
                arrival: 0,
                record,
                dedup: Dedup {
                    marks: keys
                        .into_iter()
                        .map(|key| Mark {
                            key,
                            opened: None,
                            counted: 1,
                        })
                        .collect(),
                    ..Dedup::default()
                },
            };
            Frame::decode(&f.encode(usize::MAX).expect("encodes")).is_some()
        };
        let node = Principal::Node("n1".to_owned());
        let host = Principal::Host("qa".to_owned());
        let peer = |peer| Record::PeerRefused {
            peer,
            why: PeerRefusal::Unpinned,
            name: None,
        };
        assert!(decodes(peer(node.clone()), Vec::new()));
        assert!(!decodes(peer(host.clone()), Vec::new()));
        assert!(!decodes(
            Record::PathRefused(node.clone(), None),
            Vec::new()
        ));
        let ok = Key::new(node.clone(), What::PeerRefused);
        assert!(decodes(Record::Identity([1; 16]), vec![ok]));
        let wrong = Key::new(node, What::PathRefused);
        assert!(!decodes(Record::Identity([1; 16]), vec![wrong]));
        let wrong = Key::new(host, What::PeerRefused);
        assert!(!decodes(Record::Identity([1; 16]), vec![wrong]));
        let long = Record::PeerRefused {
            peer: Principal::Node("n1".to_owned()),
            why: PeerRefusal::Unpinned,
            name: Some("x".repeat(PEER_NAME_MAX + 1)),
        };
        assert!(!decodes(long, Vec::new()));
        // A node is never refused as no node, nor an address as a node.
        let address = Principal::Address("100.64.0.7".parse().expect("ip"));
        let paired = |peer, why| Record::PeerRefused {
            peer,
            why,
            name: None,
        };
        assert!(decodes(
            paired(address.clone(), PeerRefusal::NotNode),
            Vec::new()
        ));
        assert!(!decodes(paired(address, PeerRefusal::Unpinned), Vec::new()));
        let node = Principal::Node("n1".to_owned());
        assert!(!decodes(paired(node, PeerRefusal::NotNode), Vec::new()));
    }

    #[test]
    fn every_record_round_trips() {
        round_trip(Record::Summaries(
            every_key()
                .into_iter()
                .map(|k| window(k, Some(77)))
                .collect(),
        ));
        // As stored before kvakk#76, without the last repeat's arrival.
        round_trip(Record::Summaries(
            every_key()
                .into_iter()
                .map(|k| Window {
                    last: None,
                    ..window(k, Some(77))
                })
                .collect(),
        ));
        round_trip(Record::Silence(Silence {
            host: "qa".to_owned(),
            class: Class::Server,
            since: 11,
            heard: true,
            started: -4,
            evidence: Evidence {
                late: 3,
                offset: Some(-7),
                other: 1,
            },
        }));
        round_trip(Record::PathRefused(Principal::Host("qa".to_owned()), None));
        round_trip(Record::Identity([4; 16]));
        let digest = Digest {
            slot: 21,
            skipped: 2,
            unauthorized: 9,
            unauthorized_since: -1,
            hosts: vec![
                HostDigest {
                    class: Class::Server,
                    last_fresh: Some(3),
                    silent: true,
                    state: Some(vec![
                        StateFinding::Threats(1),
                        StateFinding::QueueGrowing { from: 1, to: 2 },
                        pool_unhealthy(),
                        filesystem_fill(Level::Critical),
                    ]),
                    events: vec![(Kind::LogCleared, 2), (Kind::AsrBlock, 7)],
                    clears: vec![Clear {
                        arrival: 4,
                        id: 104,
                        user: None,
                        channel: Some("Security".to_owned()),
                        backup: Some("C:\\b".to_owned()),
                    }],
                    more_clears: 1,
                    ..quiet_host("qa")
                },
                HostDigest {
                    class: Class::Server,
                    known: Vec::new(),
                    staff: vec![StaffRow {
                        account: "TESTDOMAIN02\\userb".to_owned(),
                        logons: 2,
                        reconnects: 5,
                    }],
                    ..quiet_host("srv002")
                },
            ],
        };
        round_trip(Record::Digest(digest.clone()));
        // With a platform update on one host: the other layout.
        let mut updated = digest.clone();
        updated.hosts[1].updates = vec!["4.18.1.2-0".to_owned()];
        round_trip(Record::Digest(updated));
        // That layout listing no update does not decode: one encoding only.
        let frame = |record| Frame {
            seq: 1,
            arrival: 1,
            record,
            dedup: Dedup::default(),
        };
        let lone = Digest {
            hosts: vec![digest.hosts[0].clone()],
            ..digest
        };
        let mut bytes = frame(Record::Digest(lone))
            .encode(usize::MAX)
            .expect("encodes");
        assert_eq!(bytes[17], RecordTag::Digest.code());
        bytes[17] = RecordTag::DigestUpdates.code();
        // The one host gains an empty update list, just before the empty
        // dedup lists (marks, clearings, holds, resolutions).
        let dedup_bytes = 16;
        let at = bytes.len() - dedup_bytes;
        let mut padded = bytes[..at].to_vec();
        padded.extend_from_slice(&0u32.to_le_bytes());
        padded.extend_from_slice(&bytes[at..]);
        assert_eq!(Frame::decode(&padded), None);
    }

    #[test]
    fn every_post_round_trips() {
        round_trip(Record::Post(Post {
            host: "qa".to_owned(),
            endpoint: Endpoint::Events,
            digest: [9; 32],
            outcome: Outcome::Accepted {
                id: "x".to_owned(),
                reused: true,
                findings: vec![
                    Finding {
                        problem: Problem::EventTime,
                        event: Some(2),
                    },
                    Finding {
                        problem: Problem::TooManyEvents,
                        event: None,
                    },
                ],
                detail: Box::new(Detail::Events(vec![
                    Verdict::New(EventFacts {
                        identity: [1; 32],
                        kind: Kind::LogCleared,
                        threat: Some("Security".to_owned()),
                        channel: "System".to_owned(),
                        provider: "Microsoft-Windows-Eventlog".to_owned(),
                        id: 104,
                    }),
                    Verdict::New(EventFacts {
                        identity: [2; 32],
                        kind: Kind::AsrBlock,
                        threat: None,
                        channel: "c".to_owned(),
                        provider: "p".to_owned(),
                        id: 1121,
                    }),
                    Verdict::Known,
                    Verdict::Malformed,
                ])),
            },
            body: b"{}".to_vec().into(),
            client: None,
            enrolled: None,
        }));
        round_trip(Record::Post(Post {
            host: "qa".to_owned(),
            endpoint: Endpoint::Heartbeat,
            digest: [0; 32],
            outcome: Outcome::Refused(vec![Problem::Id, Problem::Sender]),
            body: Vec::new().into(),
            client: None,
            enrolled: None,
        }));
        round_trip(Record::Post(Post {
            host: "qa".to_owned(),
            endpoint: Endpoint::Heartbeat,
            digest: [0; 32],
            outcome: Outcome::Accepted {
                id: "h".to_owned(),
                reused: false,
                findings: Vec::new(),
                detail: Box::new(Detail::Heartbeat {
                    fresh: true,
                    sent: -5,
                    back: true,
                    current: true,
                    queue: Some(3),
                    findings: vec![
                        StateFinding::RealtimeOff,
                        StateFinding::BehaviorOff,
                        StateFinding::TamperOff,
                        StateFinding::Threats(2),
                        StateFinding::DefenderAbsent,
                        StateFinding::DefenderError,
                        StateFinding::SignaturesStale(-9),
                        StateFinding::SignaturesFuture(9),
                        StateFinding::Rejected(1),
                        StateFinding::QueueGrowing { from: 1, to: 4 },
                        StateFinding::QueueBacklog { from: 2, to: 1 },
                        StateFinding::MailCheckFailed,
                        StateFinding::MailSendFailed,
                        StateFinding::MailCheckReported,
                        StateFinding::MailSendReported,
                        pool_unhealthy(),
                        pool_fill(Level::Warning),
                        pool_fill(Level::Critical),
                        filesystem_fill(Level::Warning),
                        filesystem_fill(Level::Critical),
                    ],
                    drained: None,
                }),
            },
            body: b"{}".to_vec().into(),
            client: None,
            enrolled: None,
        }));
    }

    #[test]
    fn class_records_round_trip() {
        round_trip(Record::Watch(vec![
            Watched::legacy("qa", Class::Server),
            Watched::legacy("srv002", Class::Server),
        ]));
        round_trip(Record::Watch(vec![
            Watched::legacy("lap", Class::Client),
            Watched::legacy("qa", Class::Server),
        ]));
        round_trip(Record::Watch(vec![
            Watched {
                key: "lap".to_owned(),
                class: Class::Client,
                node: Some("nAb1CNTRL".to_owned()),
                defender: Some(Defender::Present { tamper: true }),
            },
            Watched {
                defender: Some(Defender::Absent),
                ..Watched::legacy("qa", Class::Server)
            },
        ]));
        for class in [Class::Server, Class::Client] {
            round_trip(Record::Silence(Silence {
                host: "qa".to_owned(),
                class,
                since: 11,
                heard: false,
                started: 2,
                evidence: Evidence::default(),
            }));
        }
        let host = |class, quieted, openings| HostDigest {
            host: "qa".to_owned(),
            class,
            quieted,
            openings,
            last_fresh: None,
            silent: true,
            state: None,
            events: Vec::new(),
            clears: Vec::new(),
            more_clears: 0,
            staff: Vec::new(),
            known: Vec::new(),
            updates: Vec::new(),
            gaps: Vec::new(),
            more_gaps: 0,
            lag: Lag::default(),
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
        // A client, or client counts on a host now a server: the class
        // layout, with empty updates and gaps.
        for h in [
            host(Class::Client, Vec::new(), Vec::new()),
            host(
                Class::Server,
                vec![(Kind::AsrBlock, 2)],
                vec![(StateRule::SignaturesStale, 1)],
            ),
        ] {
            round_trip(Record::Digest(Digest {
                slot: 1,
                skipped: 0,
                unauthorized: 0,
                unauthorized_since: 0,
                hosts: vec![h],
            }));
        }
    }

    #[test]
    fn drains_take_their_own_layout_with_one_encoding() {
        let digest = |drains| Digest {
            slot: 1,
            skipped: 0,
            unauthorized: 0,
            unauthorized_since: 0,
            hosts: vec![
                quiet_host("a"),
                HostDigest {
                    drains,
                    ..quiet_host("b")
                },
            ],
        };
        round_trip(Record::Digest(digest(3)));
        let frame = |record| Frame {
            seq: 1,
            arrival: 1,
            record,
            dedup: Dedup::default(),
        };
        let encoded = |d: Digest| {
            frame(Record::Digest(d))
                .encode(usize::MAX)
                .expect("encodes")
        };
        assert_eq!(encoded(digest(1))[17], RecordTag::DigestDrains.code());
        // No drain keeps the earlier layout; the drains layout counting
        // none is refused for its layout, not for running short.
        let mut bytes = encoded(digest(0));
        assert_ne!(bytes[17], RecordTag::DigestDrains.code());
        bytes[17] = RecordTag::DigestDrains.code();
        assert_eq!(Frame::decode(&bytes), None);
        let all = DigestLayout {
            updates: true,
            gaps: true,
            classes: true,
            versions: true,
            rises: true,
            audits: true,
            drains: true,
            strengthened: false,
            known: false,
            lsass: false,
            uncleared: false,
        };
        let mut e = Enc::new(usize::MAX);
        e.digest(&digest(0), all);
        let payload = e.finish().expect("encodes");
        let mut d = Dec(&payload);
        assert_eq!(d.digest(all), None);
        let mut e = Enc::new(usize::MAX);
        e.digest(&digest(2), all);
        let payload = e.finish().expect("encodes");
        let mut d = Dec(&payload);
        assert_eq!(d.digest(all), Some(digest(2)));
        assert!(d.0.is_empty());
        // Every digest tag's layout stores under that tag again.
        let digests = RECORD_TAGS
            .iter()
            .filter_map(|&t| DigestLayout::of(t).map(|l| (t, l)))
            .inspect(|(t, l)| assert_eq!(l.tag(), *t))
            .count();
        assert_eq!(digests, 12);
    }

    #[test]
    fn strengthened_rows_take_their_own_layout_with_one_encoding() {
        let digest = |strengthened: Vec<StrengthRow>, more_strengthened| Digest {
            slot: 1,
            skipped: 0,
            unauthorized: 0,
            unauthorized_since: 0,
            hosts: vec![
                quiet_host("a"),
                HostDigest {
                    strengthened,
                    more_strengthened,
                    ..quiet_host("b")
                },
            ],
        };
        let row = StrengthRow {
            setting: "x = 1".to_owned(),
            count: 3,
        };
        round_trip(Record::Digest(digest(vec![row.clone()], 0)));
        round_trip(Record::Digest(digest(Vec::new(), 2)));
        round_trip(Record::Digest(digest(vec![row], 7)));
        let frame = |record| Frame {
            seq: 1,
            arrival: 1,
            record,
            dedup: Dedup::default(),
        };
        let encoded = |d: Digest| {
            frame(Record::Digest(d))
                .encode(usize::MAX)
                .expect("encodes")
        };
        assert_eq!(
            encoded(digest(Vec::new(), 1))[17],
            RecordTag::DigestStrengthened.code()
        );
        // None keeps the earlier layout, and the strengthened layout
        // listing none does not decode.
        let mut bytes = encoded(digest(Vec::new(), 0));
        assert_ne!(bytes[17], RecordTag::DigestStrengthened.code());
        bytes[17] = RecordTag::DigestStrengthened.code();
        assert_eq!(Frame::decode(&bytes), None);
    }

    #[test]
    fn known_logon_rows_take_their_own_layout_with_one_encoding() {
        let digest = |known: Vec<StaffRow>| Digest {
            slot: 1,
            skipped: 0,
            unauthorized: 0,
            unauthorized_since: 0,
            hosts: vec![
                quiet_host("a"),
                HostDigest {
                    known,
                    ..quiet_host("b")
                },
            ],
        };
        let row = StaffRow {
            account: "D\\a from 192.0.2.5".to_owned(),
            logons: 1,
            reconnects: 2,
        };
        round_trip(Record::Digest(digest(vec![row.clone()])));
        let encoded = |d: Digest| {
            Frame {
                seq: 1,
                arrival: 1,
                record: Record::Digest(d),
                dedup: Dedup::default(),
            }
            .encode(usize::MAX)
            .expect("encodes")
        };
        assert_eq!(
            encoded(digest(vec![row]))[17],
            RecordTag::DigestKnownLogons.code()
        );
        // None keeps the earlier layout, and this layout listing none is
        // refused for its layout, not for running short.
        let empty = digest(Vec::new());
        assert_ne!(
            encoded(digest(Vec::new()))[17],
            RecordTag::DigestKnownLogons.code()
        );
        let all = DigestLayout::of(RecordTag::DigestKnownLogons).expect("a digest");
        let mut e = Enc::new(usize::MAX);
        e.digest(&empty, all);
        let payload = e.finish().expect("encodes");
        assert_eq!(Dec(&payload).digest(all), None);
    }

    #[test]
    fn known_lsass_rows_take_their_own_layout_with_one_encoding() {
        let digest = |lsass: Vec<LsassRow>, more_lsass| Digest {
            slot: 1,
            skipped: 0,
            unauthorized: 0,
            unauthorized_since: 0,
            hosts: vec![
                quiet_host("a"),
                HostDigest {
                    lsass,
                    more_lsass,
                    ..quiet_host("b")
                },
            ],
        };
        let row = LsassRow {
            access: "r|C:\\x.exe|NT AUTHORITY\\SYSTEM".to_owned(),
            count: 3,
        };
        round_trip(Record::Digest(digest(vec![row.clone()], 0)));
        round_trip(Record::Digest(digest(Vec::new(), 2)));
        round_trip(Record::Digest(digest(vec![row], 7)));
        // Counting none keeps the earlier layout, and this layout listing
        // none is refused for its layout, not for running short.
        let empty = digest(Vec::new(), 0);
        assert_ne!(DigestLayout::needed_for(&empty.hosts).tag().code(), 29);
        let all = DigestLayout::of(RecordTag::DigestLsass).expect("a digest");
        let mut e = Enc::new(usize::MAX);
        e.digest(&empty, all);
        let payload = e.finish().expect("encodes");
        assert_eq!(Dec(&payload).digest(all), None);
    }

    #[test]
    fn alerts_not_cleared_take_their_own_layout_with_one_encoding() {
        let digest = |uncleared: Vec<Uncleared>, more_uncleared| Digest {
            slot: 1,
            skipped: 0,
            unauthorized: 0,
            unauthorized_since: 0,
            hosts: vec![
                // Another section on another host, which this layout has too.
                HostDigest {
                    drains: 2,
                    ..quiet_host("a")
                },
                HostDigest {
                    uncleared,
                    more_uncleared,
                    ..quiet_host("b")
                },
            ],
        };
        let row = |what| Uncleared {
            what,
            since: -4,
            pool: None,
        };
        let state = |rule, live| What::State { rule, live };
        let on = |rule| What::Resource {
            rule,
            resource: "77".to_owned(),
            live: true,
        };
        let rows = vec![
            Uncleared {
                pool: Some("tank".to_owned()),
                ..row(on(StateRule::PoolUnhealthy))
            },
            row(on(StateRule::PoolFillCritical)),
            row(on(StateRule::FilesystemUnread)),
            row(state(StateRule::RealtimeOff, true)),
            row(What::unreadable("Security".to_owned()).expect("a gap")),
            row(What::Unclassed),
        ];
        round_trip(Record::Digest(digest(rows.clone(), 0)));
        round_trip(Record::Digest(digest(rows.clone(), 7)));
        round_trip(Record::Digest(digest(Vec::new(), 2)));
        let all = DigestLayout::of(RecordTag::DigestUncleared).expect("a digest");
        let decoded = |d: &Digest| {
            let mut e = Enc::new(usize::MAX);
            e.digest(d, all);
            Dec(&e.finish().expect("encodes")).digest(all)
        };
        assert!(decoded(&digest(rows.clone(), 0)).is_some());
        // Naming none is refused for its layout, not for running short.
        assert_eq!(decoded(&digest(Vec::new(), 0)), None);
        // Only what has an episode, once, and a name on a pool's alone.
        let named = |what| Uncleared {
            pool: Some("tank".to_owned()),
            ..row(what)
        };
        for bad in [
            vec![row(state(StateRule::RealtimeOff, false))],
            vec![row(state(StateRule::MailCheckReported, true))],
            vec![row(What::PathRefused)],
            vec![named(on(StateRule::FilesystemUnread))],
            vec![named(What::Unclassed)],
            vec![rows[1].clone(), rows[1].clone()],
        ] {
            assert_eq!(decoded(&digest(bad.clone(), 0)), None, "{bad:?}");
        }
    }

    #[test]
    fn audit_rows_take_their_own_layout_with_one_encoding() {
        let digest = |audits: Vec<AuditRow>, more_audits| Digest {
            slot: 1,
            skipped: 0,
            unauthorized: 0,
            unauthorized_since: 0,
            hosts: vec![
                quiet_host("a"),
                HostDigest {
                    audits,
                    more_audits,
                    ..quiet_host("b")
                },
            ],
        };
        let row = AuditRow {
            arrival: 5,
            user: "Administrator".to_owned(),
            domain: "DB".to_owned(),
            subcategory: "{G}".to_owned(),
            changes: "%%8449".to_owned(),
        };
        round_trip(Record::Digest(digest(vec![row.clone()], 0)));
        round_trip(Record::Digest(digest(Vec::new(), 2)));
        round_trip(Record::Digest(digest(vec![row], 7)));
        let frame = |record| Frame {
            seq: 1,
            arrival: 1,
            record,
            dedup: Dedup::default(),
        };
        let tag = |d: Digest| {
            frame(Record::Digest(d))
                .encode(usize::MAX)
                .expect("encodes")[17]
        };
        assert_eq!(tag(digest(Vec::new(), 1)), RecordTag::DigestAudits.code());
        // A digest with no audit rows keeps its earlier layout, and the
        // audit layout listing none does not decode.
        let mut bytes = frame(Record::Digest(digest(Vec::new(), 0)))
            .encode(usize::MAX)
            .expect("encodes");
        assert_ne!(bytes[17], RecordTag::DigestAudits.code());
        bytes[17] = RecordTag::DigestAudits.code();
        assert_eq!(Frame::decode(&bytes), None);
        // A complete audit-layout payload whose audit sections are empty
        // is refused for its layout, not for running short.
        let all = DigestLayout {
            updates: true,
            gaps: true,
            classes: true,
            versions: true,
            rises: true,
            audits: true,
            drains: false,
            strengthened: false,
            known: false,
            lsass: false,
            uncleared: false,
        };
        let empty = digest(Vec::new(), 0);
        let mut e = Enc::new(usize::MAX);
        e.digest(&empty, all);
        let payload = e.finish().expect("encodes");
        let mut d = Dec(&payload);
        assert_eq!(d.digest(all), None);
        let rises = DigestLayout {
            audits: false,
            ..all
        };
        let mut e = Enc::new(usize::MAX);
        e.digest(&empty, rises);
        let payload = e.finish().expect("encodes");
        let mut d = Dec(&payload);
        assert_eq!(d.digest(rises), None, "rises layout with no rise");
        let mut e = Enc::new(usize::MAX);
        let one = digest(Vec::new(), 1);
        e.digest(&one, all);
        let payload = e.finish().expect("encodes");
        let mut d = Dec(&payload);
        assert_eq!(d.digest(all), Some(one));
        assert!(d.0.is_empty());
    }

    #[test]
    fn a_lag_on_a_server_takes_the_versions_layout() {
        let host = HostDigest {
            class: Class::Server,
            ..quiet_host("qa")
        };
        // Each component alone or both.
        let behind = |own: &str, newest: &str| Behind {
            own: own.to_owned(),
            newest: newest.to_owned(),
        };
        for lag in [
            Lag {
                reporter: Some(("kvakk-linux".to_owned(), behind("1.0", "1.0.1"))),
                tailscale: None,
            },
            Lag {
                reporter: None,
                tailscale: Some(behind("1.76.1", "1.78")),
            },
            Lag {
                reporter: Some(("r".to_owned(), behind("1", "2"))),
                tailscale: Some(behind("1.76.1", "1.78")),
            },
        ] {
            round_trip(Record::Digest(Digest {
                slot: 1,
                skipped: 0,
                unauthorized: 0,
                unauthorized_since: 0,
                hosts: vec![HostDigest {
                    lag,
                    ..host.clone()
                }],
            }));
        }
    }

    #[test]
    fn a_client_post_round_trips() {
        // A client's post: its quiet keys after the post, ended then opened.
        round_trip(Record::Post(Post {
            host: "qa".to_owned(),
            endpoint: Endpoint::Heartbeat,
            digest: [0; 32],
            outcome: Outcome::Refused(vec![Problem::Id]),
            body: Vec::new().into(),
            client: Some(Quiet {
                ended: vec![What::State {
                    rule: StateRule::SignaturesStale,
                    live: true,
                }],
                opened: vec![
                    What::State {
                        rule: StateRule::Rejected,
                        live: true,
                    },
                    What::Resource {
                        rule: StateRule::PoolFillWarning,
                        resource: "g".to_owned(),
                        live: true,
                    },
                ],
            }),
            enrolled: None,
        }));
    }

    #[test]
    fn a_linux_post_round_trips() {
        round_trip(Record::Post(Post {
            host: "qa".to_owned(),
            endpoint: Endpoint::Linux,
            digest: [8; 32],
            outcome: Outcome::Accepted {
                id: "l".to_owned(),
                reused: false,
                findings: Vec::new(),
                detail: Box::new(Detail::Events(vec![Verdict::New(EventFacts {
                    identity: [3; 32],
                    kind: Kind::ZfsFault,
                    threat: Some("vdev /dev/sda".to_owned()),
                    channel: "zed".to_owned(),
                    provider: "ereport.fs.zfs.io".to_owned(),
                    id: 0,
                })])),
            },
            body: b"{}".to_vec().into(),
            client: None,
            enrolled: None,
        }));
    }

    /// A stored code is fixed for good, so every one is spelled out here, its
    /// whole inventory compared: a new variant fails until it has its line.
    fn pinned<T, C>(all: &[T], code: fn(T) -> C, from: fn(C) -> Option<T>, pins: &[(C, T)])
    where
        T: Copy + PartialEq + std::fmt::Debug,
        C: Copy + Ord + Default + std::fmt::Debug,
    {
        let mut have: Vec<(C, T)> = all.iter().map(|&t| (code(t), t)).collect();
        have.sort_by_key(|&(c, _)| c);
        assert_eq!(have, pins);
        for &(c, t) in pins {
            assert_eq!(from(c), Some(t));
        }
        // Reserved in every namespace.
        assert_eq!(from(C::default()), None);
    }

    #[test]
    fn record_tag_codes_are_pinned() {
        assert_eq!((VERSION_ENDED, VERSION, VERSION_NO_HOLDS), (12, 11, 10));
        pinned(
            RECORD_TAGS,
            RecordTag::code,
            RecordTag::from_code,
            &[
                (1, RecordTag::Post),
                (2, RecordTag::PathRefused),
                (3, RecordTag::HostRefused),
                (4, RecordTag::Watch),
                (5, RecordTag::Silence),
                (6, RecordTag::Summaries),
                (7, RecordTag::Identity),
                (8, RecordTag::Digest),
                (9, RecordTag::DigestUpdates),
                (10, RecordTag::PathRefusedWithPath),
                (11, RecordTag::GapPages),
                (12, RecordTag::DigestGaps),
                (13, RecordTag::GapPagesWithErrors),
                (14, RecordTag::WatchClasses),
                (15, RecordTag::Absence),
                (16, RecordTag::ClientPost),
                (17, RecordTag::DigestClasses),
                (18, RecordTag::DigestVersions),
                (19, RecordTag::PeerRefused),
                (20, RecordTag::WatchNodes),
                (21, RecordTag::Observed),
                (22, RecordTag::EnrollingPost),
                (23, RecordTag::DigestRises),
                (24, RecordTag::DigestAudits),
                (25, RecordTag::DigestDrains),
                (26, RecordTag::Note),
                (27, RecordTag::DigestStrengthened),
                (28, RecordTag::DigestKnownLogons),
                (29, RecordTag::DigestLsass),
                (30, RecordTag::DigestUncleared),
                (31, RecordTag::SummariesTimed),
            ],
        );
        pinned(
            EFFECTS,
            Effect::code,
            Effect::from_code,
            &[
                (1, Effect::Nothing),
                (2, Effect::Rise),
                (3, Effect::Drop),
                (4, Effect::DropNone),
                (5, Effect::Disagree),
            ],
        );
        pinned(
            PEER_REFUSALS,
            PeerRefusal::code,
            PeerRefusal::from_code,
            &[
                (1, PeerRefusal::NotNode),
                (2, PeerRefusal::Unpinned),
                (3, PeerRefusal::Authorization),
                (4, PeerRefusal::Forgotten),
                (5, PeerRefusal::NoClass),
                (6, PeerRefusal::Unclassed),
                (7, PeerRefusal::NameTaken),
                (8, PeerRefusal::OtherName),
                (9, PeerRefusal::Unnamed),
                (10, PeerRefusal::Path),
            ],
        );
    }

    #[test]
    fn enrollment_records_round_trip() {
        let seen = Seen {
            server: false,
            client: true,
            resolved: Some(Class::Client),
        };
        round_trip(Record::Observed(Observation {
            node: "nAb1CNTRL".to_owned(),
            host: "lap".to_owned(),
            pin: None,
            seen,
            effect: Effect::Drop,
        }));
        round_trip(Record::Observed(Observation {
            node: "nAb1CNTRL".to_owned(),
            host: "lap".to_owned(),
            pin: Some(Class::Server),
            seen: Seen {
                server: true,
                client: true,
                resolved: Some(Class::Server),
            },
            effect: Effect::Disagree,
        }));
        for (class, client) in [
            (Class::Server, None),
            (Class::Client, Some(Quiet::default())),
        ] {
            round_trip(Record::Post(Post {
                host: "lap".to_owned(),
                endpoint: Endpoint::Heartbeat,
                digest: [3; 32],
                outcome: Outcome::Accepted {
                    id: "a".to_owned(),
                    reused: false,
                    findings: Vec::new(),
                    detail: Box::new(Detail::Heartbeat {
                        fresh: true,
                        sent: 1,
                        back: false,
                        current: true,
                        queue: Some(0),
                        findings: Vec::new(),
                        drained: Some(1),
                    }),
                },
                body: b"{}".to_vec().into(),
                client,
                enrolled: Some(Box::new(Enrollment {
                    node: "nAb1CNTRL".to_owned(),
                    class,
                    defender: Defender::Absent,
                    again: false,
                    seen,
                })),
            }));
        }
        // A key naming a lost class has a node subject only.
        let k = Key::new(Principal::Node("nAb1CNTRL".to_owned()), What::Unclassed);
        let mut d = Dec(k.canonical_bytes());
        assert_eq!(d.key(), Some(k));
        let k = Key::new(Principal::Host("qa".to_owned()), What::Unclassed);
        assert_eq!(Dec(k.canonical_bytes()).key(), None);
    }

    #[test]
    fn class_layouts_have_one_encoding_and_quiet_keys_are_checked() {
        let frame = |record| Frame {
            seq: 1,
            arrival: 1,
            record,
            dedup: Dedup::default(),
        };
        // A classed watch of servers only does not decode.
        let mut bytes = frame(Record::Watch(vec![Watched::legacy("qa", Class::Server)]))
            .encode(usize::MAX)
            .expect("encodes");
        assert_eq!(bytes[17], RecordTag::Watch.code());
        bytes[17] = RecordTag::WatchClasses.code();
        let at = bytes.len() - 16;
        let mut classed = bytes[..at].to_vec();
        classed.push(Class::Server.code());
        classed.extend_from_slice(&bytes[at..]);
        assert_eq!(Frame::decode(&classed), None);
        // A quiet key that is no live warning does not decode.
        let post = |what: What| {
            frame(Record::Post(Post {
                host: "qa".to_owned(),
                endpoint: Endpoint::Heartbeat,
                digest: [0; 32],
                outcome: Outcome::Refused(vec![Problem::Id]),
                body: Vec::new().into(),
                client: Some(Quiet {
                    ended: Vec::new(),
                    opened: vec![what],
                }),
                enrolled: None,
            }))
            .encode(usize::MAX)
            .expect("encodes")
        };
        let live = What::State {
            rule: StateRule::Rejected,
            live: true,
        };
        assert!(Frame::decode(&post(live)).is_some());
        for bad in [
            What::State {
                rule: StateRule::Rejected,
                live: false,
            },
            What::State {
                rule: StateRule::RealtimeOff,
                live: true,
            },
        ] {
            assert_eq!(Frame::decode(&post(bad)), None);
        }
    }

    /// A client with nothing to report.
    fn quiet_host(name: &str) -> HostDigest {
        HostDigest {
            host: name.to_owned(),
            class: Class::Client,
            quieted: Vec::new(),
            openings: Vec::new(),
            last_fresh: None,
            silent: false,
            state: None,
            events: Vec::new(),
            clears: Vec::new(),
            more_clears: 0,
            staff: Vec::new(),
            known: Vec::new(),
            updates: Vec::new(),
            gaps: Vec::new(),
            more_gaps: 0,
            lag: Lag::default(),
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
    fn version_layouts_have_one_encoding_and_rows_are_checked() {
        let digest = |lag: Lag| {
            Frame {
                seq: 1,
                arrival: 1,
                record: Record::Digest(Digest {
                    slot: 1,
                    skipped: 0,
                    unauthorized: 0,
                    unauthorized_since: 0,
                    hosts: vec![HostDigest {
                        lag,
                        ..quiet_host("qa")
                    }],
                }),
                dedup: Dedup::default(),
            }
            .encode(usize::MAX)
            .expect("encodes")
        };
        // The versions layout with no lag does not decode, even with a
        // client in it.
        let bytes = digest(Lag::default());
        assert_eq!(bytes[17], RecordTag::DigestClasses.code());
        assert!(Frame::decode(&bytes).is_some());
        let at = bytes.len() - 16;
        let mut empty = bytes[..at].to_vec();
        empty[17] = RecordTag::DigestVersions.code();
        empty.extend_from_slice(&[0, 0]);
        empty.extend_from_slice(&bytes[at..]);
        assert_eq!(Frame::decode(&empty), None);
        // A row not behind, or outside the grammar, does not decode.
        let behind = |own: &str, newest: &str| Behind {
            own: own.to_owned(),
            newest: newest.to_owned(),
        };
        assert!(
            Frame::decode(&digest(Lag {
                reporter: None,
                tailscale: Some(behind("1.2", "1.3")),
            }))
            .is_some()
        );
        for bad in [
            Lag {
                reporter: None,
                tailscale: Some(behind("1.3", "1.3.0")),
            },
            Lag {
                reporter: None,
                tailscale: Some(behind("1.3-x", "1.4")),
            },
            Lag {
                reporter: Some(("a b".to_owned(), behind("1", "2"))),
                tailscale: None,
            },
        ] {
            assert_eq!(Frame::decode(&digest(bad)), None);
        }
    }

    #[test]
    fn key_and_decision_tag_codes_are_pinned() {
        pinned(
            KEY_TAGS,
            KeyTag::code,
            KeyTag::from_code,
            &[
                (1, KeyTag::Event),
                (2, KeyTag::State),
                (3, KeyTag::Content),
                (4, KeyTag::Path),
                (5, KeyTag::Host),
                (6, KeyTag::Resource),
                (7, KeyTag::Peer),
                (8, KeyTag::Unclassed),
            ],
        );
        pinned(
            OUTCOME_TAGS,
            OutcomeTag::code,
            OutcomeTag::from_code,
            &[(1, OutcomeTag::Refused), (2, OutcomeTag::Accepted)],
        );
        pinned(
            DETAIL_TAGS,
            DetailTag::code,
            DetailTag::from_code,
            &[
                (1, DetailTag::Events),
                (2, DetailTag::Heartbeat),
                (3, DetailTag::HeartbeatDrained),
            ],
        );
        pinned(
            VERDICT_TAGS,
            VerdictTag::code,
            VerdictTag::from_code,
            &[
                (1, VerdictTag::New),
                (2, VerdictTag::Known),
                (3, VerdictTag::Malformed),
            ],
        );
        pinned(
            PRINCIPAL_TAGS,
            PrincipalTag::code,
            PrincipalTag::from_code,
            &[
                (1, PrincipalTag::Host),
                (2, PrincipalTag::Ntfy),
                (3, PrincipalTag::Node),
                (4, PrincipalTag::Ipv4),
                (5, PrincipalTag::Ipv6),
                (6, PrincipalTag::Machine),
            ],
        );
    }

    /// Stored in every watch and enrolling post. A host of a watch stored
    /// before expectations has 0 there, which is none.
    #[test]
    fn defender_codes_are_pinned() {
        for (code, defender) in [
            (1, Defender::Absent),
            (2, Defender::Present { tamper: false }),
            (3, Defender::Present { tamper: true }),
        ] {
            assert_eq!(defender_code(defender), code);
            assert_eq!(defender_from_code(code), Some(defender));
        }
        assert_eq!(defender_from_code(0), None);
        assert_eq!(defender_from_code(4), None);
        let mut e = Enc::new(usize::MAX);
        e.watch(&[
            Watched::legacy("a", Class::Server),
            Watched {
                defender: Some(Defender::Absent),
                ..Watched::legacy("b", Class::Server)
            },
        ]);
        let bytes = e.finish().expect("encode");
        // The tag and the count, then per host its key, class, node and
        // expectation.
        assert_eq!((bytes[12], bytes[20]), (0, 1));
    }

    #[test]
    fn state_tag_codes_are_pinned() {
        pinned(
            crate::rules::STATE_RULES,
            StateRule::code,
            StateRule::from_code,
            &[
                (1, StateRule::RealtimeOff),
                (2, StateRule::BehaviorOff),
                (3, StateRule::TamperOff),
                (4, StateRule::Threats),
                (5, StateRule::DefenderAbsent),
                (6, StateRule::DefenderError),
                (7, StateRule::SignaturesStale),
                (8, StateRule::SignaturesFuture),
                (9, StateRule::Rejected),
                (10, StateRule::QueueGrowing),
                (11, StateRule::MailCheckFailed),
                (12, StateRule::MailSendFailed),
                (13, StateRule::MailCheckReported),
                (14, StateRule::MailSendReported),
                (15, StateRule::PoolUnhealthy),
                (16, StateRule::PoolFillWarning),
                (17, StateRule::PoolFillCritical),
                (18, StateRule::FilesystemFillWarning),
                (19, StateRule::FilesystemFillCritical),
                (20, StateRule::QueueBacklog),
                (21, StateRule::PoolsUnread),
                (22, StateRule::PoolFillUnread),
                (23, StateRule::FilesystemUnread),
            ],
        );
    }

    #[test]
    fn endpoint_and_problem_codes_are_pinned() {
        pinned(
            crate::content::ENDPOINTS,
            Endpoint::code,
            Endpoint::from_code,
            &[
                (1, Endpoint::Events),
                (2, Endpoint::Heartbeat),
                (3, Endpoint::Linux),
            ],
        );
        pinned(
            crate::content::PROBLEMS,
            Problem::code,
            Problem::from_code,
            &[
                (1, Problem::Id),
                (2, Problem::Sent),
                (3, Problem::Sender),
                (10, Problem::Events),
                (11, Problem::EventsEmpty),
                (12, Problem::TooManyEvents),
                (13, Problem::EventNotObject),
                (14, Problem::EventChannel),
                (15, Problem::EventProvider),
                (16, Problem::EventId),
                (17, Problem::EventRecord),
                (18, Problem::EventTime),
                (19, Problem::EventLevel),
                (20, Problem::EventMessage),
                (21, Problem::EventFields),
                (22, Problem::EventSource),
                (23, Problem::EventSourceFields),
                (30, Problem::Queue),
                (31, Problem::Rejected),
                (32, Problem::Defender),
                (33, Problem::Mail),
                (34, Problem::MailFailed),
                (35, Problem::Pools),
                (36, Problem::Filesystems),
                (37, Problem::PoolsError),
            ],
        );
    }

    #[test]
    fn event_kind_codes_are_pinned() {
        pinned(
            crate::rules::KINDS,
            Kind::code,
            Kind::from_code,
            &[
                (1, Kind::DefenderThreat),
                (2, Kind::ProtectionDisabled),
                (3, Kind::LogCleared),
                (4, Kind::CollectionGap),
                (5, Kind::AsrBlock),
                (6, Kind::Unrecognised),
                (7, Kind::Logon),
                (8, Kind::LogonExcluded),
                (9, Kind::LogonUnexpected),
                (10, Kind::ProcessStart),
                (11, Kind::FileDrop),
                (12, Kind::FileBurst),
                (13, Kind::SqlServerStopped),
                (14, Kind::DefenderWeakened),
                (15, Kind::DefenderChanged),
                (16, Kind::TamperBlocked),
                (17, Kind::AuditPolicyChanged),
                (18, Kind::FirewallChanged),
                (19, Kind::DefenderChangeUnreadable),
                (20, Kind::SqlStopCheckFailed),
                (21, Kind::IpBanBlockRule),
                (22, Kind::DefenderBookkeeping),
                (23, Kind::IpBanRuleChanged),
                (24, Kind::IpBanRewrite),
                (25, Kind::WindowsSessionRule),
                (26, Kind::StaffLogon),
                (27, Kind::KnownProcess),
                (28, Kind::DefenderPlatformUpdate),
                (29, Kind::EdgeMdnsRule),
                (30, Kind::ZfsFault),
                (31, Kind::ZfsRoutine),
                (32, Kind::SmartFailing),
                (33, Kind::SmartWarning),
                (34, Kind::SmartTest),
                (35, Kind::LinuxUnrecognised),
                (36, Kind::DefenderFirewallRule),
                (37, Kind::CollectionGapHeld),
                (38, Kind::DefenderUpdateFlag),
                (39, Kind::DefenderUpdateFlagHeld),
                (40, Kind::BrowserUpdaterRule),
                (41, Kind::AuditPolicyAdded),
                (42, Kind::PackageRule),
                (43, Kind::OfficeRule),
                (44, Kind::PackageRuleDeleted),
                (45, Kind::DefenderStrengthened),
                (46, Kind::LinkedLogon),
                (47, Kind::KnownLogon),
                (48, Kind::KnownUnlock),
                (49, Kind::Unlock),
                (50, Kind::ProgramLogon),
                (51, Kind::KnownLsassAccess),
                (52, Kind::FirewallNarrowed),
                (53, Kind::FirewallRestored),
                (54, Kind::SqlServerStopHeld),
                (55, Kind::SqlServerRestarted),
                (56, Kind::SqlServerShutdown),
                (57, Kind::SqlServerRunning),
                (58, Kind::FirewallNetworkProfile),
                (59, Kind::LogTailLost),
                (60, Kind::FirewallDeleteHeld),
                (61, Kind::FirewallUndone),
                (62, Kind::FirewallReplaced),
            ],
        );
    }

    #[test]
    fn problem_code_bytes_are_golden() {
        let problems = [
            Problem::Id,
            Problem::Sent,
            Problem::Sender,
            Problem::Events,
            Problem::EventsEmpty,
            Problem::TooManyEvents,
            Problem::EventNotObject,
            Problem::EventChannel,
            Problem::EventProvider,
            Problem::EventId,
            Problem::EventRecord,
            Problem::EventTime,
            Problem::EventLevel,
            Problem::EventMessage,
            Problem::EventFields,
            Problem::Queue,
            Problem::Rejected,
            Problem::Defender,
            Problem::Mail,
            Problem::MailFailed,
            Problem::EventSource,
            Problem::EventSourceFields,
            Problem::Pools,
            Problem::Filesystems,
            Problem::PoolsError,
        ];
        let refusal = Frame {
            seq: 1,
            arrival: 2,
            record: Record::Post(Post {
                host: "qa".to_owned(),
                endpoint: Endpoint::Events,
                digest: [0; 32],
                outcome: Outcome::Refused(problems.to_vec()),
                body: Vec::new().into(),
                client: None,
                enrolled: None,
            }),
            dedup: Dedup::default(),
        };
        let bytes = refusal.encode(usize::MAX).expect("encode");
        assert_eq!(bytes[17], 1); // post record tag
        assert_eq!(bytes[24], 1); // events endpoint
        assert_eq!(bytes[57], 1); // refused outcome
        assert_eq!(
            &bytes[62..112],
            &[
                1, 0, 2, 0, 3, 0, 10, 0, 11, 0, 12, 0, 13, 0, 14, 0, 15, 0, 16, 0, 17, 0, 18, 0,
                19, 0, 20, 0, 21, 0, 30, 0, 31, 0, 32, 0, 33, 0, 34, 0, 22, 0, 23, 0, 35, 0, 36, 0,
                37, 0,
            ]
        );
    }

    #[test]
    fn event_code_bytes_are_golden() {
        let events = Detail::Events(vec![
            Verdict::New(EventFacts {
                identity: [0; 32],
                kind: Kind::FileDrop,
                threat: None,
                channel: "c".to_owned(),
                provider: "p".to_owned(),
                id: 11,
            }),
            Verdict::Known,
            Verdict::Malformed,
        ]);
        let mut encoded = Enc::new(usize::MAX);
        encode_detail(&mut encoded, &events);
        let bytes = encoded.finish().expect("encode");
        assert_eq!(bytes[0], 1); // events detail
        assert_eq!(bytes[5], 1); // new verdict
        assert_eq!(bytes[38], 11); // FileDrop kind
        assert_eq!(&bytes[58..60], &[2, 3]); // known and malformed verdicts
    }

    #[test]
    fn state_code_bytes_are_golden() {
        let error = || "why".to_owned();
        let findings: [(StateFinding, u8); 23] = [
            (StateFinding::MailSendReported, 14),
            (StateFinding::MailCheckReported, 13),
            (StateFinding::MailCheckFailed, 11),
            (StateFinding::MailSendFailed, 12),
            (StateFinding::RealtimeOff, 1),
            (StateFinding::BehaviorOff, 2),
            (StateFinding::TamperOff, 3),
            (StateFinding::Threats(1), 4),
            (StateFinding::DefenderAbsent, 5),
            (StateFinding::DefenderError, 6),
            (StateFinding::SignaturesStale(1), 7),
            (StateFinding::SignaturesFuture(1), 8),
            (StateFinding::Rejected(1), 9),
            (StateFinding::QueueGrowing { from: 1, to: 2 }, 10),
            (pool_unhealthy(), 15),
            (pool_fill(Level::Warning), 16),
            (pool_fill(Level::Critical), 17),
            (filesystem_fill(Level::Warning), 18),
            (filesystem_fill(Level::Critical), 19),
            (StateFinding::QueueBacklog { from: 1, to: 2 }, 20),
            (StateFinding::PoolsUnread(error()), 21),
            (
                StateFinding::PoolFillUnread {
                    guid: "1234".to_owned(),
                    name: "tank".to_owned(),
                    error: error(),
                },
                22,
            ),
            (
                StateFinding::FilesystemUnread {
                    mount: "/srv".to_owned(),
                    error: error(),
                },
                23,
            ),
        ];
        for (finding, code) in findings {
            let mut encoded = Enc::new(usize::MAX);
            encode_state(&mut encoded, &finding);
            let bytes = encoded.finish().expect("encode");
            assert_eq!(bytes[0], code);
            assert_eq!(decode_state(&mut Dec(&bytes)), Some(finding));
        }
    }

    #[test]
    fn key_and_principal_code_bytes_are_golden() {
        let keys = every_key();
        let key_tags: Vec<u8> = keys
            .iter()
            .map(|key| {
                let bytes = key_bytes(key);
                let at = match key.subject() {
                    Principal::Host(host) => 5 + host.len(),
                    Principal::Ntfy => 1,
                    Principal::Node(id) => 5 + id.len(),
                    Principal::Address(std::net::IpAddr::V4(_)) => 5,
                    Principal::Address(std::net::IpAddr::V6(_)) => 17,
                    Principal::Machine(key) => 5 + key.len(),
                };
                bytes[at]
            })
            .collect();
        assert_eq!(
            key_tags.as_slice(),
            &[1, 2, 3, 4, 5, 5, 6, 4, 7, 7, 7, 4, 8]
        );
        let principal_tags: Vec<u8> = keys.iter().map(|key| key_bytes(key)[0]).collect();
        assert_eq!(
            principal_tags.as_slice(),
            &[1, 1, 1, 1, 1, 1, 1, 2, 3, 4, 5, 6, 3]
        );
    }

    #[test]
    fn heartbeat_detail_tag_byte_is_golden() {
        let mut heartbeat = Enc::new(usize::MAX);
        encode_detail(
            &mut heartbeat,
            &Detail::Heartbeat {
                fresh: false,
                sent: 0,
                back: false,
                current: false,
                queue: None,
                findings: Vec::new(),
                drained: None,
            },
        );
        assert_eq!(heartbeat.finish().expect("encode")[0], 2);
    }

    #[test]
    fn a_drain_takes_its_own_detail_tag_with_one_encoding() {
        let detail = |fresh, current, queue, drained| Detail::Heartbeat {
            fresh,
            sent: 4,
            back: false,
            current,
            queue,
            findings: Vec::new(),
            drained,
        };
        let encoded = |d: &Detail| {
            let mut e = Enc::new(usize::MAX);
            encode_detail(&mut e, d);
            e.finish().expect("encodes")
        };
        let decoded = |bytes: &[u8]| {
            let mut d = Dec(bytes);
            decode_detail(&mut d).filter(|_| d.0.is_empty())
        };
        let drained = detail(true, true, Some(0), Some(2));
        let bytes = encoded(&drained);
        assert_eq!(bytes[0], DetailTag::HeartbeatDrained.code());
        assert_eq!(decoded(&bytes), Some(drained));
        // No drain: the heartbeat layout, byte for byte as before.
        let plain = detail(true, true, Some(0), None);
        let mut bytes = encoded(&plain);
        assert_eq!(bytes[0], DetailTag::Heartbeat.code());
        assert_eq!(decoded(&bytes), Some(plain));
        // The drained tag without its count runs short.
        bytes[0] = DetailTag::HeartbeatDrained.code();
        assert_eq!(decoded(&bytes), None);
        // A drain of none, or on a heartbeat not fresh, not current or
        // with posts queued, is refused.
        for bad in [
            detail(true, true, Some(0), Some(0)),
            detail(false, true, Some(0), Some(2)),
            detail(true, false, Some(0), Some(2)),
            detail(true, true, Some(1), Some(2)),
            detail(true, true, None, Some(2)),
        ] {
            assert_eq!(decoded(&encoded(&bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn silence_payload_pins_the_current_format() {
        let frame = Frame {
            seq: 1,
            arrival: 2,
            record: Record::Silence(Silence {
                host: "qa".to_owned(),
                class: Class::Server,
                since: 1,
                heard: true,
                started: 0,
                evidence: Evidence {
                    late: 1,
                    offset: Some(-3),
                    other: 2,
                },
            }),
            dedup: Dedup::default(),
        };
        let mut bytes = vec![11];
        bytes.extend_from_slice(&1u64.to_le_bytes()); // sequence
        bytes.extend_from_slice(&2i64.to_le_bytes()); // arrival
        bytes.push(5); // silence tag
        bytes.extend_from_slice(&2u32.to_le_bytes()); // host length
        bytes.extend_from_slice(b"qa");
        bytes.extend_from_slice(&1i64.to_le_bytes()); // since
        bytes.push(1); // heard
        bytes.extend_from_slice(&0i64.to_le_bytes()); // started
        bytes.extend_from_slice(&1u32.to_le_bytes()); // late
        bytes.push(1); // offset present
        bytes.extend_from_slice(&(-3i64).to_le_bytes()); // offset
        bytes.extend_from_slice(&2u32.to_le_bytes()); // other
        // Zero marks, clearings, holds and resolutions.
        bytes.extend_from_slice(&[0; 16]);

        assert_eq!(frame.encode(usize::MAX).as_deref(), Some(bytes.as_slice()));
        assert_eq!(Frame::decode(&bytes), Some(frame));
        for version in (0..=u8::MAX).filter(|&v| v != 11) {
            bytes[0] = version;
            assert!(Frame::decode(&bytes).is_none(), "format {version}");
        }
    }

    #[test]
    fn unrepresentable_length_invalidates_encoding() {
        let Ok(n) = usize::try_from(u64::from(u32::MAX) + 1) else {
            return;
        };
        let mut e = Enc::new(usize::MAX);
        e.len(n);
        assert!(e.finish().is_none());
    }

    #[test]
    fn trailing_bytes_do_not_decode() {
        let mut bytes = Frame {
            seq: 1,
            arrival: 1,
            record: Record::PathRefused(Principal::Ntfy, None),
            dedup: Dedup::default(),
        }
        .encode(usize::MAX)
        .expect("encode");
        bytes.push(0);
        assert_eq!(Frame::decode(&bytes), None);
    }
}
