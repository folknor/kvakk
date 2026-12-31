//! The claims as they stand: a fold of the claims journal's entries and of
//! the publications the store's frames make. Every request is decided here,
//! from this state alone.
//!
//! What holds a kvakk is one map, [`Board::held`]: at most one claim, until
//! an entry moves it. Time decides one thing only, whether another claim may
//! take a kvakk its holder has let lapse, and that decision is stored with
//! the names of the claims taken from. So no clock can give a kvakk back to
//! a claim that lost it, and replay never judges time again.
//!
//! Time itself is the ledger's own ([`Board::now`]): it starts at 0, grows
//! by its host's time since boot between entries of one boot, and across
//! a boot by the wall clock's difference, never less than the new boot has
//! run. A host whose time since boot is found to have gone back within one
//! boot, as when a virtual machine's memory is resumed from a snapshot, is
//! stored as booted again and only the wall clock's difference counts, since
//! what it says it has run was counted before. The ledger's time is a function of the stored entries, so every process computes
//! the same, and no step of the wall clock moves it but one taken across a
//! boot.
//!
//! In memory for good: about a hundred bytes for each alert message since
//! the ledger began, and less for each claim once it holds nothing. No
//! message text is kept.

use std::collections::{BTreeMap, HashMap, VecDeque};

use sha2::{Digest as _, Sha256};

use super::{
    Actor, Answer, ClaimId, Holder, Kvakk, Kvakks, Label, Limit, Message, Request, Standing, State,
    Verdict, Why,
    entry::{Begun, Entry, Event, Granted},
    host::Reading,
};
use crate::time::{TICKS_PER_DAY, TICKS_PER_MINUTE, Ticks, duration_from_ticks};

/// How long a grant or a renewal keeps others off.
pub(super) const TERM: Ticks = 15 * TICKS_PER_MINUTE;
/// How long after its last extension a claim can be extended again. It
/// bounds what renewing writes.
pub(super) const RENEW_AFTER: Ticks = 5 * TICKS_PER_MINUTE;
/// How long after its grant a claim can do anything but release.
pub(super) const LIFE: Ticks = TICKS_PER_DAY;
/// The most kvakks one machine is granted in [`LIFE`].
pub(super) const BUDGET: usize = 1000;
/// The most claims of one machine that are not lapsed, at once.
pub(super) const LIVE: usize = 50;

/// Where a kvakk is in the store: its frame's sequence number and its place
/// among the frame's publications. The order of the list.
pub(super) type Place = (u64, usize);

/// An index into [`Board::actors`].
type ActorAt = u32;

/// A claim that still holds something.
struct Active {
    actor: ActorAt,
    by: Option<Label>,
    /// [`asked`] of its grant.
    asked: [u8; 16],
    renewals: u32,
    /// Ledger time of its grant, and of its last extension.
    granted: Ticks,
    since: Ticks,
    /// kvakk's clock at its grant.
    at: Ticks,
    /// In order; never empty.
    held: Vec<Kvakk>,
}

impl Active {
    fn ends(&self) -> Ticks {
        self.since
            .saturating_add(TERM)
            .min(self.granted.saturating_add(LIFE))
    }

    fn live(&self, now: Ticks) -> bool {
        now < self.ends()
    }

    /// Whether it can still renew and resolve what nobody took from it.
    fn able(&self, now: Ticks) -> bool {
        now < self.granted.saturating_add(LIFE)
    }

    fn lapses_in(&self, now: Ticks) -> u64 {
        let left = u64::try_from(self.ends().saturating_sub(now)).unwrap_or(0);
        let left = duration_from_ticks(left);
        // Rounded up, so 0 says it has lapsed.
        left.as_secs() + u64::from(left.subsec_nanos() > 0)
    }
}

/// A claim that holds nothing any more, kept so that its id is never
/// granted again and requests under it still get their answers.
struct Retired {
    actor: ActorAt,
    asked: [u8; 16],
}

struct Resolved {
    claim: ClaimId,
    actor: ActorAt,
    verdict: Verdict,
    /// [`said`] of the resolution.
    said: [u8; 32],
    at: Ticks,
}

/// The grant request's identity beside its claim id.
fn asked(kvakks: &Kvakks, by: Option<&Label>) -> [u8; 16] {
    let mut h = Sha256::new();
    // The count first: a label could otherwise read as one more kvakk.
    h.update((kvakks.0.len() as u64).to_le_bytes());
    for k in kvakks.iter() {
        h.update(k.id);
        h.update(k.tag);
    }
    h.update([u8::from(by.is_some())]);
    h.update(by.map_or("", Label::as_str).as_bytes());
    let d: [u8; 32] = h.finalize().into();
    let mut out = [0; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn said(verdict: Verdict, message: &Message) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([verdict.code()]);
    h.update(message.0.as_bytes());
    h.finalize().into()
}

/// The last entry's clocks and the ledger time it has.
#[derive(Clone, Copy, Default)]
struct Clock {
    time: Ticks,
    at: Ticks,
    up: Ticks,
}

#[derive(Default)]
pub(super) struct Board {
    begun: Option<Begun>,
    boot: Option<[u8; 16]>,
    clock: Clock,
    actors: Vec<Actor>,
    active: HashMap<ClaimId, Active>,
    retired: HashMap<ClaimId, Retired>,
    held: HashMap<Kvakk, ClaimId>,
    resolved: HashMap<Kvakk, Resolved>,
    /// Per node, its grants within [`LIFE`]: ledger time and how many
    /// kvakks, oldest first.
    grants: HashMap<String, VecDeque<(Ticks, usize)>>,
    /// Per node, its claims that had not lapsed at its last grant or
    /// renewal, that one included: all that can be live now, so counting
    /// those does not go through every claim ever left to lapse.
    recent: HashMap<String, Vec<ClaimId>>,
    /// Every kvakk on the ledger, resolved ones included, each with its
    /// frame's offset in the store.
    known: HashMap<Kvakk, (Place, u64)>,
    /// The unresolved ones, each with its frame's offset in the store.
    open: BTreeMap<Place, (Kvakk, u64)>,
}

/// What a request comes to.
pub(super) enum Decision {
    Answer(Answer),
    /// This has to be stored first; then [`Board::stored`] is the answer,
    /// and deciding the same request again stores nothing.
    Store(Event),
}

/// An open kvakk as a listing takes it.
pub(super) struct Listed {
    pub(super) kvakk: Kvakk,
    pub(super) place: Place,
    pub(super) offset: u64,
    pub(super) state: State,
}

impl Board {
    pub(super) const fn begun(&self) -> Option<&Begun> {
        self.begun.as_ref()
    }

    pub(super) const fn boot(&self) -> Option<&[u8; 16]> {
        self.boot.as_ref()
    }

    /// Whether `r`, read in the boot of the last entry, is from before it.
    pub(super) const fn went_back(&self, r: Reading) -> bool {
        r.up < self.clock.up
    }

    /// The ledger time at `r`, read in the boot of the last entry.
    fn now(&self, r: Reading) -> Ticks {
        let since = r.up.saturating_sub(self.clock.up).max(0);
        self.clock.time.saturating_add(since)
    }

    /// Checks an entry against the state, changing nothing: the same check
    /// before it is appended and when it is replayed. It rests on entries
    /// alone, never on which publications the store makes. It holds that
    /// they fit each other: that a takeover, a renewal or a budget was due
    /// is decided once, by [`Self::decide`], and not judged here.
    pub(super) fn check(&self, e: &Entry) -> Result<(), &'static str> {
        let begun = matches!(e.event, Event::Begun(_));
        if begun != self.begun.is_none() {
            return Err("claims begun twice or not at all");
        }
        if let Event::Boot(id) = &e.event {
            return if self.boot == Some(*id) && e.up >= self.clock.up {
                Err("the same boot twice")
            } else {
                Ok(())
            };
        }
        if begun {
            return Ok(());
        }
        if self.boot.is_none() {
            return Err("no boot before a claim");
        }
        if e.up < self.clock.up {
            return Err("time since boot went backwards");
        }
        match &e.event {
            Event::Begun(_) | Event::Boot(_) => Ok(()),
            Event::Granted(g) => self.check_grant(g),
            Event::Renewed { claim, renewals } => match self.active.get(claim) {
                None => Err("renewal of a claim that holds nothing"),
                Some(c) if c.renewals.checked_add(1) != Some(*renewals) => {
                    Err("renewal out of order")
                }
                Some(_) => Ok(()),
            },
            Event::Released { claim, kvakks } | Event::Resolved { claim, kvakks, .. } => kvakks
                .iter()
                .all(|k| self.held.get(k) == Some(claim))
                .then_some(())
                .ok_or("a claim acted on a kvakk it does not hold"),
        }
    }

    fn check_grant(&self, g: &Granted) -> Result<(), &'static str> {
        if self.active.contains_key(&g.claim) || self.retired.contains_key(&g.claim) {
            return Err("claim id granted twice");
        }
        if g.kvakks.iter().any(|k| self.resolved.contains_key(k)) {
            return Err("grant of a resolved kvakk");
        }
        if self.holders(&g.kvakks) != g.from {
            return Err("grant of a kvakk another claim holds");
        }
        Ok(())
    }

    /// The claims holding any of `kvakks`, each once, in order.
    fn holders(&self, kvakks: &Kvakks) -> Vec<ClaimId> {
        let mut out: Vec<ClaimId> = kvakks
            .iter()
            .filter_map(|k| self.held.get(k))
            .copied()
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Takes in an entry [`Self::check`] passed against this state.
    pub(super) fn fold(&mut self, e: &Entry) {
        self.advance(e);
        match &e.event {
            Event::Begun(b) => self.begun = Some(*b),
            Event::Boot(id) => self.boot = Some(*id),
            Event::Granted(g) => self.grant(g, e.at),
            Event::Renewed { claim, renewals } => {
                if let Some(c) = self.active.get_mut(claim) {
                    c.renewals = *renewals;
                    c.since = self.clock.time;
                    let actor = c.actor;
                    self.revive(*claim, actor);
                }
            }
            Event::Released { claim, kvakks } => {
                for k in kvakks.iter() {
                    self.held.remove(k);
                }
                self.lose(claim, kvakks);
            }
            Event::Resolved {
                claim,
                kvakks,
                verdict,
                message,
            } => {
                let Some(actor) = self.active.get(claim).map(|c| c.actor) else {
                    return;
                };
                let said = said(*verdict, message);
                for k in kvakks.iter() {
                    self.held.remove(k);
                    self.resolved.insert(
                        *k,
                        Resolved {
                            claim: *claim,
                            actor,
                            verdict: *verdict,
                            said,
                            at: e.at,
                        },
                    );
                    if let Some((place, _)) = self.known.get(k) {
                        self.open.remove(place);
                    }
                }
                self.lose(claim, kvakks);
            }
        }
    }

    /// Moves the ledger's time to an entry's.
    fn advance(&mut self, e: &Entry) {
        let passed = match e.event {
            // The first two entries start it.
            _ if self.boot.is_none() => 0,
            Event::Boot(id) if self.boot == Some(id) => e.at.saturating_sub(self.clock.at),
            Event::Boot(_) => e.at.saturating_sub(self.clock.at).max(e.up),
            _ => e.up.saturating_sub(self.clock.up),
        };
        self.clock = Clock {
            time: self.clock.time.saturating_add(passed.max(0)),
            at: e.at,
            up: e.up,
        };
    }

    fn grant(&mut self, g: &Granted, at: Ticks) {
        for from in &g.from {
            self.lose(from, &g.kvakks);
        }
        for k in g.kvakks.iter() {
            self.held.insert(*k, g.claim);
        }
        let time = self.clock.time;
        let grants = self.grants.entry(g.actor.node.clone()).or_default();
        grants.push_back((time, g.kvakks.0.len()));
        while grants.front().is_some_and(|&(t, _)| spent(t, time)) {
            grants.pop_front();
        }
        let actor = self.actor(&g.actor);
        self.active.insert(
            g.claim,
            Active {
                actor,
                by: g.by.clone(),
                asked: asked(&g.kvakks, g.by.as_ref()),
                renewals: 0,
                granted: time,
                since: time,
                at,
                held: g.kvakks.0.clone(),
            },
        );
        self.revive(g.claim, actor);
    }

    /// Notes that `claim` was just extended, and forgets the lapsed ones
    /// beside it.
    fn revive(&mut self, claim: ClaimId, actor: ActorAt) {
        let Some(node) = self.actor_at(actor).map(|a| a.node.clone()) else {
            return;
        };
        let (active, now) = (&self.active, self.clock.time);
        let recent = self.recent.entry(node).or_default();
        recent.retain(|c| *c != claim && active.get(c).is_some_and(|c| c.live(now)));
        recent.push(claim);
    }

    fn actor(&mut self, a: &Actor) -> ActorAt {
        let at = self.actors.iter().position(|b| a == b).unwrap_or_else(|| {
            self.actors.push(a.clone());
            self.actors.len() - 1
        });
        ActorAt::try_from(at).unwrap_or(ActorAt::MAX)
    }

    fn actor_at(&self, at: ActorAt) -> Option<&Actor> {
        self.actors.get(usize::try_from(at).ok()?)
    }

    fn name(&self, at: ActorAt) -> String {
        self.actor_at(at)
            .map(|a| a.name.clone())
            .unwrap_or_default()
    }

    /// Drops `kvakks` from what `claim` holds, and retires it at nothing.
    fn lose(&mut self, claim: &ClaimId, kvakks: &Kvakks) {
        let Some(c) = self.active.get_mut(claim) else {
            return;
        };
        c.held.retain(|k| kvakks.0.binary_search(k).is_err());
        if c.held.is_empty()
            && let Some(c) = self.active.remove(claim)
        {
            self.retired.insert(
                *claim,
                Retired {
                    actor: c.actor,
                    asked: c.asked,
                },
            );
        }
    }

    /// Takes in the claimable publications of store frame `seq` at
    /// `offset`, all or none. False, for none, if a name is there twice or
    /// already, which only a broken store or 2^64 against one can bring.
    pub(super) fn publications(&mut self, made: &[(usize, Kvakk)], seq: u64, offset: u64) -> bool {
        let known = |(i, (_, k)): (usize, &(usize, Kvakk))| {
            self.known.contains_key(k) || made[..i].iter().any(|(_, q)| q == k)
        };
        if made.iter().enumerate().any(known) {
            return false;
        }
        for &(at, kvakk) in made {
            self.known.insert(kvakk, ((seq, at), offset));
            if !self.resolved.contains_key(&kvakk) {
                self.open.insert((seq, at), (kvakk, offset));
            }
        }
        true
    }

    pub(super) fn decide(&self, who: &Actor, request: &Request, r: Reading) -> Decision {
        let now = self.now(r);
        let decided = match request {
            Request::Claim { claim, by, kvakks } => {
                self.decide_claim(who, *claim, by.as_ref(), kvakks, now)
            }
            Request::Renew { claim, renewals } => self.decide_renew(who, claim, *renewals, now),
            Request::Release { claim, kvakks } => self.decide_release(who, claim, kvakks.as_ref()),
            Request::Resolve {
                claim,
                kvakks,
                verdict,
                message,
            } => self.decide_resolve(who, claim, kvakks, (*verdict, message), now),
        };
        decided.map_or_else(Decision::Answer, Decision::Store)
    }

    /// What a request just stored is answered at `r`: that it was done,
    /// even if the claim's day ended while it was being stored.
    pub(super) fn stored(&self, request: &Request, r: Reading) -> Answer {
        let now = self.now(r);
        match request {
            Request::Claim { claim, .. } | Request::Renew { claim, .. } => self
                .active
                .get(claim)
                .map_or(Answer::Over, |c| Answer::Holds(self.holding(c, now))),
            Request::Release { .. } | Request::Resolve { .. } => Answer::Done,
        }
    }

    /// Whose claim an id is: authority is the node's, whatever the machine is
    /// called now.
    fn owns(&self, who: &Actor, actor: ActorAt) -> bool {
        self.actor_at(actor).is_some_and(|a| a.node == who.node)
    }

    /// `who`'s claim `claim`, or the answer if it holds nothing or is none.
    fn mine(&self, who: &Actor, claim: &ClaimId) -> Result<&Active, Answer> {
        if let Some(c) = self.active.get(claim)
            && self.owns(who, c.actor)
        {
            return Ok(c);
        }
        match self.retired.get(claim) {
            Some(c) if self.owns(who, c.actor) => Err(Answer::Over),
            _ => Err(Answer::NoClaim),
        }
    }

    /// What `c` holds of the store as it is: a restored one can lack some,
    /// and a claim on those is inert.
    fn present<'a>(&'a self, c: &'a Active) -> impl Iterator<Item = &'a Kvakk> {
        c.held.iter().filter(|k| self.known.contains_key(k))
    }

    fn standing(&self, c: &Active, now: Ticks) -> Answer {
        if self.present(c).next().is_none() {
            return Answer::Over;
        }
        if !c.able(now) {
            return Answer::Ended;
        }
        Answer::Holds(self.holding(c, now))
    }

    fn holding(&self, c: &Active, now: Ticks) -> Standing {
        Standing {
            kvakks: self.present(c).copied().collect(),
            renewals: c.renewals,
            lapses_in: c.lapses_in(now),
        }
    }

    fn decide_claim(
        &self,
        who: &Actor,
        claim: ClaimId,
        by: Option<&Label>,
        kvakks: &Kvakks,
        now: Ticks,
    ) -> Result<Event, Answer> {
        let earlier = self
            .active
            .get(&claim)
            .map(|c| (c.actor, c.asked, self.standing(c, now)))
            .or_else(|| {
                let c = self.retired.get(&claim)?;
                Some((c.actor, c.asked, Answer::Over))
            });
        if let Some((actor, was, answer)) = earlier {
            let same = self.owns(who, actor) && was == asked(kvakks, by);
            return Err(if same { answer } else { Answer::Conflict });
        }
        let blocked: Vec<(Kvakk, Why)> = kvakks
            .iter()
            .filter_map(|k| match self.why(k, now) {
                Why::Free => None,
                Why::Held(_) if !self.kept(k, now) => None,
                why => Some((*k, why)),
            })
            .collect();
        if !blocked.is_empty() {
            return Err(Answer::Refused(blocked));
        }
        let used: usize = self.grants.get(&who.node).map_or(0, |g| {
            g.iter()
                .filter(|&&(t, _)| !spent(t, now))
                .map(|&(_, n)| n)
                .sum()
        });
        if used + kvakks.0.len() > BUDGET {
            return Err(Answer::Busy(Limit::Budget));
        }
        self.room_for_live(who, now)?;
        Ok(Event::Granted(Box::new(Granted {
            actor: who.clone(),
            claim,
            by: by.cloned(),
            kvakks: kvakks.clone(),
            from: self.holders(kvakks),
        })))
    }

    fn room_for_live(&self, who: &Actor, now: Ticks) -> Result<(), Answer> {
        // One on kvakks a restored store lacks still counts, until it
        // lapses: another restore can bring them back.
        let live = self
            .recent
            .get(&who.node)
            .into_iter()
            .flatten()
            .filter_map(|c| self.active.get(c))
            .filter(|c| c.live(now))
            .count();
        if live >= LIVE {
            return Err(Answer::Busy(Limit::Live));
        }
        Ok(())
    }

    /// Whether a claim that has not lapsed holds `k`.
    fn kept(&self, k: &Kvakk, now: Ticks) -> bool {
        self.holder(k).is_some_and(|c| c.live(now))
    }

    fn holder(&self, k: &Kvakk) -> Option<&Active> {
        self.active.get(self.held.get(k)?)
    }

    fn show(&self, c: &Active, now: Ticks) -> Holder {
        Holder {
            machine: self.name(c.actor),
            by: c.by.clone(),
            at: c.at,
            lapses_in: c.lapses_in(now),
        }
    }

    /// How a kvakk stands to a claim that does not hold it.
    fn why(&self, k: &Kvakk, now: Ticks) -> Why {
        // Before all else: a claim on what a restored store no longer
        // holds is inert.
        if !self.known.contains_key(k) {
            return Why::Unknown;
        }
        if let Some(r) = self.resolved.get(k) {
            return Why::Resolved {
                machine: self.name(r.actor),
                verdict: r.verdict,
                at: r.at,
            };
        }
        // A claim past its day can do nothing with it: free, as listed.
        self.holder(k)
            .filter(|c| c.able(now))
            .map_or(Why::Free, |c| Why::Held(self.show(c, now)))
    }

    fn decide_renew(
        &self,
        who: &Actor,
        claim: &ClaimId,
        renewals: u32,
        now: Ticks,
    ) -> Result<Event, Answer> {
        let c = self.mine(who, claim)?;
        if renewals > c.renewals {
            return Err(Answer::Ahead);
        }
        let due = renewals == c.renewals && now.saturating_sub(c.since) >= RENEW_AFTER;
        if !due || !c.able(now) || self.present(c).next().is_none() {
            return Err(self.standing(c, now));
        }
        if !c.live(now) {
            self.room_for_live(who, now)?;
        }
        let renewals = c
            .renewals
            .checked_add(1)
            .ok_or_else(|| self.standing(c, now))?;
        Ok(Event::Renewed {
            claim: *claim,
            renewals,
        })
    }

    fn decide_release(
        &self,
        who: &Actor,
        claim: &ClaimId,
        kvakks: Option<&Kvakks>,
    ) -> Result<Event, Answer> {
        let c = self.mine(who, claim).map_err(|a| match a {
            // Nothing held, so nothing to let go: done.
            Answer::Over => Answer::Done,
            a => a,
        })?;
        let let_go = c
            .held
            .iter()
            .filter(|k| kvakks.is_none_or(|l| l.0.binary_search(k).is_ok()))
            .copied()
            .collect();
        // As many as it holds; only of nothing is there no list.
        Kvakks::of(let_go)
            .map(|kvakks| Event::Released {
                claim: *claim,
                kvakks,
            })
            .ok_or(Answer::Done)
    }

    fn decide_resolve(
        &self,
        who: &Actor,
        claim: &ClaimId,
        kvakks: &Kvakks,
        (verdict, message): (Verdict, &Message),
        now: Ticks,
    ) -> Result<Event, Answer> {
        let mine = self.mine(who, claim);
        if matches!(mine, Err(Answer::NoClaim)) {
            return Err(Answer::NoClaim);
        }
        let words = said(verdict, message);
        let mut left = Vec::new();
        let mut blocked = Vec::new();
        for k in kvakks.iter() {
            let done = self
                .resolved
                .get(k)
                .is_some_and(|r| r.claim == *claim && r.said == words);
            if done {
                continue;
            }
            if self.held.get(k) == Some(claim) && self.known.contains_key(k) {
                left.push(*k);
            } else {
                blocked.push((*k, self.why(k, now)));
            }
        }
        if !blocked.is_empty() {
            return Err(Answer::Refused(blocked));
        }
        // Confirming what is done takes no authority, so it outlives it.
        let Some(left) = Kvakks::of(left) else {
            return Err(Answer::Done);
        };
        if !mine?.able(now) {
            return Err(Answer::Ended);
        }
        Ok(Event::Resolved {
            claim: *claim,
            kvakks: left,
            verdict,
            message: message.clone(),
        })
    }

    /// How many kvakks are open.
    pub(super) fn open(&self) -> usize {
        self.open.len()
    }

    /// Where a kvakk on the ledger is in the store, with its frame's offset;
    /// none for one the store lacks.
    pub(super) fn found(&self, k: &Kvakk) -> Option<(Place, u64)> {
        self.known.get(k).copied()
    }

    /// The open kvakks, newest first, those older than `before` if given;
    /// none if `before` is not on the ledger. It may have been resolved
    /// since the page that ended with it.
    pub(super) fn list(
        &self,
        before: Option<&Kvakk>,
        r: Reading,
    ) -> Option<impl Iterator<Item = Listed>> {
        let now = self.now(r);
        let end = match before {
            None => (u64::MAX, usize::MAX),
            Some(k) => self.known.get(k)?.0,
        };
        Some(self.open.range(..end).rev().map(move |(place, (k, at))| {
            let state = match self.holder(k) {
                Some(c) if c.live(now) => State::Claimed(self.show(c, now)),
                Some(c) if c.able(now) => State::Lapsed(self.show(c, now)),
                _ => State::Free,
            };
            Listed {
                kvakk: *k,
                place: *place,
                offset: *at,
                state,
            }
        }))
    }
}

/// Whether a grant at `t` has left the budget at `now`.
fn spent(t: Ticks, now: Ticks) -> bool {
    now.saturating_sub(t) >= LIFE
}

#[cfg(test)]
mod tests;
