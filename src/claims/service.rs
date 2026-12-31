//! The claims' one thread: the only writer of their journal, and the reader
//! that follows the store.
//!
//! It takes one command at a time. Each time it first reads the store as
//! far as it was synced when the command was taken, then decides, stores
//! what changes and syncs it, and only then answers. The store's writer
//! never waits for any of this and is told nothing.
//!
//! What can fail here stops the claims, never kvakk, and most of it only
//! for as long as it lasts: a journal or store that cannot be opened or
//! read, is damaged or do not fit each other, a clock that cannot be read, a
//! disk without room, and a journal's file that is no longer at its path are
//! each looked at again at a later request. Until then every request is
//! answered as not served, and nothing is decided: the state is what the
//! journal and the store said up to a point, whole, and following the store
//! goes on from there. An entry that fails its own check and a panic end the
//! claims until the next start.
//!
//! A write whose outcome is unknown leaves its entry in doubt, and the claims
//! wait until it is settled: the same bytes are written again to the same
//! place ([`Framed::settle`]). Nothing is ever opened a second time in one
//! process. A new ledger would begin where this process started, and could
//! give away what the one before it said was held.

use std::{
    collections::HashMap,
    fs::File,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use sha2::{Digest as _, Sha256};
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, timeout_at},
};

use super::{
    Actor, Answer, Kvakk, Listing, Page, Request, Row, State, TAG,
    board::{Board, Decision, Listed},
    entry::{Begun, Entry, Event},
    host::{self, Reading},
    past::{Feed, History, Plan, Span, Trail, Verdicts, Words},
};
use crate::{
    journal::{AppendError, Framed, Prefix, Raw},
    publish,
    record::{Frame, Record},
};

/// Commands waiting for the thread.
const QUEUE: usize = 16;

/// Bytes the disk must have free for the claims to write: they stop well
/// before the store does. A precaution, not a reservation: others write to
/// the same disk.
pub(super) const RESERVE: u64 = 256 << 20;

/// How often claims that could not be opened, or an entry in doubt, are tried
/// again, at a request.
pub(super) const RETRY: Duration = Duration::from_secs(60);

/// The most rows of a page.
pub(super) const ROWS: usize = 100;
/// A page's rows, as the phone's own lines with room for the rest of each,
/// take at most this.
pub(super) const PAGE_BYTES: usize = publish::POLL_BYTES;
/// What a row takes beside its publication's line.
pub(super) const ROW_ROOM: usize = 640;
/// The most of the store read for one page, its last frame aside.
const PAGE_READ: usize = 64 << 20;

/// What the claims are given to start with.
pub(crate) struct Setup {
    pub(crate) journal: PathBuf,
    pub(crate) store: PathBuf,
    /// Where the store's synced frames end ([`Framed::synced`]).
    pub(crate) synced: Arc<AtomicU64>,
    /// The next store sequence number once the store was replayed and
    /// before anything new was decided: where a new ledger begins.
    pub(crate) from: u64,
    /// The configured spelling of each host key.
    pub(crate) names: HashMap<String, String>,
}

pub(crate) enum Command {
    Ask {
        asked: Box<(Actor, Request)>,
        reply: oneshot::Sender<Answer>,
    },
    List {
        before: Option<Kvakk>,
        reply: oneshot::Sender<Listing>,
    },
    /// Where a page of what has been is; whoever asks reads it.
    Past {
        feed: Feed,
        span: Box<Span>,
        reply: oneshot::Sender<Listing<Plan>>,
    },
}

/// Asks the claims' thread. The thread ends once every handle is gone.
#[derive(Clone)]
pub(crate) struct Handle {
    tx: mpsc::Sender<Command>,
}

impl Handle {
    /// Asks for a change, waiting until `until`. None when that passes
    /// first: whether the request will be stored is then not known, unless
    /// it never got into the queue, which nothing tells the caller.
    /// Unavailable when the claims have ended.
    pub(crate) async fn ask(&self, who: Actor, request: Request, until: Instant) -> Option<Answer> {
        let command = |reply| Command::Ask {
            asked: Box::new((who, request)),
            reply,
        };
        self.send(command, until, Answer::Unavailable).await
    }

    /// The page of open kvakks older than `before`, or the newest; as
    /// [`Self::ask`] otherwise.
    pub(crate) async fn list(&self, before: Option<Kvakk>, until: Instant) -> Option<Listing> {
        let command = |reply| Command::List { before, reply };
        self.send(command, until, Listing::Unavailable).await
    }

    /// The plan of a page of `feed`; as [`Self::ask`] otherwise.
    pub(crate) async fn past(
        &self,
        feed: Feed,
        span: Span,
        until: Instant,
    ) -> Option<Listing<Plan>> {
        let command = |reply| Command::Past {
            feed,
            span: Box::new(span),
            reply,
        };
        self.send(command, until, Listing::Unavailable).await
    }

    async fn send<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
        until: Instant,
        ended: T,
    ) -> Option<T> {
        let Ok(room) = timeout_at(until, self.tx.reserve()).await.ok()? else {
            return Some(ended);
        };
        // Room and the end of the wait can come together, and a timeout
        // then gives the room: nothing is asked past the end.
        if Instant::now() >= until {
            return None;
        }
        let (reply, answer) = oneshot::channel();
        room.send(command(reply));
        let answer = timeout_at(until, answer).await.ok()?;
        Some(answer.unwrap_or(ended))
    }

    /// A handle whose thread is the test, at the other end.
    #[cfg(test)]
    pub(crate) fn stand_in() -> (Self, mpsc::Receiver<Command>) {
        let (tx, rx) = mpsc::channel(QUEUE);
        (Self { tx }, rx)
    }
}

/// Starts the claims on a thread of their own and returns at once: kvakk
/// serves whether or not they come up.
pub(crate) fn spawn(setup: Setup) -> Result<Handle, String> {
    run_on_thread(move || Service::new(setup))
}

fn run_on_thread(make: impl FnOnce() -> Service + Send + 'static) -> Result<Handle, String> {
    let (tx, rx) = mpsc::channel(QUEUE);
    std::thread::Builder::new()
        .name("claims".to_owned())
        .spawn(move || {
            let run = std::panic::AssertUnwindSafe(|| make().run(rx));
            if std::panic::catch_unwind(run).is_err() {
                crate::log::error!(
                    "claims",
                    "the claims thread panicked; no claims until restart, alerts go on"
                );
            }
        })
        .map_err(|e| format!("cannot start the claims thread: {e}"))?;
    Ok(Handle { tx })
}

/// Why a command is not served. Either is answered as unavailable.
#[derive(Debug)]
enum Fault {
    /// For now, and the state is sound. Most often nothing was stored; what
    /// was is in the state.
    Later(String),
    /// For now, for what has to be stored: there is no room.
    Full(String),
    /// Until restart.
    Ended(String),
}

/// What could not be read can be read later.
impl From<String> for Fault {
    fn from(why: String) -> Self {
        Self::Later(why)
    }
}

type Clocks = Box<dyn FnMut() -> Result<Reading, String> + Send>;
type Room = Box<dyn Fn(&File) -> std::io::Result<u64> + Send>;

pub(super) struct Service {
    setup: Setup,
    clocks: Clocks,
    /// This boot's id.
    boot: Box<dyn Fn() -> Result<[u8; 16], String> + Send>,
    running: Option<Running>,
    /// Ended until restart.
    ended: bool,
    /// The [`Fault::Later`] logged last with nothing served since: the same
    /// one is not logged again, another is.
    paused: Option<String>,
    /// The same for [`Fault::Full`], until something is stored.
    full: Option<String>,
    /// Why the verdicts could not be read last, as [`Self::paused`].
    unread: Option<String>,
    /// The entry that [`Framed::settle`] has yet to settle.
    doubt: Option<Entry>,
    /// Bytes free on a file's filesystem.
    room: Room,
    /// [`RESERVE`], [`PAGE_BYTES`] and [`PAGE_READ`], or a test's own.
    reserve: u64,
    page_bytes: usize,
    page_read: usize,
    /// How long after a failed opening or settling the next is tried,
    /// [`RETRY`] or a test's own, and when that is.
    retry: Duration,
    next_try: Option<Instant>,
}

/// The journal and the store, open and matched.
struct Running {
    journal: Framed<Entry>,
    board: Board,
    store: Prefix,
    history: History,
    verdicts: Verdicts,
    identity: [u8; 16],
    /// What [`Event::Begun`] would say, until one is stored.
    begin: Begun,
    boot: [u8; 16],
}

impl Service {
    fn new(setup: Setup) -> Self {
        Self::with_host(setup, Box::new(host::read), Box::new(host::boot))
    }

    fn with_host(
        setup: Setup,
        clocks: Clocks,
        boot: Box<dyn Fn() -> Result<[u8; 16], String> + Send>,
    ) -> Self {
        Self {
            setup,
            clocks,
            boot,
            running: None,
            ended: false,
            paused: None,
            full: None,
            unread: None,
            doubt: None,
            room: Box::new(host::room),
            reserve: RESERVE,
            page_bytes: PAGE_BYTES,
            page_read: PAGE_READ,
            retry: RETRY,
            next_try: None,
        }
    }

    fn run(mut self, mut rx: mpsc::Receiver<Command>) {
        // Before the first command, so that the ledger begins at this start
        // and the store read since the last one is behind us.
        self.serve(|_, _| Ok(()));
        while let Some(command) = rx.blocking_recv() {
            // Whoever stopped waiting still had the request decided.
            match command {
                Command::Ask { asked, reply } => {
                    let (who, request) = *asked;
                    drop(reply.send(self.ask(&who, &request)));
                }
                // A list decides nothing, and can read much of the store:
                // not for someone who has gone.
                Command::List { reply, .. } if reply.is_closed() => {}
                Command::List { before, reply } => drop(reply.send(self.list(before))),
                Command::Past { reply, .. } if reply.is_closed() => {}
                Command::Past { feed, span, reply } => {
                    drop(reply.send(self.past(feed, &span)));
                }
            }
        }
    }

    pub(super) fn ask(&mut self, who: &Actor, request: &Request) -> Answer {
        self.serve(|s, r| match s.running()?.board.decide(who, request, r) {
            Decision::Answer(a) => Ok(a),
            Decision::Store(event) => {
                s.store(event, r)?;
                // Told as it stands once stored: the sync took time too.
                let r = s.read_clocks()?;
                Ok(s.running()?.board.stored(request, r))
            }
        })
        .unwrap_or(Answer::Unavailable)
    }

    pub(super) fn list(&mut self, before: Option<Kvakk>) -> Listing {
        self.serve(|s, r| s.page(before.as_ref(), r))
            .unwrap_or(Listing::Unavailable)
    }

    pub(super) fn past(&mut self, feed: Feed, span: &Span) -> Listing<Plan> {
        self.serve(|s, _| Ok(s.plan(feed, span)))
            .unwrap_or(Listing::Unavailable)
    }

    /// Runs `f` on a state that is open, begun and up to date with the
    /// store, at one reading of the clocks. None, logged once, when that or
    /// `f` fails.
    fn serve<T>(&mut self, f: impl FnOnce(&mut Self, Reading) -> Result<T, Fault>) -> Option<T> {
        if self.ended {
            return None;
        }
        // Looked at last too, since all of it takes time: what a restart would
        // not find is neither confirmed nor shown.
        let served = self
            .ready()
            .and_then(|r| f(self, r))
            .and_then(|t| self.in_place().map(|()| t));
        match served {
            Ok(t) => {
                if self.paused.take().is_some() {
                    crate::log::info!("claims", "claims are served again");
                }
                Some(t)
            }
            Err(Fault::Later(why)) => {
                if self.paused.as_ref() != Some(&why) {
                    crate::log::error!("claims", "{why}; no claims for now, will try again");
                    self.paused = Some(why);
                }
                None
            }
            Err(Fault::Full(why)) => {
                if self.full.as_ref() != Some(&why) {
                    crate::log::error!(
                        "claims",
                        "{why}; nothing is claimed or resolved for now, will try again"
                    );
                    self.full = Some(why);
                }
                None
            }
            Err(Fault::Ended(why)) => {
                self.ended = true;
                self.running = None;
                crate::log::error!("claims", "{why}; no claims until restart, alerts go on");
                None
            }
        }
    }

    fn running(&self) -> Result<&Running, Fault> {
        self.running
            .as_ref()
            .ok_or_else(|| Fault::Ended("the claims are not open".to_owned()))
    }

    fn ready(&mut self) -> Result<Reading, Fault> {
        let end = self.setup.synced.load(Ordering::Acquire);
        if self.running.is_none() {
            // Opening can always be tried again: it grants nothing, and
            // recovery only cuts what was never answered and writes the last
            // entry as it was. Not at every request, since a refusal can
            // take reading all of a journal.
            self.due()?;
            let opened = (self.boot)()
                .map_err(Fault::from)
                .and_then(|boot| self.open(end, boot));
            self.running = Some(opened.map_err(|f| match f {
                Fault::Ended(why) | Fault::Later(why) | Fault::Full(why) => Fault::Later(why),
            })?);
            self.next_try = None;
        }
        self.in_place()?;
        self.settle()?;
        let r = (self.clocks)()?;
        let s = self.running()?;
        let (begin, boot) = (s.begin, s.boot);
        if s.board.begun().is_none() {
            self.store(Event::Begun(begin), r)?;
            crate::log::info!(
                "claims",
                "a new ledger begins at store sequence {}",
                begin.from
            );
        }
        let board = &self.running()?.board;
        if board.boot() != Some(&boot) || board.went_back(r) {
            self.store(Event::Boot(boot), r)?;
        }
        if let Some(s) = &mut self.running {
            s.follow(end)?;
        }
        // Each time, so that it is most often an entry or two.
        self.keep_up();
        // Read again: following can take long, and a decision counts from
        // when it is made.
        self.read_clocks()
    }

    /// A reading that something can be decided at.
    fn read_clocks(&mut self) -> Result<Reading, Fault> {
        let r = (self.clocks)()?;
        if self.running()?.board.went_back(r) {
            return Err(Fault::Later("time since boot went back".to_owned()));
        }
        Ok(r)
    }

    /// Refuses a try that comes too soon after the last, for what that met.
    fn due(&mut self) -> Result<(), Fault> {
        let now = Instant::now();
        if self.next_try.is_some_and(|t| now < t) {
            return Err(Fault::Later(self.paused.clone().unwrap_or_default()));
        }
        self.next_try = Some(now + self.retry);
        Ok(())
    }

    /// Whether what is stored will be there at the next start. Asked before
    /// anything is said, not only before storing: that a request was stored
    /// before is an answer too.
    fn in_place(&self) -> Result<(), Fault> {
        let path = &self.setup.journal;
        match self.running()?.journal.in_place(path) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Fault::Later(format!(
                "{} is not the file kvakk has open, or not as kvakk left it: put that back, or restart kvakk to go on with what is there",
                path.display()
            ))),
            Err(e) => Err(Fault::Later(format!(
                "cannot inspect {}: {e}",
                path.display()
            ))),
        }
    }

    /// Settles the entry in doubt, if there is one, and takes it in.
    fn settle(&mut self) -> Result<(), Fault> {
        if self.doubt.is_none() {
            return Ok(());
        }
        self.due()?;
        // It may not have taken its room yet, and that is the store's.
        self.ask_room(self.running()?.journal.file())?;
        self.in_place()?;
        let Some(s) = &mut self.running else {
            return Err(Fault::Ended("the claims are not open".to_owned()));
        };
        s.journal
            .settle()
            .map_err(|e| Fault::Later(format!("an entry may be stored or not: {e}")))?;
        self.next_try = None;
        if let Some(entry) = self.doubt.take() {
            s.board.fold(&entry);
        }
        Ok(())
    }

    /// Replays the claims journal and finds its place in the store, which must
    /// be the one it began on.
    fn open(&self, end: u64, boot: [u8; 16]) -> Result<Running, Fault> {
        let setup = &self.setup;
        if !setup.journal.exists()
            && let Some(dir) = setup.journal.parent()
        {
            let dir = File::open(dir).map_err(|e| format!("cannot open {}: {e}", dir.display()))?;
            self.ask_room(&dir)?;
        }
        open(setup, end, boot)
    }

    fn ask_room(&self, file: &File) -> Result<(), Fault> {
        let room = (self.room)(file)
            .map_err(|e| Fault::Later(format!("cannot ask how much room the disk has: {e}")))?;
        if room < self.reserve {
            return Err(Fault::Full(format!(
                "no room for claims: less than {} bytes free, which are kept for the store",
                self.reserve
            )));
        }
        Ok(())
    }

    /// Checks, appends and syncs one entry, then takes it in.
    fn store(&mut self, event: Event, r: Reading) -> Result<(), Fault> {
        self.ask_room(self.running()?.journal.file())?;
        // Again, just before: written where a shortened file no longer
        // reaches, the entry would hide that it was.
        self.in_place()?;
        let Some(s) = &mut self.running else {
            return Err(Fault::Ended("the claims are not open".to_owned()));
        };
        let entry = Entry {
            seq: s.journal.next_seq(),
            at: r.at,
            up: r.up,
            event,
        };
        s.board
            .check(&entry)
            .map_err(|e| Fault::Ended(format!("refusing an entry replay would refuse: {e}")))?;
        match s.journal.append(&entry) {
            Ok(()) => {
                s.board.fold(&entry);
                if self.full.take().is_some() {
                    crate::log::info!("claims", "claims are stored again");
                }
                Ok(())
            }
            Err(AppendError::Full(e)) => Err(Fault::Full(format!("no room for claims: {e}"))),
            Err(AppendError::TooLarge) => {
                Err(Fault::Ended("an entry exceeds the journal's limit".into()))
            }
            // The entry may be on disk or not, and deciding on without it
            // could grant a kvakk twice.
            Err(AppendError::Io(e)) => {
                self.doubt = Some(entry);
                self.next_try = Some(Instant::now() + self.retry);
                Err(Fault::Later(format!("an entry may be stored or not: {e}")))
            }
        }
    }

    fn page(&self, before: Option<&Kvakk>, r: Reading) -> Result<Listing, Fault> {
        let s = self.running()?;
        let Some(listed) = s.board.list(before, r) else {
            return Ok(Listing::NoCursor);
        };
        let end = self.setup.synced.load(Ordering::Acquire);
        let shown = |key: &str| {
            self.setup
                .names
                .get(key)
                .map_or(key, String::as_str)
                .to_owned()
        };
        let mut page = Page {
            open: s.board.open(),
            rows: Vec::new(),
            more: false,
        };
        let (mut bytes, mut read) = (0, 0);
        // The frame read last, its payload hashed and its messages worded: a
        // frame's rows follow each other.
        let mut frame: Option<(u64, Sha256, Vec<Option<publish::Publication>>)> = None;
        for Listed {
            kvakk,
            place: (_, at),
            offset,
            state,
        } in listed
        {
            if page.rows.len() == ROWS || read > self.page_read {
                page.more = true;
                break;
            }
            if frame.as_ref().is_none_or(|(o, ..)| *o != offset) {
                let raw = s.store.read_at(offset, end)?;
                read += raw.payload.len();
                let decoded = decode(&raw)?;
                let worded = publish::drafts(&decoded, &shown)
                    .into_iter()
                    .map(|d| Some(d.finish(&s.identity)))
                    .collect();
                let mut stored = Sha256::new();
                stored.update(&raw.payload);
                frame = Some((offset, stored, worded));
            }
            let publication = frame
                .as_mut()
                .and_then(|(_, stored, all)| {
                    let p = all.get_mut(at)?.take()?;
                    (name(stored, at, &p.id) == Some(kvakk)).then_some(p)
                })
                .ok_or_else(|| format!("no message at store offset {offset} is the one listed"))?;
            let size = publication.line().len() + ROW_ROOM + spelled(&state, &publication.about);
            if !page.rows.is_empty() && bytes + size > self.page_bytes {
                page.more = true;
                break;
            }
            bytes += size;
            page.rows.push(Row {
                kvakk,
                state,
                publication,
            });
        }
        Ok(Listing::Page(page))
    }
}

impl Service {
    /// Says where the rows of a page are, reading none of them. What it
    /// cannot say of the past is no fault of the claims, which go on.
    fn plan(&mut self, feed: Feed, span: &Span) -> Listing<Plan> {
        let end = self.setup.synced.load(Ordering::Acquire);
        let Some(s) = &mut self.running else {
            return Listing::Unavailable;
        };
        let planned = match feed {
            Feed::History => Ok(s.history.plan(s.begin.from, span)),
            Feed::Verdicts if self.unread.is_some() => return Listing::Unavailable,
            Feed::Verdicts => s.verdicts.plan(&s.board, s.journal.end(), span),
        };
        let store = s.store.again();
        let (planned, store) = match planned.and_then(|p| Ok((p, store?))) {
            Ok(both) => both,
            Err(why) => {
                crate::log::error!("claims", "a page of the past: {why}; claims go on");
                return Listing::Unavailable;
            }
        };
        match planned {
            None => Listing::Unavailable,
            Some(None) => Listing::NoCursor,
            Some(Some((rows, ends))) => Listing::Page(Plan {
                rows,
                ends,
                words: Words::new(store, end, s.identity, self.setup.names.clone()),
                page_bytes: self.page_bytes,
                page_read: self.page_read,
            }),
        }
    }

    /// Takes the resolutions stored since into the verdicts. A failure is
    /// theirs alone, and tried again at the next request.
    fn keep_up(&mut self) {
        let Some(s) = &mut self.running else {
            return;
        };
        let why = s.verdicts.follow(s.journal.end()).err();
        if let Some(why) = why.as_ref().filter(|w| self.unread.as_ref() != Some(w)) {
            crate::log::error!("claims", "the verdicts cannot be read: {why}; claims go on");
        }
        self.unread = why;
    }
}

pub(super) fn decode(raw: &Raw) -> Result<Frame, String> {
    Frame::decode(&raw.payload)
        .ok_or_else(|| format!("unreadable store frame at offset {}", raw.offset))
}

/// The most a row's names can take beyond [`ROW_ROOM`], its holder's and of
/// what it is about: a journal can hold longer ones than are given today.
fn spelled(state: &State, about: &publish::About) -> usize {
    let holder = match state {
        State::Free => 0,
        State::Claimed(h) | State::Lapsed(h) => {
            h.machine.len() + h.by.as_ref().map_or(0, |b| b.as_str().len())
        }
    };
    // Six bytes for one, where JSON escapes it.
    6 * (holder + about.name_len())
}

fn open(setup: &Setup, end: u64, boot: [u8; 16]) -> Result<Running, Fault> {
    let mut board = Board::default();
    let journal = Framed::open(&setup.journal, |e: Entry| {
        board
            .check(&e)
            .map_err(|reason| crate::dedup::ReplayError::of(&e, None, reason))?;
        board.fold(&e);
        Ok(())
    })?;
    let identity = identity(&setup.store, end)?;
    let from = board.begun().map_or(setup.from, |b| b.from);
    let (store, trail) = walk(&setup.store, from, end)?;
    let begin = Begun {
        identity,
        from,
        before: trail.all(),
    };
    if board.begun().is_some_and(|b| *b != begin) || store.next_seq() != from {
        return Err(Fault::Ended(format!(
            "{} began on a store history that {} no longer holds; to begin a new ledger, stop kvakk and move it away",
            setup.journal.display(),
            setup.store.display()
        )));
    }
    let again = journal.file().try_clone();
    let again = again
        .map(|file| Prefix::over(file, "claims journal"))
        .map_err(|e| format!("cannot read the claims journal again: {e}"));
    Ok(Running {
        verdicts: Verdicts::new(again, journal.end()),
        history: History::new(&store, from, trail, end),
        journal,
        board,
        store,
        identity,
        begin,
        boot,
    })
}

/// The store's publication identity: the first one stored, wherever it is.
fn identity(store: &std::path::Path, end: u64) -> Result<[u8; 16], String> {
    let mut frames = Prefix::open(store)?;
    while let Some(raw) = frames.next(end)? {
        if let Record::Identity(id) = decode(&raw)?.record {
            return Ok(id);
        }
    }
    Err("the store has no publication identity".to_owned())
}

/// The store at frame `from`, or at its end if it is shorter, with a
/// fingerprint of every frame before that ([`Trail`]). It tells a store restored
/// from a backup and written to again from the one a ledger began on, which
/// is a matter of accident and not of forgery, and reads no payload.
fn walk(store: &std::path::Path, from: u64, end: u64) -> Result<(Prefix, Trail), String> {
    let mut frames = Prefix::open(store)?;
    let mut trail = Trail::default();
    while frames.next_seq() < from {
        let Some(header) = frames.skip(end)? else {
            break;
        };
        trail.pass(&header);
    }
    Ok((frames, trail))
}

impl Running {
    /// Puts the claimable publications of the store's next frames on the
    /// ledger, up to `end`. A frame is taken in whole and only then stepped
    /// over, so whatever fails leaves it to be read again.
    fn follow(&mut self, end: u64) -> Result<(), String> {
        while let Some(raw) = self.store.peek(end)? {
            let seq = self.store.next_seq();
            let frame = decode(&raw)?;
            let made: Option<Vec<(usize, Kvakk)>> = names(&raw.payload, &frame, &self.identity)
                .into_iter()
                .map(|(at, kvakk)| Some((at, kvakk?)))
                .collect();
            if !made.is_some_and(|m| self.board.publications(&m, seq, raw.offset)) {
                return Err(format!(
                    "store frame {seq} makes a message with no name of its own"
                ));
            }
            self.history.take(&raw, &frame);
            self.store.pass(&raw);
        }
        Ok(())
    }
}

/// The claimable publications of a stored frame, each by its place among all
/// the frame makes, and named; none for a name that could not be made.
pub(super) fn names(
    payload: &[u8],
    frame: &Frame,
    identity: &[u8; 16],
) -> Vec<(usize, Option<Kvakk>)> {
    let made = publish::claimable(frame, identity);
    if made.is_empty() {
        return Vec::new();
    }
    let mut stored = Sha256::new();
    stored.update(payload);
    made.into_iter()
        .map(|(at, id)| (at, name(&stored, at, &id)))
        .collect()
}

/// A publication's [`Kvakk`]: `id`, and the first bytes of SHA-256 over its
/// frame's payload as stored and its place `at` among all the frame's
/// publications, from 0, as a little-endian `u64`.
fn name(payload: &Sha256, at: usize, id: &str) -> Option<Kvakk> {
    let mut h = payload.clone();
    h.update((at as u64).to_le_bytes());
    let d: [u8; 32] = h.finalize().into();
    let mut tag = [0; TAG];
    tag.copy_from_slice(&d[..TAG]);
    Some(Kvakk {
        id: id.as_bytes().try_into().ok()?,
        tag,
    })
}

#[cfg(test)]
mod tests;
