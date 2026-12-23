//! The claims' one thread: the only writer of their journal, and the reader
//! that follows the store.
//!
//! It takes one command at a time. Each time it first reads the store as
//! far as it was synced when the command was taken, then decides, stores
//! what changes and syncs it, and only then answers. The store's writer
//! never waits for any of this and is told nothing.
//!
//! What can fail here stops the claims, never kvakk. An entry that fails
//! its own check, a write whose outcome is unknown and a panic each end
//! them until the next start, which recovers the journal. A journal or
//! store that cannot be opened, is damaged or do not fit each other, and a
//! disk without room, are tried again at a later request. Meanwhile every
//! request is answered as not served.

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
    Actor, Answer, Kvakk, Listing, Page, Request, Row, TAG,
    board::{Board, Decision, Listed},
    entry::{Begun, Entry, Event},
    host::{self, Reading},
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
const RESERVE: u64 = 256 << 20;

/// How often claims that could not be opened are tried again, at a request.
const RETRY: Duration = Duration::from_secs(60);

/// The most rows of a page.
const ROWS: usize = 100;
/// A page's rows, as the phone's own lines with room for the rest of each,
/// take at most this.
const PAGE_BYTES: usize = publish::POLL_BYTES;
/// What a row takes beside its publication's line.
pub(super) const ROW_ROOM: usize = 512;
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
        who: Actor,
        request: Request,
        reply: oneshot::Sender<Answer>,
    },
    List {
        before: Option<Kvakk>,
        reply: oneshot::Sender<Listing>,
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
            who,
            request,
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
    let (tx, rx) = mpsc::channel(QUEUE);
    std::thread::Builder::new()
        .name("claims".to_owned())
        .spawn(move || {
            let run = std::panic::AssertUnwindSafe(|| Service::new(setup).run(rx));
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
    /// For now: nothing was stored and the state is sound.
    Later(String),
    /// Until restart.
    Ended(String),
}

impl From<String> for Fault {
    fn from(why: String) -> Self {
        Self::Ended(why)
    }
}

type Clocks = Box<dyn FnMut() -> Result<Reading, String> + Send>;

pub(super) struct Service {
    setup: Setup,
    clocks: Clocks,
    /// This boot's id.
    boot: Box<dyn Fn() -> Result<[u8; 16], String> + Send>,
    running: Option<Running>,
    /// Ended until restart.
    ended: bool,
    /// The [`Fault::Later`] logged last with nothing stored since: the same
    /// one is not logged again, another is.
    paused: Option<String>,
    /// [`RESERVE`] and [`PAGE_BYTES`], or a test's own.
    reserve: u64,
    page_bytes: usize,
    /// How long after a failed opening the next is tried, [`RETRY`] or a
    /// test's own, and when that is.
    retry: Duration,
    next_try: Option<Instant>,
}

/// The journal and the store, open and matched.
struct Running {
    journal: Framed<Entry>,
    /// The journal's file again, to ask its filesystem for room.
    file: File,
    board: Board,
    store: Prefix,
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
            reserve: RESERVE,
            page_bytes: PAGE_BYTES,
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
                Command::Ask {
                    who,
                    request,
                    reply,
                } => drop(reply.send(self.ask(&who, &request))),
                // A list decides nothing, and can read much of the store:
                // not for someone who has gone.
                Command::List { reply, .. } if reply.is_closed() => {}
                Command::List { before, reply } => drop(reply.send(self.list(before))),
            }
        }
    }

    pub(super) fn ask(&mut self, who: &Actor, request: &Request) -> Answer {
        self.serve(|s, r| match s.running()?.board.decide(who, request, r) {
            Decision::Answer(a) => Ok(a),
            Decision::Store(event) => {
                s.store(event, r)?;
                // Told as it stands once stored: the sync took time too.
                let r = (s.clocks)()?;
                Ok(s.running()?.board.stored(request, r))
            }
        })
        .unwrap_or(Answer::Unavailable)
    }

    pub(super) fn list(&mut self, before: Option<Kvakk>) -> Listing {
        self.serve(|s, r| s.page(before.as_ref(), r))
            .unwrap_or(Listing::Unavailable)
    }

    /// Runs `f` on a state that is open, begun and up to date with the
    /// store, at one reading of the clocks. None, logged once, when that or
    /// `f` fails.
    fn serve<T>(&mut self, f: impl FnOnce(&mut Self, Reading) -> Result<T, Fault>) -> Option<T> {
        if self.ended {
            return None;
        }
        let served = self.ready().and_then(|r| f(self, r));
        match served {
            Ok(t) => Some(t),
            Err(Fault::Later(why)) => {
                if self.paused.as_ref() != Some(&why) {
                    crate::log::error!("claims", "{why}; no claims for now, will try again");
                    self.paused = Some(why);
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
            // recovery only cuts what was never answered. Not at every
            // request, since a refusal can take reading all of a journal.
            if self.next_try.is_some_and(|t| Instant::now() < t) {
                // Still for what the last try met.
                return Err(Fault::Later(self.paused.clone().unwrap_or_default()));
            }
            self.next_try = Some(Instant::now() + self.retry);
            let opened = (self.boot)()
                .map_err(Fault::from)
                .and_then(|boot| open(&self.setup, end, boot, self.reserve));
            self.running = Some(opened.map_err(|f| match f {
                Fault::Ended(why) | Fault::Later(why) => Fault::Later(why),
            })?);
        }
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
        if self.running()?.board.boot() != Some(&boot) {
            self.store(Event::Boot(boot), r)?;
        }
        if let Some(s) = &mut self.running {
            s.follow(end)?;
        }
        // Read again: following can take long, and a decision counts from
        // when it is made.
        Ok((self.clocks)()?)
    }

    /// Checks, appends and syncs one entry, then takes it in.
    fn store(&mut self, event: Event, r: Reading) -> Result<(), Fault> {
        let reserve = self.reserve;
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
            .map_err(|e| format!("refusing an entry replay would refuse: {e}"))?;
        ask_room(&s.file, reserve)?;
        match s.journal.append(&entry) {
            Ok(()) => {
                s.board.fold(&entry);
                if self.paused.take().is_some() {
                    crate::log::info!("claims", "claims are stored again");
                }
                Ok(())
            }
            Err(AppendError::Full(e)) => Err(Fault::Later(format!("no room for claims: {e}"))),
            Err(AppendError::TooLarge) => {
                Err(Fault::Ended("an entry exceeds the journal's limit".into()))
            }
            // The entry may be on disk or not: only recovery can tell, and
            // deciding on without it could grant a kvakk twice.
            Err(AppendError::Io(e)) => Err(Fault::Ended(format!("append failed: {e}"))),
        }
    }

    fn page(&self, before: Option<&Kvakk>, r: Reading) -> Result<Listing, Fault> {
        let s = self.running()?;
        let Some(listed) = s.board.list(before, r) else {
            return Ok(Listing::NoCursor);
        };
        let end = self.setup.synced.load(Ordering::Acquire);
        let name = |key: &str| {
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
        // The frame read last, worded: a frame's rows follow each other.
        let mut frame: Option<(u64, Vec<Option<publish::Publication>>)> = None;
        for Listed {
            kvakk,
            place: (_, at),
            offset,
            state,
        } in listed
        {
            if page.rows.len() == ROWS || read > PAGE_READ {
                page.more = true;
                break;
            }
            if frame.as_ref().is_none_or(|(o, _)| *o != offset) {
                let raw = s.store.read_at(offset, end)?;
                read += raw.payload.len();
                let stored = decode(&raw)?;
                let worded = publish::drafts(&stored, &name)
                    .into_iter()
                    .map(|d| Some(d.finish(&s.identity)))
                    .collect();
                frame = Some((offset, worded));
            }
            let publication = frame
                .as_mut()
                .and_then(|(_, all)| all.get_mut(at)?.take())
                .filter(|p| p.id == kvakk.id())
                .ok_or_else(|| format!("no message at store offset {offset} is the one listed"))?;
            let size = publication.line().len() + ROW_ROOM;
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

fn decode(raw: &Raw) -> Result<Frame, String> {
    Frame::decode(&raw.payload)
        .ok_or_else(|| format!("unreadable store frame at offset {}", raw.offset))
}

fn ask_room(file: &File, reserve: u64) -> Result<(), Fault> {
    let room = host::room(file)
        .map_err(|e| Fault::Later(format!("cannot ask how much room the disk has: {e}")))?;
    if room < reserve {
        return Err(Fault::Later(format!(
            "no room for claims: less than {reserve} bytes free, which are kept for the store"
        )));
    }
    Ok(())
}

/// Replays the claims journal and finds its place in the store, which must
/// be the one it began on.
fn open(setup: &Setup, end: u64, boot: [u8; 16], reserve: u64) -> Result<Running, Fault> {
    if !setup.journal.exists()
        && let Some(dir) = setup.journal.parent()
    {
        let dir = File::open(dir).map_err(|e| format!("cannot open {}: {e}", dir.display()))?;
        ask_room(&dir, reserve)?;
    }
    let mut board = Board::default();
    let journal = Framed::open(&setup.journal, |e: Entry| {
        board
            .check(&e)
            .map_err(|reason| crate::dedup::ReplayError::of(&e, None, reason))?;
        board.fold(&e);
        Ok(())
    })?;
    let file = File::open(&setup.journal)
        .map_err(|e| format!("cannot open {}: {e}", setup.journal.display()))?;
    let identity = identity(&setup.store, end)?;
    let from = board.begun().map_or(setup.from, |b| b.from);
    let (store, before) = walk(&setup.store, from, end)?;
    let begin = Begun {
        identity,
        from,
        before,
    };
    if board.begun().is_some_and(|b| *b != begin) || store.next_seq() != from {
        return Err(Fault::Ended(format!(
            "{} began on a store history that {} no longer holds; move it away to begin a new ledger",
            setup.journal.display(),
            setup.store.display()
        )));
    }
    Ok(Running {
        journal,
        file,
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
/// fingerprint of every frame before that: SHA-256 over their headers, each
/// of which holds its payload's length and CRC. It tells a store restored
/// from a backup and written to again from the one a ledger began on, which
/// is a matter of accident and not of forgery, and reads no payload.
fn walk(store: &std::path::Path, from: u64, end: u64) -> Result<(Prefix, [u8; 32]), String> {
    let mut frames = Prefix::open(store)?;
    let mut h = Sha256::new();
    while frames.next_seq() < from {
        let Some(header) = frames.skip(end)? else {
            break;
        };
        h.update(header);
    }
    Ok((frames, h.finalize().into()))
}

impl Running {
    /// Puts the claimable publications of the store's next frames on the
    /// ledger, up to `end`.
    fn follow(&mut self, end: u64) -> Result<(), String> {
        while let Some(raw) = self.store.next(end)? {
            let seq = self.store.next_seq() - 1;
            for (at, kvakk) in names(&raw.payload, &decode(&raw)?, &self.identity) {
                let kvakk = kvakk.filter(|k| self.board.publication(*k, (seq, at), raw.offset));
                if kvakk.is_none() {
                    return Err(format!(
                        "store frame {seq} makes a message with no name of its own"
                    ));
                }
            }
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
