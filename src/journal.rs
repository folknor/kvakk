//! The append-only store file, `data/store` (requirements R7): every post
//! kvakk accepted and every refusal that alerts, one frame each, in commit
//! order, kept for good. Keeping everything meets R7's retention requirement
//! of at least as long as the archive's interval plus margin. The pilot
//! measured 9.7 MB over about two days on five Windows servers. See
//! `reference/performance.md` for how growth depends on traffic.
//!
//! A frame is `[u32 len][u32 crc32 of len][u32 crc32 of payload][payload]`,
//! the payload a [`Frame`] encoded. Each append is written and then
//! `fdatasync`ed before kvakk answers, so a post answered 200 is on disk.
//!
//! Recovery is prefix recovery after a process exit. kvakk can exit at any
//! write boundary (the shutdown drain ends in `process::exit`), and the
//! kernel keeps every byte a dead process wrote, so the file is a run of
//! whole frames and at most one partial frame at the end: a short header,
//! or a valid header whose payload runs past the end. That tail is cut off,
//! and nothing it held was answered. A complete frame at the end is kept
//! even if its writer died before the sync or the sync failed, and is
//! written once more and synced before it counts ([`Framed::recover`]).
//! Anything else wrong (a header or payload that fails its CRC, a payload
//! that does not decode, a sequence number out of step, inconsistent dedup
//! decisions, a complete frame with an unsupported payload format) is
//! damage a process exit cannot cause, and kvakk refuses to start, naming
//! the offset, rather than guess what to cut. Power loss is not claimed: a
//! damaged tail it leaves either refuses the start or, if it looks like a
//! partial frame, is cut like one. That holds for power lost while a start
//! writes the last frame again too, though that frame may have been safely
//! on disk.
//!
//! The framing, the append and the recovery are [`Framed`]'s, whatever the
//! payload: the store holds [`Frame`]s ([`Journal`]), and the claims'
//! journal ([`crate::claims`]) its own.

use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{self, BufReader, Read, Seek, SeekFrom},
    marker::PhantomData,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{dedup::ReplayError, record::Frame, time::Ticks};

const HEADER: usize = 12;

/// Bounds encoding and replay allocations. Keep this above the largest
/// request body plus its stored decisions (checked below); system records
/// have no request body.
pub(crate) const MAX_PAYLOAD: u32 = 8 << 20;

// This covers the body, copied event facts and dedup key strings, and the
// denser per-event tags and findings of malformed input.
const POST_DECISION_MULTIPLIER: usize = 5;
const POST_FRAME_OVERHEAD: usize = 64 * 1024;

// The holds a post ends are of earlier posts, so its body bounds nothing of
// them; how many a host may have does.
const _: () = assert!(
    MAX_PAYLOAD as usize
        >= crate::contract::BODY_MAX * POST_DECISION_MULTIPLIER
            + POST_FRAME_OVERHEAD
            + crate::dedup::ENDED_MAX_BYTES
);

#[derive(Debug)]
pub(crate) enum AppendError {
    /// No file operation was attempted.
    TooLarge,
    /// The filesystem refused the space for the frame, and the file was cut
    /// back to where it ended before and synced: it is exactly the synced
    /// store it was, and the caller may append again later.
    Full(io::Error),
    /// A file operation failed. The caller must stop appending.
    Io(io::Error),
}

#[derive(Debug)]
enum ScanError {
    Io {
        offset: Option<u64>,
        operation: &'static str,
        source: io::Error,
    },
    Damage {
        offset: u64,
        reason: &'static str,
    },
    Replay {
        offset: u64,
        source: ReplayError,
    },
}

impl ScanError {
    /// Where the failed frame starts, if the failure is at one.
    const fn offset(&self) -> Option<u64> {
        match self {
            Self::Io { offset, .. } => *offset,
            Self::Damage { offset, .. } | Self::Replay { offset, .. } => Some(*offset),
        }
    }
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                offset: Some(offset),
                operation,
                source,
            } => write!(f, "cannot {operation} at offset {offset}: {source}"),
            Self::Io {
                offset: None,
                operation,
                source,
            } => write!(f, "cannot {operation}: {source}"),
            Self::Damage { offset, reason } => write!(f, "{reason} at offset {offset}"),
            Self::Replay { offset, source } => {
                write!(f, "damaged frame at offset {offset}: {source}")
            }
        }
    }
}

/// What a journal's payloads are.
pub(crate) trait Stored: Sized {
    fn seq(&self) -> u64;
    fn arrival(&self) -> Ticks;
    /// What kind of record it is, for a diagnostic naming it.
    fn kind(&self) -> &'static str;
    fn encode(&self, limit: usize) -> Option<Vec<u8>>;
    fn decode(bytes: &[u8]) -> Option<Self>;
    /// What the journal is called in diagnostics, and their subsystem.
    const JOURNAL: &'static str;
}

impl Stored for Frame {
    const JOURNAL: &'static str = "store";

    fn seq(&self) -> u64 {
        self.seq
    }
    fn arrival(&self) -> Ticks {
        self.arrival
    }
    fn kind(&self) -> &'static str {
        self.record.kind()
    }
    fn encode(&self, limit: usize) -> Option<Vec<u8>> {
        Self::encode(self, limit)
    }
    fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode(bytes)
    }
}

/// The store's journal.
pub(crate) type Journal = Framed<Frame>;

/// A journal of `F`s and the one place that appends to it.
pub(crate) struct Framed<F> {
    file: File,
    len: u64,
    next_seq: u64,
    /// [`Self::len`] for readers outside this thread: where the synced
    /// frames end. Never past them, and after a rollback still right.
    synced: Arc<AtomicU64>,
    payload: PhantomData<fn(F) -> F>,
    /// The bytes and sequence number of an append of which nobody can tell
    /// whether it is on disk ([`AppendError::Io`]), until [`Self::settle`].
    doubt: Option<(Vec<u8>, u64)>,
    /// A test's injected write failure: the next write acts as if it
    /// returned this OS error, leaving the file untouched.
    #[cfg(test)]
    pub(crate) refuse_next: Option<i32>,
    /// The same for the sync after a write that went through.
    #[cfg(test)]
    pub(crate) fail_sync: Option<i32>,
    /// Leaves out the sync after each write, for a test that writes millions
    /// of frames and whose store need outlive no power loss.
    #[cfg(test)]
    pub(crate) unsynced: bool,
}

impl<F: Stored> Framed<F> {
    /// Opens or creates the store file at `path`, recovering a torn tail, and
    /// hands every committed frame to `replay` in order.
    pub(crate) fn open(
        path: &Path,
        mut replay: impl FnMut(F) -> Result<(), ReplayError>,
    ) -> Result<Self, String> {
        let shown = path.display();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            // Frames contain full client posts, including usernames and security event data.
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("{shown}: cannot open: {e}"))?;
        let mode = file
            .metadata()
            .map_err(|e| format!("{shown}: cannot inspect permissions: {e}"))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{shown}: {} mode {mode:04o} grants group or other access",
                F::JOURNAL
            ));
        }
        if mode != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("{shown}: cannot set permissions: {e}"))?;
        }
        // Every open, not only the one that created the file: a process that
        // died between creating it and syncing the directory left it unsynced.
        File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("{}: cannot sync: {e}", parent.display()))?;
        let mut journal = Self {
            file,
            len: 0,
            next_seq: 1,
            synced: Arc::default(),
            payload: PhantomData,
            doubt: None,
            #[cfg(test)]
            refuse_next: None,
            #[cfg(test)]
            fail_sync: None,
            #[cfg(test)]
            unsynced: false,
        };
        let size = size(&journal.file).map_err(|e| format!("{shown}: {e}"))?;
        let Scanned {
            end,
            next_seq,
            last,
        } = scan(&journal.file, size, &mut |f| replay(f).map(|()| true))
            .map_err(|e| format!("{shown}: {e}"))?;
        journal.next_seq = next_seq;
        journal
            .recover(&last, end)
            .map_err(|e| format!("{shown}: cannot recover: {e}"))?;
        if size > end {
            crate::log::emit(
                crate::log::Level::Warning,
                F::JOURNAL,
                format_args!(
                    "{shown}: cut a partial frame of {} bytes at offset {end}",
                    size - end
                ),
            );
        }
        journal.len = end;
        journal.synced.store(end, Ordering::Release);
        Ok(journal)
    }

    /// Makes what a scan kept, up to `end`, durable: writes its last frame,
    /// the payload `last` (empty for none), once more, cuts what follows and
    /// syncs.
    ///
    /// After a failed sync Linux can take the pages it could not write for
    /// clean: a new process reads the frame, syncs with success, and the
    /// disk never got it. Written again, the same bytes are dirty again, and
    /// that sync tells the truth. No frame before the last can be in doubt:
    /// each was synced, by its append or by an open, before the next was
    /// appended. Only a kvakk that did not do this for the store, up to
    /// 2.0.0, can have appended after one that was; that is not repaired.
    ///
    /// A process that dies in here leaves the same bytes at every instant,
    /// and the next start does it all again. So it does after any error,
    /// and until one start gets through, the frame does not count as stored.
    /// That includes a disk without room, which can refuse even this write
    /// where writing over a block takes a new one (copy on write). The
    /// store then fails the start rather than answer, publish and decide on
    /// a frame that may not be on disk; it could store nothing new either,
    /// and the watcher reports an unreachable receiver.
    fn recover(&self, last: &[u8], end: u64) -> io::Result<()> {
        if !last.is_empty() {
            // The very bytes that passed the scan: read again, they could be
            // others.
            let frame = framed(last);
            let at = end - frame.len() as u64;
            #[cfg(test)]
            if let Some(errno) = tests::fault(tests::Recovery::Write) {
                self.file.write_all_at(&frame[..frame.len() / 2], at)?;
                return Err(io::Error::from_raw_os_error(errno));
            }
            self.file.write_all_at(&frame, at)?;
        }
        self.file.set_len(end)?;
        #[cfg(test)]
        if let Some(errno) = tests::fault(tests::Recovery::Sync) {
            return Err(io::Error::from_raw_os_error(errno));
        }
        self.file.sync_all()
    }

    /// The journal's file, to ask about its filesystem.
    pub(crate) const fn file(&self) -> &File {
        &self.file
    }

    /// Whether `path` still is the file this appends to, as long as this
    /// left it. A file moved away and put back is; one written over in its
    /// place at the same length cannot be told.
    pub(crate) fn in_place(&self, path: &Path) -> io::Result<bool> {
        let there = match std::fs::metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            there => there?,
        };
        let ours = self.file.metadata()?;
        let doubt = self.doubt.as_ref().map_or(0, |(b, _)| b.len() as u64);
        Ok((there.dev(), there.ino()) == (ours.dev(), ours.ino())
            && (self.len..=self.len + doubt).contains(&ours.len()))
    }

    /// The store's length: where the next frame starts.
    pub(crate) const fn end(&self) -> u64 {
        self.len
    }

    /// Where the synced frames end, for a [`Prefix`] on another thread.
    /// Its reader never makes an append wait.
    pub(crate) fn synced(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.synced)
    }
}

fn size(file: &File) -> Result<u64, ScanError> {
    Ok(file
        .metadata()
        .map_err(|source| ScanError::Io {
            offset: None,
            operation: "inspect the size",
            source,
        })?
        .len())
}

/// What a scan came to.
struct Scanned {
    /// Where the last whole frame read ends.
    end: u64,
    next_seq: u64,
    /// That frame's payload; empty for none.
    last: Vec<u8>,
}

/// A payload with its header, as a journal holds it. None can be longer
/// than a `u32` says: [`MAX_PAYLOAD`] bounds each.
fn framed(payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut buf = Vec::with_capacity(HEADER + payload.len());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&crc32fast::hash(&len.to_le_bytes()).to_le_bytes());
    buf.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Reads the frames of `file` from the start up to `size`, checking each
/// as recovery does, until `replay` says false. A short header, or a valid header whose payload runs
/// past `size`, ends the scan as a tail; anything else wrong is damage.
fn scan<F: Stored>(
    file: &File,
    size: u64,
    replay: &mut impl FnMut(F) -> Result<bool, ReplayError>,
) -> Result<Scanned, ScanError> {
    let mut file = file;
    file.seek(SeekFrom::Start(0))
        .map_err(|source| ScanError::Io {
            offset: Some(0),
            operation: "seek to the start",
            source,
        })?;
    let mut r = BufReader::new(file);
    let mut at = 0u64;
    let mut next_seq = 1;
    let mut last = Vec::new();
    loop {
        let left = size - at;
        if left < HEADER as u64 {
            return Ok(Scanned {
                end: at,
                next_seq,
                last,
            });
        }
        let mut header = [0u8; HEADER];
        r.read_exact(&mut header).map_err(|source| ScanError::Io {
            offset: Some(at),
            operation: "read frame header",
            source,
        })?;
        let [len, len_crc, crc] = words(header);
        if crc32fast::hash(&len.to_le_bytes()) != len_crc || len == 0 || len > MAX_PAYLOAD {
            return Err(ScanError::Damage {
                offset: at,
                reason: "damaged frame header",
            });
        }
        if left < HEADER as u64 + u64::from(len) {
            return Ok(Scanned {
                end: at,
                next_seq,
                last,
            });
        }
        // Linux targets have at least 32-bit usize, and len is capped by
        // `MAX_PAYLOAD` above.
        let mut payload = vec![0u8; len as usize];
        r.read_exact(&mut payload).map_err(|source| ScanError::Io {
            offset: Some(at),
            operation: "read frame payload",
            source,
        })?;
        if crc32fast::hash(&payload) != crc {
            return Err(ScanError::Damage {
                offset: at,
                reason: "damaged frame",
            });
        }
        let frame = F::decode(&payload).ok_or(ScanError::Damage {
            offset: at,
            reason: "unreadable frame",
        })?;
        // Order is the sequence alone. Arrivals are kvakk's clock as it
        // read at each commit, so a clock step shows in them.
        if frame.seq() != next_seq {
            return Err(ScanError::Replay {
                offset: at,
                source: ReplayError::of(&frame, None, "frame out of order"),
            });
        }
        next_seq += 1;
        let more = replay(frame).map_err(|source| ScanError::Replay { offset: at, source })?;
        at += HEADER as u64 + u64::from(len);
        last = payload;
        if !more {
            return Ok(Scanned {
                end: at,
                next_seq,
                last,
            });
        }
    }
}

/// How often [`Snapshot::open`] starts its read again after the store
/// shrank under it.
const SNAPSHOT_TRIES: usize = 3;

/// A read-only view of the store, taken while the receiver may be
/// appending to it: no lock, no write, no sync, no cut. It ends at the
/// last whole frame its first read found, which can be a frame whose
/// append is still in flight, one recovery would keep. A partial frame
/// at the end is the writer mid-append and is where the view ends.
///
/// Its checks are the structural ones recovery makes (header, CRCs,
/// decoding, sequence), not the stored decisions' consistency, which
/// only startup replay checks. It reads the claims' journal as well.
pub(crate) struct Snapshot<F = Frame> {
    file: File,
    end: u64,
    payload: PhantomData<fn() -> F>,
}

impl<F: Stored> Snapshot<F> {
    /// Opens the store at `path` and reads it once, handing `first` each
    /// frame. After a failure met while the store shrank (a refused append
    /// cut back, a restart's recovery) it reads again from the start, so
    /// `first` can see a frame more than once.
    pub(crate) fn open(path: &Path, mut first: impl FnMut(&F)) -> Result<Self, String> {
        let shown = path.display();
        let file = File::open(path).map_err(|e| format!("{shown}: cannot open: {e}"))?;
        for _ in 0..SNAPSHOT_TRIES {
            let before = size(&file).map_err(|e| format!("{shown}: {e}"))?;
            let scanned = scan(&file, before, &mut |f: F| {
                first(&f);
                Ok(true)
            });
            match scanned {
                Ok(Scanned { end, .. }) => {
                    return Ok(Self {
                        file,
                        end,
                        payload: PhantomData,
                    });
                }
                Err(e) => {
                    // Only a cut that reaches the failed frame's bytes can
                    // have caused the failure; a frame is at most a header
                    // and MAX_PAYLOAD long.
                    let after = size(&file).map_err(|e| format!("{shown}: {e}"))?;
                    let reach = HEADER as u64 + u64::from(MAX_PAYLOAD);
                    let cut = e.offset().is_none_or(|at| at.saturating_add(reach) > after);
                    if after >= before || !cut {
                        return Err(format!("{shown}: {e}"));
                    }
                }
            }
        }
        Err(format!("{shown}: kept shrinking while it was read"))
    }

    /// Reads the view's frames again, in order, checking each as before.
    pub(crate) fn frames(&self, mut each: impl FnMut(F)) -> Result<(), String> {
        self.frames_while(|f| {
            each(f);
            true
        })
    }

    /// The same, until `each` says false.
    pub(crate) fn frames_while(&self, mut each: impl FnMut(F) -> bool) -> Result<(), String> {
        let mut more = true;
        let Scanned { end, .. } = scan(&self.file, self.end, &mut |f: F| {
            more = each(f);
            Ok(more)
        })
        .map_err(|e| format!("changed while it was read: {e}"))?;
        if end == self.end || !more {
            Ok(())
        } else {
            Err(format!(
                "changed while it was read: ends at {end}, not {}",
                self.end
            ))
        }
    }

    /// Hands `each` the view's payloads in order, as stored: a payload
    /// decoded and encoded again need not be the same bytes.
    pub(crate) fn payloads(
        &self,
        mut each: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let file = self
            .file
            .try_clone()
            .map_err(|e| format!("cannot read the store again: {e}"))?;
        let mut frames = Prefix::over(file, F::JOURNAL);
        while let Some(raw) = frames.next(self.end)? {
            each(&raw.payload)?;
        }
        Ok(())
    }
}

/// Reads a store another thread is appending to, forward and only as far as
/// its synced end ([`Framed::synced`]): every byte below that end is final,
/// so a partial frame there is damage and never a tail. Positional reads
/// alone: nothing past the end is ever read, not even into a buffer.
pub(crate) struct Prefix {
    file: File,
    /// What it is called in errors ([`Stored::JOURNAL`]).
    of: &'static str,
    at: u64,
    next_seq: u64,
}

/// A whole frame as stored, its checks passed, not yet decoded.
pub(crate) struct Raw {
    /// Where it starts, for [`Prefix::read_at`].
    pub(crate) offset: u64,
    pub(crate) header: [u8; HEADER],
    pub(crate) payload: Vec<u8>,
}

impl Prefix {
    /// Opens the store at `path` at its start, under a file description of
    /// its own.
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("cannot open the store: {e}"))?;
        Ok(Self::over(file, Frame::JOURNAL))
    }

    /// The journal `of` in `file`, from its start. Reads are positional, so
    /// `file` can be shared with its writer.
    pub(crate) const fn over(file: File, of: &'static str) -> Self {
        Self {
            file,
            of,
            at: 0,
            next_seq: 1,
        }
    }

    /// Another reader of the very same file, from its start.
    pub(crate) fn again(&self) -> Result<Self, String> {
        let file = self
            .file
            .try_clone()
            .map_err(|e| format!("cannot read the {} again: {e}", self.of))?;
        Ok(Self::over(file, self.of))
    }

    /// The sequence number of the next frame.
    pub(crate) const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Where the next frame starts.
    pub(crate) const fn at(&self) -> u64 {
        self.at
    }

    fn header(&self, at: u64, end: u64) -> Result<([u8; HEADER], u32, u32), String> {
        let damaged = || format!("the {} is damaged at offset {at}", self.of);
        let mut header = [0u8; HEADER];
        if at.saturating_add(HEADER as u64) > end {
            return Err(damaged());
        }
        self.file
            .read_exact_at(&mut header, at)
            .map_err(|e| format!("cannot read the {} at offset {at}: {e}", self.of))?;
        let [len, len_crc, crc] = words(header);
        if crc32fast::hash(&len.to_le_bytes()) != len_crc
            || len == 0
            || len > MAX_PAYLOAD
            || at + HEADER as u64 + u64::from(len) > end
        {
            return Err(damaged());
        }
        Ok((header, len, crc))
    }

    /// Steps over the next frame below `end` without reading its payload:
    /// its header, which holds the payload's length and CRC. None at `end`.
    pub(crate) fn skip(&mut self, end: u64) -> Result<Option<[u8; HEADER]>, String> {
        if self.at >= end {
            return Ok(None);
        }
        let (header, len, _) = self.header(self.at, end)?;
        self.step(len);
        Ok(Some(header))
    }

    /// Reads the next frame below `end`; none at `end`.
    pub(crate) fn next(&mut self, end: u64) -> Result<Option<Raw>, String> {
        let raw = self.peek(end)?;
        if let Some(raw) = &raw {
            self.pass(raw);
        }
        Ok(raw)
    }

    /// The same, but stays before it: what cannot be read or taken in is
    /// there to be read again.
    pub(crate) fn peek(&self, end: u64) -> Result<Option<Raw>, String> {
        if self.at >= end {
            return Ok(None);
        }
        self.read_at(self.at, end).map(Some)
    }

    /// Steps over `raw`, the frame [`Self::peek`] gave.
    pub(crate) const fn pass(&mut self, raw: &Raw) {
        self.at += (HEADER + raw.payload.len()) as u64;
        self.next_seq += 1;
    }

    fn step(&mut self, len: u32) {
        self.at += HEADER as u64 + u64::from(len);
        self.next_seq += 1;
    }

    /// Reads the frame that starts at `offset`, below `end`.
    pub(crate) fn read_at(&self, offset: u64, end: u64) -> Result<Raw, String> {
        let (header, len, crc) = self.header(offset, end)?;
        let mut payload = vec![0u8; len as usize];
        self.file
            .read_exact_at(&mut payload, offset + HEADER as u64)
            .map_err(|e| format!("cannot read the {} at offset {offset}: {e}", self.of))?;
        if crc32fast::hash(&payload) != crc {
            return Err(format!("the {} is damaged at offset {offset}", self.of));
        }
        Ok(Raw {
            offset,
            header,
            payload,
        })
    }
}

impl<F: Stored> Framed<F> {
    /// The next frame's sequence number.
    pub(crate) const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Appends `frame` and syncs it. An I/O error can leave the file's
    /// state unknown; a size refusal leaves it untouched, and so does a
    /// space refusal ([`AppendError::Full`]) once it has been rolled back.
    pub(crate) fn append(&mut self, frame: &F) -> Result<(), AppendError> {
        let payload = frame
            .encode(MAX_PAYLOAD as usize)
            .ok_or(AppendError::TooLarge)?;
        let buf = framed(&payload);
        // Commit durability assumes sync_data has its stated effect on the
        // local disks used for receiver and watcher data. No durability claim is
        // made for network filesystems or tools such as eatmydata that fake
        // a successful sync.
        let done = match self.write(&buf) {
            Err(e) if out_of_space(&e) => Err(self.roll_back(e)),
            Err(e) => Err(AppendError::Io(e)),
            Ok(()) => self.sync().map_err(AppendError::Io),
        };
        match done {
            Ok(()) => self.took(buf.len(), frame.seq()),
            Err(AppendError::Io(_)) => self.doubt = Some((buf, frame.seq())),
            Err(_) => {}
        }
        done
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(errno) = self.refuse_next.take() {
            return Err(io::Error::from_raw_os_error(errno));
        }
        self.file.write_all_at(buf, self.len)
    }

    fn sync(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if let Some(errno) = self.fail_sync.take() {
            return Err(io::Error::from_raw_os_error(errno));
        }
        #[cfg(test)]
        if self.unsynced {
            return Ok(());
        }
        self.file.sync_data()
    }

    fn took(&mut self, bytes: usize, seq: u64) {
        self.len += bytes as u64;
        self.synced.store(self.len, Ordering::Release);
        self.next_seq = seq + 1;
    }

    /// Settles an append of unknown outcome by writing the very same bytes
    /// to the very same place and syncing them, whatever of them was there:
    /// done, it is stored. Until then, whatever fails, it stays in doubt,
    /// and nothing may be appended.
    pub(crate) fn settle(&mut self) -> io::Result<()> {
        let Some((buf, seq)) = self.doubt.take() else {
            return Ok(());
        };
        let done = self.write(&buf).and_then(|()| self.sync());
        match done {
            Ok(()) => self.took(buf.len(), seq),
            Err(_) => self.doubt = Some((buf, seq)),
        }
        done
    }

    /// Undoes an append the filesystem refused space for, so a full disk
    /// degrades the store instead of ending kvakk into a restart loop.
    ///
    /// Sound on a healthy local filesystem: every byte below the old end
    /// was synced by its own append before this one began, this write only
    /// touched bytes past it (a short write may have dirtied some before
    /// the refusal), and the refusal is an allocation error, not a
    /// writeback error that could concern an older block. Cutting the file
    /// back and syncing it then leaves exactly the synced prefix. Any other
    /// failure, including one reported by the sync rather than the write,
    /// cannot prove that and stays [`AppendError::Io`].
    fn roll_back(&self, refused: io::Error) -> AppendError {
        let restored = self.file.metadata().and_then(|m| {
            // A file now shorter than the old end lost synced bytes:
            // set_len would pad it with zeros and hide that.
            if m.len() < self.len {
                return Err(io::Error::other(format!(
                    "{} shrank to {} bytes below its end {} after a refused write",
                    F::JOURNAL,
                    m.len(),
                    self.len
                )));
            }
            self.file.set_len(self.len)?;
            self.file.sync_all()
        });
        match restored {
            Ok(()) => AppendError::Full(refused),
            Err(e) => AppendError::Io(io::Error::other(format!(
                "{refused}; rolling back failed: {e}"
            ))),
        }
    }
}

/// The filesystem or the user's quota has no room for the write.
fn out_of_space(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
}

fn words(h: [u8; HEADER]) -> [u32; 3] {
    let w = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    [w(0), w(4), w(8)]
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{cell::RefCell, path::PathBuf, sync::Mutex};

    use super::*;
    use crate::{
        record::{Dedup, Principal, Record},
        time::Ticks,
    };

    static SCRATCH_LOCK: Mutex<()> = Mutex::new(());

    struct Scratch(RefCell<Vec<PathBuf>>);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _guard = SCRATCH_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for dir in self.0.get_mut().drain(..) {
                // Best effort: a leftover scratch directory is harmless, and
                // the process directory is removed only once it is empty.
                drop(std::fs::remove_dir_all(&dir));
                if let Some(parent) = dir.parent() {
                    drop(std::fs::remove_dir(parent));
                }
            }
        }
    }

    std::thread_local! {
        static SCRATCH: Scratch = const { Scratch(RefCell::new(Vec::new())) };
    }

    /// A fresh project-local directory isolated by process and test name,
    /// removed when the test thread exits.
    pub(crate) fn dir(name: &str) -> PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".test-scratch")
            .join(std::process::id().to_string())
            .join(name);
        let _guard = SCRATCH_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if d.exists() {
            std::fs::remove_dir_all(&d).expect("clear test dir");
        }
        std::fs::create_dir_all(&d).expect("test dir");
        SCRATCH.with(|scratch| scratch.0.borrow_mut().push(d.clone()));
        d
    }

    /// The steps of [`Framed::recover`] a test can make fail.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum Recovery {
        /// The write of the last frame, half done.
        Write,
        /// The sync after a write and a cut that went through.
        Sync,
    }

    std::thread_local! {
        static FAULT: std::cell::Cell<Option<(Recovery, i32)>> =
            const { std::cell::Cell::new(None) };
    }

    /// Makes `step` of the next recovery on this thread fail with `errno`.
    pub(crate) fn fail_recovery(step: Recovery, errno: i32) {
        FAULT.set(Some((step, errno)));
    }

    /// The error `step` is to fail with, once.
    pub(crate) fn fault(step: Recovery) -> Option<i32> {
        let (_, errno) = FAULT.get().filter(|(s, _)| *s == step)?;
        FAULT.set(None);
        Some(errno)
    }

    /// Bytes this thread has handed to write calls.
    pub(crate) fn written() -> u64 {
        let io = std::fs::read_to_string("/proc/thread-self/io").expect("io");
        let line = io.lines().find_map(|l| l.strip_prefix("wchar: "));
        line.expect("wchar").parse().expect("a number")
    }

    fn frame(seq: u64, arrival: Ticks) -> Frame {
        Frame {
            seq,
            arrival,
            record: Record::PathRefused(Principal::Host(format!("h{seq}")), None),
            dedup: Dedup::default(),
        }
    }

    fn store_path(dir: &Path) -> PathBuf {
        crate::data::in_dir(dir, crate::data::DataFile::Store)
    }

    fn open(d: &Path) -> Result<(Journal, Vec<Frame>), String> {
        let mut seen = Vec::new();
        let j = Journal::open(&store_path(d), |f| {
            seen.push(f);
            Ok(())
        })?;
        Ok((j, seen))
    }

    #[test]
    fn store_permissions_are_private_and_shared_access_is_rejected() {
        let d = dir("permissions");
        let (j, _) = open(&d).expect("open");
        let path = store_path(&d);
        let mode = j.file.metadata().expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(j);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
            .expect("make store group-readable");
        assert!(Journal::open(&path, |_| Ok(())).is_err());
    }

    #[test]
    fn appends_replay_in_order() {
        let d = dir("replay");
        let (mut j, seen) = open(&d).expect("open");
        assert!(seen.is_empty());
        j.append(&frame(1, 10)).expect("append");
        j.append(&frame(2, 10)).expect("append");
        drop(j);
        let (j, seen) = open(&d).expect("reopen");
        assert_eq!(seen, vec![frame(1, 10), frame(2, 10)]);
        assert_eq!(j.next_seq(), 3);
    }

    #[test]
    fn replay_refusals_keep_frame_and_key_context() {
        let d = dir("replay-context");
        let path = store_path(&d);
        let mut journal = Journal::open(&path, |_| Ok(())).expect("open");
        journal.append(&frame(1, 10)).expect("append");
        drop(journal);

        let result = Journal::open(&path, |f| {
            Err(ReplayError::for_frame(
                &f,
                Some(crate::dedup::At::Mark(1)),
                "bad decisions",
            ))
        });
        let Err(error) = result else {
            panic!("replay accepted refused frame")
        };
        assert!(error.ends_with(
            "damaged frame at offset 0: bad decisions (sequence 1 arrival_ticks 10 record path refusal mark 1)"
        ), "{error}");
    }

    #[test]
    fn arrivals_may_go_backwards() {
        let d = dir("backwards");
        let (mut j, _) = open(&d).expect("open");
        j.append(&frame(1, 1_000)).expect("append");
        j.append(&frame(2, 10)).expect("append");
        drop(j);
        let (_, seen) = open(&d).expect("a clock step is not damage");
        assert_eq!(seen, vec![frame(1, 1_000), frame(2, 10)]);
    }

    #[test]
    fn every_torn_tail_is_cut() {
        let d = dir("torn");
        let (mut j, _) = open(&d).expect("open");
        j.append(&frame(1, 10)).expect("append");
        let first_len = usize::try_from(j.len).expect("small");
        j.append(&frame(2, 11)).expect("append");
        drop(j);
        let path = store_path(&d);
        let both = std::fs::read(&path).expect("read");
        let whole = both[..first_len].to_vec();
        for cut in first_len + 1..both.len() {
            std::fs::write(&path, &both[..cut]).expect("write");
            let (mut j, seen) = open(&d).expect("recovers");
            assert_eq!(seen, vec![frame(1, 10)], "cut at {cut}");
            assert_eq!(std::fs::read(&path).expect("read"), whole);
            j.append(&frame(2, 11)).expect("append after recovery");
        }
    }

    /// A process that dies after a sync failed leaves a frame the next one
    /// can read and the disk may lack. It is written again, alone and as it
    /// was, before it counts.
    #[test]
    fn a_start_writes_the_last_frame_again() {
        let d = dir("again");
        let path = store_path(&d);
        let at = written();
        let (mut j, _) = open(&d).expect("open");
        assert_eq!(written(), at, "an empty store has no last frame");
        j.append(&frame(1, 10)).expect("append");
        let first = j.end();
        j.fail_sync = Some(libc::EIO);
        assert!(matches!(j.append(&frame(2, 11)), Err(AppendError::Io(_))));
        assert_eq!(j.end(), first);
        drop(j);
        let whole = std::fs::read(&path).expect("read");
        let last = whole.len() as u64 - first;
        // Whole, and with part of another behind it.
        for tail in [0, HEADER + 2] {
            let mut left = whole.clone();
            left.extend_from_slice(&whole[..tail]);
            std::fs::write(&path, &left).expect("write");
            let at = written();
            let mut seen = Vec::new();
            let j = Journal::open(&path, |f| {
                seen.push(f);
                Ok(())
            })
            .expect("reopen");
            // Nothing else is written here but the log line for a cut.
            if tail == 0 {
                assert_eq!(written() - at, last);
            } else {
                assert!(written() - at >= last);
            }
            assert_eq!(seen, vec![frame(1, 10), frame(2, 11)]);
            assert_eq!(j.end(), whole.len() as u64);
            assert_eq!(std::fs::read(&path).expect("read"), whole);
        }
        // A tail with no whole frame before it is only cut.
        std::fs::write(&path, &whole[..HEADER + 2]).expect("write");
        let (j, seen) = open(&d).expect("reopen");
        assert!(seen.is_empty());
        assert_eq!((j.end(), j.next_seq()), (0, 1));
        assert_eq!(std::fs::read(&path).expect("read"), b"");
    }

    /// A start whose own write or sync fails opens nothing, and the next
    /// owes the last frame all the same.
    #[test]
    fn a_start_that_cannot_write_the_last_frame_again_fails() {
        for (step, errno) in [
            (Recovery::Write, libc::ENOSPC),
            (Recovery::Write, libc::EIO),
            (Recovery::Sync, libc::EIO),
        ] {
            let d = dir("again-fails");
            let path = store_path(&d);
            let (mut j, _) = open(&d).expect("open");
            j.append(&frame(1, 10)).expect("append");
            let first = j.end();
            j.append(&frame(2, 11)).expect("append");
            drop(j);
            let whole = std::fs::read(&path).expect("read");
            let mut torn = whole.clone();
            torn.extend_from_slice(&whole[..HEADER + 2]);
            std::fs::write(&path, &torn).expect("write");
            fail_recovery(step, errno);
            let Err(e) = open(&d) else {
                panic!("opened though its {step:?} failed")
            };
            assert!(e.contains("cannot recover"), "{e}");
            // The tail is still there, or cut by a start that failed later.
            let left = std::fs::read(&path).expect("read");
            assert_eq!(
                left,
                if step == Recovery::Write {
                    torn
                } else {
                    whole.clone()
                }
            );
            std::fs::write(&path, &whole).expect("write");
            let at = written();
            let (j, seen) = open(&d).expect("the next start");
            assert_eq!(written() - at, whole.len() as u64 - first);
            assert_eq!(seen, vec![frame(1, 10), frame(2, 11)]);
            assert_eq!(j.synced().load(Ordering::Acquire), whole.len() as u64);
        }
    }

    #[test]
    fn a_refused_write_rolls_back_to_the_synced_prefix() {
        let d = dir("full");
        let (mut j, _) = open(&d).expect("open");
        j.append(&frame(1, 10)).expect("append");
        let end = j.end();
        // What a short write before the refusal leaves past the end.
        j.file.write_all_at(&[0xab; 100], end).expect("dirty tail");
        let refused = io::Error::from_raw_os_error(libc::ENOSPC);
        assert!(out_of_space(&refused));
        assert!(matches!(j.roll_back(refused), AppendError::Full(_)));
        assert_eq!(j.file.metadata().expect("metadata").len(), end);
        assert_eq!(j.end(), end);
        assert_eq!(j.next_seq(), 2);
        j.append(&frame(2, 11)).expect("append after the refusal");
        drop(j);
        let (_, seen) = open(&d).expect("reopen");
        assert_eq!(seen, vec![frame(1, 10), frame(2, 11)]);
    }

    #[test]
    fn a_store_shorter_than_its_end_is_not_rolled_back() {
        let d = dir("full-shrunk");
        let (mut j, _) = open(&d).expect("open");
        j.append(&frame(1, 10)).expect("append");
        j.file.set_len(j.end() - 1).expect("shrink");
        let refused = io::Error::from_raw_os_error(libc::EDQUOT);
        assert!(matches!(j.roll_back(refused), AppendError::Io(_)));
    }

    #[test]
    fn a_snapshot_reads_whole_frames_and_leaves_the_tail() {
        let d = dir("snapshot");
        let (mut j, _) = open(&d).expect("open");
        j.append(&frame(1, 10)).expect("append");
        j.append(&frame(2, 11)).expect("append");
        let path = store_path(&d);
        // The writer mid-append: a partial third frame.
        let both = std::fs::read(&path).expect("read");
        j.file
            .write_all_at(&both[..HEADER + 2], j.end())
            .expect("partial");
        let torn = std::fs::read(&path).expect("read");
        let mut first = Vec::new();
        let s = Snapshot::open(&path, |f: &Frame| first.push(f.seq)).expect("snapshot");
        assert_eq!(first, vec![1, 2]);
        let mut again = Vec::new();
        s.frames(|f| again.push(f)).expect("frames");
        assert_eq!(again, vec![frame(1, 10), frame(2, 11)]);
        // No further than whoever reads wants.
        let mut some = Vec::new();
        s.frames_while(|f| {
            some.push(f.seq);
            false
        })
        .expect("frames");
        assert_eq!(some, [1]);
        let mut payloads = Vec::new();
        s.payloads(|p| {
            payloads.extend(Frame::decode(p));
            Ok(())
        })
        .expect("payloads");
        assert_eq!(payloads, again);
        assert_eq!(std::fs::read(&path).expect("read"), torn, "nothing is cut");
        // Damage is still an error.
        let mut bad = torn;
        bad[HEADER + 3] ^= 1;
        std::fs::write(&path, &bad).expect("write");
        assert!(Snapshot::open(&path, |_: &Frame| ()).is_err());
    }

    #[test]
    fn a_prefix_reads_only_what_is_synced() {
        let d = dir("prefix");
        let (mut j, _) = open(&d).expect("open");
        let synced = j.synced();
        let end = || synced.load(Ordering::Acquire);
        assert_eq!(end(), 0);
        j.append(&frame(1, 10)).expect("append");
        let mut p = Prefix::open(&store_path(&d)).expect("prefix");
        let first = p.next(end()).expect("read").expect("a frame");
        assert_eq!(Frame::decode(&first.payload), Some(frame(1, 10)));
        assert!(p.next(end()).expect("read").is_none());
        // An append under way, then refused and rolled back, is never seen.
        j.file.write_all_at(&[0xab; 100], j.end()).expect("dirty");
        assert!(p.next(end()).expect("read").is_none());
        let refused = io::Error::from_raw_os_error(libc::ENOSPC);
        assert!(matches!(j.roll_back(refused), AppendError::Full(_)));
        j.append(&frame(2, 11)).expect("append");
        assert_eq!(p.next_seq(), 2);
        let second = p.next(end()).expect("read").expect("a frame");
        assert_eq!(Frame::decode(&second.payload), Some(frame(2, 11)));
        let again = p.read_at(second.offset, end()).expect("read again");
        assert_eq!(again.payload, second.payload);
        // Synced bytes that stop short of a frame are damage, not a tail.
        assert!(p.read_at(second.offset, end() - 1).is_err());
        // A reopened journal's end is known before anything is appended.
        drop(j);
        let (j, _) = open(&d).expect("reopen");
        assert_eq!(j.synced().load(Ordering::Acquire), j.end());
    }

    #[test]
    fn damage_refuses_to_start() {
        let d = dir("damage");
        let (mut j, _) = open(&d).expect("open");
        j.append(&frame(1, 10)).expect("append");
        j.append(&frame(2, 11)).expect("append");
        drop(j);
        let path = store_path(&d);
        let good = std::fs::read(&path).expect("read");
        let mut bad = good.clone();
        bad[HEADER + 3] ^= 1;
        std::fs::write(&path, &bad).expect("write");
        assert!(open(&d).is_err());
        let mut bad = good;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        std::fs::write(&path, &bad).expect("write");
        assert!(
            open(&d).is_err(),
            "a whole final frame failing its CRC is damage"
        );
    }
}
