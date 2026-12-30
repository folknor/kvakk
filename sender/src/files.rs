//! The state folder's file semantics, shared with the PowerShell sender so
//! either can run on what the other left (cutover and rollback):
//!
//! - a durable write is a new temporary file, flushed, renamed over the
//!   target; on Windows with `MOVEFILE_WRITE_THROUGH`, so "queue before
//!   anchor" holds across power loss too. Elsewhere (only the tests run
//!   there) a same-folder rename: atomic, no claim across power loss;
//! - a lock file is held by an open sharing nothing on Windows, by an
//!   exclusive `flock` elsewhere, which is what .NET does for its
//!   `FileShare.None` on each;
//! - a queued file being sent is claimed by an open sharing only delete on
//!   Windows, so the holder can still delete or move it; elsewhere by an
//!   exclusive lock, checked against the queue once taken, since the open
//!   and the lock are two steps and queue names are never reused.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::{
    entropy,
    error::{Error, Result},
};

/// How long a lock waiter sleeps between tries.
const LOCK_RETRY: Duration = Duration::from_millis(500);

/// How often what holds up a capture is tried, a second apart: another
/// program can have the file open for a moment.
const TRIES: usize = 3;

/// The first success of a few tries, or else the last failure.
pub(crate) fn patiently<T>(attempt: impl Fn() -> Result<T>) -> Result<T> {
    for _ in 1..TRIES {
        if let Ok(done) = attempt() {
            return Ok(done);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    attempt()
}

/// Writes `bytes` to `path` durably, replacing what is there.
pub(crate) fn write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp-{}-{}", std::process::id(), entropy::hex32()?));
    let tmp = PathBuf::from(tmp);
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    match written.and_then(|()| move_durable(&tmp, path)) {
        Ok(()) => Ok(()),
        Err(e) => {
            // The temporary file is ours alone; a leftover is harmless.
            std::fs::remove_file(&tmp).ok();
            Err(e.into())
        }
    }
}

/// Renames `from` to `to`, replacing `to`, on disk before it returns.
#[cfg(windows)]
pub(crate) fn move_durable(from: &Path, to: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both are NUL-terminated UTF-16 strings that outlive the call.
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Renames `from` to `to`, replacing `to`.
#[cfg(not(windows))]
pub(crate) fn move_durable(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::rename(from, to)
}

#[cfg(windows)]
pub(crate) fn wide(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Is this error another process holding the file? A sharing violation on
/// Windows.
#[cfg(windows)]
fn contended(e: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};
    e.raw_os_error()
        .and_then(|c| u32::try_from(c).ok())
        .is_some_and(|c| c == ERROR_SHARING_VIOLATION || c == ERROR_LOCK_VIOLATION)
}

/// An exclusive lock file, held until dropped.
pub(crate) struct Lock {
    _file: File,
}

/// One try at the lock file: `Ok(None)` when another run holds it.
#[cfg(windows)]
fn try_lock(path: &Path) -> io::Result<Option<File>> {
    use std::os::windows::fs::OpenOptionsExt;
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
    {
        Ok(f) => Ok(Some(f)),
        Err(e) if contended(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(not(windows))]
fn try_lock(path: &Path) -> io::Result<Option<File>> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Takes the lock file at `path`, waiting up to `wait` while another run
/// holds it: `None` if it is still held then. Anything but contention is
/// an error.
pub(crate) fn lock(path: &Path, wait: Duration) -> Result<Option<Lock>> {
    let started = Instant::now();
    loop {
        if let Some(file) = try_lock(path)? {
            return Ok(Some(Lock { _file: file }));
        }
        if started.elapsed() >= wait {
            return Ok(None);
        }
        std::thread::sleep(LOCK_RETRY);
    }
}

/// A queued file's claim.
pub(crate) enum Claim {
    /// This run holds it, open for reading, until dropped.
    Held(File),
    /// Gone: another run finished it.
    Gone,
    /// Another run is sending it.
    Busy,
}

#[cfg(windows)]
pub(crate) fn claim(path: &Path) -> Result<Claim> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_DELETE)
        .open(path)
    {
        Ok(f) => Ok(Claim::Held(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Claim::Gone),
        Err(e) if contended(&e) => Ok(Claim::Busy),
        Err(e) => Err(Error::from(e)),
    }
}

#[cfg(not(windows))]
pub(crate) fn claim(path: &Path) -> Result<Claim> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Claim::Gone),
        Err(e) => return Err(e.into()),
    };
    match f.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Ok(Claim::Busy),
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    if !path.exists() {
        return Ok(Claim::Gone);
    }
    Ok(Claim::Held(f))
}

/// The `*.json` files directly in `dir`, by name.
pub(crate) fn json_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|n| n.ends_with(".json")) && entry.file_type()?.is_file() {
            out.push(entry.path());
        }
    }
    out.sort();
    Ok(out)
}

/// A file's text, a UTF-8 byte order mark dropped, as .NET reads text.
pub(crate) fn read_text(path: &Path) -> Result<String> {
    text(std::fs::read(path)?).ok_or_else(|| Error::new(format!("{} is not UTF-8", path.display())))
}

/// The same of bytes already read; `None` if they are not UTF-8.
pub(crate) fn text(mut bytes: Vec<u8>) -> Option<String> {
    if bytes.starts_with(b"\xEF\xBB\xBF") {
        bytes.drain(..3);
    }
    String::from_utf8(bytes).ok()
}

/// The state folder's semantics, on whichever system runs the tests: two
/// opens in one process contend as two runs do, on Windows by share mode,
/// elsewhere by `flock`.
#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh folder under the repository's `.test-scratch`, removed when
    /// dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Result<Self> {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join(".test-scratch")
                .join(format!("sender-files-{name}-{}", std::process::id()));
            match std::fs::remove_dir_all(&dir) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
            std::fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            // A leftover is harmless, and a panic here would hide the test's.
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    /// What a claim came to, for an assertion to show.
    fn outcome(claim: &Claim) -> &'static str {
        match claim {
            Claim::Held(_) => "held",
            Claim::Gone => "gone",
            Claim::Busy => "busy",
        }
    }

    #[test]
    fn a_held_lock_is_contention_not_an_error() -> Result<()> {
        let s = Scratch::new("lock")?;
        let path = s.0.join("capture.lock");
        let held = lock(&path, Duration::ZERO)?;
        assert!(held.is_some(), "nobody else holds it");
        let second = lock(&path, Duration::ZERO)?;
        assert!(second.is_none(), "held elsewhere: none, no error");
        drop(held);
        assert!(lock(&path, Duration::ZERO)?.is_some(), "free again");
        Ok(())
    }

    #[test]
    fn a_claim_is_exclusive_and_lets_its_holder_retire_the_file() -> Result<()> {
        let s = Scratch::new("claim")?;
        let path = s.0.join("000000000001-events-x.json");
        std::fs::write(&path, b"{}")?;
        let first = claim(&path)?;
        assert_eq!(outcome(&first), "held");
        assert_eq!(outcome(&claim(&path)?), "busy");
        // The holder can move it.
        move_durable(&path, &s.0.join("moved.json"))?;
        drop(first);
        assert_eq!(outcome(&claim(&path)?), "gone");
        Ok(())
    }

    #[test]
    fn a_durable_write_replaces_and_leaves_nothing_behind() -> Result<()> {
        let s = Scratch::new("write")?;
        let path = s.0.join("state.json");
        write_durable(&path, b"one")?;
        write_durable(&path, b"two")?;
        assert_eq!(std::fs::read(&path)?, b"two");
        let names = std::fs::read_dir(&s.0)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        assert_eq!(names.len(), 1, "no temporary file left: {names:?}");
        Ok(())
    }

    #[test]
    fn text_drops_a_byte_order_mark() -> Result<()> {
        let s = Scratch::new("text")?;
        let path = s.0.join("config.json");
        std::fs::write(&path, b"\xEF\xBB\xBF{}")?;
        assert_eq!(read_text(&path)?, "{}");
        Ok(())
    }
}
