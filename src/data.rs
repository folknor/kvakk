//! Where kvakk's config and runtime data live, and the writer lock.
//!
//! Every invocation resolves one [`Root`] before it reads anything: the
//! receiver's is its working directory, which deploy sets to `current/`;
//! the watcher's is [`crate::watcher::dir`] under `HOME`, whatever the
//! working directory. The root holds `config.toml` and `data/`, and every
//! path kvakk opens is built from it, once, as an absolute path, so nothing
//! later depends on the process working directory.
//!
//! The data directory is fixed at `data` under the root. For the receiver,
//! deploy's `local_dirs` entry owns it; the watcher setup
//! creates it manually. Receiver data written elsewhere under `current/` is
//! deleted by the next deploy, so the path is not configurable and a missing
//! directory is an error rather than something to create.
//!
//! What the receiver's root cannot establish is that it is the intended
//! installation: a copied tree with a receiver config, a `data/` directory
//! and `PORT` set starts against its own (possibly empty) store. The
//! launcher owns choosing the directory; kvakk logs the absolute store path
//! it opened.
//!
//! Every persistent filename is listed by [`DataFile`]. The lock file is
//! held exclusively for the life of the process, so two instances cannot
//! write the same store at once. It is created once and never removed or
//! replaced: unlinking it while held would let another process lock a fresh
//! inode at the same path.

use std::{
    fs::{File, OpenOptions, TryLockError},
    io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub(crate) const DIR: &str = "data";

/// A persistent file under the runtime data directory.
#[derive(Clone, Copy)]
pub(crate) enum DataFile {
    Lock,
    Store,
    /// The claims' journal ([`crate::claims`]).
    Claims,
    WatcherState,
    WatcherTemp,
}

impl DataFile {
    const fn name(self) -> &'static str {
        match self {
            Self::Lock => "kvakk.lock",
            Self::Store => "store",
            Self::Claims => "claims",
            Self::WatcherState => "watcher.json",
            Self::WatcherTemp => "watcher.json.tmp",
        }
    }
}

/// One invocation's directory: `config.toml` and `data/`, canonical and
/// absolute. The data directory is resolved here too, once, so a `data`
/// symlink retargeted while kvakk runs cannot split the lock from the store
/// or the watcher state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Root {
    dir: PathBuf,
    resolved_data: Option<PathBuf>,
}

impl Root {
    /// Resolves `dir` to its canonical absolute path; a directory that does
    /// not exist is an error.
    pub(crate) fn at(dir: &Path) -> Result<Self, String> {
        let dir = std::fs::canonicalize(dir)
            .map_err(|e| format!("{}: cannot resolve: {e}", dir.display()))?;
        if !dir.is_dir() {
            return Err(format!("{} is not a directory", dir.display()));
        }
        // Keep the original path for read-only diagnostics. A writer must
        // start over if the directory becomes available after this point.
        let resolved_data = std::fs::canonicalize(dir.join(DIR)).ok();
        Ok(Self { dir, resolved_data })
    }

    /// The working directory, as the receiver's root.
    pub(crate) fn current() -> Result<Self, String> {
        let dir = std::env::current_dir()
            .map_err(|e| format!("cannot read the working directory: {e}"))?;
        Self::at(&dir)
    }

    pub(crate) fn config(&self) -> PathBuf {
        self.dir.join(crate::config::PATH)
    }

    pub(crate) fn data(&self) -> PathBuf {
        self.resolved_data
            .clone()
            .unwrap_or_else(|| self.dir.join(DIR))
    }

    pub(crate) fn file(&self, file: DataFile) -> PathBuf {
        self.data().join(file.name())
    }
}

/// A data file's path relative to its root, for messages that already
/// follow a log line naming the absolute path.
pub(crate) fn path(file: DataFile) -> PathBuf {
    Path::new(DIR).join(file.name())
}

/// Joins a registered filename to a data directory. Tests use this with a
/// temporary directory.
#[cfg(test)]
pub(crate) fn in_dir(dir: &Path, file: DataFile) -> PathBuf {
    dir.join(file.name())
}

/// How long start waits for the lock. `--status` holds it for an instant
/// while probing, so a start that meets the probe waits it out; an
/// instance that actually runs holds it far longer, and start then refuses.
const WAIT: Duration = Duration::from_secs(2);
/// How often a start waiting on the lock tries it again within [`WAIT`].
const RETRY: Duration = Duration::from_millis(100);

/// Held for the life of the process; dropping it releases the lock.
pub(crate) struct WriterLock {
    _file: File,
}

/// Takes the writer lock, waiting briefly on contention.
pub(crate) fn lock(root: &Root) -> Result<WriterLock, String> {
    let dir = root.data();
    if !dir.is_dir() {
        return Err(format!(
            "{} is missing or not a directory; create it before starting \
             (deploy local_dirs creates it for the receiver; the watcher setup \
             creates it manually)",
            dir.display()
        ));
    }
    if root.resolved_data.is_none() {
        return Err(format!(
            "{} could not be resolved at startup",
            dir.display()
        ));
    }
    let lock_path = root.file(DataFile::Lock);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("{}: cannot open: {e}", lock_path.display()))?;
    let start = Instant::now();
    loop {
        // Exclusion depends on the filesystem honoring local file locks.
        // Use local disks for both receiver and watcher data. No cross-host
        // lock guarantee is made for network filesystems.
        match file.try_lock() {
            Ok(()) => return Ok(WriterLock { _file: file }),
            Err(TryLockError::WouldBlock) if start.elapsed() < WAIT => {
                thread::sleep(RETRY);
            }
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "{} is held: another kvakk is running",
                    lock_path.display()
                ));
            }
            Err(TryLockError::Error(e)) => {
                return Err(format!("{}: cannot lock: {e}", lock_path.display()));
            }
        }
    }
}

/// What `--status` sees of the lock at one instant.
#[derive(Debug)]
pub(crate) enum Probe {
    Held,
    Free,
    /// The data directory exists, but it has no lock file.
    Missing,
    /// The data directory itself is missing.
    MissingDirectory,
    Error(io::Error),
}

/// Probes the lock without creating the file. Taking the lock to test it
/// holds it for an instant; [`lock`] waits that out.
pub(crate) fn probe(root: &Root) -> Probe {
    let file = match File::open(root.file(DataFile::Lock)) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let dir = root.data();
            return match std::fs::metadata(&dir) {
                Ok(metadata) if metadata.is_dir() => Probe::Missing,
                Ok(_) => Probe::Error(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{} is not a directory", dir.display()),
                )),
                Err(directory_error) if directory_error.kind() == io::ErrorKind::NotFound => {
                    Probe::MissingDirectory
                }
                Err(directory_error) => Probe::Error(directory_error),
            };
        }
        Err(e) => return Probe::Error(e),
    };
    match file.try_lock_shared() {
        Ok(()) => Probe::Free,
        Err(TryLockError::WouldBlock) => Probe::Held,
        Err(TryLockError::Error(e)) => Probe::Error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_root_or_data_directory_is_refused() {
        let base = crate::journal::tests::dir("data-root");
        assert!(Root::at(&base.join("absent")).is_err());
        let root = Root::at(&base).expect("root");
        assert!(root.config().is_absolute());
        assert!(matches!(probe(&root), Probe::MissingDirectory));
        assert!(lock(&root).is_err());
    }

    #[test]
    fn a_dangling_data_link_cannot_become_a_writer_root() {
        let base = crate::journal::tests::dir("data-link");
        let target = base.join("first");
        let link = base.join(DIR);
        std::os::unix::fs::symlink(&target, &link).expect("dangling link");
        let root = Root::at(&base).expect("root");
        assert!(matches!(probe(&root), Probe::MissingDirectory));
        std::fs::create_dir(&target).expect("target");
        assert!(lock(&root).is_err());
        assert!(!target.join(DataFile::Lock.name()).exists());

        let resolved = Root::at(&base).expect("resolved root");
        let _held = lock(&resolved).expect("lock");
        std::fs::remove_file(&link).expect("unlink");
        std::os::unix::fs::symlink(&base, &link).expect("retarget");
        assert!(matches!(probe(&resolved), Probe::Held));
        assert_eq!(
            resolved.file(DataFile::Store),
            target
                .canonicalize()
                .expect("target")
                .join(DataFile::Store.name())
        );
    }

    #[test]
    fn the_lock_excludes_and_the_probe_sees_it() {
        let base = crate::journal::tests::dir("data-lock");
        std::fs::create_dir(base.join(DIR)).expect("data dir");
        let root = Root::at(&base).expect("root");
        assert!(matches!(probe(&root), Probe::Missing));
        let held = lock(&root).expect("lock");
        assert!(root.file(DataFile::Lock).is_file());
        assert!(matches!(probe(&root), Probe::Held));
        assert!(lock(&root).is_err());
        drop(held);
        assert!(matches!(probe(&root), Probe::Free));
    }
}
