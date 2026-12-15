//! When to stop: deploy's restart request, SIGTERM, or SIGINT.
//!
//! Before it stops the service, deploy creates `~/.restart-requested` (in
//! the app user's home) and waits up to 30 s for kvakk to exit, then runs
//! `systemctl stop`, which sends SIGTERM. kvakk polls for the file every
//! second and treats either as the same request. The decision latches:
//! deploy removes the file afterwards, and that does not undo it. kvakk
//! never removes the file itself; it is deploy's.
//!
//! A failed check (anything but "not found") does not stop kvakk: it only
//! means the request could not be seen, and deploy still has SIGTERM. It is
//! logged once per run of failures, not every second.

use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::log;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};

/// The restart flag's name in the app user's home. Deploy runs kvakk as the
/// app user and writes the flag in that user's home, so both resolve the
/// same path.
pub(crate) const FLAG: &str = ".restart-requested";
/// deploy waits this long after creating FLAG; the binary cannot verify that
/// external setting, but uses it to check its own drain budget.
pub(crate) const DEPLOY_WAIT: Duration = Duration::from_secs(30);
pub(crate) const FLAG_POLL: Duration = Duration::from_secs(1);

/// The process user's absolute home, for the restart flag and `kvakk
/// deploy`. An unset or relative `HOME` is an error: a relative path would
/// poll under `current/`. Each caller reads it once.
pub(crate) fn home() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err("HOME is not an absolute path".to_owned());
    }
    Ok(home)
}

/// Checks the flag and reports the first error in a run of failed checks.
fn requested(flag: &Path, failing: &mut bool) -> bool {
    match std::fs::symlink_metadata(flag) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            *failing = false;
            false
        }
        Err(e) => {
            if !*failing {
                log::warning!(
                    "shutdown",
                    "cannot check the restart flag {}: {e}",
                    flag.display()
                );
            }
            *failing = true;
            false
        }
    }
}

/// The receiver's stop: deploy's restart flag `flag`, checked at once and
/// then polled, or a signal. The receiver turns true once, and stays true.
pub(crate) fn watch_restart(flag: PathBuf) -> io::Result<watch::Receiver<bool>> {
    watch(Some(flag))
}

/// The watcher's stop: a signal only. The watcher is not
/// deployed by deploy and has no restart flag.
pub(crate) fn watch_signals() -> io::Result<watch::Receiver<bool>> {
    watch(None)
}

/// Checks the restart flag immediately, if there is one, and spawns the
/// watchers.
fn watch(flag: Option<PathBuf>) -> io::Result<watch::Receiver<bool>> {
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut failing = false;
    let already_requested = flag
        .as_deref()
        .is_some_and(|flag| requested(flag, &mut failing));
    let (tx, rx) = watch::channel(already_requested);
    if already_requested {
        log::info!("shutdown", "restart requested before start; exiting");
        return Ok(rx);
    }
    tokio::spawn(async move {
        let flagged = async {
            match &flag {
                Some(flag) => poll(flag, failing).await,
                None => std::future::pending().await,
            }
        };
        let why = tokio::select! {
            _ = term.recv() => "SIGTERM",
            _ = int.recv() => "SIGINT",
            () = flagged => "restart requested",
        };
        log::info!("shutdown", "shutting down: {why}");
        tx.send_replace(true);
    });
    Ok(rx)
}

/// Resolves once `stop` has turned true; never if its sender is gone
/// without that. Holds no borrow across an await, so the future is `Send`.
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        if stop.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn poll(flag: &Path, mut failing: bool) {
    loop {
        tokio::time::sleep(FLAG_POLL).await;
        if requested(flag, &mut failing) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The flag is seen at the first poll after it appears.
    #[tokio::test(start_paused = true)]
    async fn poll_sees_the_flag_at_the_next_tick() {
        let flag = crate::journal::tests::dir("shutdown-poll").join(FLAG);
        let start = tokio::time::Instant::now();
        let polling = tokio::spawn({
            let flag = flag.clone();
            async move { poll(&flag, false).await }
        });
        tokio::time::sleep(FLAG_POLL * 2 + FLAG_POLL / 2).await;
        assert!(!polling.is_finished());
        std::fs::write(&flag, b"").expect("write flag");
        polling.await.expect("poll task");
        assert_eq!(tokio::time::Instant::now() - start, FLAG_POLL * 3);
        std::fs::remove_file(&flag).expect("remove flag");
    }
}
