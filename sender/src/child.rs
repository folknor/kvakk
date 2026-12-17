//! Running another program under a deadline the parent owns: a stuck call
//! in the child is ended by killing the child, never waited out.

use std::{
    io::Read,
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::error::Result;

const POLL: Duration = Duration::from_millis(25);

pub(crate) struct Finished {
    /// `None` when the child overran its deadline and was killed.
    pub(crate) status: Option<ExitStatus>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

fn drain(mut pipe: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut out = Vec::new();
        // What was read before an error is all there is.
        pipe.read_to_end(&mut out).ok();
        out
    })
}

/// Runs `cmd` with no input and its output captured, killing it at
/// `deadline`. A program that cannot be started is an error.
pub(crate) fn run(mut cmd: Command, deadline: Duration) -> Result<Finished> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let out = child.stdout.take().map(drain);
    let err = child.stderr.take().map(drain);
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        if started.elapsed() >= deadline {
            // Already gone is as good as killed.
            child.kill().ok();
            child.wait()?;
            break None;
        }
        thread::sleep(POLL);
    };
    if status.is_none() {
        // A grandchild may still hold the pipes open: leave their readers
        // to the end of the run rather than wait on them.
        return Ok(Finished {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        });
    }
    let join =
        |h: Option<thread::JoinHandle<Vec<u8>>>| h.and_then(|h| h.join().ok()).unwrap_or_default();
    Ok(Finished {
        status,
        stdout: join(out),
        stderr: join(err),
    })
}
