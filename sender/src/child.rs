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
    /// `None` when the process or its output overran the deadline.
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
        // Descendants can inherit either pipe and outlive a successful
        // child. Only join readers that have finished within the deadline.
        let exited = child.try_wait()?;
        if exited.is_some()
            && out.as_ref().is_none_or(thread::JoinHandle::is_finished)
            && err.as_ref().is_none_or(thread::JoinHandle::is_finished)
        {
            break exited;
        }
        if started.elapsed() >= deadline {
            if exited.is_none() {
                child.kill().ok();
                child.wait()?;
            }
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
