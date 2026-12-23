//! What the claims ask kvakk's own host: which boot this is, how long it has
//! run, and how much room the disk has.

use std::{fs::File, os::fd::AsRawFd};

use crate::time::{Ticks, ticks_from_seconds};

/// One reading of both clocks, taken together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reading {
    /// The wall clock.
    pub(super) at: Ticks,
    /// Time since the host booted, its sleep included.
    pub(super) up: Ticks,
}

/// This boot's id, which the kernel draws at each.
pub(super) fn boot() -> Result<[u8; 16], String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| format!("cannot read the boot id: {e}"))?;
    super::hex(&text.trim().replace('-', "")).ok_or_else(|| "the boot id is no id".to_owned())
}

pub(super) fn read() -> Result<Reading, String> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is a valid timespec for the call to write to.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut t) } != 0 {
        return Err(format!(
            "cannot read the time since boot: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Reading {
        at: crate::time::now(),
        // A tick is 100 ns.
        up: ticks_from_seconds(t.tv_sec) + t.tv_nsec / 100,
    })
}

/// Bytes an unprivileged writer may still take on `file`'s filesystem.
pub(super) fn room(file: &File) -> std::io::Result<u64> {
    let mut s = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the descriptor is open for as long as `file` is borrowed, and
    // `s` is a valid statvfs for the call to write to.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), s.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so it filled `s`.
    let s = unsafe { s.assume_init() };
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_machine_answers() {
        assert_eq!(super::boot().expect("boot"), super::boot().expect("boot"));
        let a = super::read().expect("read");
        let b = super::read().expect("read");
        assert!(a.up > 0 && b.up >= a.up);
        let here = std::fs::File::open(env!("CARGO_MANIFEST_DIR")).expect("open");
        assert!(super::room(&here).expect("room") > 0);
    }
}
