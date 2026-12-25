//! When the host last booted, which every events post states (contract "POST
//! events", `boot`): the clock now less the uptime, so it moves with a clock
//! that is set.

use crate::time;

#[cfg(windows)]
fn time_of_boot() -> Option<i64> {
    // SAFETY: takes nothing and only reads the uptime counter.
    let up = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
    time::now().checked_sub(time::milliseconds(i64::try_from(up).ok()?)?)
}

#[cfg(not(windows))]
fn time_of_boot() -> Option<i64> {
    crate::stand_in::boot()
}

/// The boot as the contract writes times, `None` if it is not known.
pub(crate) fn time() -> Option<String> {
    time_of_boot().map(time::format_utc)
}
