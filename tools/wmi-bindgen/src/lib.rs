//! Generator for `sender/src/wmi/bindings.rs`, the COM and WMI surface the
//! compiled sender's Defender query uses. Regenerate with `brokkr run
//! wmi-bindgen`. The checked-in output lets the sender build without
//! bindgen and puts any change to it in review; `tests/current.rs` fails when
//! it is stale. Plain Win32 calls come from `windows-sys`, not from here.
//! Keep `windows-bindgen` and the sender's `windows-core` on one release.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// What the Defender query needs: COM's start, security and instance
/// creation, WMI's locator, services and enumeration, and VARIANT.
pub const FILTERS: &[&str] = &[
    // COM
    "CoInitializeEx",
    "CoUninitialize",
    "CoInitializeSecurity",
    "CoCreateInstance",
    "CoSetProxyBlanket",
    "COINIT_MULTITHREADED",
    "CLSCTX_INPROC_SERVER",
    "RPC_C_AUTHN_LEVEL_DEFAULT",
    "RPC_C_AUTHN_LEVEL_CALL",
    "RPC_C_IMP_LEVEL_IMPERSONATE",
    "RPC_C_AUTHN_WINNT",
    "RPC_C_AUTHZ_NONE",
    "EOAC_NONE",
    "RPC_E_TOO_LATE",
    // WMI
    "WbemLocator",
    "IWbemLocator",
    "IWbemServices",
    "IEnumWbemClassObject",
    "IWbemClassObject",
    "WBEM_FLAG_FORWARD_ONLY",
    "WBEM_FLAG_RETURN_IMMEDIATELY",
    "WBEM_S_FALSE",
    "WBEM_S_TIMEDOUT",
    // VARIANT
    "VARIANT",
    "VariantClear",
    "VT_BOOL",
    "VT_BSTR",
    "VT_EMPTY",
    "VT_NULL",
    "VT_I4",
    "VT_I8",
    "VT_UI4",
    "VT_UI8",
];

/// The workspace root above this tool, wherever it is run from.
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

pub fn bindings_path() -> PathBuf {
    workspace_root().join("sender/src/wmi/bindings.rs")
}

/// Generates the bindings at `out` and formats them with the workspace's
/// rustfmt settings, so the checked-in file compares exactly.
///
/// # Panics
/// When rustfmt cannot run or fails: the drift test needs it.
pub fn generate(out: &Path) {
    windows_bindgen::builder()
        .output(out)
        .filters(FILTERS)
        .write();
    let status = Command::new("rustfmt")
        .args(["--edition", "2024"])
        .arg(out)
        .status();
    assert!(
        status.is_ok_and(|s| s.success()),
        "rustfmt failed on {}",
        out.display()
    );
}
