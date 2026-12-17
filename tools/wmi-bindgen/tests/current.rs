//! The checked-in bindings are what the generator makes now, so a change to
//! the filters and a stale file fail together.

use std::path::Path;

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .replace("\r\n", "\n")
}

#[test]
fn bindings_are_current() {
    let fresh = Path::new(env!("CARGO_TARGET_TMPDIR")).join("wmi-bindings.rs");
    wmi_bindgen::generate(&fresh);
    assert!(
        read(&fresh) == read(&wmi_bindgen::bindings_path()),
        "sender/src/wmi/bindings.rs is stale: run `brokkr run wmi-bindgen`"
    );
}
