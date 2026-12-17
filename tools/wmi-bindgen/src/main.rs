//! Regenerates `sender/src/wmi/bindings.rs`.

fn main() {
    wmi_bindgen::generate(&wmi_bindgen::bindings_path());
}
