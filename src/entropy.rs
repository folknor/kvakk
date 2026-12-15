//! Kernel-generated identifiers for the store and watcher.

/// Draws 128 bits for a new identifier.
pub(crate) fn bytes() -> Result<[u8; 16], String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("cannot draw identifier entropy: {e}"))?;
    Ok(bytes)
}

/// A new identifier as 32 lowercase hexadecimal characters.
pub(crate) fn hex() -> Result<String, String> {
    Ok(bytes()?.iter().map(|b| format!("{b:02x}")).collect())
}
