//! Random identifiers from the operating system.

use std::fmt::Write;

use crate::error::{Error, Result};

fn bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0_u8; N];
    getrandom::fill(&mut b).map_err(|e| Error::new(format!("no random bytes: {e}")))?;
    Ok(b)
}

/// A random version 4 GUID in its lowercase hyphenated form: a post's `id`.
pub(crate) fn guid() -> Result<String> {
    let mut b: [u8; 16] = bytes()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut s = String::with_capacity(36);
    for (i, x) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        write!(s, "{x:02x}").map_err(|e| Error::new(e.to_string()))?;
    }
    Ok(s)
}

/// 32 random lowercase hexadecimal digits, for temporary file names.
pub(crate) fn hex32() -> Result<String> {
    Ok(guid()?.replace('-', ""))
}

#[cfg(test)]
mod tests {
    use crate::error::Result;

    #[test]
    fn guid_shape() -> Result<()> {
        let g = super::guid()?;
        assert_eq!(g.len(), 36, "{g}");
        assert_eq!(&g[14..15], "4");
        assert!(
            g.bytes()
                .all(|b| b == b'-' || b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{g}"
        );
        Ok(())
    }
}
