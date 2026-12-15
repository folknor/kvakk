//! The different numeric spellings Windows writes in event and registry data.

/// A canonical unsigned decimal number as Windows writes it: ASCII digits,
/// no leading zero except for zero itself, and within `u64`.
pub(crate) fn windows_decimal(s: &str) -> Option<u64> {
    let n = decimal_digits(s)?;
    (n.to_string() == s).then_some(n)
}

/// A canonical unsigned decimal number within `u32`.
pub(crate) fn windows_decimal_u32(s: &str) -> Option<u32> {
    u32::try_from(windows_decimal(s)?).ok()
}

/// Registry data written as `0x` hex or unsigned decimal, allowing leading
/// zeroes in either spelling.
pub(crate) fn registry_number(data: &str) -> Option<u64> {
    match data.strip_prefix("0x").or_else(|| data.strip_prefix("0X")) {
        Some(h) if !h.is_empty() => u64::from_str_radix(h, 16).ok(),
        Some(_) => None,
        None => decimal_digits(data),
    }
}

fn decimal_digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}
