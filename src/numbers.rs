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
        Some(h) if !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            u64::from_str_radix(h, 16).ok()
        }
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

#[cfg(test)]
mod tests {
    use super::registry_number;

    #[test]
    fn registry_numbers_allow_padding_but_no_sign_or_overflow() {
        for prefix in ["0x", "0X"] {
            assert_eq!(registry_number(&format!("{prefix}000aB")), Some(171));
            assert_eq!(
                registry_number(&format!("{prefix}ffffffffffffffff")),
                Some(u64::MAX)
            );
            for invalid in ["", "+10", "-10", "10000000000000000"] {
                assert_eq!(registry_number(&format!("{prefix}{invalid}")), None);
            }
        }
        assert_eq!(registry_number("0010"), Some(10));
        for invalid in ["+10", "-10", "18446744073709551616"] {
            assert_eq!(registry_number(invalid), None);
        }
    }
}
