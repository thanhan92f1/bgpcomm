//! Small parsing helpers shared by the community parsers.

use crate::error::ParseError;

/// Parses an unsigned decimal number made only of ASCII digits.
pub(crate) fn parse_dec(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parses a decimal number and checks it against an upper bound.
pub(crate) fn dec_in(input: &str, part: &str, what: &str, max: u64) -> Result<u64, ParseError> {
    match parse_dec(part) {
        None => Err(ParseError::new(
            input,
            format!("{what} {part:?} is not a decimal number"),
        )),
        Some(v) if v > max => Err(ParseError::new(input, format!("{what} {v} exceeds {max}"))),
        Some(v) => Ok(v),
    }
}

/// Returns the hex digits after a `0x`/`0X` prefix when they are all valid.
pub(crate) fn strip_hex(s: &str) -> Option<&str> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(h)
    } else {
        None
    }
}

/// Splits a BIRD style tuple such as `(65000, 100)` into trimmed elements.
pub(crate) fn tuple_parts(s: &str) -> Option<Vec<&str>> {
    let inner = s.strip_prefix('(')?.strip_suffix(')')?;
    Some(inner.split(',').map(str::trim).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal() {
        assert_eq!(parse_dec("0"), Some(0));
        assert_eq!(parse_dec("4294967295"), Some(4_294_967_295));
        assert_eq!(parse_dec(""), None);
        assert_eq!(parse_dec("+1"), None);
        assert_eq!(parse_dec("1a"), None);
        assert_eq!(parse_dec("99999999999999999999999"), None);
    }

    #[test]
    fn bounded() {
        assert_eq!(dec_in("x", "65535", "ASN", 65535).unwrap(), 65535);
        let e = dec_in("x", "65536", "ASN", 65535).unwrap_err();
        assert!(e.reason().contains("exceeds 65535"));
        assert!(dec_in("x", "abc", "ASN", 65535).is_err());
    }

    #[test]
    fn hex_and_tuples() {
        assert_eq!(strip_hex("0xFFff"), Some("FFff"));
        assert_eq!(strip_hex("0X1"), Some("1"));
        assert_eq!(strip_hex("0x"), None);
        assert_eq!(strip_hex("0xg1"), None);
        assert_eq!(strip_hex("ff"), None);
        assert_eq!(tuple_parts("(1, 2 ,3)"), Some(vec!["1", "2", "3"]));
        assert_eq!(tuple_parts("1, 2"), None);
    }
}
