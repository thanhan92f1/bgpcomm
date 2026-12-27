//! Large communities (RFC 8092): three 32-bit fields written as `ASN:x:y`.

use std::fmt;
use std::str::FromStr;

use crate::error::ParseError;
use crate::num::{dec_in, strip_hex, tuple_parts};

/// A large (RFC 8092) BGP community.
///
/// RFC 8195 describes the usual convention: `global` is the ASN of the network
/// that defines the community, `local1` selects a function and `local2` is its
/// parameter (for example a peer ASN or a country code).
///
/// Accepted textual forms: `64496:1:2`, `large:64496:1:2` (Junos),
/// `(64496, 1, 2)` (BIRD) and 24-digit hex `0x0000fbf00000000100000002`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LargeCommunity {
    /// Global administrator, normally an ASN.
    pub global: u32,
    /// Local data part 1.
    pub local1: u32,
    /// Local data part 2.
    pub local2: u32,
}

impl LargeCommunity {
    /// Builds a large community from its three fields.
    pub const fn new(global: u32, local1: u32, local2: u32) -> Self {
        Self {
            global,
            local1,
            local2,
        }
    }

    /// The 12-byte wire encoding.
    pub fn to_bytes(self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[0..4].copy_from_slice(&self.global.to_be_bytes());
        b[4..8].copy_from_slice(&self.local1.to_be_bytes());
        b[8..12].copy_from_slice(&self.local2.to_be_bytes());
        b
    }

    /// Decodes the 12-byte wire encoding.
    pub fn from_bytes(b: [u8; 12]) -> Self {
        Self::new(
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        )
    }

    /// The 96-bit wire value as an integer.
    pub fn to_u128(self) -> u128 {
        (u128::from(self.global) << 64) | (u128::from(self.local1) << 32) | u128::from(self.local2)
    }
}

impl fmt::Display for LargeCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.global, self.local1, self.local2)
    }
}

impl FromStr for LargeCommunity {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let t = s.trim();
        let body = match t.get(..6) {
            Some(p) if p.eq_ignore_ascii_case("large:") => t[6..].trim(),
            _ => t,
        };
        if body.is_empty() {
            return Err(ParseError::new(s, "empty input"));
        }
        if let Some(h) = strip_hex(body) {
            if h.len() != 24 {
                return Err(ParseError::new(
                    s,
                    "the hex form of a large community has exactly 24 digits",
                ));
            }
            let v = u128::from_str_radix(h, 16).map_err(|e| ParseError::new(s, e.to_string()))?;
            let b = v.to_be_bytes();
            let mut twelve = [0u8; 12];
            twelve.copy_from_slice(&b[4..16]);
            return Ok(Self::from_bytes(twelve));
        }
        let parts: Vec<&str> = match tuple_parts(body) {
            Some(parts) => parts,
            None => body.split(':').map(str::trim).collect(),
        };
        if parts.len() != 3 {
            return Err(ParseError::new(
                s,
                "a large community has three fields: global:local1:local2",
            ));
        }
        let max = u64::from(u32::MAX);
        Ok(Self::new(
            dec_in(s, parts[0], "global administrator", max)? as u32,
            dec_in(s, parts[1], "local data part 1", max)? as u32,
            dec_in(s, parts[2], "local data part 2", max)? as u32,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> LargeCommunity {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn forms() {
        let c = LargeCommunity::new(64496, 1, 2);
        assert_eq!(p("64496:1:2"), c);
        assert_eq!(p("large:64496:1:2"), c);
        assert_eq!(p("LARGE:64496:1:2"), c);
        assert_eq!(p("(64496, 1, 2)"), c);
        assert_eq!(p("0x0000fbf00000000100000002"), c);
        assert_eq!(c.to_string(), "64496:1:2");
        assert_eq!(
            p("4294967295:4294967295:4294967295").to_u128(),
            (1u128 << 96) - 1
        );
    }

    #[test]
    fn bytes_roundtrip() {
        let c = LargeCommunity::new(4_200_000_000, 7, 65551);
        assert_eq!(LargeCommunity::from_bytes(c.to_bytes()), c);
        assert_eq!(c.to_bytes()[0..4], 4_200_000_000u32.to_be_bytes());
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "",
            "large:",
            "1:2",
            "1:2:3:4",
            "4294967296:1:1",
            "1:x:1",
            "0x0000fbf0000000010000000",
            "(1,2)",
        ] {
            assert!(bad.parse::<LargeCommunity>().is_err(), "{bad:?} parsed");
        }
    }
}
