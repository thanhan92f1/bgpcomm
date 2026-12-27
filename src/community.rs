//! A community of any kind, with automatic detection of the textual form.

use std::fmt;
use std::str::FromStr;

use serde::Serialize;

use crate::error::ParseError;
use crate::extended::{is_extended_keyword, ExtendedCommunity};
use crate::large::LargeCommunity;
use crate::num::{parse_dec, strip_hex, tuple_parts};
use crate::standard::{StandardCommunity, WellKnown};

/// The three community attribute families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// RFC 1997 communities.
    Standard,
    /// RFC 4360 extended communities.
    Extended,
    /// RFC 8092 large communities.
    Large,
}

impl Kind {
    /// Lower-case name.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Standard => "standard",
            Kind::Extended => "extended",
            Kind::Large => "large",
        }
    }
}

/// A standard, extended or large BGP community.
///
/// Parsing detects the kind from the text:
///
/// * `0x` hex with up to 8 digits is standard, 16 digits extended, 24 digits large;
/// * BIRD tuples: `(a, b)` standard, `(a, b, c)` large, `(rt, a, b)` extended;
/// * well-known names (`no-export`, `BLACKHOLE`, …) are standard;
/// * `keyword:…` with an extended keyword (`rt`, `ro`, `soo`, `traffic-rate`, …) is extended,
///   `large:…` is large;
/// * otherwise `a:b` or a plain integer is standard and `a:b:c` is large.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Community {
    /// RFC 1997 community.
    Standard(StandardCommunity),
    /// RFC 4360 extended community.
    Extended(ExtendedCommunity),
    /// RFC 8092 large community.
    Large(LargeCommunity),
}

impl Community {
    /// Which family the community belongs to.
    pub fn kind(self) -> Kind {
        match self {
            Community::Standard(_) => Kind::Standard,
            Community::Extended(_) => Kind::Extended,
            Community::Large(_) => Kind::Large,
        }
    }

    /// Zero-padded hex of the wire value: 8, 16 or 24 digits after `0x`.
    pub fn to_hex(self) -> String {
        match self {
            Community::Standard(c) => format!("0x{:08x}", c.to_u32()),
            Community::Extended(c) => format!("0x{:016x}", c.to_u64()),
            Community::Large(c) => format!("0x{:024x}", c.to_u128()),
        }
    }

    /// The wire value as a decimal integer (32, 64 or 96 bits).
    ///
    /// Only the 32-bit form of standard communities is accepted back by the parser;
    /// the wider integers are informational.
    pub fn to_integer(self) -> String {
        match self {
            Community::Standard(c) => c.to_u32().to_string(),
            Community::Extended(c) => c.to_u64().to_string(),
            Community::Large(c) => c.to_u128().to_string(),
        }
    }

    /// The wire bytes (4, 8 or 12).
    pub fn to_bytes(self) -> Vec<u8> {
        match self {
            Community::Standard(c) => c.to_u32().to_be_bytes().to_vec(),
            Community::Extended(c) => c.to_bytes().to_vec(),
            Community::Large(c) => c.to_bytes().to_vec(),
        }
    }
}

impl From<StandardCommunity> for Community {
    fn from(c: StandardCommunity) -> Self {
        Community::Standard(c)
    }
}

impl From<ExtendedCommunity> for Community {
    fn from(c: ExtendedCommunity) -> Self {
        Community::Extended(c)
    }
}

impl From<LargeCommunity> for Community {
    fn from(c: LargeCommunity) -> Self {
        Community::Large(c)
    }
}

impl fmt::Display for Community {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Community::Standard(c) => c.fmt(f),
            Community::Extended(c) => c.fmt(f),
            Community::Large(c) => c.fmt(f),
        }
    }
}

impl FromStr for Community {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let t = s.trim();
        if t.is_empty() {
            return Err(ParseError::new(s, "empty input"));
        }
        if let Some(h) = strip_hex(t) {
            return match h.len() {
                1..=8 => t.parse().map(Community::Standard),
                16 => t.parse().map(Community::Extended),
                24 => t.parse().map(Community::Large),
                _ => Err(ParseError::new(
                    s,
                    "hex needs up to 8 digits (standard), exactly 16 (extended) or exactly 24 (large)",
                )),
            };
        }
        if let Some(parts) = tuple_parts(t) {
            return match parts.len() {
                2 => t.parse().map(Community::Standard),
                3 if parse_dec(parts[0]).is_some() => t.parse().map(Community::Large),
                3 => t.parse().map(Community::Extended),
                _ => Err(ParseError::new(s, "a tuple has two or three elements")),
            };
        }
        if WellKnown::from_name(t).is_some() {
            return t.parse().map(Community::Standard);
        }
        if let Some((kw, _)) = t.split_once(':') {
            if kw.trim().eq_ignore_ascii_case("large") {
                return t.parse().map(Community::Large);
            }
            if is_extended_keyword(kw) {
                return t.parse().map(Community::Extended);
            }
        }
        match t.matches(':').count() {
            0 | 1 => t.parse().map(Community::Standard),
            2 => t.parse().map(Community::Large),
            _ => Err(ParseError::new(s, "too many ':' separated fields")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Community {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn detects_kind() {
        let cases = [
            ("65000:100", Kind::Standard),
            ("4259840100", Kind::Standard),
            ("0xfde80064", Kind::Standard),
            ("(65000, 100)", Kind::Standard),
            ("no-export", Kind::Standard),
            ("64496:1:2", Kind::Large),
            ("large:64496:1:2", Kind::Large),
            ("(64496, 1, 2)", Kind::Large),
            ("0x0000fbf00000000100000002", Kind::Large),
            ("rt:65000:100", Kind::Extended),
            ("(rt, 65000, 100)", Kind::Extended),
            ("0x0002fde800000064", Kind::Extended),
            ("traffic-rate:0:0", Kind::Extended),
            ("ovs:valid", Kind::Extended),
        ];
        for (text, kind) in cases {
            assert_eq!(p(text).kind(), kind, "{text}");
        }
    }

    #[test]
    fn encodings() {
        let c = p("65000:100");
        assert_eq!(c.to_hex(), "0xfde80064");
        assert_eq!(c.to_integer(), "4259840100");
        assert_eq!(c.to_bytes(), vec![0xfd, 0xe8, 0x00, 0x64]);
        let e = p("rt:65000:100");
        assert_eq!(e.to_hex(), "0x0002fde800000064");
        assert_eq!(e.to_integer(), "842122827661412");
        assert_eq!(e.to_bytes().len(), 8);
        let l = p("64496:1:2");
        assert_eq!(l.to_hex(), "0x0000fbf00000000100000002");
        assert_eq!(
            l.to_integer(),
            ((64496u128 << 64) | (1 << 32) | 2).to_string()
        );
        assert_eq!(l.to_bytes().len(), 12);
    }

    #[test]
    fn display_roundtrips() {
        for text in [
            "65000:100",
            "65535:666",
            "rt:65000:100",
            "rt:192.0.2.1:5",
            "ro:4200000000:7",
            "64496:1:2",
            "traffic-marking:10",
            "0x0600000000000001",
        ] {
            let c = p(text);
            assert_eq!(p(&c.to_string()), c, "{text}");
            assert_eq!(p(&c.to_hex()), c, "{text}");
        }
    }

    #[test]
    fn errors() {
        for bad in [
            "",
            "   ",
            "1:2:3:4",
            "0x123456789",
            "(1)",
            "(1,2,3,4)",
            "hello",
            "1:2:x",
        ] {
            assert!(bad.parse::<Community>().is_err(), "{bad:?} parsed");
        }
    }
}
