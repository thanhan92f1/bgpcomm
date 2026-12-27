//! Community patterns with BIRD/Junos-like wildcards and ranges.
//!
//! | Pattern | Matches |
//! |---------|---------|
//! | `65000:100` | exactly that community (any parseable form works) |
//! | `65000:*` | any standard community with ASN 65000 |
//! | `*:666` | any standard community with value 666 |
//! | `65000:100-199`, `65000:100..199` | values 100 to 199 inclusive |
//! | `64496:1:*`, `large:64496:*:*` | large communities, field by field |
//! | `rt:65000:*`, `rt:*:100`, `rt:192.0.2.1:*` | route targets (any administrator width) |
//! | `ro:…`, `soo:…`, `redirect:…` | route origins and flow spec redirects |
//!
//! [`Pattern::regex`] builds a pattern from a regular expression matched
//! against the canonical textual form (unanchored; use `^…$`).

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use regex::Regex;

use crate::community::Community;
use crate::extended::{Admin, Decoded};
use crate::num::parse_dec;

/// Error returned for an invalid pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError {
    pattern: String,
    reason: String,
}

impl PatternError {
    fn new(pattern: &str, reason: impl Into<String>) -> Self {
        Self {
            pattern: pattern.to_string(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid pattern {:?}: {}", self.pattern, self.reason)
    }
}

impl std::error::Error for PatternError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Any,
    Range(u64, u64),
}

impl Field {
    fn matches(self, v: u64) -> bool {
        match self {
            Field::Any => true,
            Field::Range(lo, hi) => (lo..=hi).contains(&v),
        }
    }

    fn parse(s: &str, max: u64) -> Result<Self, String> {
        let s = s.trim();
        if s == "*" {
            return Ok(Field::Any);
        }
        let (lo, hi) = if let Some((a, b)) = s.split_once("..") {
            (a, b)
        } else if let Some((a, b)) = s.split_once('-') {
            (a, b)
        } else {
            (s, s)
        };
        let num = |x: &str| {
            parse_dec(x.trim()).ok_or_else(|| format!("{s:?} is not a number, a range (a-b) or *"))
        };
        let (lo, hi) = (num(lo)?, num(hi)?);
        if lo > hi {
            return Err(format!("range {s:?} starts after it ends"));
        }
        if hi > max {
            return Err(format!("{hi} exceeds {max}"));
        }
        Ok(Field::Range(lo, hi))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminField {
    Num(Field),
    Ipv4(Ipv4Addr),
}

impl AdminField {
    fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.contains('.') {
            return s
                .parse()
                .map(AdminField::Ipv4)
                .map_err(|_| format!("{s:?} is not an IPv4 address"));
        }
        let s = s.strip_suffix(['L', 'l']).unwrap_or(s);
        Field::parse(s, u64::from(u32::MAX)).map(AdminField::Num)
    }

    fn matches(self, admin: Admin) -> bool {
        match self {
            AdminField::Num(Field::Any) => true,
            AdminField::Num(f) => admin.asn().is_some_and(|a| f.matches(a.into())),
            AdminField::Ipv4(ip) => admin == Admin::Ipv4(ip),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtKind {
    RouteTarget,
    RouteOrigin,
    Redirect,
}

#[derive(Debug, Clone)]
enum Inner {
    Exact(Community),
    Standard([Field; 2]),
    Large([Field; 3]),
    Extended {
        kind: ExtKind,
        admin: AdminField,
        value: Field,
    },
    Regex(Regex),
}

/// A compiled community pattern.
#[derive(Debug, Clone)]
pub struct Pattern {
    source: String,
    inner: Inner,
}

impl Pattern {
    /// Parses a wildcard/range pattern (see the module documentation).
    pub fn parse(s: &str) -> Result<Self, PatternError> {
        let t = s.trim();
        if t.is_empty() {
            return Err(PatternError::new(s, "empty pattern"));
        }
        if let Ok(c) = t.parse::<Community>() {
            return Ok(Self::with(t, Inner::Exact(c)));
        }
        let keyword = t
            .split_once(':')
            .filter(|(k, _)| !k.is_empty() && k.chars().all(|ch| ch.is_ascii_alphabetic()));
        let inner = match keyword {
            Some((kw, rest)) => match kw.to_ascii_lowercase().as_str() {
                "rt" | "target" => extended(ExtKind::RouteTarget, rest),
                "ro" | "soo" | "origin" => extended(ExtKind::RouteOrigin, rest),
                "redirect" => extended(ExtKind::Redirect, rest),
                "large" => large(rest),
                other => Err(format!(
                    "keyword {other:?} cannot be combined with wildcards; use rt, ro, soo, redirect or large"
                )),
            },
            None => {
                let parts: Vec<&str> = t.split(':').collect();
                match parts.len() {
                    2 => Field::parse(parts[0], 0xffff).and_then(|a| {
                        Field::parse(parts[1], 0xffff).map(|v| Inner::Standard([a, v]))
                    }),
                    3 => large(t),
                    _ => Err("expected asn:value, global:local1:local2 or keyword:admin:value".to_string()),
                }
            }
        }
        .map_err(|reason| PatternError::new(s, reason))?;
        Ok(Self::with(t, inner))
    }

    /// Builds a pattern from a regular expression matched against the canonical
    /// textual form of a community (for example `65000:100`, `rt:65000:1`,
    /// `64496:1:2`). The expression is not anchored.
    pub fn regex(s: &str) -> Result<Self, PatternError> {
        Regex::new(s)
            .map(|re| Self::with(s, Inner::Regex(re)))
            .map_err(|e| PatternError::new(s, e.to_string()))
    }

    fn with(source: &str, inner: Inner) -> Self {
        Self {
            source: source.to_string(),
            inner,
        }
    }

    /// The text the pattern was built from.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether the community matches.
    pub fn matches(&self, c: Community) -> bool {
        match &self.inner {
            Inner::Exact(e) => *e == c,
            Inner::Standard([a, v]) => match c {
                Community::Standard(s) => a.matches(s.asn().into()) && v.matches(s.value().into()),
                _ => false,
            },
            Inner::Large([g, l1, l2]) => match c {
                Community::Large(l) => {
                    g.matches(l.global.into())
                        && l1.matches(l.local1.into())
                        && l2.matches(l.local2.into())
                }
                _ => false,
            },
            Inner::Extended { kind, admin, value } => {
                let Community::Extended(e) = c else {
                    return false;
                };
                let (k, a, v) = match e.decode() {
                    Decoded::RouteTarget { admin, value } => (ExtKind::RouteTarget, admin, value),
                    Decoded::RouteOrigin { admin, value } => (ExtKind::RouteOrigin, admin, value),
                    Decoded::Redirect { admin, value } => (ExtKind::Redirect, admin, value),
                    _ => return false,
                };
                k == *kind && admin.matches(a) && value.matches(v.into())
            }
            Inner::Regex(re) => re.is_match(&c.to_string()),
        }
    }

    /// Values available to dictionary templates when the community matches.
    ///
    /// For regular expressions: index 0 is the whole match and 1.. are the capture
    /// groups (empty when a group did not participate). For every other pattern:
    /// index 0 is the canonical community text followed by its fields (ASN and value;
    /// global, local1 and local2; or administrator and value for route targets,
    /// route origins and redirects).
    pub fn captures(&self, c: Community) -> Option<Vec<String>> {
        if let Inner::Regex(re) = &self.inner {
            let text = c.to_string();
            let caps = re.captures(&text)?;
            return Some(
                caps.iter()
                    .map(|m| m.map(|m| m.as_str().to_string()).unwrap_or_default())
                    .collect(),
            );
        }
        self.matches(c).then(|| fields(c))
    }
}

impl FromStr for Pattern {
    type Err = PatternError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn extended(kind: ExtKind, rest: &str) -> Result<Inner, String> {
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 2 {
        return Err("extended patterns have the form keyword:admin:value".to_string());
    }
    Ok(Inner::Extended {
        kind,
        admin: AdminField::parse(parts[0])?,
        value: Field::parse(parts[1], u64::from(u32::MAX))?,
    })
}

fn large(rest: &str) -> Result<Inner, String> {
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 3 {
        return Err("large community patterns have three fields".to_string());
    }
    let max = u64::from(u32::MAX);
    Ok(Inner::Large([
        Field::parse(parts[0], max)?,
        Field::parse(parts[1], max)?,
        Field::parse(parts[2], max)?,
    ]))
}

fn fields(c: Community) -> Vec<String> {
    let mut v = vec![c.to_string()];
    match c {
        Community::Standard(s) => {
            v.push(s.asn().to_string());
            v.push(s.value().to_string());
        }
        Community::Large(l) => {
            v.push(l.global.to_string());
            v.push(l.local1.to_string());
            v.push(l.local2.to_string());
        }
        Community::Extended(e) => match e.decode() {
            Decoded::RouteTarget { admin, value }
            | Decoded::RouteOrigin { admin, value }
            | Decoded::Redirect { admin, value } => {
                v.push(admin.to_plain_string());
                v.push(value.to_string());
            }
            _ => {}
        },
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pattern: &str, community: &str) -> bool {
        let p = Pattern::parse(pattern).unwrap_or_else(|e| panic!("{e}"));
        p.matches(community.parse().unwrap())
    }

    #[test]
    fn exact() {
        assert!(m("65000:100", "65000:100"));
        assert!(m("65000:100", "0xfde80064"));
        assert!(!m("65000:100", "65000:101"));
        assert!(m("no-export", "65535:65281"));
        assert!(m("rt:65000:1", "target:65000:1"));
        assert!(m("64496:1:2", "large:64496:1:2"));
    }

    #[test]
    fn standard_wildcards() {
        assert!(m("65000:*", "65000:0"));
        assert!(m("65000:*", "65000:65535"));
        assert!(!m("65000:*", "65001:1"));
        assert!(m("*:666", "65000:666"));
        assert!(m("*:*", "1:1"));
        assert!(!m("*:*", "1:1:1"));
        assert!(m("65000:100-199", "65000:100"));
        assert!(m("65000:100-199", "65000:199"));
        assert!(!m("65000:100-199", "65000:200"));
        assert!(!m("65000:100-199", "65000:99"));
        assert!(m("65000:100..199", "65000:150"));
        assert!(m("64512-65534:*", "65000:1"));
        assert!(!m("65000:*", "rt:65000:1"));
    }

    #[test]
    fn large_wildcards() {
        assert!(m("64496:1:*", "64496:1:528"));
        assert!(!m("64496:1:*", "64496:2:528"));
        assert!(m("large:64496:1-5:*", "64496:5:0"));
        assert!(m("*:*:64511", "4200000000:9:64511"));
        assert!(!m("64496:1:*", "64496:1"));
    }

    #[test]
    fn extended_wildcards() {
        assert!(m("rt:65000:*", "rt:65000:1"));
        assert!(m("rt:65000:*", "rt:65000L:1"));
        assert!(!m("rt:65000:*", "ro:65000:1"));
        assert!(m("rt:*:100", "rt:192.0.2.1:100"));
        assert!(m("rt:192.0.2.1:*", "rt:192.0.2.1:7"));
        assert!(!m("rt:192.0.2.1:*", "rt:192.0.2.2:7"));
        assert!(!m("rt:192.0.2.1:*", "rt:65000:7"));
        assert!(m("soo:65000:1-9", "ro:65000:5"));
        assert!(m("redirect:64496:*", "redirect:64496:100"));
        assert!(!m("rt:*:*", "traffic-marking:1"));
        assert!(!m("rt:*:*", "65000:1"));
    }

    #[test]
    fn regex_patterns() {
        let p = Pattern::regex(r"^65000:1\d\d$").unwrap();
        assert!(p.matches("65000:150".parse().unwrap()));
        assert!(!p.matches("65000:1500".parse().unwrap()));
        let p = Pattern::regex(r"^rt:(\d+):(\d+)$").unwrap();
        let caps = p.captures("rt:64496:7".parse().unwrap()).unwrap();
        assert_eq!(caps, vec!["rt:64496:7", "64496", "7"]);
        assert!(Pattern::regex("(").is_err());
    }

    #[test]
    fn field_captures() {
        let p = Pattern::parse("64496:*").unwrap();
        assert_eq!(
            p.captures("64496:42".parse().unwrap()).unwrap(),
            vec!["64496:42", "64496", "42"]
        );
        assert!(p.captures("64497:42".parse().unwrap()).is_none());
        let p = Pattern::parse("rt:*:*").unwrap();
        assert_eq!(
            p.captures("rt:65000L:3".parse().unwrap()).unwrap(),
            vec!["rt:65000L:3", "65000", "3"]
        );
        assert_eq!(p.source(), "rt:*:*");
    }

    #[test]
    fn invalid_patterns() {
        for bad in [
            "",
            "65000:200-100",
            "65536:*",
            "65000:x",
            "1:2:3:4",
            "rt:*",
            "rt:1.2.3:*",
            "color:*",
            "*",
            "4294967296:*:*",
        ] {
            assert!(Pattern::parse(bad).is_err(), "{bad:?} accepted");
        }
    }
}
