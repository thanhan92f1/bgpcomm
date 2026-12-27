//! Standard communities (RFC 1997): a 32-bit value written as `ASN:value`.

use std::fmt;
use std::str::FromStr;

use crate::error::ParseError;
use crate::num::{dec_in, parse_dec, strip_hex, tuple_parts};

/// A standard (RFC 1997) BGP community.
///
/// Accepted textual forms: `65000:100`, a 32-bit integer (`4259840100`),
/// hex (`0xfde80064`), a BIRD tuple (`(65000, 100)`) or a well-known name
/// such as `no-export`, `NO_EXPORT` or `blackhole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StandardCommunity(u32);

impl StandardCommunity {
    /// Builds a community from its 32-bit wire value.
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    /// Builds a community from the high (ASN) and low (value) halves.
    pub const fn new(asn: u16, value: u16) -> Self {
        Self(((asn as u32) << 16) | value as u32)
    }

    /// The 32-bit wire value.
    pub const fn to_u32(self) -> u32 {
        self.0
    }

    /// The high 16 bits, conventionally the ASN of the network that defined it.
    pub const fn asn(self) -> u16 {
        (self.0 >> 16) as u16
    }

    /// The low 16 bits.
    pub const fn value(self) -> u16 {
        (self.0 & 0xffff) as u16
    }

    /// The IANA well-known community with this value, if any.
    pub fn well_known(self) -> Option<&'static WellKnown> {
        WELL_KNOWN.iter().find(|w| w.value == self.0)
    }
}

impl From<StandardCommunity> for u32 {
    fn from(c: StandardCommunity) -> u32 {
        c.0
    }
}

impl fmt::Display for StandardCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.asn(), self.value())
    }
}

impl FromStr for StandardCommunity {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let t = s.trim();
        if t.is_empty() {
            return Err(ParseError::new(s, "empty input"));
        }
        if let Some(w) = WellKnown::from_name(t) {
            return Ok(w.community());
        }
        if let Some(parts) = tuple_parts(t) {
            if parts.len() != 2 {
                return Err(ParseError::new(
                    s,
                    "a standard community tuple has two elements: (asn, value)",
                ));
            }
            return from_pair(s, parts[0], parts[1]);
        }
        if let Some((a, b)) = t.split_once(':') {
            return from_pair(s, a.trim(), b.trim());
        }
        if let Some(h) = strip_hex(t) {
            if h.len() > 8 {
                return Err(ParseError::new(
                    s,
                    "the hex form of a standard community has at most 8 digits",
                ));
            }
            return u32::from_str_radix(h, 16)
                .map(Self)
                .map_err(|e| ParseError::new(s, e.to_string()));
        }
        if parse_dec(t).is_some() {
            return dec_in(s, t, "32-bit value", u64::from(u32::MAX)).map(|v| Self(v as u32));
        }
        Err(ParseError::new(
            s,
            "expected ASN:value, a 32-bit integer, 0xHEX or a well-known community name",
        ))
    }
}

fn from_pair(input: &str, asn: &str, value: &str) -> Result<StandardCommunity, ParseError> {
    if parse_dec(asn).is_some_and(|a| a > 0xffff) {
        return Err(ParseError::new(
            input,
            format!("ASN {asn} does not fit in 16 bits; use a large community (RFC 8092) for 32-bit ASNs"),
        ));
    }
    let a = dec_in(input, asn, "ASN", 0xffff)?;
    let v = dec_in(input, value, "value", 0xffff)?;
    Ok(StandardCommunity::new(a as u16, v as u16))
}

/// A well-known community from the IANA "BGP Well-known Communities" registry.
#[derive(Debug, PartialEq, Eq)]
pub struct WellKnown {
    /// Registry name, e.g. `NO_EXPORT`.
    pub name: &'static str,
    /// 32-bit value.
    pub value: u32,
    /// Extra accepted spellings (lower case, `-` separated) used by router vendors.
    pub aliases: &'static [&'static str],
    /// Defining document.
    pub reference: &'static str,
    /// What the community asks the receiver to do.
    pub description: &'static str,
}

impl WellKnown {
    /// The community carrying this well-known value.
    pub const fn community(&self) -> StandardCommunity {
        StandardCommunity(self.value)
    }

    /// Looks a well-known community up by name. Case, `_` and `-` are not significant,
    /// so `no-export`, `NO_EXPORT` and `No_Export` are equivalent. Vendor aliases such as
    /// `local-AS` (Cisco's NO_EXPORT_SUBCONFED) and `gshut` are accepted too.
    pub fn from_name(name: &str) -> Option<&'static WellKnown> {
        let n = normalise(name);
        WELL_KNOWN
            .iter()
            .find(|w| normalise(w.name) == n || w.aliases.contains(&n.as_str()))
    }
}

fn normalise(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

/// Every well-known community known to this crate.
pub static WELL_KNOWN: [WellKnown; 14] = [
    WellKnown {
        name: "GRACEFUL_SHUTDOWN",
        value: 0xFFFF_0000,
        aliases: &["gshut"],
        reference: "RFC 8326",
        description: "graceful shutdown: the path is about to go away for planned maintenance; receivers should lower its LOCAL_PREF (typically to 0) so alternatives take over first",
    },
    WellKnown {
        name: "ACCEPT_OWN",
        value: 0xFFFF_0001,
        aliases: &[],
        reference: "RFC 7611",
        description: "accept the route even though it was originated by the receiving router (used to leak VPN routes between VRFs through a route reflector)",
    },
    WellKnown {
        name: "ROUTE_FILTER_TRANSLATED_v4",
        value: 0xFFFF_0002,
        aliases: &[],
        reference: "draft-l3vpn-legacy-rtc",
        description: "route filter for translated IPv4 routes (legacy route target constraint)",
    },
    WellKnown {
        name: "ROUTE_FILTER_v4",
        value: 0xFFFF_0003,
        aliases: &[],
        reference: "draft-l3vpn-legacy-rtc",
        description: "route filter for IPv4 routes (legacy route target constraint)",
    },
    WellKnown {
        name: "ROUTE_FILTER_TRANSLATED_v6",
        value: 0xFFFF_0004,
        aliases: &[],
        reference: "draft-l3vpn-legacy-rtc",
        description: "route filter for translated IPv6 routes (legacy route target constraint)",
    },
    WellKnown {
        name: "ROUTE_FILTER_v6",
        value: 0xFFFF_0005,
        aliases: &[],
        reference: "draft-l3vpn-legacy-rtc",
        description: "route filter for IPv6 routes (legacy route target constraint)",
    },
    WellKnown {
        name: "LLGR_STALE",
        value: 0xFFFF_0006,
        aliases: &[],
        reference: "RFC 9494",
        description: "the route is being retained as stale under long-lived graceful restart and should be treated as least preferred",
    },
    WellKnown {
        name: "NO_LLGR",
        value: 0xFFFF_0007,
        aliases: &[],
        reference: "RFC 9494",
        description: "the route must not be retained under long-lived graceful restart",
    },
    WellKnown {
        name: "ACCEPT_OWN_NEXTHOP",
        value: 0xFFFF_0008,
        aliases: &[],
        reference: "draft-agrewal-idr-accept-own-nexthop",
        description: "accept the route even though its next hop is the receiving router itself",
    },
    WellKnown {
        name: "BLACKHOLE",
        value: 0xFFFF_029A,
        aliases: &[],
        reference: "RFC 7999",
        description: "remotely triggered blackholing: asks the neighbour to discard traffic to this prefix; normally only honoured for more-specific prefixes from authorised customers and combined with NO_EXPORT or NO_ADVERTISE",
    },
    WellKnown {
        name: "NO_EXPORT",
        value: 0xFFFF_FF01,
        aliases: &[],
        reference: "RFC 1997",
        description: "do not advertise outside the local AS (or confederation)",
    },
    WellKnown {
        name: "NO_ADVERTISE",
        value: 0xFFFF_FF02,
        aliases: &[],
        reference: "RFC 1997",
        description: "do not advertise to any BGP peer",
    },
    WellKnown {
        name: "NO_EXPORT_SUBCONFED",
        value: 0xFFFF_FF03,
        aliases: &["local-as"],
        reference: "RFC 1997",
        description: "do not advertise to external peers, including other member ASes of the confederation (Cisco calls it local-AS)",
    },
    WellKnown {
        name: "NOPEER",
        value: 0xFFFF_FF04,
        aliases: &["no-peer"],
        reference: "RFC 3765",
        description: "do not advertise to bilateral peers; an advisory hint for traffic engineering",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> StandardCommunity {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn colon_form() {
        let c = p("65000:100");
        assert_eq!(c.asn(), 65000);
        assert_eq!(c.value(), 100);
        assert_eq!(c.to_u32(), 4_259_840_100);
        assert_eq!(c.to_string(), "65000:100");
        assert_eq!(p(" 0:0 "), StandardCommunity::from_u32(0));
        assert_eq!(p("65535:65535").to_u32(), u32::MAX);
    }

    #[test]
    fn integer_and_hex_forms() {
        assert_eq!(p("4259840100"), p("65000:100"));
        assert_eq!(p("0xfde80064"), p("65000:100"));
        assert_eq!(p("0XFFFF029A"), p("65535:666"));
        assert_eq!(p("0x1"), StandardCommunity::new(0, 1));
        assert_eq!(p("4294967295").to_u32(), u32::MAX);
    }

    #[test]
    fn tuple_form() {
        assert_eq!(p("(65000,100)"), p("65000:100"));
        assert_eq!(p("( 65000 , 100 )"), p("65000:100"));
        assert!("(1,2,3)".parse::<StandardCommunity>().is_err());
    }

    #[test]
    fn well_known_names() {
        assert_eq!(p("no-export").to_string(), "65535:65281");
        assert_eq!(p("NO_EXPORT"), p("65535:65281"));
        assert_eq!(p("no-advertise"), p("65535:65282"));
        assert_eq!(p("NO_EXPORT_SUBCONFED"), p("65535:65283"));
        assert_eq!(p("local-AS"), p("65535:65283"));
        assert_eq!(p("nopeer"), p("65535:65284"));
        assert_eq!(p("no-peer"), p("65535:65284"));
        assert_eq!(p("blackhole"), p("65535:666"));
        assert_eq!(p("graceful-shutdown"), p("65535:0"));
        assert_eq!(p("gshut"), p("65535:0"));
        assert_eq!(p("accept-own"), p("65535:1"));
        assert_eq!(p("llgr-stale"), p("65535:6"));
        assert_eq!(p("NO_LLGR"), p("65535:7"));
        assert_eq!(p("route-filter-v6"), p("65535:5"));
    }

    #[test]
    fn well_known_lookup() {
        assert_eq!(p("65535:666").well_known().unwrap().name, "BLACKHOLE");
        assert_eq!(p("65535:666").well_known().unwrap().reference, "RFC 7999");
        assert!(p("65535:999").well_known().is_none());
        assert!(p("65000:666").well_known().is_none());
        // Every entry has a unique value and resolves by its own name.
        for w in &WELL_KNOWN {
            assert_eq!(WellKnown::from_name(w.name).unwrap().value, w.value);
            assert_eq!(WELL_KNOWN.iter().filter(|o| o.value == w.value).count(), 1);
            assert_eq!(w.community().well_known().unwrap(), w);
        }
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "",
            "65536:1",
            "1:65536",
            "a:b",
            "1:",
            ":1",
            "4294967296",
            "0x123456789",
            "-1:1",
            "1:2:3",
            "no-such-name",
        ] {
            assert!(bad.parse::<StandardCommunity>().is_err(), "{bad:?} parsed");
        }
        let e = "70000:1".parse::<StandardCommunity>().unwrap_err();
        assert!(e.reason().contains("large community"), "{e}");
    }
}
