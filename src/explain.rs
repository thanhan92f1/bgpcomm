//! Human readable explanations of communities.

use std::net::Ipv4Addr;

use serde::Serialize;

use crate::asn::classify_asn;
use crate::community::{Community, Kind};
use crate::dictionary::{DictMatch, Dictionary};
use crate::extended::{Admin, Decoded, ExtendedCommunity};
use crate::large::LargeCommunity;
use crate::standard::StandardCommunity;
use crate::validate::{check, Finding};

/// A named piece of a community, such as `asn` or `local value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detail {
    /// Field name.
    pub name: String,
    /// Field value, already formatted.
    pub value: String,
}

/// Everything known about one community.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Explanation {
    /// The text the community was parsed from.
    pub input: String,
    /// Canonical textual form.
    pub community: String,
    /// Family.
    pub kind: Kind,
    /// One-line meaning.
    pub summary: String,
    /// Decoded fields.
    pub details: Vec<Detail>,
    /// Defining documents.
    pub references: Vec<String>,
    /// Meanings from user dictionaries.
    pub meanings: Vec<DictMatch>,
    /// Validation findings.
    pub findings: Vec<Finding>,
}

const BIT_UNITS: [&str; 5] = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];

/// Explains a community, adding meanings from the given dictionaries.
///
/// ```
/// let c = "65535:666".parse().unwrap();
/// let e = bgpcomm::explain(c, "65535:666", &[]);
/// assert!(e.summary.starts_with("BLACKHOLE"));
/// assert!(e.references.contains(&"RFC 7999".to_string()));
/// ```
pub fn explain(c: Community, input: &str, dicts: &[Dictionary]) -> Explanation {
    let mut ex = Explanation {
        input: input.trim().to_string(),
        community: c.to_string(),
        kind: c.kind(),
        summary: String::new(),
        details: Vec::new(),
        references: Vec::new(),
        meanings: dicts.iter().flat_map(|d| d.lookup(c)).collect(),
        findings: check(c),
    };
    match c {
        Community::Standard(s) => standard(s, &mut ex),
        Community::Extended(e) => extended(e, &mut ex),
        Community::Large(l) => large(l, &mut ex),
    }
    detail(&mut ex, "hex", c.to_hex());
    ex
}

fn detail(ex: &mut Explanation, name: &str, value: impl Into<String>) {
    ex.details.push(Detail {
        name: name.to_string(),
        value: value.into(),
    });
}

fn asn_text(asn: u32) -> String {
    format!("{asn} ({})", classify_asn(asn).describe())
}

fn standard(c: StandardCommunity, ex: &mut Explanation) {
    detail(ex, "asn", asn_text(c.asn().into()));
    detail(ex, "value", c.value().to_string());
    detail(ex, "integer", c.to_u32().to_string());
    ex.references.push("RFC 1997".to_string());
    ex.summary = if let Some(w) = c.well_known() {
        if w.reference != "RFC 1997" {
            ex.references.push(w.reference.to_string());
        }
        format!("{}: {}", w.name, w.description)
    } else if c.asn() == 0 {
        "reserved range 0:x (RFC 1997); some route servers use 0:<peer-as> to mean \"do not announce to <peer-as>\"".to_string()
    } else if c.asn() == 0xffff {
        format!(
            "reserved well-known range; 65535:{} is not an assigned well-known community",
            c.value()
        )
    } else {
        format!(
            "value {} defined by AS{}; the meaning is set by that network's routing policy",
            c.value(),
            c.asn()
        )
    };
}

fn large(c: LargeCommunity, ex: &mut Explanation) {
    detail(ex, "global administrator", asn_text(c.global));
    detail(ex, "local data part 1", c.local1.to_string());
    detail(ex, "local data part 2", c.local2.to_string());
    ex.references.push("RFC 8092".to_string());
    ex.references.push("RFC 8195".to_string());
    ex.summary = format!(
        "large community defined by AS{}; by RFC 8195 convention part 1 ({}) selects a function and part 2 ({}) is its parameter",
        c.global, c.local1, c.local2
    );
}

fn admin_details(ex: &mut Explanation, admin: Admin, value: u32) {
    let text = match admin {
        Admin::Ipv4(ip) => format!("{ip} (IPv4 address)"),
        Admin::As2(a) => format!("{} (2-octet AS)", asn_text(a.into())),
        Admin::As4(a) => format!("{} (4-octet AS)", asn_text(a)),
    };
    detail(ex, "administrator", text);
    detail(ex, "local value", value.to_string());
}

fn human_bits(bytes_per_second: f32) -> String {
    let mut v = f64::from(bytes_per_second) * 8.0;
    let mut unit = 0;
    while v >= 1000.0 && unit < BIT_UNITS.len() - 1 {
        v /= 1000.0;
        unit += 1;
    }
    let n = if v.fract() == 0.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.2}")
    };
    format!("{n} {}", BIT_UNITS[unit])
}

fn tunnel_name(t: u16) -> &'static str {
    match t {
        1 => "L2TPv3 over IP",
        2 => "GRE",
        7 => "IP in IP",
        8 => "VXLAN",
        9 => "NVGRE",
        10 => "MPLS",
        11 => "MPLS in GRE",
        12 => "VXLAN GPE",
        13 => "MPLS in UDP",
        _ => "unknown tunnel type",
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

fn extended(c: ExtendedCommunity, ex: &mut Explanation) {
    let info = c.subtype_info();
    detail(
        ex,
        "type",
        format!("0x{:02x} ({})", c.type_high(), c.type_name()),
    );
    let subtype = match info {
        Some((name, _)) => format!("0x{:02x} ({name})", c.subtype()),
        None => format!("0x{:02x}", c.subtype()),
    };
    detail(ex, "subtype", subtype);
    detail(ex, "transitive", yes_no(c.is_transitive()));
    ex.references
        .push(info.map_or("RFC 4360", |(_, r)| r).to_string());
    let summary = match c.decode() {
        Decoded::RouteTarget { admin, value } => {
            admin_details(ex, admin, value);
            format!("route target {admin}:{value}: VRFs that import this target receive the route")
        }
        Decoded::RouteOrigin { admin, value } => {
            admin_details(ex, admin, value);
            format!("route origin (site of origin) {admin}:{value}: identifies the site the route was learned from, used to prevent loops")
        }
        Decoded::Redirect { admin, value } => {
            admin_details(ex, admin, value);
            format!("flow spec: redirect matching traffic to the VRF that imports route target {admin}:{value}")
        }
        Decoded::LinkBandwidth {
            asn,
            bytes_per_second,
        } => {
            detail(ex, "asn", asn_text(asn.into()));
            detail(ex, "bandwidth", format!("{bytes_per_second} bytes/s"));
            format!(
                "link bandwidth {} (used to weight multipath load sharing)",
                human_bits(bytes_per_second)
            )
        }
        Decoded::TrafficRateBytes { asn, rate } => {
            detail(ex, "asn", asn_text(asn.into()));
            detail(ex, "rate", format!("{rate} bytes/s"));
            if rate == 0.0 {
                "flow spec: discard all matching traffic (rate limit 0)".to_string()
            } else {
                format!(
                    "flow spec: rate-limit matching traffic to {}",
                    human_bits(rate)
                )
            }
        }
        Decoded::TrafficRatePackets { asn, rate } => {
            detail(ex, "asn", asn_text(asn.into()));
            detail(ex, "rate", format!("{rate} packets/s"));
            if rate == 0.0 {
                "flow spec: discard all matching traffic (rate limit 0)".to_string()
            } else {
                format!("flow spec: rate-limit matching traffic to {rate} packets/s")
            }
        }
        Decoded::TrafficAction { sample, terminal } => {
            detail(ex, "sample", yes_no(sample));
            detail(ex, "terminal", yes_no(terminal));
            let s = if sample {
                "sample and log matching traffic; "
            } else {
                ""
            };
            let t = if terminal {
                "terminal bit set, so later flow spec rules are still applied"
            } else {
                "terminal bit clear, so evaluation stops at this rule"
            };
            format!("flow spec traffic action: {s}{t}")
        }
        Decoded::TrafficMarking { dscp } => {
            detail(ex, "dscp", dscp.to_string());
            format!("flow spec: re-mark matching traffic with DSCP {dscp}")
        }
        Decoded::OriginValidation { state } => {
            let s = match state {
                0 => "valid",
                1 => "not found",
                2 => "invalid",
                _ => "undefined",
            };
            detail(ex, "state", format!("{state} ({s})"));
            format!("RPKI route origin validation state: {s}")
        }
        Decoded::Color { flags, color } => {
            detail(ex, "flags", format!("0x{flags:04x}"));
            detail(ex, "color", color.to_string());
            format!(
                "color {color}: steers the route onto a tunnel or SR policy with the same color"
            )
        }
        Decoded::Encapsulation { tunnel_type } => {
            let n = tunnel_name(tunnel_type);
            detail(ex, "tunnel type", format!("{tunnel_type} ({n})"));
            format!("tunnel encapsulation: {n}")
        }
        Decoded::Other => {
            generic_details(c, ex);
            match info {
                Some((name, _)) => format!("{name} ({})", c.type_name()),
                None => format!("unrecognised extended community ({})", c.type_name()),
            }
        }
    };
    ex.summary = summary;
}

fn generic_details(c: ExtendedCommunity, ex: &mut Explanation) {
    let b = c.to_bytes();
    match c.type_high() & 0x3f {
        0x00 => {
            detail(
                ex,
                "global administrator",
                asn_text(u16::from_be_bytes([b[2], b[3]]).into()),
            );
            detail(
                ex,
                "local administrator",
                u32::from_be_bytes([b[4], b[5], b[6], b[7]]).to_string(),
            );
        }
        0x01 => {
            detail(
                ex,
                "global administrator",
                Ipv4Addr::new(b[2], b[3], b[4], b[5]).to_string(),
            );
            detail(
                ex,
                "local administrator",
                u16::from_be_bytes([b[6], b[7]]).to_string(),
            );
        }
        0x02 => {
            detail(
                ex,
                "global administrator",
                asn_text(u32::from_be_bytes([b[2], b[3], b[4], b[5]])),
            );
            detail(
                ex,
                "local administrator",
                u16::from_be_bytes([b[6], b[7]]).to_string(),
            );
        }
        _ => {
            let value: String = b[2..].iter().map(|x| format!("{x:02x}")).collect();
            detail(ex, "value", format!("0x{value}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(s: &str) -> Explanation {
        explain(s.parse().unwrap(), s, &[])
    }

    fn get<'a>(e: &'a Explanation, name: &str) -> &'a str {
        &e.details
            .iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .value
    }

    #[test]
    fn well_known() {
        let e = ex("no-export");
        assert_eq!(e.input, "no-export");
        assert_eq!(e.community, "65535:65281");
        assert!(e.summary.starts_with("NO_EXPORT: do not advertise outside"));
        assert_eq!(e.references, ["RFC 1997"]);
        assert_eq!(get(&e, "hex"), "0xffffff01");
        let e = ex("65535:0");
        assert!(e.summary.starts_with("GRACEFUL_SHUTDOWN"));
        assert_eq!(e.references, ["RFC 1997", "RFC 8326"]);
    }

    #[test]
    fn plain_standard() {
        let e = ex("64496:100");
        assert_eq!(get(&e, "asn"), "64496 (documentation)");
        assert_eq!(get(&e, "value"), "100");
        assert!(e.summary.contains("defined by AS64496"));
        assert!(ex("0:64511").summary.starts_with("reserved range 0:x"));
        assert!(ex("65535:12345").summary.contains("not an assigned"));
    }

    #[test]
    fn large_community() {
        let e = ex("4200000000:4:64511");
        assert_eq!(e.kind, Kind::Large);
        assert_eq!(get(&e, "global administrator"), "4200000000 (private use)");
        assert_eq!(get(&e, "local data part 2"), "64511");
        assert_eq!(e.references, ["RFC 8092", "RFC 8195"]);
        assert_eq!(e.findings[0].code, "private-asn");
    }

    #[test]
    fn extended_types() {
        let e = ex("rt:192.0.2.1:100");
        assert_eq!(get(&e, "administrator"), "192.0.2.1 (IPv4 address)");
        assert_eq!(get(&e, "subtype"), "0x02 (route target)");
        assert!(e.summary.starts_with("route target 192.0.2.1:100"));
        let e = ex("rt:4200000000:1");
        assert_eq!(
            get(&e, "administrator"),
            "4200000000 (private use) (4-octet AS)"
        );
        assert_eq!(e.references, ["RFC 5668"]);
        assert!(ex("traffic-rate:64496:0").summary.contains("discard"));
        assert!(ex("traffic-rate:64496:1250000")
            .summary
            .ends_with("10 Mbit/s"));
        assert!(ex("traffic-rate:64496:1000").summary.ends_with("8 kbit/s"));
        assert!(ex("traffic-rate:64496:100").summary.ends_with("800 bit/s"));
        assert!(ex("traffic-rate-packets:1:500")
            .summary
            .contains("500 packets/s"));
        assert!(ex("traffic-action:sample")
            .summary
            .contains("sample and log"));
        assert!(ex("traffic-action:terminal")
            .summary
            .contains("still applied"));
        assert!(ex("traffic-marking:46").summary.contains("DSCP 46"));
        assert!(ex("redirect:64496:9")
            .summary
            .contains("route target 64496:9"));
        assert!(ex("ovs:invalid").summary.ends_with("invalid"));
        assert_eq!(get(&ex("ovs:invalid"), "transitive"), "no");
        assert!(ex("color:7").summary.starts_with("color 7"));
        assert!(ex("encap:8").summary.ends_with("VXLAN"));
        assert!(ex("bandwidth:64496:125000").summary.contains("1 Mbit/s"));
        assert!(ex("ro:64496:1").summary.starts_with("route origin"));
    }

    #[test]
    fn generic_extended() {
        let e = ex("0x0006fbf000000001");
        assert_eq!(get(&e, "global administrator"), "64496 (documentation)");
        assert!(e.summary.starts_with("unrecognised extended community"));
        let e = ex("0x0600000000000001");
        assert!(e.summary.starts_with("MAC mobility"));
        assert_eq!(get(&e, "value"), "0x000000000001");
        assert_eq!(e.references, ["RFC 7432"]);
        let e = ex("0x010bc00002010005");
        assert_eq!(get(&e, "global administrator"), "192.0.2.1");
        let e = ex("0x020500010000000a");
        assert_eq!(get(&e, "local administrator"), "10");
    }

    #[test]
    fn with_dictionary() {
        let d = Dictionary::from_toml(
            "[[community]]\npattern = \"64496:*\"\nmeaning = \"value {2}\"\n",
            "test",
        )
        .unwrap();
        let e = explain("64496:7".parse().unwrap(), "64496:7", &[d]);
        assert_eq!(e.meanings.len(), 1);
        assert_eq!(e.meanings[0].meaning, "value 7");
        assert_eq!(e.meanings[0].dictionary, "test");
    }

    #[test]
    fn units() {
        assert_eq!(human_bits(0.0), "0 bit/s");
        assert_eq!(human_bits(125.0), "1 kbit/s");
        assert_eq!(human_bits(1_000_000.0), "8 Mbit/s");
        assert!(human_bits(1.25e15).ends_with(" Tbit/s"));
        assert_eq!(human_bits(150.0), "1.20 kbit/s");
    }
}
