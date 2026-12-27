//! Extended communities (RFC 4360 and later): 8 bytes with a type, a sub-type
//! and a 6-byte value.
//!
//! Textual forms understood by [`ExtendedCommunity::from_str`]:
//!
//! | Form | Meaning |
//! |------|---------|
//! | `rt:65000:100`, `target:65000:100` | route target, 2-octet AS administrator |
//! | `rt:4200000000:100`, `rt:65000L:100` | route target, 4-octet AS administrator |
//! | `rt:192.0.2.1:100` | route target, IPv4 address administrator |
//! | `ro:…`, `soo:…`, `origin:…` | route origin (site of origin), same administrator forms |
//! | `traffic-rate:AS:BYTES_PER_SECOND` | flow spec traffic-rate-bytes (RFC 8955) |
//! | `traffic-rate-packets:AS:PPS` | flow spec traffic-rate-packets (RFC 8955) |
//! | `traffic-action:sample,terminal` | flow spec traffic-action (`none` for no flags) |
//! | `redirect:65000:100`, `redirect:192.0.2.1:100` | flow spec redirect to VRF |
//! | `traffic-marking:46` | flow spec DSCP re-marking |
//! | `ovs:valid`, `ovs:not-found`, `ovs:invalid` | RPKI origin validation state (RFC 8097) |
//! | `color:100` | color (RFC 9012) |
//! | `encap:8`, `et:8` | tunnel encapsulation type (RFC 9012) |
//! | `bandwidth:AS:BYTES_PER_SECOND` | link bandwidth (draft-ietf-idr-link-bandwidth) |
//! | `(rt, 65000, 100)`, `(ro, …)`, `(generic, 0xHI, 0xLO)` | BIRD tuples |
//! | `0x0002fde800000064` | raw 16-digit hex, any type |

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::error::ParseError;
use crate::num::{dec_in, strip_hex, tuple_parts};

/// Keywords that introduce a textual extended community.
pub(crate) const KEYWORDS: &[&str] = &[
    "rt",
    "target",
    "ro",
    "soo",
    "origin",
    "redirect",
    "bandwidth",
    "link-bandwidth",
    "traffic-rate",
    "traffic-rate-packets",
    "traffic-action",
    "traffic-marking",
    "ovs",
    "validation-state",
    "color",
    "encap",
    "et",
];

/// Whether `kw` (case-insensitive) introduces a textual extended community.
pub(crate) fn is_extended_keyword(kw: &str) -> bool {
    let kw = kw.trim();
    KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(kw))
}

const OVS_NAMES: [&str; 3] = ["valid", "not-found", "invalid"];

/// The administrator ("global administrator") field of AS- and IPv4-specific
/// extended communities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Admin {
    /// Two-octet AS; the local value is 32 bits.
    As2(u16),
    /// Four-octet AS (RFC 5668); the local value is 16 bits.
    As4(u32),
    /// IPv4 address; the local value is 16 bits.
    Ipv4(Ipv4Addr),
}

impl Admin {
    /// The ASN, for AS-specific administrators.
    pub fn asn(self) -> Option<u32> {
        match self {
            Admin::As2(a) => Some(a.into()),
            Admin::As4(a) => Some(a),
            Admin::Ipv4(_) => None,
        }
    }

    /// The administrator without the `L` marker used for small 4-octet ASNs.
    pub fn to_plain_string(self) -> String {
        match self {
            Admin::As2(a) => a.to_string(),
            Admin::As4(a) => a.to_string(),
            Admin::Ipv4(ip) => ip.to_string(),
        }
    }

    fn type_offset(self) -> u8 {
        match self {
            Admin::As2(_) => 0,
            Admin::Ipv4(_) => 1,
            Admin::As4(_) => 2,
        }
    }

    fn max_value(self) -> u32 {
        match self {
            Admin::As2(_) => u32::MAX,
            _ => u32::from(u16::MAX),
        }
    }
}

impl fmt::Display for Admin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Admin::As2(a) => write!(f, "{a}"),
            // A 4-octet AS that would fit in 2 octets gets Junos' `L` suffix so
            // the text form keeps the encoding.
            Admin::As4(a) if a <= 0xffff => write!(f, "{a}L"),
            Admin::As4(a) => write!(f, "{a}"),
            Admin::Ipv4(ip) => write!(f, "{ip}"),
        }
    }
}

/// The structured meaning of an extended community, for the types this crate decodes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Decoded {
    /// Route target (RFC 4360, RFC 5668).
    RouteTarget {
        /// Administrator.
        admin: Admin,
        /// Locally assigned value.
        value: u32,
    },
    /// Route origin, also called site of origin (RFC 4360).
    RouteOrigin {
        /// Administrator.
        admin: Admin,
        /// Locally assigned value.
        value: u32,
    },
    /// Link bandwidth (draft-ietf-idr-link-bandwidth), non-transitive.
    LinkBandwidth {
        /// ASN of the advertising network.
        asn: u16,
        /// Bandwidth in bytes per second.
        bytes_per_second: f32,
    },
    /// Flow spec traffic-rate-bytes (RFC 8955).
    TrafficRateBytes {
        /// Informational ASN.
        asn: u16,
        /// Maximum rate in bytes per second; 0 means discard.
        rate: f32,
    },
    /// Flow spec traffic-rate-packets (RFC 8955).
    TrafficRatePackets {
        /// Informational ASN.
        asn: u16,
        /// Maximum rate in packets per second; 0 means discard.
        rate: f32,
    },
    /// Flow spec traffic-action (RFC 8955).
    TrafficAction {
        /// Sample and log matching traffic.
        sample: bool,
        /// Terminal action bit.
        terminal: bool,
    },
    /// Flow spec redirect to the VRF importing this route target (RFC 8955).
    Redirect {
        /// Administrator of the target.
        admin: Admin,
        /// Local value of the target.
        value: u32,
    },
    /// Flow spec traffic-marking (RFC 8955).
    TrafficMarking {
        /// DSCP value to set.
        dscp: u8,
    },
    /// BGP prefix origin validation state (RFC 8097), non-transitive.
    OriginValidation {
        /// 0 valid, 1 not found, 2 invalid.
        state: u8,
    },
    /// Color (RFC 9012).
    Color {
        /// Flags (the top bits carry the color-only "CO" bits of RFC 9256).
        flags: u16,
        /// Color value.
        color: u32,
    },
    /// Tunnel encapsulation (RFC 9012).
    Encapsulation {
        /// IANA BGP tunnel encapsulation type.
        tunnel_type: u16,
    },
    /// Any other type; inspect the raw bytes.
    Other,
}

/// A BGP extended community (8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtendedCommunity([u8; 8]);

fn rate_ok(r: f32) -> bool {
    r.is_finite() && r.is_sign_positive()
}

impl ExtendedCommunity {
    /// Builds a community from its wire bytes.
    pub const fn from_bytes(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// The wire bytes.
    pub const fn to_bytes(self) -> [u8; 8] {
        self.0
    }

    /// Builds a community from its 64-bit big-endian value.
    pub const fn from_u64(v: u64) -> Self {
        Self(v.to_be_bytes())
    }

    /// The 64-bit big-endian value.
    pub const fn to_u64(self) -> u64 {
        u64::from_be_bytes(self.0)
    }

    /// The high-order type octet.
    pub const fn type_high(self) -> u8 {
        self.0[0]
    }

    /// The sub-type octet.
    pub const fn subtype(self) -> u8 {
        self.0[1]
    }

    /// Whether the community may be propagated across AS boundaries (T bit clear).
    pub const fn is_transitive(self) -> bool {
        self.0[0] & 0x40 == 0
    }

    fn with_admin(base: u8, subtype: u8, admin: Admin, value: u32) -> Option<Self> {
        if value > admin.max_value() {
            return None;
        }
        let mut b = [0u8; 8];
        b[0] = base | admin.type_offset();
        b[1] = subtype;
        match admin {
            Admin::As2(a) => {
                b[2..4].copy_from_slice(&a.to_be_bytes());
                b[4..8].copy_from_slice(&value.to_be_bytes());
            }
            Admin::As4(a) => {
                b[2..6].copy_from_slice(&a.to_be_bytes());
                b[6..8].copy_from_slice(&(value as u16).to_be_bytes());
            }
            Admin::Ipv4(ip) => {
                b[2..6].copy_from_slice(&ip.octets());
                b[6..8].copy_from_slice(&(value as u16).to_be_bytes());
            }
        }
        Some(Self(b))
    }

    fn with_float(t: u8, subtype: u8, asn: u16, v: f32) -> Self {
        let mut b = [0u8; 8];
        b[0] = t;
        b[1] = subtype;
        b[2..4].copy_from_slice(&asn.to_be_bytes());
        b[4..8].copy_from_slice(&v.to_be_bytes());
        Self(b)
    }

    /// A route target. Returns `None` if `value` does not fit the administrator
    /// type (16 bits for 4-octet AS and IPv4 administrators).
    pub fn route_target(admin: Admin, value: u32) -> Option<Self> {
        Self::with_admin(0x00, 0x02, admin, value)
    }

    /// A route origin (site of origin). Same value limits as [`Self::route_target`].
    pub fn route_origin(admin: Admin, value: u32) -> Option<Self> {
        Self::with_admin(0x00, 0x03, admin, value)
    }

    /// A flow spec redirect-to-VRF action. Same value limits as [`Self::route_target`].
    pub fn redirect(admin: Admin, value: u32) -> Option<Self> {
        Self::with_admin(0x80, 0x08, admin, value)
    }

    /// A flow spec traffic-rate-bytes action.
    pub fn traffic_rate_bytes(asn: u16, bytes_per_second: f32) -> Self {
        Self::with_float(0x80, 0x06, asn, bytes_per_second)
    }

    /// A flow spec traffic-rate-packets action.
    pub fn traffic_rate_packets(asn: u16, packets_per_second: f32) -> Self {
        Self::with_float(0x80, 0x0c, asn, packets_per_second)
    }

    /// A link bandwidth community.
    pub fn link_bandwidth(asn: u16, bytes_per_second: f32) -> Self {
        Self::with_float(0x40, 0x04, asn, bytes_per_second)
    }

    /// A flow spec traffic-action.
    pub fn traffic_action(sample: bool, terminal: bool) -> Self {
        let mut b = [0x80, 0x07, 0, 0, 0, 0, 0, 0];
        b[7] = (u8::from(sample) << 1) | u8::from(terminal);
        Self(b)
    }

    /// A flow spec traffic-marking action. `None` if `dscp` is above 63.
    pub fn traffic_marking(dscp: u8) -> Option<Self> {
        (dscp <= 0x3f).then_some(Self([0x80, 0x09, 0, 0, 0, 0, 0, dscp]))
    }

    /// An origin validation state community. `None` if `state` is above 2.
    pub fn origin_validation(state: u8) -> Option<Self> {
        (state <= 2).then_some(Self([0x43, 0x00, 0, 0, 0, 0, 0, state]))
    }

    /// A color community with no flags.
    pub fn color(color: u32) -> Self {
        let mut b = [0x03, 0x0b, 0, 0, 0, 0, 0, 0];
        b[4..8].copy_from_slice(&color.to_be_bytes());
        Self(b)
    }

    /// A tunnel encapsulation community.
    pub fn encapsulation(tunnel_type: u16) -> Self {
        let mut b = [0x03, 0x0c, 0, 0, 0, 0, 0, 0];
        b[6..8].copy_from_slice(&tunnel_type.to_be_bytes());
        Self(b)
    }

    fn admin_value(self) -> (Admin, u32) {
        let b = self.0;
        match b[0] & 0x03 {
            0 => (
                Admin::As2(u16::from_be_bytes([b[2], b[3]])),
                u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            ),
            1 => (
                Admin::Ipv4(Ipv4Addr::new(b[2], b[3], b[4], b[5])),
                u32::from(u16::from_be_bytes([b[6], b[7]])),
            ),
            _ => (
                Admin::As4(u32::from_be_bytes([b[2], b[3], b[4], b[5]])),
                u32::from(u16::from_be_bytes([b[6], b[7]])),
            ),
        }
    }

    /// Decodes the community into its structured meaning.
    pub fn decode(self) -> Decoded {
        let b = self.0;
        let as2 = u16::from_be_bytes([b[2], b[3]]);
        let float = f32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        match (b[0], b[1]) {
            (0x00..=0x02, 0x02) => {
                let (admin, value) = self.admin_value();
                Decoded::RouteTarget { admin, value }
            }
            (0x00..=0x02, 0x03) => {
                let (admin, value) = self.admin_value();
                Decoded::RouteOrigin { admin, value }
            }
            (0x80..=0x82, 0x08) => {
                let (admin, value) = self.admin_value();
                Decoded::Redirect { admin, value }
            }
            (0x40, 0x04) => Decoded::LinkBandwidth {
                asn: as2,
                bytes_per_second: float,
            },
            (0x80, 0x06) => Decoded::TrafficRateBytes {
                asn: as2,
                rate: float,
            },
            (0x80, 0x0c) => Decoded::TrafficRatePackets {
                asn: as2,
                rate: float,
            },
            (0x80, 0x07) => Decoded::TrafficAction {
                sample: b[7] & 0x02 != 0,
                terminal: b[7] & 0x01 != 0,
            },
            (0x80, 0x09) => Decoded::TrafficMarking { dscp: b[7] & 0x3f },
            (0x43, 0x00) => Decoded::OriginValidation { state: b[7] },
            (0x03, 0x0b) => Decoded::Color {
                flags: as2,
                color: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            },
            (0x03, 0x0c) => Decoded::Encapsulation {
                tunnel_type: u16::from_be_bytes([b[6], b[7]]),
            },
            _ => Decoded::Other,
        }
    }

    /// A human readable name of the type octet.
    pub fn type_name(self) -> &'static str {
        match self.0[0] {
            0x00 => "transitive two-octet AS-specific",
            0x01 => "transitive IPv4-address-specific",
            0x02 => "transitive four-octet AS-specific",
            0x03 => "transitive opaque",
            0x06 => "EVPN",
            0x40 => "non-transitive two-octet AS-specific",
            0x41 => "non-transitive IPv4-address-specific",
            0x42 => "non-transitive four-octet AS-specific",
            0x43 => "non-transitive opaque",
            0x80 => "generic transitive experimental (two-octet AS)",
            0x81 => "generic transitive experimental (IPv4 address)",
            0x82 => "generic transitive experimental (four-octet AS)",
            t if t & 0x40 == 0 => "unknown transitive type",
            _ => "unknown non-transitive type",
        }
    }

    /// The sub-type name and defining document, for type/sub-type pairs this crate knows.
    pub fn subtype_info(self) -> Option<(&'static str, &'static str)> {
        Some(match (self.0[0], self.0[1]) {
            (0x02, 0x02) => ("route target", "RFC 5668"),
            (0x00 | 0x01, 0x02) => ("route target", "RFC 4360"),
            (0x02, 0x03) => ("route origin", "RFC 5668"),
            (0x00 | 0x01, 0x03) => ("route origin", "RFC 4360"),
            (0x00..=0x02, 0x05) => ("OSPF domain identifier", "RFC 4577"),
            (0x00 | 0x02, 0x08) => ("BGP data collection", "RFC 4384"),
            (0x00 | 0x02, 0x09) => ("source AS", "RFC 6514"),
            (0x00 | 0x01, 0x0a) => ("L2VPN identifier", "RFC 6074"),
            (0x01, 0x07) => ("OSPF router ID", "RFC 4577"),
            (0x01, 0x0b) => ("VRF route import", "RFC 6514"),
            (0x03, 0x06) => ("OSPF route type", "RFC 4577"),
            (0x03, 0x0b) => ("color", "RFC 9012"),
            (0x03, 0x0c) => ("encapsulation", "RFC 9012"),
            (0x06, 0x00) => ("MAC mobility", "RFC 7432"),
            (0x06, 0x01) => ("ESI label", "RFC 7432"),
            (0x06, 0x02) => ("ES-import route target", "RFC 7432"),
            (0x06, 0x03) => ("EVPN router's MAC", "RFC 9135"),
            (0x40, 0x04) => ("link bandwidth", "draft-ietf-idr-link-bandwidth"),
            (0x43, 0x00) => ("origin validation state", "RFC 8097"),
            (0x80, 0x06) => ("flow spec traffic-rate-bytes", "RFC 8955"),
            (0x80, 0x07) => ("flow spec traffic-action", "RFC 8955"),
            (0x80..=0x82, 0x08) => ("flow spec redirect", "RFC 8955"),
            (0x80, 0x09) => ("flow spec traffic-marking", "RFC 8955"),
            (0x80, 0x0c) => ("flow spec traffic-rate-packets", "RFC 8955"),
            _ => return None,
        })
    }

    /// The canonical textual form, when one exists that round-trips exactly.
    fn text_form(self) -> Option<String> {
        let b = self.0;
        let zero = |r: std::ops::Range<usize>| b[r].iter().all(|&x| x == 0);
        match self.decode() {
            Decoded::RouteTarget { admin, value } => Some(format!("rt:{admin}:{value}")),
            Decoded::RouteOrigin { admin, value } => Some(format!("ro:{admin}:{value}")),
            Decoded::Redirect { admin, value } => Some(format!("redirect:{admin}:{value}")),
            Decoded::LinkBandwidth {
                asn,
                bytes_per_second,
            } if rate_ok(bytes_per_second) => Some(format!("bandwidth:{asn}:{bytes_per_second}")),
            Decoded::TrafficRateBytes { asn, rate } if rate_ok(rate) => {
                Some(format!("traffic-rate:{asn}:{rate}"))
            }
            Decoded::TrafficRatePackets { asn, rate } if rate_ok(rate) => {
                Some(format!("traffic-rate-packets:{asn}:{rate}"))
            }
            Decoded::TrafficAction { sample, terminal } if zero(2..7) && b[7] & !0x03 == 0 => {
                let mut flags = Vec::new();
                if sample {
                    flags.push("sample");
                }
                if terminal {
                    flags.push("terminal");
                }
                if flags.is_empty() {
                    flags.push("none");
                }
                Some(format!("traffic-action:{}", flags.join(",")))
            }
            Decoded::TrafficMarking { dscp } if zero(2..7) && b[7] <= 0x3f => {
                Some(format!("traffic-marking:{dscp}"))
            }
            Decoded::OriginValidation { state } if zero(2..7) && state <= 2 => {
                Some(format!("ovs:{}", OVS_NAMES[usize::from(state)]))
            }
            Decoded::Color { flags: 0, color } => Some(format!("color:{color}")),
            Decoded::Encapsulation { tunnel_type } if zero(2..6) => {
                Some(format!("encap:{tunnel_type}"))
            }
            _ => None,
        }
    }
}

impl From<ExtendedCommunity> for u64 {
    fn from(c: ExtendedCommunity) -> u64 {
        c.to_u64()
    }
}

impl fmt::Display for ExtendedCommunity {
    /// Writes the textual form, or 16-digit hex when the type has no exact text form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.text_form() {
            Some(s) => f.write_str(&s),
            None => write!(f, "0x{:016x}", self.to_u64()),
        }
    }
}

impl FromStr for ExtendedCommunity {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let t = s.trim();
        if let Some(h) = strip_hex(t) {
            if h.len() != 16 {
                return Err(ParseError::new(
                    s,
                    "the hex form of an extended community has exactly 16 digits",
                ));
            }
            return u64::from_str_radix(h, 16)
                .map(Self::from_u64)
                .map_err(|e| ParseError::new(s, e.to_string()));
        }
        if let Some(parts) = tuple_parts(t) {
            return parse_tuple(s, &parts);
        }
        let Some((kw, rest)) = t.split_once(':') else {
            return Err(ParseError::new(
                s,
                "expected keyword:fields (e.g. rt:65000:100), a BIRD tuple or 16-digit 0xHEX",
            ));
        };
        parse_keyword(s, &kw.trim().to_ascii_lowercase(), rest)
    }
}

fn parse_keyword(input: &str, kw: &str, rest: &str) -> Result<ExtendedCommunity, ParseError> {
    let parts: Vec<&str> = rest.split(':').map(str::trim).collect();
    let want = |n: usize| -> Result<(), ParseError> {
        if parts.len() == n {
            Ok(())
        } else {
            Err(ParseError::new(
                input,
                format!("{kw} expects {n} field(s) after the keyword"),
            ))
        }
    };
    match kw {
        "rt" | "target" => {
            want(2)?;
            admin_value(input, parts[0], parts[1], ExtendedCommunity::route_target)
        }
        "ro" | "soo" | "origin" => {
            want(2)?;
            admin_value(input, parts[0], parts[1], ExtendedCommunity::route_origin)
        }
        "redirect" => {
            want(2)?;
            admin_value(input, parts[0], parts[1], ExtendedCommunity::redirect)
        }
        "bandwidth" | "link-bandwidth" => {
            want(2)?;
            let (asn, rate) = as_rate(input, parts[0], parts[1])?;
            Ok(ExtendedCommunity::link_bandwidth(asn, rate))
        }
        "traffic-rate" => {
            want(2)?;
            let (asn, rate) = as_rate(input, parts[0], parts[1])?;
            Ok(ExtendedCommunity::traffic_rate_bytes(asn, rate))
        }
        "traffic-rate-packets" => {
            want(2)?;
            let (asn, rate) = as_rate(input, parts[0], parts[1])?;
            Ok(ExtendedCommunity::traffic_rate_packets(asn, rate))
        }
        "traffic-action" => {
            want(1)?;
            let (mut sample, mut terminal) = (false, false);
            for flag in parts[0].split(',').map(str::trim) {
                match flag.to_ascii_lowercase().as_str() {
                    "sample" => sample = true,
                    "terminal" => terminal = true,
                    "none" | "" => {}
                    other => {
                        let msg = format!("unknown traffic-action flag {other:?}");
                        return Err(ParseError::new(
                            input,
                            msg + " (use sample, terminal or none)",
                        ));
                    }
                }
            }
            Ok(ExtendedCommunity::traffic_action(sample, terminal))
        }
        "traffic-marking" => {
            want(1)?;
            let dscp = dec_in(input, parts[0], "DSCP", 63)?;
            ExtendedCommunity::traffic_marking(dscp as u8)
                .ok_or_else(|| ParseError::new(input, "DSCP must be 0-63"))
        }
        "ovs" | "validation-state" => {
            want(1)?;
            let state = match parts[0].to_ascii_lowercase().as_str() {
                "valid" => 0,
                "not-found" | "notfound" | "unknown" => 1,
                "invalid" => 2,
                other => {
                    let msg = format!("unknown validation state {other:?}");
                    return Err(ParseError::new(
                        input,
                        msg + " (use valid, not-found or invalid)",
                    ));
                }
            };
            ExtendedCommunity::origin_validation(state)
                .ok_or_else(|| ParseError::new(input, "invalid validation state"))
        }
        "color" => {
            want(1)?;
            let c = dec_in(input, parts[0], "color", u64::from(u32::MAX))?;
            Ok(ExtendedCommunity::color(c as u32))
        }
        "encap" | "et" => {
            want(1)?;
            let t = dec_in(input, parts[0], "tunnel type", 0xffff)?;
            Ok(ExtendedCommunity::encapsulation(t as u16))
        }
        _ => Err(ParseError::new(
            input,
            format!("unknown extended community keyword {kw:?}"),
        )),
    }
}

fn parse_admin(input: &str, s: &str) -> Result<Admin, ParseError> {
    if s.contains('.') {
        return s
            .parse::<Ipv4Addr>()
            .map(Admin::Ipv4)
            .map_err(|_| ParseError::new(input, format!("{s:?} is not an IPv4 address")));
    }
    if let Some(n) = s.strip_suffix(['L', 'l']) {
        return dec_in(input, n, "4-octet ASN", u64::from(u32::MAX)).map(|v| Admin::As4(v as u32));
    }
    let v = dec_in(input, s, "ASN", u64::from(u32::MAX))?;
    Ok(if v <= 0xffff {
        Admin::As2(v as u16)
    } else {
        Admin::As4(v as u32)
    })
}

fn admin_value(
    input: &str,
    admin: &str,
    value: &str,
    build: fn(Admin, u32) -> Option<ExtendedCommunity>,
) -> Result<ExtendedCommunity, ParseError> {
    let admin = parse_admin(input, admin)?;
    let max = u64::from(admin.max_value());
    let what = if matches!(admin, Admin::As2(_)) {
        "local value"
    } else {
        "local value (16 bits with a 4-octet AS or IPv4 administrator)"
    };
    let v = dec_in(input, value, what, max)?;
    build(admin, v as u32).ok_or_else(|| ParseError::new(input, "local value out of range"))
}

fn as_rate(input: &str, asn: &str, rate: &str) -> Result<(u16, f32), ParseError> {
    let a = dec_in(input, asn, "ASN", 0xffff)? as u16;
    let r: f32 = rate
        .parse()
        .map_err(|_| ParseError::new(input, format!("rate {rate:?} is not a number")))?;
    if !rate_ok(r) {
        return Err(ParseError::new(
            input,
            "rate must be a finite, non-negative number",
        ));
    }
    Ok((a, r))
}

fn num32(input: &str, s: &str) -> Result<u32, ParseError> {
    match strip_hex(s) {
        Some(h) if h.len() <= 8 => {
            u32::from_str_radix(h, 16).map_err(|e| ParseError::new(input, e.to_string()))
        }
        Some(_) => Err(ParseError::new(
            input,
            format!("{s} does not fit in 32 bits"),
        )),
        None => dec_in(input, s, "number", u64::from(u32::MAX)).map(|v| v as u32),
    }
}

fn parse_tuple(input: &str, parts: &[&str]) -> Result<ExtendedCommunity, ParseError> {
    if parts.len() != 3 {
        return Err(ParseError::new(
            input,
            "an extended community tuple has three elements, e.g. (rt, 65000, 100)",
        ));
    }
    match parts[0].to_ascii_lowercase().as_str() {
        "rt" => admin_value(input, parts[1], parts[2], ExtendedCommunity::route_target),
        "ro" | "soo" => admin_value(input, parts[1], parts[2], ExtendedCommunity::route_origin),
        "generic" => {
            let hi = num32(input, parts[1])?;
            let lo = num32(input, parts[2])?;
            Ok(ExtendedCommunity::from_u64(
                (u64::from(hi) << 32) | u64::from(lo),
            ))
        }
        other => Err(ParseError::new(
            input,
            format!("unknown tuple kind {other:?} (use rt, ro or generic)"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> ExtendedCommunity {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn hex(c: ExtendedCommunity) -> String {
        format!("0x{:016x}", c.to_u64())
    }

    #[test]
    fn route_targets() {
        assert_eq!(hex(p("rt:65000:100")), "0x0002fde800000064");
        assert_eq!(hex(p("target:65000:100")), "0x0002fde800000064");
        assert_eq!(hex(p("RT:65000:4294967295")), "0x0002fde8ffffffff");
        assert_eq!(hex(p("rt:192.0.2.1:100")), "0x0102c00002010064");
        assert_eq!(hex(p("rt:4200000000:1")), "0x0202fa56ea000001");
        assert_eq!(
            hex(p("rt:64496L:1")),
            "0x0202 0000fbf00001".replace(' ', "")
        );
        assert_eq!(p("rt:65000:100").to_string(), "rt:65000:100");
        assert_eq!(p("rt:64496L:1").to_string(), "rt:64496L:1");
        assert_eq!(p("rt:4200000000:1").to_string(), "rt:4200000000:1");
        assert_eq!(p("rt:192.0.2.1:7").to_string(), "rt:192.0.2.1:7");
        assert_eq!(
            p("rt:65000:100").decode(),
            Decoded::RouteTarget {
                admin: Admin::As2(65000),
                value: 100
            }
        );
        assert_eq!(p("(rt, 65000, 100)"), p("rt:65000:100"));
        assert_eq!(p("(rt, 192.0.2.1, 100)"), p("rt:192.0.2.1:100"));
    }

    #[test]
    fn route_origins() {
        assert_eq!(hex(p("ro:65000:1")), "0x0003fde800000001");
        assert_eq!(p("soo:65000:1"), p("ro:65000:1"));
        assert_eq!(p("origin:65000:1"), p("ro:65000:1"));
        assert_eq!(p("(ro, 65000, 1)"), p("ro:65000:1"));
        assert_eq!(
            hex(p("ro:198.51.100.7:9")),
            "0x0103c6336407 0009".replace(' ', "")
        );
        assert_eq!(p("SoO:65000:1").to_string(), "ro:65000:1");
    }

    #[test]
    fn value_limits_depend_on_admin() {
        assert!("rt:4200000000:65536".parse::<ExtendedCommunity>().is_err());
        assert!("rt:192.0.2.1:65536".parse::<ExtendedCommunity>().is_err());
        assert!("rt:65000:4294967296".parse::<ExtendedCommunity>().is_err());
        assert!("rt:4294967296:1".parse::<ExtendedCommunity>().is_err());
        assert!("rt:192.0.2.256:1".parse::<ExtendedCommunity>().is_err());
        assert!(ExtendedCommunity::route_target(Admin::As4(1), 65536).is_none());
        assert!(ExtendedCommunity::route_target(Admin::As2(1), u32::MAX).is_some());
    }

    #[test]
    fn flowspec() {
        assert_eq!(hex(p("traffic-rate:0:0")), "0x8006000000000000");
        assert_eq!(hex(p("traffic-rate:64496:1250000")), "0x8006fbf049989680");
        assert_eq!(
            p("traffic-rate:64496:1250000").to_string(),
            "traffic-rate:64496:1250000"
        );
        assert_eq!(
            p("traffic-rate-packets:1:100").decode(),
            Decoded::TrafficRatePackets {
                asn: 1,
                rate: 100.0
            }
        );
        assert!(hex(p("traffic-rate-packets:1:100")).starts_with("0x800c"));
        assert_eq!(
            hex(p("traffic-action:sample,terminal")),
            "0x8007000000000003"
        );
        assert_eq!(hex(p("traffic-action:terminal")), "0x8007000000000001");
        assert_eq!(p("traffic-action:none").to_string(), "traffic-action:none");
        assert_eq!(
            p("traffic-action:terminal,sample").to_string(),
            "traffic-action:sample,terminal"
        );
        assert_eq!(hex(p("redirect:64496:100")), "0x8008fbf000000064");
        assert_eq!(hex(p("redirect:192.0.2.1:100")), "0x8108c00002010064");
        assert_eq!(hex(p("redirect:4200000000:5")), "0x8208fa56ea000005");
        assert_eq!(hex(p("traffic-marking:46")), "0x800900000000002e");
        assert_eq!(p("0x800900000000002e").to_string(), "traffic-marking:46");
        assert!("traffic-marking:64".parse::<ExtendedCommunity>().is_err());
        assert!("traffic-rate:1:-5".parse::<ExtendedCommunity>().is_err());
        assert!("traffic-rate:1:NaN".parse::<ExtendedCommunity>().is_err());
        assert!("traffic-rate:1:inf".parse::<ExtendedCommunity>().is_err());
        assert!("traffic-action:drop".parse::<ExtendedCommunity>().is_err());
    }

    #[test]
    fn opaque_and_others() {
        assert_eq!(hex(p("ovs:invalid")), "0x4300000000000002");
        assert_eq!(p("0x4300000000000000").to_string(), "ovs:valid");
        assert_eq!(p("validation-state:not-found").to_string(), "ovs:not-found");
        assert_eq!(hex(p("color:100")), "0x030b000000000064");
        assert_eq!(hex(p("encap:8")), "0x030c000000000008");
        assert_eq!(p("ET:8"), p("encap:8"));
        assert_eq!(hex(p("bandwidth:64496:125000")), "0x4004fbf047f42400");
        assert!(!p("bandwidth:64496:125000").is_transitive());
        assert!(p("rt:1:1").is_transitive());
    }

    #[test]
    fn raw_hex_and_generic() {
        let c = p("0x0600000000000001");
        assert_eq!(c.decode(), Decoded::Other);
        assert_eq!(c.to_string(), "0x0600000000000001");
        assert_eq!(c.subtype_info(), Some(("MAC mobility", "RFC 7432")));
        assert_eq!(p("(generic, 0x43000000, 0x2)").to_string(), "ovs:invalid");
        assert_eq!(p("(generic, 2, 100)"), p("0x0000000200000064"));
        // Color with flags set has no textual form.
        assert_eq!(p("0x030b400000000064").to_string(), "0x030b400000000064");
        // Unknown traffic-action bits fall back to hex.
        assert_eq!(p("0x8007000000000004").to_string(), "0x8007000000000004");
    }

    #[test]
    fn names() {
        assert_eq!(p("rt:1:1").type_name(), "transitive two-octet AS-specific");
        assert_eq!(
            p("rt:1:1").subtype_info(),
            Some(("route target", "RFC 4360"))
        );
        assert_eq!(
            p("rt:70000:1").subtype_info(),
            Some(("route target", "RFC 5668"))
        );
        assert_eq!(p("ovs:valid").type_name(), "non-transitive opaque");
        assert_eq!(
            p("0x7f00000000000000").type_name(),
            "unknown non-transitive type"
        );
        assert_eq!(
            p("0x3f00000000000000").type_name(),
            "unknown transitive type"
        );
        assert!(p("0x3f00000000000000").subtype_info().is_none());
        assert!(is_extended_keyword("RT"));
        assert!(!is_extended_keyword("large"));
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "",
            "rt",
            "rt:1",
            "rt:1:2:3",
            "rt:x:1",
            "foo:1:1",
            "0x0002fde80000006",
            "0x0002fde8000000640",
            "(rt, 1)",
            "(xx, 1, 2)",
            "(generic, 0x123456789, 1)",
            "color:-1",
            "ovs:maybe",
        ] {
            assert!(bad.parse::<ExtendedCommunity>().is_err(), "{bad:?} parsed");
        }
    }
}
