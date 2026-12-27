//! Validation: flags reserved, invalid and suspicious communities.

use std::fmt;

use serde::Serialize;

use crate::asn::{classify_asn, AsnClass};
use crate::community::Community;
use crate::extended::{Decoded, ExtendedCommunity};
use crate::large::LargeCommunity;
use crate::standard::StandardCommunity;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing, nothing wrong.
    Info,
    /// Legal on the wire but probably not what was intended.
    Warning,
    /// Reserved or malformed; should be rejected.
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

/// One validation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Severity.
    pub severity: Severity,
    /// Stable machine readable identifier, e.g. `private-asn`.
    pub code: &'static str,
    /// Human readable explanation.
    pub message: String,
}

fn finding(severity: Severity, code: &'static str, message: impl Into<String>) -> Finding {
    Finding {
        severity,
        code,
        message: message.into(),
    }
}

/// Checks a community and returns every finding in the order it was discovered.
pub fn check(c: Community) -> Vec<Finding> {
    match c {
        Community::Standard(s) => check_standard(s),
        Community::Extended(e) => check_extended(e),
        Community::Large(l) => check_large(l),
    }
}

/// The highest severity in a list of findings.
pub fn worst(findings: &[Finding]) -> Option<Severity> {
    findings.iter().map(|f| f.severity).max()
}

fn asn_findings(asn: u32, role: &str, out: &mut Vec<Finding>) {
    match classify_asn(asn) {
        AsnClass::AsTrans => out.push(finding(
            Severity::Warning,
            "as-trans",
            format!("{role} {asn} is AS_TRANS (RFC 6793), a placeholder that identifies no network"),
        )),
        AsnClass::Private => out.push(finding(
            Severity::Warning,
            "private-asn",
            format!("{role} {asn} is a private-use ASN (RFC 6996); its meaning is local to the network that set it"),
        )),
        AsnClass::Documentation => out.push(finding(
            Severity::Info,
            "documentation-asn",
            format!("{role} {asn} is reserved for documentation (RFC 5398) and should not appear in production"),
        )),
        AsnClass::Reserved => out.push(finding(
            Severity::Error,
            "reserved-asn",
            format!("{role} {asn} is a reserved ASN and must not be used"),
        )),
        AsnClass::Public => {}
    }
}

fn check_standard(c: StandardCommunity) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(w) = c.well_known() {
        out.push(finding(
            Severity::Info,
            "well-known",
            format!("well-known community {} ({})", w.name, w.reference),
        ));
        return out;
    }
    match c.asn() {
        0 => out.push(finding(
            Severity::Error,
            "reserved-zero-asn",
            "0:x lies in the range RFC 1997 reserves (0x00000000-0x0000FFFF); some route servers still read 0:<peer-as> as \"do not announce to <peer-as>\", large communities are the standard way to say that",
        )),
        0xffff => out.push(finding(
            Severity::Error,
            "reserved-well-known-range",
            format!(
                "65535:{} is in the RFC 1997 well-known range but is not an assigned well-known community",
                c.value()
            ),
        )),
        asn => asn_findings(asn.into(), "ASN", &mut out),
    }
    out
}

fn check_large(c: LargeCommunity) -> Vec<Finding> {
    let mut out = Vec::new();
    asn_findings(c.global, "global administrator", &mut out);
    out
}

fn check_extended(c: ExtendedCommunity) -> Vec<Finding> {
    let mut out = Vec::new();
    let b = c.to_bytes();
    if c.subtype_info().is_none() {
        out.push(finding(
            Severity::Info,
            "unknown-type",
            format!(
                "type 0x{:02x} sub-type 0x{:02x} is not decoded by this tool",
                c.type_high(),
                c.subtype()
            ),
        ));
    }
    if !c.is_transitive() {
        out.push(finding(
            Severity::Info,
            "non-transitive",
            "non-transitive: not propagated to external peers",
        ));
    }
    let reserved_nonzero = b[2..7].iter().any(|&x| x != 0);
    match c.decode() {
        Decoded::RouteTarget { admin, .. }
        | Decoded::RouteOrigin { admin, .. }
        | Decoded::Redirect { admin, .. } => {
            if let Some(asn) = admin.asn() {
                if classify_asn(asn) == AsnClass::Reserved {
                    out.push(finding(
                        Severity::Warning,
                        "reserved-asn",
                        format!("administrator {asn} is a reserved ASN"),
                    ));
                }
            }
        }
        Decoded::TrafficRateBytes { rate, .. }
        | Decoded::TrafficRatePackets { rate, .. }
        | Decoded::LinkBandwidth {
            bytes_per_second: rate,
            ..
        } if !(rate.is_finite() && rate.is_sign_positive()) => out.push(finding(
            Severity::Error,
            "invalid-rate",
            format!("rate {rate} is not a finite, non-negative number"),
        )),
        Decoded::TrafficAction { .. } if reserved_nonzero || b[7] & !0x03 != 0 => {
            out.push(finding(
                Severity::Warning,
                "reserved-bits",
                "traffic-action has reserved bits set",
            ))
        }
        Decoded::TrafficMarking { .. } if reserved_nonzero || b[7] > 0x3f => out.push(finding(
            Severity::Warning,
            "reserved-bits",
            "traffic-marking has reserved bits set",
        )),
        Decoded::OriginValidation { state } if state > 2 => out.push(finding(
            Severity::Error,
            "invalid-state",
            format!(
                "origin validation state {state} is undefined (0 valid, 1 not found, 2 invalid)"
            ),
        )),
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(text: &str) -> Vec<(Severity, &'static str)> {
        let c: Community = text.parse().unwrap();
        check(c).into_iter().map(|f| (f.severity, f.code)).collect()
    }

    #[test]
    fn standard() {
        assert_eq!(codes("65535:666"), vec![(Severity::Info, "well-known")]);
        assert_eq!(codes("0:666"), vec![(Severity::Error, "reserved-zero-asn")]);
        assert_eq!(
            codes("65535:999"),
            vec![(Severity::Error, "reserved-well-known-range")]
        );
        assert_eq!(codes("23456:1"), vec![(Severity::Warning, "as-trans")]);
        assert_eq!(codes("64512:1"), vec![(Severity::Warning, "private-asn")]);
        assert_eq!(
            codes("64496:1"),
            vec![(Severity::Info, "documentation-asn")]
        );
        assert!(codes("100:1").is_empty());
    }

    #[test]
    fn large() {
        assert!(codes("131072:1:2").is_empty());
        assert_eq!(codes("0:1:2"), vec![(Severity::Error, "reserved-asn")]);
        assert_eq!(
            codes("4294967295:1:2"),
            vec![(Severity::Error, "reserved-asn")]
        );
        assert_eq!(codes("70000:1:2"), vec![(Severity::Error, "reserved-asn")]);
        assert_eq!(
            codes("4200000000:1:2"),
            vec![(Severity::Warning, "private-asn")]
        );
        assert_eq!(
            codes("65551:1:2"),
            vec![(Severity::Info, "documentation-asn")]
        );
    }

    #[test]
    fn extended() {
        assert!(codes("rt:100:1").is_empty());
        assert_eq!(codes("rt:0:1"), vec![(Severity::Warning, "reserved-asn")]);
        assert!(codes("rt:192.0.2.1:1").is_empty());
        assert_eq!(codes("ovs:valid"), vec![(Severity::Info, "non-transitive")]);
        assert_eq!(
            codes("0x4300000000000007"),
            vec![
                (Severity::Info, "non-transitive"),
                (Severity::Error, "invalid-state")
            ]
        );
        assert_eq!(
            codes("0x8006000080000000"),
            vec![(Severity::Error, "invalid-rate")]
        );
        assert_eq!(
            codes("0x8006ffffffffffff"),
            vec![(Severity::Error, "invalid-rate")]
        );
        assert_eq!(
            codes("0x8007000000000010"),
            vec![(Severity::Warning, "reserved-bits")]
        );
        assert_eq!(
            codes("0x80090000000000ff"),
            vec![(Severity::Warning, "reserved-bits")]
        );
        assert_eq!(
            codes("0x3f00000000000000"),
            vec![(Severity::Info, "unknown-type")]
        );
    }

    #[test]
    fn worst_severity() {
        let c: Community = "0x4300000000000007".parse().unwrap();
        assert_eq!(worst(&check(c)), Some(Severity::Error));
        assert_eq!(worst(&[]), None);
        assert_eq!(Severity::Warning.to_string(), "warning");
    }
}
