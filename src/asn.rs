//! Classification of autonomous system numbers.

use serde::Serialize;

/// The IANA category an autonomous system number belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AsnClass {
    /// Reserved and never valid on the wire as an origin (0, 65535, 65552-131071, 4294967295).
    Reserved,
    /// AS_TRANS (RFC 6793), the 2-octet placeholder for 4-octet ASNs.
    AsTrans,
    /// Reserved for documentation and examples (RFC 5398).
    Documentation,
    /// Private use (RFC 6996).
    Private,
    /// Everything else; assignable to networks by the RIRs.
    Public,
}

impl AsnClass {
    /// Short human readable label.
    pub fn describe(self) -> &'static str {
        match self {
            AsnClass::Reserved => "reserved",
            AsnClass::AsTrans => "AS_TRANS",
            AsnClass::Documentation => "documentation",
            AsnClass::Private => "private use",
            AsnClass::Public => "public",
        }
    }
}

/// AS_TRANS (RFC 6793).
pub const AS_TRANS: u32 = 23456;

/// Classifies an ASN according to the IANA special-purpose AS numbers registry.
pub fn classify_asn(asn: u32) -> AsnClass {
    match asn {
        0 => AsnClass::Reserved,
        AS_TRANS => AsnClass::AsTrans,
        64496..=64511 => AsnClass::Documentation,
        64512..=65534 => AsnClass::Private,
        65535 => AsnClass::Reserved,
        65536..=65551 => AsnClass::Documentation,
        65552..=131_071 => AsnClass::Reserved,
        4_200_000_000..=4_294_967_294 => AsnClass::Private,
        4_294_967_295 => AsnClass::Reserved,
        _ => AsnClass::Public,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert_eq!(classify_asn(0), AsnClass::Reserved);
        assert_eq!(classify_asn(1), AsnClass::Public);
        assert_eq!(classify_asn(23456), AsnClass::AsTrans);
        assert_eq!(classify_asn(64495), AsnClass::Public);
        assert_eq!(classify_asn(64496), AsnClass::Documentation);
        assert_eq!(classify_asn(64511), AsnClass::Documentation);
        assert_eq!(classify_asn(64512), AsnClass::Private);
        assert_eq!(classify_asn(65534), AsnClass::Private);
        assert_eq!(classify_asn(65535), AsnClass::Reserved);
        assert_eq!(classify_asn(65536), AsnClass::Documentation);
        assert_eq!(classify_asn(65551), AsnClass::Documentation);
        assert_eq!(classify_asn(65552), AsnClass::Reserved);
        assert_eq!(classify_asn(131_071), AsnClass::Reserved);
        assert_eq!(classify_asn(131_072), AsnClass::Public);
        assert_eq!(classify_asn(4_199_999_999), AsnClass::Public);
        assert_eq!(classify_asn(4_200_000_000), AsnClass::Private);
        assert_eq!(classify_asn(u32::MAX), AsnClass::Reserved);
        assert_eq!(AsnClass::Private.describe(), "private use");
    }
}
