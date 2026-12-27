use bgpcomm::{Admin, Community, ExtendedCommunity, LargeCommunity, Pattern, StandardCommunity};
use proptest::prelude::*;

proptest! {
    #[test]
    fn standard_roundtrips(v in any::<u32>()) {
        let c = StandardCommunity::from_u32(v);
        prop_assert_eq!(c.to_string().parse::<StandardCommunity>().unwrap(), c);
        prop_assert_eq!(v.to_string().parse::<StandardCommunity>().unwrap(), c);
        let any: Community = c.to_string().parse().unwrap();
        prop_assert_eq!(any, Community::Standard(c));
        prop_assert_eq!(any.to_hex().parse::<Community>().unwrap(), any);
        prop_assert_eq!(any.to_integer().parse::<Community>().unwrap(), any);
    }

    #[test]
    fn extended_any_bytes_roundtrip(b in any::<[u8; 8]>()) {
        let c = ExtendedCommunity::from_bytes(b);
        let any = Community::Extended(c);
        let text = any.to_string();
        prop_assert_eq!(text.parse::<Community>().unwrap(), any, "text {}", text);
        prop_assert_eq!(any.to_hex().parse::<Community>().unwrap(), any);
        prop_assert_eq!(ExtendedCommunity::from_u64(c.to_u64()), c);
    }

    #[test]
    fn route_target_roundtrips(asn in any::<u16>(), v in any::<u32>(), asn4 in any::<u32>(), v16 in any::<u16>(), ip in any::<[u8; 4]>()) {
        for (admin, value) in [
            (Admin::As2(asn), v),
            (Admin::As4(asn4), u32::from(v16)),
            (Admin::Ipv4(ip.into()), u32::from(v16)),
        ] {
            let rt = ExtendedCommunity::route_target(admin, value).unwrap();
            let back: ExtendedCommunity = rt.to_string().parse().unwrap();
            prop_assert_eq!(back, rt);
            prop_assert_eq!(back.decode(), bgpcomm::Decoded::RouteTarget { admin, value });
        }
    }

    #[test]
    fn large_roundtrips(g in any::<u32>(), a in any::<u32>(), b in any::<u32>()) {
        let c = LargeCommunity::new(g, a, b);
        let any = Community::Large(c);
        prop_assert_eq!(any.to_string().parse::<Community>().unwrap(), any);
        prop_assert_eq!(any.to_hex().parse::<Community>().unwrap(), any);
        prop_assert_eq!(format!("large:{c}").parse::<Community>().unwrap(), any);
        prop_assert_eq!(LargeCommunity::from_bytes(c.to_bytes()), c);
    }

    #[test]
    fn range_patterns_agree_with_arithmetic(asn in any::<u16>(), x in any::<u16>(), y in any::<u16>(), v in any::<u16>()) {
        let (lo, hi) = (x.min(y), x.max(y));
        let p = Pattern::parse(&format!("{asn}:{lo}-{hi}")).unwrap();
        let c = Community::Standard(StandardCommunity::new(asn, v));
        prop_assert_eq!(p.matches(c), (lo..=hi).contains(&v));
        let other = Community::Standard(StandardCommunity::new(asn.wrapping_add(1), v));
        prop_assert!(!p.matches(other));
    }

    #[test]
    fn wildcard_large_patterns(g in any::<u32>(), a in any::<u32>(), b in any::<u32>()) {
        let c = Community::Large(LargeCommunity::new(g, a, b));
        prop_assert!(Pattern::parse(&format!("{g}:*:*")).unwrap().matches(c));
        prop_assert!(Pattern::parse(&format!("*:{a}:*")).unwrap().matches(c));
        prop_assert!(Pattern::parse(&format!("*:*:{b}")).unwrap().matches(c));
    }

    #[test]
    fn parsers_never_panic(s in "\\PC{0,40}") {
        let _ = s.parse::<Community>();
        let _ = Pattern::parse(&s);
        let _ = bgpcomm::extract(&s);
    }

    #[test]
    fn extract_finds_embedded_communities(asn in 1u16.., v in 1u16.., noise in "[a-z ]{0,20}") {
        let text = format!("{noise} Community: {asn}:{v} {noise}");
        let found = bgpcomm::extract(&text);
        prop_assert_eq!(found, vec![Community::Standard(StandardCommunity::new(asn, v))]);
    }
}
