//! Parse, validate, convert and explain BGP communities.
//!
//! * [`StandardCommunity`]: RFC 1997 `ASN:value`, including the IANA well-known
//!   communities (NO_EXPORT, BLACKHOLE, GRACEFUL_SHUTDOWN, …).
//! * [`ExtendedCommunity`]: RFC 4360 route targets and origins (2-octet AS,
//!   4-octet AS and IPv4 administrators), flow spec actions (RFC 8955), origin
//!   validation state, color, encapsulation and raw hex for everything else.
//! * [`LargeCommunity`]: RFC 8092 `ASN:x:y`.
//!
//! [`Community`] parses any of them from text and picks the right kind.
//! [`explain`] describes a community, [`check`] validates it, [`Pattern`]
//! matches wildcards and ranges, [`Dictionary`] adds network-specific meanings
//! and [`extract`] finds communities in pasted router output.
//!
//! ```
//! use bgpcomm::{Community, Pattern, Severity};
//!
//! let c: Community = "65535:666".parse().unwrap();
//! assert_eq!(c.to_hex(), "0xffff029a");
//!
//! let rt: Community = "target:64496:100".parse().unwrap();
//! assert_eq!(rt.to_string(), "rt:64496:100");
//! assert!(Pattern::parse("rt:64496:*").unwrap().matches(rt));
//!
//! let reserved: Community = "0:666".parse().unwrap();
//! assert_eq!(bgpcomm::validate::worst(&bgpcomm::check(reserved)), Some(Severity::Error));
//! ```

#![forbid(unsafe_code)]

mod asn;
mod community;
pub mod dictionary;
mod error;
mod explain;
pub mod extended;
mod extract;
pub mod large;
mod num;
pub mod pattern;
pub mod standard;
pub mod validate;

pub use asn::{classify_asn, AsnClass, AS_TRANS};
pub use community::{Community, Kind};
pub use dictionary::{DictError, DictMatch, Dictionary};
pub use error::ParseError;
pub use explain::{explain, Detail, Explanation};
pub use extended::{Admin, Decoded, ExtendedCommunity};
pub use extract::extract;
pub use large::LargeCommunity;
pub use pattern::{Pattern, PatternError};
pub use standard::{StandardCommunity, WellKnown, WELL_KNOWN};
pub use validate::{check, Finding, Severity};
