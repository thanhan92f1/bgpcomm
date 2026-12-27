//! Pulls communities out of free text such as pasted `show route` output.

use std::sync::OnceLock;

use regex::Regex;

use crate::community::Community;
use crate::extended::is_extended_keyword;
use crate::standard::WellKnown;

fn tuple_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\(\s*[A-Za-z0-9.]+\s*(?:,\s*[A-Za-z0-9.]+\s*){1,2}\)").expect("valid regex")
    })
}

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"[^\s,;\[\]{}()<>|"']+"#).expect("valid regex"))
}

/// Extracts communities from text, in order of first appearance and without duplicates.
///
/// Recognised: `ASN:value` and `ASN:x:y` numbers, keyword forms such as
/// `target:65000:1`, `RT:65000:1`, `SoO:65000:1`, `large:64496:1:2`,
/// well-known names (`no-export`, `NO_EXPORT`, `blackhole`, `local-AS`, …) and
/// BIRD tuples (`(65000,100)`, `(64496, 1, 2)`, `(rt, 65000, 1)`).
///
/// To avoid picking up clock times, numeric fields with a leading zero
/// (`02:03:04`) and three-field values whose fields all have at most two digits
/// (`12:30:45`) are ignored. Plain integers and hex are never extracted; pass
/// those as explicit arguments instead.
///
/// ```
/// let text = "Communities: 64496:100 target:64496:1 no-export";
/// let found: Vec<String> = bgpcomm::extract(text).iter().map(|c| c.to_string()).collect();
/// assert_eq!(found, ["64496:100", "rt:64496:1", "65535:65281"]);
/// ```
pub fn extract(text: &str) -> Vec<Community> {
    let mut found: Vec<(usize, Community)> = Vec::new();
    let mut masked = text.to_string();
    for m in tuple_re().find_iter(text) {
        if let Ok(c) = m.as_str().parse::<Community>() {
            found.push((m.start(), c));
            masked.replace_range(m.range(), &" ".repeat(m.len()));
        }
    }
    for m in token_re().find_iter(&masked) {
        let tok = m.as_str().trim_end_matches(['.', ':']);
        if let Some(c) = token_community(tok) {
            found.push((m.start(), c));
        }
    }
    found.sort_by_key(|&(pos, _)| pos);
    let mut out: Vec<Community> = Vec::new();
    for (_, c) in found {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

fn token_community(tok: &str) -> Option<Community> {
    if tok.len() < 3 {
        return None;
    }
    if let Some((kw, _)) = tok.split_once(':') {
        if kw.eq_ignore_ascii_case("large") || is_extended_keyword(kw) {
            return tok.parse().ok();
        }
    }
    if numeric_colon_form(tok) || WellKnown::from_name(tok).is_some() {
        return tok.parse().ok();
    }
    None
}

fn numeric_colon_form(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split(':').collect();
    if !(2..=3).contains(&parts.len()) {
        return false;
    }
    let numeric = parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 10
            && p.bytes().all(|b| b.is_ascii_digit())
            && !(p.len() > 1 && p.starts_with('0'))
    });
    let looks_like_time = parts.len() == 3 && parts.iter().all(|p| p.len() <= 2);
    numeric && !looks_like_time
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(input: &str) -> Vec<String> {
        extract(input).iter().map(ToString::to_string).collect()
    }

    #[test]
    fn junos_output() {
        let out = "\
198.51.100.0/24 (1 entry, 1 announced)
        *BGP    Preference: 170/-101
                Age: 1d 2:03:04
                AS path: 64497 64498 I
                Communities: 64496:100 64496:2010 target:64496:1 large:64496:1:528 no-export
";
        assert_eq!(
            texts(out),
            [
                "64496:100",
                "64496:2010",
                "rt:64496:1",
                "64496:1:528",
                "65535:65281"
            ]
        );
    }

    #[test]
    fn frr_output() {
        let out = "\
BGP routing table entry for 203.0.113.0/24
  64497 64498
    192.0.2.1 from 192.0.2.1 (192.0.2.1)
      Origin IGP, metric 0, valid, external, best (First path received)
      Community: 64496:100 64496:666 blackhole
      Extended Community: RT:64496:10 SoO:64496:20
      Large Community: 64496:4:64511
      Last update: Mon Dec 28 12:30:45 2026
";
        assert_eq!(
            texts(out),
            [
                "64496:100",
                "64496:666",
                "65535:666",
                "rt:64496:10",
                "ro:64496:20",
                "64496:4:64511"
            ]
        );
    }

    #[test]
    fn bird_output() {
        let out = "\
203.0.113.0/24  unicast [peer1 2026-12-28] * (100) [AS64497i]
\tBGP.as_path: 64497
\tBGP.community: (64496,100) (65535,666)
\tBGP.ext_community: (rt, 64496, 7) (generic, 0x43000000, 0x2)
\tBGP.large_community: (64496, 1, 2)
";
        assert_eq!(
            texts(out),
            [
                "64496:100",
                "65535:666",
                "rt:64496:7",
                "ovs:invalid",
                "64496:1:2"
            ]
        );
    }

    #[test]
    fn deduplicates_and_ignores_noise() {
        assert_eq!(texts("64496:1 64496:1, 64496:1."), ["64496:1"]);
        assert!(texts("00:12:34 12:30:45 2001:db8::1 2001:0db8:1 1.2.3.4 4259840100").is_empty());
        assert!(texts("Origin: IGP color: red").is_empty());
        assert_eq!(texts("[64496:5]"), ["64496:5"]);
        assert_eq!(texts("70000:1"), Vec::<String>::new());
        assert_eq!(texts("ü 64496:5 ü"), ["64496:5"]);
    }
}
