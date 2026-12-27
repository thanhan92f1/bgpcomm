# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- Parsing of standard (RFC 1997), extended (RFC 4360) and large (RFC 8092)
  communities from `ASN:value`, integer, hex, keyword (`rt:`, `target:`,
  `soo:`, `large:`, flow spec keywords) and BIRD tuple forms.
- All IANA well-known communities, including NOPEER, BLACKHOLE,
  GRACEFUL_SHUTDOWN, ACCEPT_OWN, LLGR_STALE and NO_LLGR, with vendor aliases.
- Decoding of route targets and origins (2-octet AS, 4-octet AS and IPv4
  administrators), flow spec actions (RFC 8955), origin validation state,
  color, encapsulation and link bandwidth.
- `explain`, `validate`, `convert`, `match` and `check-dict` subcommands with
  text and JSON output; extraction of communities from pasted router output.
- Wildcard and range patterns (`65000:*`, `65000:100-199`, `rt:65000:*`) and
  regular expressions.
- TOML/JSON dictionaries mapping communities to network-specific meanings,
  with two clearly labelled examples using documentation ASNs.
- Release binaries for Linux (musl, amd64/arm64), macOS (amd64/arm64) and
  Windows (amd64) with SHA256SUMS.

[Unreleased]: https://github.com/thanhan92f1/bgpcomm/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/bgpcomm/releases/tag/v0.1.0
