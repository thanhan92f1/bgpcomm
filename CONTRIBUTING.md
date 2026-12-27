# Contributing

Thanks for taking the time to improve `bgpcomm`.

## Development

You need a recent stable Rust toolchain.

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
```

CI runs the same commands on Linux and Windows, cross-builds the macOS
binaries and scans the history with gitleaks. If the formatting check fails,
the job uploads a `rustfmt.patch` artifact you can apply with `git apply`.

## Guidelines

* Keep changes focused and add tests: parser changes need unit tests for the
  new forms and, where possible, a round-trip property in `tests/props.rs`.
* Cite the RFC or IANA registry entry for every new community type or
  well-known value.
* Use documentation resources in examples and tests: ASNs 64496-64511 and
  65536-65551, IPv4 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and IPv6
  2001:db8::/32.
* Do not add third-party networks' community lists to the repository unless
  their licence allows redistribution, and cite the source when it does.
* Update `CHANGELOG.md` under "Unreleased".

## Releases

Maintainers tag `vX.Y.Z` on `main`; the release workflow builds the binaries,
writes `SHA256SUMS` and publishes the release notes from `CHANGELOG.md`.
