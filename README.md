# bgpcomm

[![CI](https://github.com/thanhan92f1/bgpcomm/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/bgpcomm/actions/workflows/ci.yml)

`bgpcomm` parses, validates, converts and explains BGP communities. It is a
small command line tool and a Rust library for network operators who look at
`show route` output and need to know what `65535:666`, `target:64496:1`,
`0x8006000000000000` or `64496:4:64511` actually mean.

It understands:

* **Standard communities** (RFC 1997) in `ASN:value`, 32-bit integer, hex and
  BIRD tuple form, plus every IANA well-known community: `NO_EXPORT`,
  `NO_ADVERTISE`, `NO_EXPORT_SUBCONFED` (Cisco `local-AS`), `NOPEER` (RFC 3765),
  `BLACKHOLE` 65535:666 (RFC 7999), `GRACEFUL_SHUTDOWN` 65535:0 (RFC 8326),
  `ACCEPT_OWN` (RFC 7611), `LLGR_STALE` / `NO_LLGR` (RFC 9494) and the
  route-filter values.
* **Extended communities** (RFC 4360): route targets and route origins with
  2-octet AS, 4-octet AS (RFC 5668) and IPv4 administrators; flow spec
  traffic-rate (bytes and packets), traffic-action, redirect and
  traffic-marking (RFC 8955); origin validation state (RFC 8097); color and
  tunnel encapsulation (RFC 9012); link bandwidth. Anything else is shown as
  raw hex with its type and sub-type decoded where known.
* **Large communities** (RFC 8092) `ASN:x:y`, explained with the RFC 8195
  function/parameter convention.

## Install

Download a binary for Linux (static musl, amd64/arm64), macOS (amd64/arm64)
or Windows (amd64) from the
[releases page](https://github.com/thanhan92f1/bgpcomm/releases) and check it
against `SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Or build from source with a recent stable Rust toolchain:

```sh
cargo install --git https://github.com/thanhan92f1/bgpcomm
```

## Usage

### explain

```console
$ bgpcomm explain 65535:666 rt:192.0.2.1:100
65535:666  [standard]
  BLACKHOLE: remotely triggered blackholing: asks the neighbour to discard traffic to this prefix; ...
    asn:                  65535 (reserved)
    value:                666
    integer:              4294902426
    hex:                  0xffff029a
  info: well-known community BLACKHOLE (RFC 7999)
  see: RFC 1997, RFC 7999

rt:192.0.2.1:100  [extended]
  route target 192.0.2.1:100: VRFs that import this target receive the route
    type:                 0x01 (transitive IPv4-address-specific)
    subtype:              0x02 (route target)
    transitive:           yes
    administrator:        192.0.2.1 (IPv4 address)
    local value:          100
    hex:                  0x0102c00002010064
  see: RFC 4360
```

Without arguments `explain` reads stdin and extracts every community it can
find, so you can paste router output straight in. Junos, Cisco IOS/IOS XR,
FRR, Arista and BIRD styles are recognised (`Communities:`,
`target:…`, `RT:…`, `SoO:…`, `large:…`, `(65000,100)`, `(rt, 65000, 1)`, …):

```console
$ pbpaste | bgpcomm explain
$ ssh router 'show route 198.51.100.0/24 detail' | bgpcomm explain --format json
```

### validate

`validate` rejects reserved and malformed values and warns about suspicious
ones. It exits 1 when any community has an error (and with `--strict` also on
warnings), so it can guard policy files in CI.

```console
$ bgpcomm validate 0:666 65535:999 64512:10 64496:1 23456:5
0:666                        error
  error: [reserved-zero-asn] 0:x lies in the range RFC 1997 reserves ...
65535:999                    error
  error: [reserved-well-known-range] 65535:999 is in the RFC 1997 well-known range but is not an assigned well-known community
64512:10                     warning
  warning: [private-asn] ASN 64512 is a private-use ASN (RFC 6996); its meaning is local to the network that set it
64496:1                      ok
  info: [documentation-asn] ASN 64496 is reserved for documentation (RFC 5398) and should not appear in production
23456:5                      warning
  warning: [as-trans] ASN 23456 is AS_TRANS (RFC 6793), a placeholder that identifies no network
```

Finding codes: `reserved-zero-asn`, `reserved-well-known-range`,
`reserved-asn`, `as-trans`, `private-asn`, `documentation-asn`, `well-known`,
`unknown-type`, `non-transitive`, `invalid-rate`, `invalid-state`,
`reserved-bits` and `parse`.

### convert

```console
$ bgpcomm convert 65000:100 no-export rt:65000:100 64496:1:2
standard 65000:100                   4259840100                    0xfde80064
standard 65535:65281                 4294967041                    0xffffff01
extended rt:65000:100                842122827661412               0x0002fde800000064
large    64496:1:2                   1189741205777975535992834     0x0000fbf00000000100000002

$ bgpcomm convert --to hex 65000:100
0xfde80064
$ bgpcomm convert --to text 0x8006000000000000
traffic-rate:0:0
```

`--to text|int|hex|all`. Only standard communities can be parsed back from a
plain integer; the 64- and 96-bit integers are informational.

### match

`match` prints the communities that match a pattern and exits 1 if none do,
like `grep`.

| Pattern | Matches |
|---------|---------|
| `65000:100` | exactly that community (any accepted form) |
| `65000:*` | ASN 65000, any value |
| `*:666` | any ASN, value 666 |
| `65000:100-199` or `65000:100..199` | a value range |
| `64512-65534:*` | any private 16-bit ASN |
| `64496:1:*`, `large:64496:*:*` | large communities |
| `rt:65000:*`, `rt:*:100`, `rt:192.0.2.1:*` | route targets of any administrator width |
| `ro:…`, `soo:…`, `redirect:…` | route origins, flow spec redirects |

```console
$ bgpcomm match '64496:100-199' 64496:100 64496:250 64496:150
64496:100
64496:150
$ ssh router 'show route community-name ...' | bgpcomm match --count 'rt:64496:*'
$ bgpcomm match --regex '^64496:9\d\d$' 64496:901 64496:1901
64496:901
```

Regular expressions are matched against the canonical text form shown by
`convert --to text` and are not anchored.

### Dictionaries

Communities other than the well-known ones only mean something within the
network that defines them. A dictionary maps patterns to those meanings:

```toml
name = "example-as64496"
description = "Fictional transit network (documentation ASN)"

[[community]]
pattern = "64496:100"
meaning = "Learned from a customer"
category = "informational"

[[community]]
pattern = "64496:1000-1999"
meaning = "Learned at site code {2}"

[[community]]
regex = '^64496:300([1-3])$'
meaning = "Prepend AS64496 {1} time(s) when announcing to all peers"
category = "action"
```

Each entry has exactly one of `pattern` or `regex`, a `meaning`, and optional
`category` and `reference`. In `meaning`, `{community}` is the canonical
community; for patterns `{1}`, `{2}`, `{3}` are its fields (ASN and value;
global, local 1 and local 2; administrator and value for route targets), for
regular expressions they are the capture groups. Dictionaries may also be
written as JSON with the same structure (`.json` extension).

```console
$ bgpcomm explain -d examples/dictionaries/example-as64496.toml 64496:1042
64496:1042  [standard]
  value 1042 defined by AS64496; the meaning is set by that network's routing policy
  ...
  meaning (example-as64496) [informational]: Learned at site code 1042
$ bgpcomm check-dict my-network.toml
my-network.toml: ok, 42 entries (my-network)
```

The two files in [`examples/dictionaries`](examples/dictionaries) are
**examples only**: they use documentation ASNs (64496 and 65536, RFC 5398)
and invented policies, one with standard communities and one with large
communities in the RFC 8195 style. No real network's community list is
bundled. Write dictionaries for the networks you peer with from their own
published documentation, and check the licence before sharing them.

### JSON output

Every subcommand accepts `--format json` (or `-f json`) for scripting:

```console
$ bgpcomm -f json explain no-export | jq '.communities[0].summary'
"NO_EXPORT: do not advertise outside the local AS (or confederation)"
```

## Library

```rust
use bgpcomm::{Community, Pattern};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let c: Community = "target:64496:100".parse()?;
    assert_eq!(c.to_string(), "rt:64496:100");
    assert_eq!(c.to_hex(), "0x0002fbf000000064");
    assert!(Pattern::parse("rt:64496:*")?.matches(c));

    let explanation = bgpcomm::explain(c, "target:64496:100", &[]);
    println!("{}", explanation.summary);

    for found in bgpcomm::extract("Communities: 64496:1 no-export") {
        println!("{found}");
    }
    Ok(())
}
```

## Limitations

* The tool works on text. It does not speak BGP, read MRT dumps or decode
  UPDATE messages; feed it router output or values you already have.
* Extraction from free text is heuristic. Tokens that look like clock times
  (`02:03:04`, `12:30:45`) are skipped, which also skips large communities
  whose three fields all have at most two digits. Plain integers and hex are
  never extracted from free text; pass them as arguments.
* Only the extended community types listed above are decoded into fields.
  Others (EVPN, OSPF, MAC mobility, …) are named where known and otherwise
  shown as hex. Text forms for those types are not accepted; use the
  16-digit hex form.
* Vendor text forms differ. `bgpcomm` prints its own canonical form
  (`rt:65000:100`, `ro:…`, `65000L` for a 4-octet AS that fits in 16 bits)
  and accepts the common Junos, Cisco, FRR and BIRD spellings, but not every
  vendor-specific variant.
* Flow spec `traffic-action` follows the RFC 8955 bit layout; some older
  implementations interpreted the terminal bit differently.
* Validation reflects the IANA registries and RFCs at release time.
  Well-known communities assigned later are reported as unassigned.
* Dictionaries support TOML and JSON, not YAML.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT licence](LICENSE-MIT) at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in this
work shall be dual licensed as above, without any additional terms or
conditions.
