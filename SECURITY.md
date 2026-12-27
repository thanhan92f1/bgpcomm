# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/bgpcomm/security/advisories/new)
rather than in a public issue. Include the version, the input that triggers
the problem and what you expected to happen.

`bgpcomm` only parses text you give it and never opens network connections,
so the most likely issues are crashes or excessive resource use on crafted
input (including dictionary files and regular expressions). You can expect an
initial reply within a week.
