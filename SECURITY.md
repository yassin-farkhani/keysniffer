# Security policy

## Supported versions

Only the latest version on the `main` branch receives security fixes.

## Reporting a vulnerability

Please do not open a public issue. Use
[private vulnerability reporting](https://github.com/yassin-farkhani/keysniffer/security/advisories/new)
on GitHub instead, and include:

- the version or commit you are using,
- the steps to reproduce the problem,
- its impact: for example, a secret written to a report without being masked.

Never include real credentials in a report. Replace them with fake values of
the same format.

A secret that Keysniffer does not detect, or a false positive, is not a
vulnerability: open a regular issue for those, also with fake values.
