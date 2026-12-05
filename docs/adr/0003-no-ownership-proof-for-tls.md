# ADR-0003: TLS scans need no ownership proof; SSH only from the CLI

- **Status:** accepted
- **Date:** 2026-12-04
- **Decided by:** the maintainer
- **Landed in:** [#28](https://github.com/enes-alatas/pqc-ready/pull/28), with the address rules extended in
  [#69](https://github.com/enes-alatas/pqc-ready/pull/69)

## Context

The first brief said to scan only domains whose owner proved control
through a DNS TXT record. A TLS scan, though, sees only what every visiting
browser sees.

## Decision

As written in [METHODOLOGY §5](../METHODOLOGY.md#5-who-we-scan):

- TLS and certificates can be scanned for any public domain, from the web
  app and the CLI alike, with no ownership proof.
- The web app connects only to globally routable addresses.
- SSH is scanned only from the CLI, which people run themselves.
- Every report says that domain ownership was not verified.

## Consequences

- No DNS TXT verification flow is needed to launch.
- Reports and pages must keep the "ownership not verified" statement.
- Adding a proof, for example an optional "verified owner" mark, needs a
  new ADR and a §5 change.
