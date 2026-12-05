# ADR-0006: SSH with only non-default PQ methods is Hybrid partial

- **Status:** accepted
- **Date:** 2026-12-05
- **Decided by:** the maintainer
- **Landed in:** [#52](https://github.com/enes-alatas/pqc-ready/pull/52)

## Context

RFC 10042 defines three ML-KEM hybrids for SSH. Current OpenSSH clients
propose only `mlkem768x25519-sha256` (and sntrup761) by default, so a
server that offers only `mlkem768nistp256-sha256` or
`mlkem1024nistp384-sha384` gives most clients classical key exchange.

## Decision

Such a server is graded **Hybrid partial**, not Ready
([METHODOLOGY §3](../METHODOLOGY.md#3-grades)).

## Consequences

The SSH grade follows what default clients get, as the TLS grade does.
Revisit if OpenSSH's default list changes.
