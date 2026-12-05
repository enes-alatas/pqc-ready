# ADR-0001: Record decisions as ADRs

- **Status:** accepted
- **Date:** 2026-12-05
- **Decided by:** the maintainer
- **Landed in:** the PR that closes #85

## Context

[CONVENTIONS](../CONVENTIONS.md) has asked for ADRs from the start, but
none were written. Decisions lived in PR bodies, a README line and chat.
Settled decisions were then proposed again as open work: a PDF export
(ADR-0002) and DNS TXT ownership proof (ADR-0003).

## Decision

- Every decision that constrains future work gets a file in `docs/adr/`,
  numbered in order, from [template.md](template.md), and a row in the
  [index](README.md).
- A new decision starts as **proposed** in its own PR. Merging the PR
  makes it **accepted**. A later ADR can mark it **superseded by
  ADR-XXXX**, and the old file stays.
- An ADR states the decision and links the PR where it landed. When the
  details live in [METHODOLOGY](../METHODOLOGY.md) or another doc, the ADR
  points there instead of copying them.
- Before proposing scope, a plan or a roadmap, contributors and agents read
  the accepted ADRs ([AGENTS.md](../../AGENTS.md)).

## Consequences

- One place answers "did we already decide this?".
- Every decision change is visible as a PR.
- ADR-0002 to ADR-0006 record decisions made before this one, dated when
  they were made.
