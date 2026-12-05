# ADR-0002: No PDF export in v1

- **Status:** accepted
- **Date:** 2026-12-04
- **Decided by:** the maintainer
- **Landed in:** [#38](https://github.com/enes-alatas/pqc-ready/pull/38)

## Context

The first brief asked for a one-page PDF evidence pack. Building and
maintaining a print layout costs effort before we know anyone wants it.

## Decision

v1 has no PDF. The report is the web page, with Markdown and JSON
downloads. The Markdown report includes the suggested questionnaire
answers. A printable PDF comes only if users ask for it.

## Consequences

- Don't plan, mock up or advertise a PDF in v1.
- The README roadmap says the same.
- Revisit when users ask for a PDF.
