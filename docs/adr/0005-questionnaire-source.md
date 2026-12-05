# ADR-0005: Questionnaire: the ASD/CISA/NSA list, quoted verbatim

- **Status:** accepted
- **Date:** 2026-12-04
- **Decided by:** the maintainer
- **Landed in:** [#49](https://github.com/enes-alatas/pqc-ready/pull/49), with our own questions added in
  [#82](https://github.com/enes-alatas/pqc-ready/pull/82)

## Context

Vendors are asked "are you post-quantum ready?" in many forms. Suggested
answers need a public, citable list of questions, and they must never
claim more than the scan saw.

## Decision

As written in [QUESTIONNAIRE.md](../QUESTIONNAIRE.md):

- **Source:** *Post-quantum questions to ask your vendors* (ASD's ACSC with
  CISA and NSA, CC BY 4.0), quoted verbatim.
- **Answers:** a suggested answer states only what the probes observed.
  Questions a scan can't answer get no wording.
- **Our own questions:** questions we write ourselves (X1 onward) are kept
  in a separate, marked section and follow the same rules.

## Consequences

- No questions copied from blogs or vendors.
- A test keeps the code and the document in step.
- A new question source needs a new ADR.
