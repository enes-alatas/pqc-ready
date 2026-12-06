# AGENTS.md

This file orients AI agents working on this repo. `CLAUDE.md` is a symlink
to it.

- Read `docs/CONVENTIONS.md` before committing. The commit and PR rules are
  enforced in review.
- Every change needs an issue that explains why, filed before the PR. An
  issue filed with `gh issue create` or the API carries exactly one type
  label (`--label bug`, `new feature`, `improvement`, `chore` or
  `documentation`), as the forms would add.
- Read the accepted decisions in `docs/adr/` before proposing scope, a plan
  or a roadmap. They are settled. Changing one takes a new ADR, not a
  workaround.
- `docs/METHODOLOGY.md` is the contract for what the scanner checks. Code
  that disagrees with it is a bug. A change to it needs the maintainer's
  sign-off.
- The probes must call real `openssl` (3.5+) and `ssh` binaries and parse
  their output. Don't reimplement handshakes, and don't infer results.
- Never probe a host in tests. Tests run against local `openssl s_server`
  or `sshd` instances, or against recorded output fixtures.
