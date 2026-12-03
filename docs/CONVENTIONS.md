# Conventions

*A living document. If a rule needs a paragraph of justification, write an
ADR for it instead (`docs/adr/`).*

## Workflow

- **PR-only.** Every change lands through a PR with CI green and a human
  approval. The loop never merges its own work.
- **Rebase and merge only.** Commits land verbatim, with no squash or merge
  commits.
- **Atomic commits.** Each commit is one logical change, is a valid
  Conventional Commit, and passes the tests on its own. Review feedback is
  folded into the commit it belongs to. Don't add "address review" commits.
- **Branches** are named `<type>/<topic>`, for example `feat/tls-probe`.
- **Commits and PR titles** follow
  [Conventional Commits](https://www.conventionalcommits.org):
  `type(scope): summary`.
  - One scope or none. The scope is a package (`scanner`, `report`, `web`),
    a doc, or `adr`.
  - The summary says what is true once the commit lands, in the present
    tense (or, for a `feat`, as a noun phrase). Keep it to about 72
    characters.
  - Don't use closing keywords in commit messages. Only the PR body closes
    issues (`Closes #n`).
- **Issues** are filed through a form, and each carries exactly one type
  label. A feature lists its acceptance scenarios as
  `WHEN <situation> THEN <what is seen>`.
- **One PR, one issue.**
- **gh bodies** (issues, PRs, comments) written by the loop name people
  without an `@` and end with a signature: `— Quanty · Builder`.
- **Decisions** that constrain future work get an ADR in `docs/adr/`
  (`proposed`, then `accepted`, later possibly `superseded by ADR-XXXX`).

## Correctness rules

These rules are specific to this project.

- **Never infer.** A finding is either observed in a real handshake or
  reported as "not observed" or "could not test". It is never guessed from
  a server banner, a version string, or a vendor's claims.
- **Cite it.** Every algorithm name, grade rule, and recommendation in the
  report points to its source (an RFC, an IETF draft, NIST FIPS 203/204/205,
  or the NIST IR 8547 transition timeline).
- **Only verified domains.** No code path probes a host without a verified
  ownership proof, tests included. Tests use local servers.

## Secrets and evidence

- Never write a credential value anywhere: issues, PRs, commits, logs, or
  fixtures. Quote at most eight characters, then `…`.
- Test fixtures use obviously synthetic values and local test servers only.
