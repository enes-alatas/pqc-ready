# Conventions

*A living document. If a rule needs a paragraph of justification, write an
ADR for it instead (`docs/adr/`).*

## Workflow

- **PR-only.** Every change lands through a PR with CI green and the
  maintainer's approval. Only the maintainer merges.
- **One open PR at a time.** Open the next PR only after the previous one
  is merged or closed. The one exception is a docs-only PR whose files no
  open PR touches.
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
  label: `bug`, `new feature`, `improvement`, `chore` or `documentation`.
  An issue filed outside the forms (`gh issue create`, the API) passes
  that label itself, for example `--label bug`. The `issue-type` workflow
  marks an issue without exactly one type label with `needs-type`. A
  feature lists its acceptance scenarios as
  `WHEN <situation> THEN <what is seen>`.
- **Every change starts with an issue that explains why.** The issue holds
  the rationale: what is wrong or missing, and why it matters. No issue, no
  PR, however small the change. The PR body links it: `Closes #n`, or
  `Part of #n` when the issue needs more than one PR.
- **Decisions** that constrain future work get an ADR in `docs/adr/`
  (`proposed`, then `accepted`, later possibly `superseded by ADR-XXXX`).
  See the [index](adr/README.md) and [ADR-0001](adr/0001-record-decisions-as-adrs.md).

## Correctness rules

These rules are specific to this project.

- **Never infer.** A finding is either observed in a real handshake or
  reported as "not observed" or "could not test". It is never guessed from
  a server banner, a version string, or a vendor's claims.
- **Cite it.** Every algorithm name, grade rule, and recommendation in the
  report points to its source (an RFC, an IETF draft, NIST FIPS 203/204/205,
  or the NIST IR 8547 transition timeline).
- **Scan scope (METHODOLOGY §5).** TLS and certificate probes may target any
  public domain; the web app refuses non-globally-routable addresses. SSH
  is probed only from the CLI, never by the web app. Tests probe only
  local servers on 127.0.0.1, never a host outside the local machine.

## Secrets and evidence

- Never write a credential value anywhere: issues, PRs, commits, logs, or
  fixtures. Quote at most eight characters, then `…`.
- Test fixtures use obviously synthetic values and local test servers only.
- **Visual changes come with screenshots.** A PR that changes how a page
  of the web app looks shows the result in its description: one desktop
  screenshot (1440×900) and one mobile screenshot (390×844) of each page it
  changes. The CLI's text and Markdown output are not pages; their tests
  cover them. Screenshots are made from mock data (`example.test` names,
  made-up results), never from a live scan. Attach them in the PR
  description, or commit them to the `screenshots` branch under
  `pr-<number>/` (the first PR that needs it creates it as an orphan
  branch) and link them there, so `main` never carries images that only one
  PR needed.
