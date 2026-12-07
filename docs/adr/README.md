# Architecture decision records

Decisions that constrain future work, one file each. **Accepted ADRs are
settled.** Read them before proposing scope, a plan or a roadmap. To change
one, propose a new ADR that supersedes it; don't silently work around it.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-record-decisions-as-adrs.md) | Record decisions as ADRs | accepted |
| [0002](0002-no-pdf-in-v1.md) | No PDF export in v1 | accepted |
| [0003](0003-no-ownership-proof-for-tls.md) | TLS scans need no ownership proof; SSH only from the CLI | accepted |
| [0004](0004-web-stack.md) | Web app: Starlette + Jinja2, server-rendered | accepted |
| [0005](0005-questionnaire-source.md) | Questionnaire: the ASD/CISA/NSA list, quoted verbatim | accepted |
| [0006](0006-ssh-non-default-pq-is-hybrid-partial.md) | SSH with only non-default PQ methods is Hybrid partial | accepted |
| [0007](0007-visitor-stats-without-tracking.md) | Visitor stats: counted by the app, with no cookies or third parties | accepted |

New ADRs copy [template.md](template.md) and take the next number.
