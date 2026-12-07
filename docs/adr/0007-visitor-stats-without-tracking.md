# ADR-0007: Visitor stats: counted by the app, with no cookies or third parties

- **Status:** accepted
- **Date:** 2026-12-07
- **Decided by:** the maintainer
- **Landed in:** [#176](https://github.com/enes-alatas/pqc-ready/pull/176)

## Context

The maintainer wants to see who visits the live site, where visitors come
from and what they do there. A third-party analytics script such as Google
Analytics would break [ADR-0004](0004-web-stack.md) (no third-party
scripts), contradict the deploy guide's "no visitor logs", and need a
cookie banner in the EU. For a security tool, a tracker is also a bad look.

## Decision

- The app counts visits itself, server-side, and only when the operator
  turns it on (`PQC_READY_STATS_TOKEN`). The operator reads the counts on a
  page whose address holds that token.
- No cookies, no client-side tracking script, no third-party requests.
- No visitor address is written anywhere. Unique visitors come from a hash
  keyed with a random value that is kept in memory only and changes every
  UTC day.
- Only coarse values are stored, as counts per UTC day: page, hour,
  referring host, browser family, operating system, device type, first
  language tag, and scan, download and link-click outcomes.
- Scanned domains are kept for 30 days after their last scan, then deleted.
- A visitor's country is counted when the operator provides DB-IP's
  country file: it is looked up from their address on the server as the
  request arrives, and the address is not stored ([#177](https://github.com/enes-alatas/pqc-ready/issues/177)).

## Consequences

- The counts live in a SQLite file on a volume. The app is still one
  process.
- Anything that stores visitor addresses, links a visitor across days, sets
  a cookie or sends visitor data to a third party needs a new ADR.
