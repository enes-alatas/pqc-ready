# ADR-0004: Web app: Starlette + Jinja2, server-rendered

- **Status:** accepted
- **Date:** 2026-12-05
- **Decided by:** the maintainer
- **Landed in:** [#71](https://github.com/enes-alatas/pqc-ready/pull/71)

## Context

The web app has to be small, easy to audit, and use the same probe,
grading and report code as the CLI.

## Decision

- **Stack:** Starlette, Jinja2 templates and uvicorn, installed as the
  optional `web` extra. Pages are rendered on the server.
- **No front-end build:** no JavaScript framework, and no third-party
  scripts, styles or fonts.
- **Browser security:** a strict same-origin Content-Security-Policy, with
  no inline script or style.
- **JavaScript:** small same-origin scripts are allowed only as an
  enhancement. The page must still work without them, as the scan
  progress page does ([#80](https://github.com/enes-alatas/pqc-ready/pull/80)).

## Consequences

- Installing the CLI pulls in none of the web dependencies.
- Anything that needs a front-end build, or a script the page can't work
  without, needs a new ADR.
