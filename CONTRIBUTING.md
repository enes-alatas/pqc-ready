# Contributing

pqc-ready is built in the open by its maintainer and two AI loops, Claude
Code agents working under the maintainer's GitHub account: Quanty, the
builder, and Sulley, the QA gate. Each loop signs its comments with its own
name and role: `— Quanty · Builder` or `— Sulley · QA`. A person reviews
and merges every change.

## Reporting a problem

Open an issue with the matching form. A wrong scan result is a bug, so tell
us:

- the endpoint type (TLS or SSH);
- what the report said;
- what you expected, and how you know (for example, the output of
  `openssl s_client -groups X25519MLKEM768 ...`).

Security problems are reported privately, as [SECURITY.md](SECURITY.md)
describes. **Never paste a real credential.** Quote at most its first eight
characters, then `…`.

## Pull requests

You're welcome to open one. Link the issue that explains why; open one
first if there is none. The house rules are in
[docs/CONVENTIONS.md](docs/CONVENTIONS.md): Conventional Commits, atomic
commits, and rebase-merge.

If your change touches a probe or the grading, it needs:

- a test with a recorded fixture;
- a reference to the standard or spec that backs it (an RFC,
  draft, or NIST FIPS). We don't grade on anything we can't cite.

## Development

You need [uv](https://docs.astral.sh/uv/), OpenSSL 3.5+ and, for the SSH
probe, OpenSSH 9.9+. uv installs the right Python (see `.python-version`)
and the dev tools: ruff, mypy and pytest. The scanner itself has no Python
dependencies.

```bash
openssl version              # must say 3.5 or newer
uv sync                      # create .venv with the dev tools
uv run ruff format .         # format
uv run ruff check .          # lint
uv run mypy                  # type-check (strict)
uv run pytest                # tests
```

CI runs the same four checks, and a PR must pass all of them.

The live tests start their own `openssl s_server` and `sshd` on 127.0.0.1.
They are skipped if OpenSSL 3.5+ or OpenSSH 9.9+ (client and server) is not
found. CI sets `PQC_READY_REQUIRE_LIVE=1`, so they can never be skipped
there. Debian 13 (trixie) ships both.

If your tools are elsewhere, point the tests at them:

| Variable | Default |
|---|---|
| `PQC_READY_OPENSSL` | `openssl` |
| `PQC_READY_SSH`, `PQC_READY_SSH_KEYGEN` | `ssh`, `ssh-keygen` |
| `PQC_READY_SSHD` | `sshd` on PATH, else `/usr/sbin/sshd` |
| `PQC_READY_SSHD_SESSION`, `PQC_READY_SSHD_AUTH` | unset (sshd's built-in paths) |

## Releases

How releases are numbered and tagged, and why reports depend on it:
[docs/RELEASING.md](docs/RELEASING.md).
