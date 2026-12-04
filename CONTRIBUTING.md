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

You're welcome to open one. Please link an issue. The house rules are in
[docs/CONVENTIONS.md](docs/CONVENTIONS.md): Conventional Commits, atomic
commits, and rebase-merge.

If your change touches a probe or the grading, it needs:

- a test with a recorded fixture;
- a reference to the standard or spec that backs it (an RFC,
  draft, or NIST FIPS). We don't grade on anything we can't cite.

## Development

Development needs OpenSSL 3.5+ and OpenSSH 9.9+ on your `PATH`. Setup
instructions will land with the first probe.
