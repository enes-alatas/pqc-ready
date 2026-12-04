# pqc-ready

**Status: pre-alpha. Nothing to run yet.** This repo is being set up in the open.

pqc-ready checks how ready a vendor's public endpoints are for post-quantum
cryptography, then writes a report that the vendor can hand to customers and
procurement teams. You can think of it as "SSL Labs for post-quantum".

## What it will do (v1)

- Probe **TLS** endpoints to see whether a hybrid post-quantum key exchange
  (for example `X25519MLKEM768`) is offered.
- Probe **SSH** endpoints to see whether a post-quantum key exchange
  (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) is offered.
- Report **certificate** signature algorithms and key sizes.
- Grade each endpoint and explain each finding in plain language, along with
  the fix.
- Export a one-page PDF evidence pack, suggested answers to common
  "are you PQ-ready?" questionnaire questions, and a Markdown version that
  tools and agents can read.

## Principles

- **Only what a browser sees.** TLS and certificate checks work on any
  public domain, because they observe only what every visitor sees. SSH is
  scanned only by the CLI, on hosts you run or are authorised to test. Reports say that
  domain ownership was not verified
  ([METHODOLOGY §5](docs/METHODOLOGY.md#5-who-we-scan)).
- **Real probes, no guessing.** Every result comes from an actual handshake
  made with OpenSSL 3.5+ or OpenSSH. If we could not observe something, the
  report says so.
- **Say what we don't check.** The methodology says which checks we run
  ([docs/METHODOLOGY.md](docs/METHODOLOGY.md), coming next). It also says
  which ones we can't run from the outside.

## Roadmap

1. Methodology: what is checked, how it is graded, and what is out of scope
2. CLI scanner (TLS, SSH, certificate probes) with tests for each probe
3. Report: PDF evidence pack, questionnaire answers, Markdown
4. Web UI: TLS and certificate scan, with PDF and Markdown downloads

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
