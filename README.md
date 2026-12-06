# pqc-ready

**Status: pre-alpha.** The CLI scanner and the web app both work (see
[Usage](#usage) and [Web app](#web-app)).

pqc-ready checks how ready a vendor's public endpoints are for post-quantum
cryptography, then writes a report that the vendor can share with the
organisations and procurement teams that ask about it. You can think of it as
"SSL Labs for post-quantum".

## What it will do (v1)

- Probe **TLS** endpoints to see whether a hybrid post-quantum key exchange
  (for example `X25519MLKEM768`) is offered.
- Probe **SSH** endpoints to see whether a post-quantum key exchange
  (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) is offered.
- Report **certificate** signature algorithms and key sizes.
- Grade each endpoint and explain each finding in plain language, along with
  the fix.
- Show a visual report on the website, with suggested answers to common
  "are you PQ-ready?" questionnaire questions
  ([docs/QUESTIONNAIRE.md](docs/QUESTIONNAIRE.md)), and downloads in Markdown
  (for people and their agents) and JSON.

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
  ([docs/METHODOLOGY.md](docs/METHODOLOGY.md)). It also says
  which ones we can't run from the outside.

## Usage

You need OpenSSL 3.5+ and, for SSH, OpenSSH 9.9+ (Debian 13 ships both).

```sh
uv run pqc-ready scan www.example.com api.example.com:8443
uv run pqc-ready scan --ssh git.example.com          # only hosts you run
uv run pqc-ready scan --json www.example.com > scan.json
uv run pqc-ready scan --md www.example.com > report.md   # findings with fixes
```

Or run it in a container, which includes OpenSSL 3.5 and OpenSSH 10.0 from
Debian 13:

```sh
docker build -t pqc-ready .
docker run --rm pqc-ready scan www.example.com
docker run --rm pqc-ready scan --md www.example.com > report.md
```

Each endpoint gets one grade (Ready, Hybrid partial, Classical only,
No hybrid (pure ML-KEM only), or Could not test) and a sentence that says which observation it came from.
TLS endpoints also list the certificate chain, with flags for weak or
post-quantum keys and signatures.

## Web app

The web app scans TLS and certificates on port 443 of any public domain or
public IP address. It shows the grade, the handshakes we made, the
certificate chain and the suggested questionnaire answers, with Markdown and
JSON downloads. It does not scan SSH
([METHODOLOGY §5](docs/METHODOLOGY.md#5-who-we-scan)). Scans wait in a queue,
each client may run a limited number per hour, and a recent result for the
same target is shown again for a short time instead of a new scan.

Run it locally:

```sh
uv run --extra web uvicorn pqc_ready.web:app   # http://127.0.0.1:8000
```

To run it on a server behind HTTPS, see [docs/DEPLOY.md](docs/DEPLOY.md).

The app serves the methodology and the questionnaire notes itself, at
`/methodology` and `/questionnaire`, and its reports link there. Still
missing before a public launch: links to outside sources should point to
fixed versions, not to branches that change
([#121](https://github.com/enes-alatas/pqc-ready/issues/121)).

## Roadmap

1. Done: methodology (what is checked, how it is graded, what is out of scope)
2. Done: CLI scanner (TLS, SSH, certificate probes) with tests for each probe
3. Done: report in Markdown and JSON, with suggested questionnaire answers
4. Web app: TLS and certificate scans, a visual report, Markdown and JSON
   downloads, and a deploy kit all work. Before a public launch, source links
   must point to fixed versions
   ([#121](https://github.com/enes-alatas/pqc-ready/issues/121)). A
   printable PDF only if users ask for it.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
