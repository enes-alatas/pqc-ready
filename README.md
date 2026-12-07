<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo-light.svg" alt="" width="56" height="56">
  </picture>
  <br>
  pqc-ready
</h1>

<p align="center">
  <a href="https://github.com/enes-alatas/pqc-ready/actions/workflows/ci.yml"><img src="https://github.com/enes-alatas/pqc-ready/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License: Apache 2.0"></a>
  <img src="https://img.shields.io/badge/status-pre--1.0-orange" alt="Status: pre-1.0">
</p>

<p align="center"><strong>How ready are your endpoints for post-quantum cryptography?</strong></p>

<p align="center">pqc-ready is a free, open-source scanner for TLS and SSH endpoints. Think SSL Labs for post-quantum key exchange, with shareable reports and suggested answers to security questionnaires.</p>

<p align="center">
  <a href="https://pqcready.alatas.dev"><strong>See it live at pqcready.alatas.dev</strong></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/METHODOLOGY.md">Methodology</a> ·
  <a href="#lets-build-this-together">Contribute</a>
</p>

<p align="center">
  <img src="docs/assets/report-ready.png" alt="Example TLS readiness report using synthetic test data">
</p>

<p align="center"><em>Example web report using test data.</em></p>

## Why pqc-ready?

Quantum computing and advances in AI-assisted cryptanalysis make preparing for changes in cryptography increasingly important. We want a shared, open place to understand where we stand, identify gaps and work on readiness together.

## Quick start

Clone the repository and run from its root:

```sh
docker build -t pqc-ready .
docker run --rm pqc-ready scan www.example.com
```

Or use the CLI directly with Python, uv, OpenSSL 3.5+ and, for SSH, OpenSSH 9.9+:

```sh
uv run pqc-ready scan www.example.com
uv run pqc-ready scan --md www.example.com > report.md
uv run pqc-ready scan --json www.example.com > scan.json
uv run pqc-ready scan --ssh git.example.com
```

Only scan SSH hosts you operate or are authorised to test.

**Prefer a web interface?** Start the local TLS scanner at http://127.0.0.1:8000:

```sh
uv run --extra web uvicorn pqc_ready.web:app
```

## What it checks

<div align="center">
  <table>
    <thead>
      <tr><th align="center">Check</th><th align="left">What you get</th></tr>
    </thead>
    <tbody>
      <tr><td align="center">TLS</td><td>Observed hybrid and pure ML-KEM key exchange negotiation</td></tr>
      <tr><td align="center">SSH (CLI only)</td><td>Advertised post-quantum key exchange and host key algorithms</td></tr>
      <tr><td align="center">Certificates</td><td>Public key types, sizes, signature algorithms and selected weakness flags</td></tr>
      <tr><td align="center">Reports</td><td>Endpoint grades, observations, suggested fixes and questionnaire answers in Markdown and JSON</td></tr>
    </tbody>
  </table>
</div>

Endpoints receive a grade with its supporting observation, including a distinct **No hybrid (pure ML-KEM only)** grade when pure ML-KEM is observed but no tested hybrid is accepted.

TLS probes use real OpenSSL handshakes; SSH probes read the server's advertised algorithms without completing key exchange. See the [methodology](docs/METHODOLOGY.md) for grading rules and references.

**Know the limits:** a scan is a snapshot of what the servers at each endpoint's addresses answered, not an organisation-wide assessment or certification. It does not establish the readiness of internal services, origin servers, stored data or your clients. A Ready grade concerns key exchange, not authentication.

## Let's build this together

pqc-ready is **pre-1.0**, and contributions are welcome. You don't need to be a cryptographer to help. Try it on your endpoints, report incorrect or confusing results, contribute test cases, challenge the methodology, or help improve the documentation and reports.

The goal is not just to build a scanner, but to help more people prepare for the cryptographic challenges of the AI and quantum era together.

[Open an issue](https://github.com/enes-alatas/pqc-ready/issues/new/choose) · [Browse issues](https://github.com/enes-alatas/pqc-ready/issues) · [Contribution guide](CONTRIBUTING.md)

## Documentation

[Methodology](docs/METHODOLOGY.md) · [Questionnaires](docs/QUESTIONNAIRE.md) · [Deployment](docs/DEPLOY.md) · [Security policy](SECURITY.md)

Licensed under [Apache 2.0](LICENSE).
