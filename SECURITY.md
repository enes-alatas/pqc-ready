# Security policy

pqc-ready makes network connections to endpoints and writes reports that
people rely on. A wrong "ready" grade is a security problem too, so reports
about incorrect results are welcome as well as reports about the code.

## Supported versions

Pre-1.0, only `main` is supported. Fixes land on `main`. There are no
backports.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**. Please do not open a
public issue for anything exploitable.

Two kinds of problem count as vulnerabilities here:

- the scanner can be made to probe a host whose owner has not proved
  ownership;
- a report can be made to show a grade that the probes did not observe.

**Never put a real credential in a report.** If a token or key is part of the
finding, quote at most its first eight characters, then an ellipsis
(`ghp_abcd…`).

This project has one maintainer and no on-call. Reports are read and answered
as soon as possible, and we make no promise about response times.
