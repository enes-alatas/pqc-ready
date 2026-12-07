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

Three kinds of problem count as vulnerabilities here:

- the web app can be made to connect to an address that is not globally
  routable (server-side request forgery: loopback, private, link-local or
  cloud metadata addresses, including through DNS tricks such as
  rebinding);
- the web app can be made to probe SSH, or to do more than the browser-like
  handshakes in METHODOLOGY §5 (for example, try to log in or flood a host);
- a report can be made to show a grade that the probes did not observe.

**Never put a real credential in a report.** If a token or key is part of the
finding, quote at most its first eight characters, then an ellipsis
(`ghp_abcd…`).

This project has one maintainer and no on-call. Reports are read and answered
as soon as possible, and we make no promise about response times.

## Known limitation: links in a Markdown report

The Markdown report quotes text that the scanned server chooses, such as
SSH method names (`sntrup761x25519-sha512@openssh.com`). We escape that
text so the server can't add headings, web links, images, HTML or table
cells to the report. One thing escaping can't stop: GitHub and some other
Markdown viewers turn text shaped like an email address (`name@host`)
into a `mailto:` link, and `xmpp:name@host` into an `xmpp:` link.

So a server can put such a link into a Markdown report, but only one that
includes a scan of that server. It can't do this in the web page or in the
JSON. We treat this as harmless, not as a vulnerability. Showing server
text as code, which would stop it, is tracked in
[#61](https://github.com/enes-alatas/pqc-ready/issues/61).
