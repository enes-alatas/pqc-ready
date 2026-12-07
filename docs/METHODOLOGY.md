# Methodology

*Status: **accepted** (2026-12-03, #2). Probe code follows this page. A
change to it needs the maintainer's sign-off.*

This page explains what pqc-ready checks, how it checks it, how it grades
the result, and what it does **not** check. It is written for the people who
read the reports: security teams, procurement, and anyone who relies on the
vendor. Every claim links to its source. If something on this page is wrong,
please open an issue with the "Documentation" form.

---

## 1. The problem in plain language

Most internet encryption today relies on two kinds of public-key
cryptography:

1. **Key exchange.** Two sides agree on a secret key over an open network
   (for example, ECDH with X25519, or RSA key transport in old TLS).
2. **Signatures.** One side proves who it is (for example, RSA or ECDSA
   certificates, and SSH host keys).

Both kinds are expected to fall to a large enough quantum computer, using
Shor's algorithm. Two developments have made the timeline less certain.
Quantum hardware keeps improving. And AI systems now produce real results
in cryptanalysis, the science of breaking codes. On 2 December 2026, the US
Office of the National Cyber Director, NSA and CISA said in a joint statement
that AI companies had disclosed discoveries affecting cryptography in use
today. The [statement](https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf) assessed that these "do not present an
immediate and widespread threat", and asked industry and government to
"expeditiously upgrade". [NSA's advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/post-quantum-cryptography-2026/) the same day says
adversaries are already collecting encrypted data to decrypt later.

On 5 December 2026, OpenAI and Anthropic said in a
[joint statement](https://openai.com/index/joint-statement-recent-advances-cryptography/)
that their researchers, while testing unreleased AI models, "separately
found weaknesses in some of the cryptography that protects the internet".
They write that the weaknesses "are in the underlying mathematics and have
always existed", that they "do not affect NIST's post-quantum standards",
and that they are "unrelated to Anthropic's recent papers on lattice
cryptography". They say the 2 December announcement above refers to these
discoveries. The statement does not say which algorithms are affected, so
neither do we. For this scan, that means:

- **Key exchange.** A hybrid combines a classical algorithm with ML-KEM
  ([below](#the-standards)), so it stays protected if the classical half
  turns out to be the weak one. This is one more reason a hybrid is what
  we look for. The SSH hybrid `sntrup761x25519` uses sntrup761 instead,
  which is not a NIST standard ([§2.2](#22-ssh)), so the statement says
  nothing about it.
- **Signatures.** The reasoning below, that signatures are less urgent,
  assumes they are broken only in the future. If the undisclosed weaknesses
  affect a signature algorithm, that future may be closer. We cannot tell,
  so we do not change any grade. We report certificates and host keys as
  information, as before.

The two kinds of cryptography carry different risks:

- **Key exchange is the urgent one.** Someone can record encrypted traffic
  today and decrypt it later, once the key exchange can be broken. This is
  called *"harvest now, decrypt later"*. Data that must stay secret for
  years is already exposed to this risk if it travels over a classical key
  exchange today.
  - *Example:* a clinic's app sends patient records to its API over HTTPS
    today. An attacker on the network records that traffic. The attacker
    can't read it yet, but stores it. If the key exchange is broken in, say,
    ten years, the attacker can decrypt every recorded session. The records
    are still sensitive then.
- **Signatures are less urgent.** A signature is checked once, at the
  moment a connection starts, to prove who is on the other end. Breaking it
  later does not change connections that already happened. Signatures still
  need to migrate, but recorded traffic is not at risk from them.
  - *Example:* when you open your bank's website, the bank's certificate
    carries a signature. Your browser checks that signature and is
    convinced it is really talking to the bank. Suppose an attacker learns
    to forge such signatures in 2035. From then on, they could run a fake
    bank site that browsers accept, so certificates must migrate before
    that happens. But the forgery gains the attacker nothing on the traffic they
    recorded in 2026. Those connections were checked in 2026, against the
    real bank, and the forgery cannot be applied to them after the fact.
  - Signatures that must stay valid for years, such as firmware updates or
    signed documents, are a different case. We do not scan them
    ([§4](#4-what-we-do-not-check)).

That is why pqc-ready focuses on **key exchange**. It reports certificates
and signatures as information.

### The standards

- **ML-KEM** is the post-quantum key exchange that NIST standardized in
  August 2024 as [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
  (Before standardization it was called "Kyber".)
- **ML-DSA** ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) and
  **SLH-DSA** ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) are the
  post-quantum signature standards.
- **Hybrid** means a classical algorithm and a post-quantum one are combined,
  for example X25519 + ML-KEM-768. In the hybrids we test, in TLS and SSH,
  both shared secrets feed the key, so an attacker has to break **both** to
  recover it. The standards for the TLS groups and the SSH ML-KEM methods
  argue this, assuming the hash that combines the secrets behaves as
  intended. For the sntrup761 method it is the stated design goal:
  - TLS: [RFC 10024 §6](https://www.rfc-editor.org/rfc/rfc10024#section-6)
    applies [RFC 9954 §6](https://www.rfc-editor.org/rfc/rfc9954#section-6).
    The goal is a secret that "is secure as long as at least one of the
    component key exchange algorithms is unbroken", and the TLS construction
    is shown to keep it, under a stated assumption about its hash function.
  - SSH, ML-KEM: [RFC 10042 §5](https://www.rfc-editor.org/rfc/rfc10042#section-5)
    points to security proofs for its ML-KEM hybrids.
  - SSH, sntrup761: [RFC 9941 §1](https://www.rfc-editor.org/rfc/rfc9941#section-1)
    combines the two "in the intention that a hybrid would be secure if
    either algorithms is secure". It cites no proof, and
    [§4](https://www.rfc-editor.org/rfc/rfc9941#section-4) leaves its
    combiner open to "the same kind of cryptographic scrutiny" as the
    algorithms.

  This is a property of these designs, not of every way to combine two
  algorithms: RFC 10024 warns that "one cannot assume a similar
  hybridization is secure in other protocols". Hybrids are what browsers and
  OpenSSH deploy today.
- **Why hybrid, not post-quantum alone.** On 30 November 2026, Anthropic
  published a theoretical quantum attack on structured lattices, the
  mathematics under ML-KEM and ML-DSA. The Cryptography Incident Review Group
  (CIRG), an independent group of cryptographers,
  [assessed it](https://cirg.org/statements/1/). They found
  the attack far too costly to threaten ML-KEM or ML-DSA in practice, and
  found no improvement in classical attacks. They still recommend continuing
  the migration, using hybrids that combine different mathematical
  foundations, and building systems whose algorithms can be swapped quickly.
  This is why a hybrid is what we look for.
- NIST's transition plan, [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final),
  deprecates quantum-vulnerable public-key algorithms (RSA, elliptic curves)
  after 2030 and disallows them after 2035.

---

## 2. What we scan

An **endpoint** is one host name plus one port, for example
`www.example.com:443` or `git.example.com:22`. Who can scan what is in
[§5](#5-who-we-scan).

**Every address of a TLS endpoint.** We look up the host name once. A
name can have several addresses (IPv4 and IPv6, or several servers behind
one name), and a visitor can land on any of them, so a TLS scan tests each
one, up to the first eight in the order the resolver returns them. First
we check which of them accept a TCP connection, all at once; that test
connection is closed before any data is sent, so it takes at most one
probe timeout however many addresses fail. Every address that accepts gets
its own full set of probes, all sent to that address, with the host name
as SNI. An address that does not accept is listed as "Could not test",
with the reason we saw: it refused the connection, it did not answer in
time, or the scanner had no network route to it. The last one is often
on the scanner's side (a scanner without IPv6 cannot reach any IPv6
address), so we say so and do not call it a refusal. If none accepts, we
probe the first anyway, and its probes record why it failed.

The endpoint's grade is the **weakest** grade among its addresses, because
the visitor who lands on that server gets that key exchange. "Could not
test" is not a grade, so an address that could not be tested does not
lower it; the report says how many could not be tested. When the
addresses disagree, the report shows each address with its grade, gives
the details of the weakest one, and says to fix that server first. A tie
goes to the address the resolver listed first.

We look the name up only once: if each probe looked it up again, a name
with several addresses could send one probe to an upgraded server and the
next to an old one, and the grade would describe a server that doesn't
exist.

**One address per SSH endpoint.** For SSH we try the addresses in the
order the resolver returns them and pick the first that accepts a TCP
connection, much as a client falls back from one address to the next. We
try at most the first four, sharing one probe timeout. If no address
accepts, we use the first, and the probe records why it failed. The report
names the address we scanned.

### 2.1 TLS (HTTPS and other TLS services)

**Question:** when a modern client connects, does the server agree to a
post-quantum hybrid key exchange?

**How we observe it.** We run real handshakes with OpenSSL 3.5 or newer
(`openssl s_client`) and read which key exchange group the server picked:

| Probe | What the client offers | What it tells us |
|---|---|---|
| T1 *preferred* | `X25519MLKEM768` and `X25519`, with a key share for each, PQ listed first. It also lists `secp256r1` and `secp384r1` without key shares. This is what current Chrome sends.¹ Firefox's release builds offer the same hybrid, but also send a `secp256r1` key share and list `secp521r1`.² | Which group the server **picks** when a modern client offers both. |
| T2 *supported* | Each PQ group on its own, over TLS 1.3 only: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. Then each pure ML-KEM group the same way: `MLKEM512`, `MLKEM768`, `MLKEM1024`. | Whether the server **can** do PQ key exchange at all, and which groups. Pure ML-KEM is information only ([§3](#3-grades)). |
| T3 *baseline* | Only classical groups. | That the endpoint speaks TLS at all, its TLS version, and its certificate ([§2.3](#23-certificates)). A server that accepts only post-quantum groups refuses T3; then the certificate comes from T1. |

¹ A TLS 1.2 server with an ECDSA certificate refuses a client that does not
list its certificate's curve
([RFC 8422 §5.1](https://www.rfc-editor.org/rfc/rfc8422#section-5.1)).
Listing these two curves lets such a server answer T1 the way it answers a
browser. They carry no key share, so a TLS 1.3 server that prefers them has
to ask for one, which is also what a browser sees.

² Chromium's default group list
([`net/ssl/ssl_config_service.cc`](https://github.com/chromium/chromium/blob/b96282038703bd31c9f975b4b527a66ffd8961e5/net/ssl/ssl_config_service.cc#L23-L28))
and Firefox's
([`nsNSSIOLayer.cpp`](https://github.com/mozilla-firefox/firefox/blob/cc91db0afaaa6f5652d875a89d2b8f551ae2b1bb/security/manager/ssl/nsNSSIOLayer.cpp#L1592-L1631)),
as of December 2026. The extra `secp256r1` key share only saves a round
trip: a server that prefers P-256 picks a classical group either way. The
extra `secp521r1` matters only on a server that ranks P-521 above
`X25519MLKEM768`. Such a server would give Firefox P-521 while T1, which
follows Chrome, gets the hybrid. Firefox Nightly sends `secp384r1` and
`X25519` key shares instead
([`security.tls.client_hello.send_p384_keyshare`](https://github.com/mozilla-firefox/firefox/blob/cc91db0afaaa6f5652d875a89d2b8f551ae2b1bb/modules/libpref/init/StaticPrefList.yaml#L20020-L20023)
is on only in Nightly builds).

The hybrid groups are defined in
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024)
and listed in the
[IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8).
They exist only in **TLS 1.3**. A server that only speaks TLS 1.2 cannot
offer them.

**What counts as refusing a group in T2.** Only three answers from the
server count:
- `handshake_failure` (alert 40) or `insufficient_security` (alert 71).
  These are the alerts a TLS 1.3 server must send when it shares no
  parameters with the client
  ([RFC 8446 §4.1.1](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.1)).
- `protocol_version` (alert 70), from a server that doesn't speak TLS 1.3,
  so can't use the hybrid groups.
- A handshake that completes on a different group.

Any other alert, a timeout or a failed connection says nothing about key
exchange. Then we don't know whether the server accepts the group. The
endpoint is graded **Could not test**, unless another observation already
settles the grade: T1 picks a hybrid, or T2 accepts another hybrid group.

**A server that refuses us after the handshake.** Some servers require a
client certificate. In TLS 1.3 such a server agrees on the key exchange
first and refuses the connection only afterwards, with an alert such as
`certificate_required` (116). That alert arrives a round trip after the
handshake. So when a server asks for a client certificate in T1 or T3, we
connect once more the same way and wait up to 5 seconds for it. The group
the server picked was observed, so the grade stands. The report adds that
the server then refused the connection, and, for alert 116, that a browser
without a client certificate cannot use it.

**What we record:** the TLS version, the negotiated group, and the raw tool
output. The raw output is kept as evidence.

### 2.2 SSH

**Question:** does the SSH server offer a post-quantum hybrid key exchange?

**How we observe it.** At the start of every SSH connection the server
sends its full list of supported key exchange methods (the `KEXINIT`
message, [RFC 4253 §7.1](https://www.rfc-editor.org/rfc/rfc4253#section-7.1)).
We connect with OpenSSH (`ssh -vv`, no login attempted), read that list as
the server sent it, and disconnect before authentication. In SSH the client
chooses from the server's list, so the list is everything we need.

The post-quantum methods we look for:

| Method | What it is | Source |
|---|---|---|
| `mlkem768x25519-sha256` | ML-KEM-768 + X25519 hybrid. It has been OpenSSH's default since 10.0. | [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042) |
| `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` | ML-KEM-768 + ECDH on P-256, and ML-KEM-1024 + ECDH on P-384. These are the other two hybrids in the same RFC. OpenSSH 10.6 implements the first but does not propose it by default, and does not implement the second. | [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042) |
| `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` | Streamlined NTRU Prime + X25519 hybrid. It was OpenSSH's default from 9.0 to 9.9. | [RFC 9941](https://www.rfc-editor.org/rfc/rfc9941) |

sntrup761 is **not** a NIST standard. It is a hybrid with X25519, though,
and no practical attack on it is known. We report it as post-quantum and
name the algorithm, so a reader who needs "NIST-standardized only" can tell
the two apart.

We also record the server's **host key** types (for example `ssh-ed25519`
or `rsa-sha2-512`). Almost all are classical signatures. OpenSSH 10.4
added a post-quantum hybrid host key, ML-DSA-44 with Ed25519, named
`ssh-mldsa44-ed25519@openssh.com` (certificate form
`ssh-mldsa44-ed25519-cert-v01@openssh.com`). OpenSSH 10.6 renamed it to
`ssh-mldsa44-ed25519` (certificate form `ssh-mldsa44-ed25519-cert`)
([10.4 source](https://github.com/openssh/openssh-portable/blob/V_10_4_P1/ssh-mldsa-eddsa.c),
[10.6 source](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh-mldsa-eddsa.c)).
We flag these as post-quantum when the server offers them, the same way
§2.3 flags ML-DSA certificates. Host keys are reported as information and
do not change the grade.

### 2.3 Certificates

For each TLS endpoint we record the certificate chain the server presents.
We read it from T3. A server that accepts only post-quantum groups refuses
T3, so then we read it from T1, and the report says so. If neither
completes, we record no certificate.
For each certificate we record:

- the subject's public key type and size (for example RSA-2048, ECDSA
  P-256, or ML-DSA-65);
- the signature algorithm (for example sha256WithRSAEncryption);
- the validity dates.

We flag weak **classical** settings that already matter today: RSA keys
under 2048 bits, SHA-1 signatures, and expired certificates. We also flag
post-quantum signature algorithms when they are present.

A classical certificate does **not** lower the post-quantum grade. The
reason is in [§1](#1-the-problem-in-plain-language): signatures are not
exposed to "harvest now, decrypt later". Also, post-quantum certificates
are not yet broadly issued by public certificate authorities trusted by
browsers. *(This status changes quickly. We re-check it before each
release.)*

---

## 3. Grades

Each endpoint gets exactly one grade.

| Grade | TLS endpoint | SSH endpoint |
|---|---|---|
| **Ready** | T1 negotiates a hybrid ML-KEM group. A modern client gets post-quantum key exchange by default. | The server offers `mlkem768x25519-sha256` or an `sntrup761x25519` method. Current OpenSSH clients propose these by default, so they get post-quantum key exchange. |
| **Hybrid partial** | T1 picks a classical group, but T2 shows the server accepts a hybrid ML-KEM group. The server can do it but does not prefer it, so most clients still get classical key exchange. | The server offers only the other [§2.2](#22-ssh) methods (`mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`). Current OpenSSH clients do not propose them by default, so most clients still get classical key exchange. |
| **Classical only** | No probe negotiates a hybrid ML-KEM group or a pure ML-KEM group, including TLS 1.2-only servers. | No post-quantum method is offered. |
| **No hybrid (pure ML-KEM only)** | No probe negotiates a hybrid ML-KEM group, but T2 shows the server accepts a pure ML-KEM group (below). It ranks with Classical only: browsers still get classical key exchange. | Does not apply. |
| **Could not test** | The endpoint did not answer, or the handshake failed for a reason that is not about key exchange. This includes a T2 handshake that failed without a refusal ([§2.1](#21-tls-https-and-other-tls-services)), and T1 failing while T2 succeeds: the server accepts a hybrid ML-KEM group, but we could not see what a normal client gets, so the report shows both results instead of a grade. We never guess a grade. | Same. |

**What "Ready" means, and what it does not.** "Ready" means that traffic to
this endpoint is protected against "harvest now, decrypt later", **if** the
client also supports post-quantum key exchange. It does **not** mean the
endpoint is fully post-quantum: the grade says nothing about
authentication (certificates and host keys). The report says this next
to every "Ready" grade. Authentication is reported separately, as
observed ([§2.2](#22-ssh), [§2.3](#23-certificates)); today it is
classical almost everywhere.

For TLS, the report also lists every post-quantum group that T2 found the
server accepts. It notes when the higher-strength hybrid `SecP384r1MLKEM1024`
(ML-KEM-1024) is among them. This is shown as a strength, but it does not
change the grade.

T2 also tests **pure ML-KEM**: `MLKEM512`, `MLKEM768` and `MLKEM1024`,
post-quantum key exchange with no classical half. These groups are in the
IANA registry, from
[draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/),
which is approved but not yet published as an RFC. The registry does not mark
them as recommended. Current browsers offer only the hybrid, so a server that
accepts pure ML-KEM but no hybrid still gives browsers classical key exchange.
It gets its own grade, **No hybrid (pure ML-KEM only)**, because "Classical
only" would be false for anyone who reads the grade on its own. It ranks with
Classical only, has the same fix (enable the hybrid), and the report names the
pure ML-KEM groups it accepts. A server that also accepts a hybrid is graded
by the hybrid, and its pure ML-KEM groups are listed as information.

A **domain's** summary lists its endpoint grades side by side. It does not
average them.

### Every finding comes with a fix

Each finding in the report says what we saw, why it matters, and what to do,
in plain language. For example:

> **Classical only (TLS).** When we connected the way current browsers do,
> your server chose X25519, a classical key exchange. Traffic recorded today
> could be decrypted by a future quantum computer. **Fix:** enable the
> `X25519MLKEM768` group. In OpenSSL 3.5+ it is on by default. In nginx,
> for example, `ssl_ecdh_curve X25519MLKEM768:X25519;`. Many CDNs enable it
> for you.

Fix texts name the product setting only when we have checked it against the
product's own documentation.

---

## 4. What we do **not** check

We want this list to be as visible as the grades. A clean report does
**not** cover:

- **Anything that isn't a public endpoint we probed.** Internal services,
  VPNs (IPsec, WireGuard), email (SMTP/IMAP), databases, APIs on other
  hosts and ports, mobile apps, and client software.
- **What sits behind the endpoint.** If you use a CDN or load balancer, we
  see the edge, not your origin. The link from edge to origin may still be
  classical.
- **Data at rest, backups, code signing, firmware, HSMs, and key
  management.**
- **Your clients.** Post-quantum key exchange only happens when both sides
  support it. We test what the server offers.
- **Your crypto inventory or migration plan.** These are often what a
  questionnaire really asks about. The report suggests answers, but only
  you can make them true.
- **Implementation quality.** Side channels, bugs in the TLS or SSH
  library, and randomness. We observe what the protocol negotiates, not how
  well it is implemented.
- **Pre-standard algorithms our tools cannot speak**, for example the
  obsolete `X25519Kyber768Draft00` TLS group. We cannot observe these, so
  we do not report them. An endpoint that offers only such an algorithm is
  graded on what we can observe.
- **Other servers behind one address, and addresses past the limit.** A
  load balancer, CDN or anycast address can hide many servers behind one
  address, and we see only the one that answers us. For TLS we scan up to
  eight addresses of a name; for SSH, one ([§2](#2-what-we-scan)). Servers
  we did not reach may be configured differently.
- **Anything at a different time.** A scan is a snapshot with a timestamp.
  Configurations change.

---

## 5. Who we scan

- **TLS and certificates: any public domain.** We connect the way a
  browser does and see only what every visitor's browser sees, so no proof
  of ownership is asked for. This holds for the web app and the CLI.
- **"Public" means reachable from the internet.** The web app scans a
  host only if every address its name resolves to is globally routable.
  It checks the addresses it resolved and connects to those same
  addresses. It refuses loopback (`127.0.0.0/8`, `::1`), private
  (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`),
  link-local (`169.254.0.0/16`, `fe80::/10`, which includes cloud metadata
  addresses), shared (`100.64.0.0/10`) and other special-purpose ranges
  (the IANA special-purpose registries for
  [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and
  [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/)).
  It also refuses IPv6 addresses outside `2000::/3`, the only block
  [IANA allocates](https://www.iana.org/assignments/ipv6-address-space/)
  for global unicast. An IPv6 address that wraps an IPv4 address
  (IPv4-mapped `::ffff:0:0/96`, RFC 4291; NAT64 `64:ff9b::/96`, RFC 6052)
  is judged by that IPv4 address, so `::ffff:127.0.0.1` counts as loopback.
  The CLI runs on your own machine and network, so it has no such limit.
- **SSH: only from the CLI, which you run yourself.** The hosted web app
  never connects to SSH. Connecting to an SSH port is more visible to its
  operator than an HTTPS visit, so use the CLI's SSH scan only on hosts you
  run or are authorised to test.
- We connect a few times per endpoint, as a normal client would. We do not
  fuzz, brute-force, or try to log in.
- Every report states that **domain ownership was not verified**, along
  with the time of the scan, the vantage point it ran from, and the tool
  versions (OpenSSL, OpenSSH, pqc-ready). A report is a snapshot of what
  was observed then, not a certification.

---

## 6. References

- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (2024), https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* (2024), https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard* (2024), https://csrc.nist.gov/pubs/fips/205/final
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, 2026), https://csrc.nist.gov/pubs/ir/8547/final
- ONCD, NSA and CISA, *Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities* (2 December 2026), https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf
- NSA Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push Toward Post-Quantum* (2 December 2026), https://www.nsa.gov/Press-Room/Press-Releases-Statements/post-quantum-cryptography-2026/ (NSA press release)
- Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle, *Joint statement on transition to post-quantum cryptography* (December 2026), https://openai.com/index/joint-statement-post-quantum-cryptography/
- OpenAI and Anthropic, *Joint statement from OpenAI and Anthropic on recent advances in cryptography* (5 December 2026), https://openai.com/index/joint-statement-recent-advances-cryptography/
- CIRG, *Initial Assessment of Anthropic's Findings on Lattice Cryptography* (30 November 2026), https://cirg.org/statements/1/
- RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3* (August 2026), https://www.rfc-editor.org/rfc/rfc10024
- draft-ietf-tls-mlkem, *ML-KEM Post-Quantum Key Agreement for TLS 1.3* (approved, in the RFC Editor queue as of December 2026), https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/
- RFC 9954, *Hybrid Key Exchange in TLS 1.3* (July 2026), https://www.rfc-editor.org/rfc/rfc9954
- RFC 10042, *Post-Quantum/Traditional Hybrid Key Exchange with the Module-Lattice-Based Key-Encapsulation Mechanism for Use in SSH* (August 2026), https://www.rfc-editor.org/rfc/rfc10042
- RFC 9941, *Secure Shell (SSH) Key Exchange Method Using Hybrid Streamlined NTRU Prime sntrup761 and X25519 with SHA-512: sntrup761x25519-sha512* (April 2026), https://www.rfc-editor.org/rfc/rfc9941
- RFC 4253, *The Secure Shell (SSH) Transport Layer Protocol*, https://www.rfc-editor.org/rfc/rfc4253
- RFC 8422, *Elliptic Curve Cryptography (ECC) Cipher Suites for TLS Versions 1.2 and Earlier*, https://www.rfc-editor.org/rfc/rfc8422
- RFC 8446, *The Transport Layer Security (TLS) Protocol Version 1.3*, https://www.rfc-editor.org/rfc/rfc8446
- IANA, *TLS Supported Groups* registry, https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8
