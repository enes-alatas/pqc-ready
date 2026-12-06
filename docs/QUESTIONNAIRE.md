# Questionnaire answers: what a scan can and cannot say

> **Status: accepted** by the maintainer (merged in #49). The report's
> suggested answers (`pqc_ready.questionnaire`) follow this document; a test
> checks that the question texts and coverage match it.

Procurement teams and other organisations ask vendors "are you post-quantum
ready?".
This document maps one public list of those questions to what a pqc-ready
scan actually observes. It covers all of them, including the many a scan
cannot answer.

## Source

*Post-quantum questions to ask your vendors*, from ASD's Australian Cyber
Security Centre:
https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors

The page says it was "Published 16 Jul 2026" and "Last reviewed 05 Nov
2026". The version we quote names the US Cybersecurity and Infrastructure
Security Agency (CISA) and National Security Agency (NSA) as co-authors.

CISA announced the same joint guidance on its own page, with "Publish Date:
November 05, 2026". That page links to the publication above and has no
separate question text:
https://www.cisa.gov/resources-tools/resources/post-quantum-questions-ask-your-vendors

The question texts below are quoted verbatim from that version of the page.
© Commonwealth of Australia 2026, used under the
[Creative Commons Attribution 4.0 International licence](https://creativecommons.org/licenses/by/4.0/)
([cyber.gov.au copyright](https://www.cyber.gov.au/about-us/copyright)).
The numbers (Q1 to Q31) are ours, not the publication's. We left out the
publication's "why it matters" and "key response considerations" columns.
Read them there.

## Rules for suggested answers

1. **Only what we observed.** A suggested answer states what the probes saw
   ([METHODOLOGY §2](METHODOLOGY.md#2-what-we-scan)), and nothing more. It
   never states a plan, date, or intention.
2. **Only the scanned endpoints, at the scan time.** Every answer names the
   endpoints and the scan time. It does not speak for anything we did not
   probe ([METHODOLOGY §4](METHODOLOGY.md#4-what-we-do-not-check)).
3. **A draft, not an answer.** The vendor reviews and owns every answer
   they send. The report says so.
4. **"Not covered" stays empty.** For those questions we write "Not covered
   by this scan" and leave the answer to the vendor. We never suggest
   wording for them.
5. **"Partly" means partly.** No question below is fully answered by a scan.
   Each "Partly" entry says which part we cover and which we don't.

## Summary

| Coverage | Questions |
|---|---|
| **Partly, from scan evidence** | Q9, Q13, Q14, Q17, Q20, Q21, Q24 |
| **Not covered** | the other 24 |

---

## Locate and inventory cryptographic dependencies

| # | Question | Coverage |
|---|---|---|
| Q1 | Do you maintain a current inventory of cryptographic dependencies, such as cryptographic bills of materials (CBOM) or equivalent artefacts? | Not covered |
| Q2 | Where is cryptography implemented? | Not covered |
| Q3 | Is any cryptography hardcoded, fixed or hardware bound? | Not covered |
| Q4 | Do third-party dependencies introduce cryptography? | Not covered |
| Q5 | How is cryptography updated? | Not covered |
| Q6 | Do your products or services rely on hardware roots of trust? | Not covered |
| Q7 | How is firmware authenticity verified? | Not covered |
| Q8 | Can the firmware and boot processes be updated to support PQC signature schemes? | Not covered |

Q2 asks about every layer: applications, operating systems, hardware and
firmware. A list of public endpoints is not an answer to it, so we do not
offer one.

## Assess risk to individual systems

| # | Question | Coverage |
|---|---|---|
| Q9 | Which customer data flows rely on traditional asymmetric cryptography? | **Partly** |
| Q10 | What assumptions does your product or service make about the lifespan of the data it processes or stores, and how can customers configure or manage those lifespans? | Not covered |
| Q11 | Do you have a documented, product or service-specific assessment of CRQC risks? | Not covered |
| Q12 | Do you distinguish between signing, encryption and authentication risks? | Not covered |
| Q13 | Can customers choose stronger cryptographic settings today? | **Partly** |
| Q14 | What authentication mechanisms rely on traditional asymmetric cryptography? | **Partly** |

**Q9, what the scan can say.** For each scanned endpoint, it lists the key
exchange we observed and whether it is classical or a post-quantum hybrid
(with the group or method name), and which classical algorithms its
certificate or SSH host keys use.

It also says whether clients **without** post-quantum support still get
classical key exchange. For TLS, that is the case when probe T3 (classical
groups only) completes. For SSH, it is the case when the server's list
still includes classical methods. A Ready endpoint usually still does
this, so the answer names both flows.

*Not covered:* every data flow that does not pass through a scanned public
endpoint. That includes internal services, the link from a CDN to your
origin, and data at rest.

**Q13, what the scan can say.** For each scanned TLS endpoint, it says
whether the server accepts the higher-strength hybrid `SecP384r1MLKEM1024`
(ML-KEM-1024) in probe T2, so a client that chooses it gets it.
*Not covered:* any other setting users can choose, such as key sizes,
certificate types, or options inside your product. The scan only sees key
exchange on scanned endpoints.

**Q14, what the scan can say.** For each scanned TLS endpoint, it lists the
certificate's public key type and size and its signature algorithm. For
each scanned SSH endpoint, it lists the host key types the server offered.
*Not covered:* other authentication mechanisms, which we never observe.
That includes TLS client certificates (mutual TLS), SSH user keys, and the
smartcards and tokens the publication names, along with their lifecycle
and replacement timelines.

## Triage and prioritise systems for PQC transition

| # | Question | Coverage |
|---|---|---|
| Q15 | Which products or services will be PQC-ready early enough to support customer rollout before the end of 2030? | Not covered |
| Q16 | Which components require hardware replacement or re-architecture? | Not covered |
| Q17 | Do you support PQ/T hybrid modes as a temporary PQC transition mechanism, and how and when will you transition to PQC-only? | **Partly** |
| Q18 | How do you consider customer risk when prioritising PQC transition activities? | Not covered |
| Q19 | What internal governance arrangements oversee your PQC transitions? | Not covered |

**Q17, what the scan can say.** For each scanned endpoint, it says whether
a PQ/T hybrid key exchange was negotiated or offered, and which one
(for example `X25519MLKEM768` or `mlkem768x25519-sha256`). For TLS, it
also says which PQC-only ML-KEM groups (`MLKEM512`, `MLKEM768`,
`MLKEM1024`) the server accepts
([METHODOLOGY §2.1](METHODOLOGY.md#21-tls-https-and-other-tls-services)).
*Not covered:* whether hybrid use is temporary, and how and when you move
to PQC-only. For SSH, the scan tests only the hybrids listed in
[METHODOLOGY §2.2](METHODOLOGY.md#22-ssh).

## Implement post-quantum cryptographic algorithms

| # | Question | Coverage |
|---|---|---|
| Q20 | Which PQC algorithms will you support, and when will support be generally available to customers? | **Partly** |
| Q21 | Is your PQC implementation production-ready and available for customer use? | **Partly** |
| Q22 | How do you validate and maintain cryptographic libraries? | Not covered |
| Q23 | How will key management, certificate sizes and lifecycle processes change under PQC? | Not covered |
| Q24 | How do customers enable PQC in your product or service? | **Partly** |
| Q25 | Is PQC included in base licensing? | Not covered |

**Q20, what the scan can say.** It lists which of the post-quantum key
exchange methods we test the scanned endpoints accept today. For TLS, these
are the three hybrid groups and the three PQC-only ML-KEM groups probe T2
offers
([METHODOLOGY §2.1](METHODOLOGY.md#21-tls-https-and-other-tls-services)).
For SSH, they are the methods listed in [§2.2](METHODOLOGY.md#22-ssh)
that appear in the server's list. It also lists the certificate and SSH
host key algorithms observed, so a post-quantum signature algorithm would
show there.
*Not covered:* algorithms we do not test. A server may accept those
without the scan seeing it. Also not covered: what you will support in
future, and when.

**Q21, what the scan can say.** It gives each scanned public endpoint's
grade at the scan time. For TLS, **Ready** means a client with default
modern settings got post-quantum key exchange. For SSH, it means the
server offers a method that current OpenSSH clients propose by default, so
they will choose it; the scan reads the server's list and does not run a
key exchange. **Hybrid partial** means the server accepts post-quantum
key exchange but does not choose it, so most clients still get classical
key exchange
([METHODOLOGY §3](METHODOLOGY.md#3-grades)). A **No hybrid (pure ML-KEM
only)** endpoint is described as accepting PQC-only ML-KEM: browsers don't offer
it, so most clients still get classical key exchange. Only TLS endpoints
graded Ready are described as having post-quantum key exchange in use;
SSH endpoints are described by what the server offers. Whether these
endpoints are your production service is for you to state.
*Not covered:* support arrangements, service-level agreements, and
deployment guidance.

**Q24, what the scan can say.** It applies only to endpoints graded
**Ready** ([METHODOLOGY §3](METHODOLOGY.md#3-grades)). For TLS, the server
picked a hybrid group when offered the same groups current browsers offer,
so nothing has to be switched on at the server side. For SSH, the server
offers the post-quantum method to every client. In both cases the client
must also support it, and we do not test clients.
*Not covered:* anything users must do in your product itself, such as
settings, agents, or integrations.

## Communicate with vendors and educate relevant stakeholders

| # | Question | Coverage |
|---|---|---|
| Q26 | How are customers notified of cryptographic changes? | Not covered |
| Q27 | Do you provide customers with PQC transition guides? | Not covered |
| Q28 | How will traditional cryptography be deprecated, including any temporary use of PQ/T hybrid approaches? | Not covered |
| Q29 | Are your support and engineering teams trained to support PQC? | Not covered |
| Q30 | Does your roadmap align with relevant guidance and support PQC transition by the end of 2030? | Not covered |
| Q31 | Do you contribute to or track relevant standards bodies, and how does this influence your roadmap? | Not covered |

---

## Other questions (ours, not from the publication)

> **Status: proposed.** Not yet in the report. These questions are not
> from the ASD/CISA publication above. We wrote them because people
> evaluating vendors have started asking them. The same five rules apply: the answer lines
> state only what the probes observed.

| # | Question | Coverage |
|---|---|---|
| X1 | Are you affected by the cryptography weaknesses disclosed in December 2026? | **Partly** |

**Background, shown with X1 but not part of the answer.** On 2 December
2026 the US government said AI companies had disclosed discoveries
affecting cryptography in use today. On 5 December, OpenAI and Anthropic
said their researchers found them, and that they "do not affect NIST's
post-quantum standards". Neither statement says which algorithms are
affected
([METHODOLOGY §1](METHODOLOGY.md#1-the-problem-in-plain-language)). The
report shows this as a quoted note, with its sources. It is not a claim
about the scanned endpoints, and the answer lines do not repeat it.

**Never "not affected".** Since the affected algorithms are not named, no
scan can show that an endpoint is unaffected. A suggested answer never
says so, and never says the opposite either.

**X1, what the scan can say.** For each scanned endpoint, its grade
([METHODOLOGY §3](METHODOLOGY.md#3-grades)), plus the key exchange it uses
and its certificate or host key algorithms. These are named so the reader
can match them against the statements:

- **TLS:** the group the server picked for a browser-like client (probe
  T1). If that group is a hybrid with ML-KEM, for example
  `X25519MLKEM768`, the answer says so and names ML-KEM as NIST FIPS 203.
  If it is classical, the answer names it, for example `X25519`, and says
  whether the server accepts a hybrid when asked (probe T2).
- **SSH:** every post-quantum method in the server's list, each with what
  it is: `mlkem768x25519-sha256` is a hybrid with ML-KEM (NIST FIPS 203),
  and `sntrup761x25519-sha512` is a hybrid with sntrup761, which is not a
  NIST standard. In SSH the client chooses from the server's list
  ([METHODOLOGY §2.2](METHODOLOGY.md#22-ssh)), so when a server offers
  both, the answer names both and does not say which one a given client
  gets. For example, an OpenSSH 9.9 client proposes sntrup761 first and
  gets it, even though it also supports ML-KEM. OpenSSH 10.0 and later
  propose the ML-KEM hybrid first.
- **Certificates and SSH host keys:** the signature algorithms observed,
  for example `RSA 2048` or `ssh-ed25519`.

*Not covered:* whether any algorithm you use is affected, and everything
the scan does not see. That includes internal services, data at rest,
code signing, cryptographic libraries, and your response plans.
