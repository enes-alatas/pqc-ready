# Questionnaire answers: what a scan can and cannot say

> **Status: proposed.** The maintainer needs to sign this off before any
> code produces answers from it.

Customers and procurement teams ask vendors "are you post-quantum ready?".
This document maps one public list of those questions to what a pqc-ready
scan actually observes. It covers all of them, including the many a scan
cannot answer.

## Source

*Post-quantum questions to ask your vendors* by ASD's Australian Cyber
Security Centre, with the US Cybersecurity and Infrastructure Security
Agency (CISA) and National Security Agency (NSA). It was published on
16 July 2026 and last reviewed on 5 November 2026:
https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors

The question texts below are quoted verbatim from that page.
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
| **Partly, from scan evidence** | Q9, Q14, Q17, Q20, Q21, Q24 |
| **Not covered** | the other 25 |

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
| Q13 | Can customers choose stronger cryptographic settings today? | Not covered |
| Q14 | What authentication mechanisms rely on traditional asymmetric cryptography? | **Partly** |

**Q9, what the scan can say.** For each scanned endpoint, it lists the key
exchange we observed and whether it is classical or a post-quantum hybrid
(with the group or method name), and which classical algorithms its
certificate or SSH host keys use.
*Not covered:* every data flow that does not pass through a scanned public
endpoint. That includes internal services, the link from a CDN to your
origin, and data at rest.

**Q14, what the scan can say.** For each scanned TLS endpoint, it lists the
certificate's public key type and size and its signature algorithm. For
each scanned SSH endpoint, it lists the host key types the server offered.
*Not covered:* other authentication mechanisms (the publication names
smartcards and tokens), and their lifecycle and replacement timelines.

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
(for example `X25519MLKEM768` or `mlkem768x25519-sha256`).
*Not covered:* whether hybrid use is temporary, and how and when you move
to PQC-only. The scan also does not test PQC-only key exchange, only the
hybrids listed in [METHODOLOGY §2](METHODOLOGY.md#2-what-we-scan).

## Implement post-quantum cryptographic algorithms

| # | Question | Coverage |
|---|---|---|
| Q20 | Which PQC algorithms will you support, and when will support be generally available to customers? | **Partly** |
| Q21 | Is your PQC implementation production-ready and available for customer use? | **Partly** |
| Q22 | How do you validate and maintain cryptographic libraries? | Not covered |
| Q23 | How will key management, certificate sizes and lifecycle processes change under PQC? | Not covered |
| Q24 | How do customers enable PQC in your product or service? | **Partly** |
| Q25 | Is PQC included in base licensing? | Not covered |

**Q20, what the scan can say.** It lists the post-quantum key exchange
algorithms the scanned endpoints accept today: TLS groups from probe T2,
and SSH methods from the server's list. It also notes any post-quantum
signature algorithm seen in a certificate or SSH host key.
*Not covered:* what you will support in future, and when.

**Q21, what the scan can say.** It says whether post-quantum key exchange
was live on the scanned public endpoints at the scan time. Whether those
endpoints are your production service is for you to state.
*Not covered:* support arrangements, service-level agreements, and
deployment guidance.

**Q24, what the scan can say.** It applies only to endpoints graded
**Ready** ([METHODOLOGY §3](METHODOLOGY.md#3-grades)). For TLS, the server
picked a hybrid group when offered the same groups current browsers offer,
so nothing has to be switched on at the server side. For SSH, the server
offers the post-quantum method to every client. In both cases the client
must also support it, and we do not test clients.
*Not covered:* anything customers must do in your product itself, such as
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
