"""Suggested questionnaire answers (docs/QUESTIONNAIRE.md).

Each of the 31 vendor questions is either partly answered from what the
scan observed, or marked not covered. The rules are the doc's: state only
what was observed, only for the scanned endpoints at the scan time; every
answer is a draft for the vendor to review; never suggest wording for a
question the scan does not cover.

Built from the scan's JSON (``pqc_ready.cli.to_json``), like the Markdown
report. Strings in an answer may come from the scanned server, so the
Markdown report escapes them.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pqc_ready.probes.tls import PQ_GROUPS

SOURCE_URL = (
    "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors"
)
SOURCE = (
    "Post-quantum questions to ask your vendors, ASD's ACSC with CISA and NSA. "
    "Question texts © Commonwealth of Australia 2026, CC BY 4.0."
)

_LOCATE = "Locate and inventory cryptographic dependencies"
_ASSESS = "Assess risk to individual systems"
_TRIAGE = "Triage and prioritise systems for PQC transition"
_IMPLEMENT = "Implement post-quantum cryptographic algorithms"
_COMMUNICATE = "Communicate with vendors and educate relevant stakeholders"


@dataclass(frozen=True, slots=True, kw_only=True)
class Question:
    id: str
    phase: str
    text: str
    not_covered: str | None = None
    """For a partly covered question, the part a scan cannot answer."""

    @property
    def partly(self) -> bool:
        return self.not_covered is not None


#: Verbatim from the source, in its order. Numbers are ours (QUESTIONNAIRE.md).
QUESTIONS: Sequence[Question] = (
    Question(
        id="Q1",
        phase=_LOCATE,
        text="Do you maintain a current inventory of cryptographic dependencies, "
        "such as cryptographic bills of materials (CBOM) or equivalent artefacts?",
    ),
    Question(id="Q2", phase=_LOCATE, text="Where is cryptography implemented?"),
    Question(
        id="Q3",
        phase=_LOCATE,
        text="Is any cryptography hardcoded, fixed or hardware bound?",
    ),
    Question(
        id="Q4",
        phase=_LOCATE,
        text="Do third-party dependencies introduce cryptography?",
    ),
    Question(id="Q5", phase=_LOCATE, text="How is cryptography updated?"),
    Question(
        id="Q6",
        phase=_LOCATE,
        text="Do your products or services rely on hardware roots of trust?",
    ),
    Question(id="Q7", phase=_LOCATE, text="How is firmware authenticity verified?"),
    Question(
        id="Q8",
        phase=_LOCATE,
        text="Can the firmware and boot processes be updated to support PQC "
        "signature schemes?",
    ),
    Question(
        id="Q9",
        phase=_ASSESS,
        text="Which customer data flows rely on traditional asymmetric cryptography?",
        not_covered="Every data flow that does not pass through a scanned public "
        "endpoint, including internal services, the link from a CDN to your "
        "origin, and data at rest.",
    ),
    Question(
        id="Q10",
        phase=_ASSESS,
        text="What assumptions does your product or service make about the "
        "lifespan of the data it processes or stores, and how can customers "
        "configure or manage those lifespans?",
    ),
    Question(
        id="Q11",
        phase=_ASSESS,
        text="Do you have a documented, product or service-specific assessment "
        "of CRQC risks?",
    ),
    Question(
        id="Q12",
        phase=_ASSESS,
        text="Do you distinguish between signing, encryption and authentication risks?",
    ),
    Question(
        id="Q13",
        phase=_ASSESS,
        text="Can customers choose stronger cryptographic settings today?",
        not_covered="Any other setting users can choose, such as key sizes, "
        "certificate types, or options inside your product.",
    ),
    Question(
        id="Q14",
        phase=_ASSESS,
        text="What authentication mechanisms rely on traditional asymmetric "
        "cryptography?",
        not_covered="Other authentication mechanisms, which the scan never "
        "observes: TLS client certificates (mutual TLS), SSH user keys, "
        "smartcards and tokens, and their lifecycle and replacement timelines.",
    ),
    Question(
        id="Q15",
        phase=_TRIAGE,
        text="Which products or services will be PQC-ready early enough to "
        "support customer rollout before the end of 2030?",
    ),
    Question(
        id="Q16",
        phase=_TRIAGE,
        text="Which components require hardware replacement or re-architecture?",
    ),
    Question(
        id="Q17",
        phase=_TRIAGE,
        text="Do you support PQ/T hybrid modes as a temporary PQC transition "
        "mechanism, and how and when will you transition to PQC-only?",
        not_covered="Whether hybrid use is temporary, and how and when you move "
        "to PQC-only.",
    ),
    Question(
        id="Q18",
        phase=_TRIAGE,
        text="How do you consider customer risk when prioritising PQC transition "
        "activities?",
    ),
    Question(
        id="Q19",
        phase=_TRIAGE,
        text="What internal governance arrangements oversee your PQC transitions?",
    ),
    Question(
        id="Q20",
        phase=_IMPLEMENT,
        text="Which PQC algorithms will you support, and when will support be "
        "generally available to customers?",
        not_covered="Algorithms the scan does not test, and what you will "
        "support in future, and when.",
    ),
    Question(
        id="Q21",
        phase=_IMPLEMENT,
        text="Is your PQC implementation production-ready and available for "
        "customer use?",
        not_covered="Whether these endpoints are your production service, "
        "support arrangements, service-level agreements, and deployment "
        "guidance.",
    ),
    Question(
        id="Q22",
        phase=_IMPLEMENT,
        text="How do you validate and maintain cryptographic libraries?",
    ),
    Question(
        id="Q23",
        phase=_IMPLEMENT,
        text="How will key management, certificate sizes and lifecycle processes "
        "change under PQC?",
    ),
    Question(
        id="Q24",
        phase=_IMPLEMENT,
        text="How do customers enable PQC in your product or service?",
        not_covered="Anything users must do in your product itself, such as "
        "settings, agents, or integrations. Client support is not tested.",
    ),
    Question(id="Q25", phase=_IMPLEMENT, text="Is PQC included in base licensing?"),
    Question(
        id="Q26",
        phase=_COMMUNICATE,
        text="How are customers notified of cryptographic changes?",
    ),
    Question(
        id="Q27",
        phase=_COMMUNICATE,
        text="Do you provide customers with PQC transition guides?",
    ),
    Question(
        id="Q28",
        phase=_COMMUNICATE,
        text="How will traditional cryptography be deprecated, including any "
        "temporary use of PQ/T hybrid approaches?",
    ),
    Question(
        id="Q29",
        phase=_COMMUNICATE,
        text="Are your support and engineering teams trained to support PQC?",
    ),
    Question(
        id="Q30",
        phase=_COMMUNICATE,
        text="Does your roadmap align with relevant guidance and support PQC "
        "transition by the end of 2030?",
    ),
    Question(
        id="Q31",
        phase=_COMMUNICATE,
        text="Do you contribute to or track relevant standards bodies, and how "
        "does this influence your roadmap?",
    ),
)

_ML_KEM_1024 = "SecP384r1MLKEM1024"

#: What each grade lets an answer claim (METHODOLOGY §3, QUESTIONNAIRE Q21).
_GRADE_MEANS = {
    "Ready": "post-quantum key exchange is in use for clients that support it",
    "Hybrid partial": "the server accepts post-quantum key exchange but does not "
    "choose it, so most clients still get classical key exchange",
    "SSH Ready": "the server offers a post-quantum hybrid key exchange method "
    "that current OpenSSH clients propose by default, so such clients will "
    "choose it (the scan read the server's list; it did not run a key exchange)",
    "SSH Hybrid partial": "the server offers post-quantum key exchange, but only "
    "methods current OpenSSH clients do not propose by default, so most clients "
    "still get classical key exchange",
    "Classical only": "no post-quantum key exchange was observed",
    "Could not test": "the key exchange could not be observed, so no claim is made",
}


type Scan = Mapping[str, Any]


def build(scan: Scan) -> list[dict[str, Any]]:
    """Every question, with draft answer lines for the partly covered ones."""
    answer = {
        "Q9": _q9,
        "Q13": _q13,
        "Q14": _q14,
        "Q17": _q17,
        "Q20": _q20,
        "Q21": _q21,
        "Q24": _q24,
    }
    out = []
    for q in QUESTIONS:
        entry: dict[str, Any] = {
            "id": q.id,
            "phase": q.phase,
            "question": q.text,
            "coverage": "partly" if q.partly else "not covered",
        }
        if q.partly:
            entry["answer"] = answer[q.id](scan) or [
                "The scan observed nothing that answers this question."
            ]
            entry["not_covered"] = q.not_covered
        out.append(entry)
    return out


def _seen(h: Mapping[str, Any]) -> str | None:
    """The group a handshake negotiated, if it completed and reported one."""
    return h["group"] if h["completed"] and h["group"] else None


def _kind(group: str) -> str:
    return "post-quantum hybrid" if group in PQ_GROUPS else "classical"


def _leaf(r: Mapping[str, Any]) -> str | None:
    """The server certificate's key and signature, as one phrase."""
    certs = r["certificates"]
    if not certs or "error" in certs[0]:
        return None
    c = certs[0]
    key = " ".join(str(p) for p in (c["key_type"], c["curve"], c["key_bits"]) if p)
    if c["key_bits"]:
        key += "-bit"
    return f"key type {key} and signature algorithm {c['signature_algorithm']}"


def _other_kex(s: Mapping[str, Any]) -> list[str]:
    """Methods that are not post-quantum methods we test. Not "classical":
    a name we do not know may still be post-quantum."""
    return [k for k in s["kex"] if k not in s["pq_kex"]]


def _q9(scan: Scan) -> list[str]:
    lines = []
    for r in scan["tls"]:
        parts = []
        if g := _seen(r["t1_preferred"]):
            parts.append(f"a browser-like client got {g} ({_kind(g)}) key exchange")
        if g := _seen(r["t3_baseline"]):
            parts.append(f"a client without post-quantum support got {g} ({_kind(g)})")
        if leaf := _leaf(r):
            parts.append(f"the server certificate uses {leaf}")
        if parts:
            lines.append(f"TLS {r['endpoint']}: " + "; ".join(parts) + ".")
    for s in scan["ssh"]:
        if not s["kexinit_seen"]:
            continue
        parts = []
        if s["pq_kex"]:
            parts.append("offers post-quantum key exchange " + ", ".join(s["pq_kex"]))
        if other := _other_kex(s):
            parts.append(
                "offers key exchange methods that are not post-quantum methods "
                "we test: " + ", ".join(other)
            )
        if s["host_key_types"]:
            parts.append("host keys " + ", ".join(s["host_key_types"]))
        if parts:
            lines.append(f"SSH {s['endpoint']}: " + "; ".join(parts) + ".")
    return lines


def _q13(scan: Scan) -> list[str]:
    accepts = [
        r["endpoint"] for r in scan["tls"] if _ML_KEM_1024 in r["pq_groups_accepted"]
    ]
    others = [r["endpoint"] for r in scan["tls"] if r["endpoint"] not in accepts]
    lines = []
    if accepts:
        lines.append(
            f"These TLS endpoints accept the higher-strength hybrid {_ML_KEM_1024} "
            "(ML-KEM-1024), so a client that chooses it gets it: "
            + ", ".join(accepts)
            + "."
        )
    if others:
        lines.append(
            f"These TLS endpoints did not show that they accept {_ML_KEM_1024}: "
            + ", ".join(others)
            + "."
        )
    return lines


def _q14(scan: Scan) -> list[str]:
    lines = [
        f"TLS {r['endpoint']}: the server certificate uses {leaf}."
        for r in scan["tls"]
        if (leaf := _leaf(r))
    ]
    lines += [
        f"SSH {s['endpoint']}: host key types " + ", ".join(s["host_key_types"]) + "."
        for s in scan["ssh"]
        if s["host_key_types"]
    ]
    return lines


def _q17(scan: Scan) -> list[str]:
    lines = []
    for r in scan["tls"]:
        accepted = r["pq_groups_accepted"]
        t1 = _seen(r["t1_preferred"])
        if t1 in PQ_GROUPS:
            lines.append(
                f"TLS {r['endpoint']}: yes, a browser-like client negotiated the "
                f"PQ/T hybrid {t1}."
            )
        elif accepted and t1 is not None:
            lines.append(
                f"TLS {r['endpoint']}: the server accepts the PQ/T hybrid "
                + ", ".join(accepted)
                + ", but did not choose it for a browser-like client."
            )
        elif accepted:
            # T1 never showed a choice, so there is no "did not choose" (#113).
            lines.append(
                f"TLS {r['endpoint']}: the server accepts the PQ/T hybrid "
                + ", ".join(accepted)
                + ". Our browser-like handshake did not show which group the "
                "server picks, so we could not observe what a browser gets."
            )
        elif r["grade"] in ("Classical only", "No hybrid (pure ML-KEM only)"):
            lines.append(f"TLS {r['endpoint']}: no PQ/T hybrid was negotiated.")
        if pure := r.get("pure_mlkem_accepted"):
            lines.append(
                f"TLS {r['endpoint']}: the server also accepts PQC-only ML-KEM "
                + ", ".join(pure)
                + ", which current browsers do not offer."
            )
    for s in scan["ssh"]:
        if s["pq_kex"]:
            lines.append(
                f"SSH {s['endpoint']}: the server offers the PQ/T hybrid "
                + ", ".join(s["pq_kex"])
                + "."
            )
        elif s["kexinit_seen"]:
            lines.append(
                f"SSH {s['endpoint']}: none of the PQ/T hybrid methods we test "
                "is offered."
            )
    return lines


def _q20(scan: Scan) -> list[str]:
    lines = [
        f"TLS {r['endpoint']} accepts "
        + ", ".join([*r["pq_groups_accepted"], *r.get("pure_mlkem_accepted", [])])
        + "."
        for r in scan["tls"]
        if r["pq_groups_accepted"] or r.get("pure_mlkem_accepted")
    ]
    lines += [
        f"SSH {s['endpoint']} offers " + ", ".join(s["pq_kex"]) + "."
        for s in scan["ssh"]
        if s["pq_kex"]
    ]
    if lines:
        lines.append(
            "Only the post-quantum methods in the pqc-ready methodology were tested."
        )
    return lines


def _q21(scan: Scan) -> list[str]:
    lines = [
        f"{proto} {e['endpoint']}: {e['grade']}, meaning {_means(proto, e)}."
        for proto, entries in (("TLS", scan["tls"]), ("SSH", scan["ssh"]))
        for e in entries
    ]
    if lines:
        lines.append(
            # SSH Ready rests on the server's list, not a key exchange (#123).
            "Only TLS endpoints graded Ready are described as having "
            "post-quantum key exchange in use. SSH endpoints are described by "
            "what the server offers."
        )
    return lines


def _means(proto: str, e: Mapping[str, Any]) -> str:
    grade = e["grade"]
    if grade == "No hybrid (pure ML-KEM only)" and (
        pure := e.get("pure_mlkem_accepted")
    ):
        return (
            "no hybrid post-quantum key exchange was observed. The server "
            "accepts PQC-only ML-KEM (" + ", ".join(pure) + "), but current "
            "browsers do not offer it, so most clients still get classical "
            "key exchange"
        )
    specific = _GRADE_MEANS.get(f"{proto} {grade}")
    return specific or _GRADE_MEANS.get(grade, "no claim is made")


def _q24(scan: Scan) -> list[str]:
    lines = [
        f"TLS {r['endpoint']}: when a client offers a post-quantum hybrid the "
        "way current browsers do (hybrid listed first, with a key share), the "
        "server picks it. Nothing has to be switched on at the server side."
        for r in scan["tls"]
        if r["grade"] == "Ready"
    ]
    lines += [
        f"SSH {s['endpoint']}: the server offers "
        + ", ".join(s["pq_kex"])
        + " to every client. Clients that support it can use it."
        for s in scan["ssh"]
        if s["grade"] == "Ready"
    ]
    if lines:
        lines.append("In every case the client must also support it.")
    return lines
