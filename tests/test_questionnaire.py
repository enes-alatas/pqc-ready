"""Tests for the suggested questionnaire answers (pqc_ready.questionnaire)."""

import re
from pathlib import Path
from typing import Any

import pytest
from test_report import HOSTILE, handshake, scan, ssh, tls

from pqc_ready import questionnaire, report
from pqc_ready.questionnaire import QUESTIONS

DOC = (Path(__file__).parent.parent / "docs" / "QUESTIONNAIRE.md").read_text()

RSA_LEAF = {
    "subject": "CN=www.example.test", "issuer": "CN=ca", "key_type": "RSA",
    "key_bits": 2048, "curve": None, "signature_algorithm":
    "sha256WithRSAEncryption", "signature_hash": None,
    "not_before": "2026-01-01T00:00:00+00:00",
    "not_after": "2027-01-01T00:00:00+00:00", "flags": [],
}  # fmt: skip


def answers(s: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {e["id"]: e for e in questionnaire.build(s)}


# --- the code and docs/QUESTIONNAIRE.md agree ---------------------------------


def test_every_question_matches_the_doc_verbatim_with_its_coverage() -> None:
    rows = re.findall(r"^\| (Q\d+) \| (.+?) \| (.+?) \|$", DOC, re.MULTILINE)
    assert [(q.id, q.text) for q in QUESTIONS] == [(i, t) for i, t, _ in rows]
    for q, (_, _, coverage) in zip(QUESTIONS, rows, strict=True):
        assert coverage == ("**Partly**" if q.partly else "Not covered"), q.id


def test_phases_follow_the_source() -> None:
    counts: dict[str, int] = {}
    for q in QUESTIONS:
        counts[q.phase] = counts.get(q.phase, 0) + 1
    assert list(counts.values()) == [8, 6, 5, 6, 6]
    for phase in counts:
        assert f"\n## {phase}\n" in DOC


def test_summary_in_the_doc_lists_the_partly_questions() -> None:
    partly = ", ".join(q.id for q in QUESTIONS if q.partly)
    assert f"| **Partly, from scan evidence** | {partly} |" in DOC


# --- answers state only what was observed -------------------------------------


def test_pure_mlkem_is_stated_as_observed() -> None:
    entry = tls("Classical only", pure_mlkem_accepted=["MLKEM1024"])
    a = answers(scan([entry]))
    assert a["Q17"]["answer"][-1] == (
        "TLS www.example.test:443: the server also accepts PQC-only ML-KEM "
        "MLKEM1024, which current browsers do not offer."
    )
    assert "does not test PQC-only" not in a["Q17"]["not_covered"]
    assert a["Q20"]["answer"][0] == "TLS www.example.test:443 accepts MLKEM1024."
    assert "MLKEM1024" not in a["Q20"]["not_covered"]
    q21 = a["Q21"]["answer"][0]
    assert "no post-quantum key exchange was observed" not in q21
    assert "no hybrid post-quantum key exchange was observed" in q21
    assert "accepts PQC-only ML-KEM (MLKEM1024)" in q21


def test_not_covered_questions_get_no_wording() -> None:
    for e in questionnaire.build(scan([tls("Ready")])):
        if e["coverage"] == "not covered":
            assert "answer" not in e
            assert "not_covered" not in e
        else:
            assert e["answer"]
            assert e["not_covered"]


def test_ready_tls_endpoint() -> None:
    entry = tls(
        "Ready",
        t1_preferred=handshake("X25519MLKEM768"),
        pq_groups_accepted=["X25519MLKEM768", "SecP384r1MLKEM1024"],
        certificates=[RSA_LEAF],
    )
    a = answers(scan([entry]))
    assert a["Q9"]["answer"] == [
        "TLS www.example.test:443: a browser-like client got X25519MLKEM768 "
        "(post-quantum hybrid) key exchange; a client without post-quantum "
        "support got X25519 (classical); the server certificate uses key type "
        "RSA 2048-bit and signature algorithm sha256WithRSAEncryption."
    ]
    assert (
        "accept the higher-strength hybrid SecP384r1MLKEM1024"
        in (a["Q13"]["answer"][0])
    )
    assert a["Q14"]["answer"] == [
        "TLS www.example.test:443: the server certificate uses key type RSA 2048-bit "
        "and signature algorithm sha256WithRSAEncryption."
    ]
    assert "negotiated the PQ/T hybrid X25519MLKEM768" in a["Q17"]["answer"][0]
    assert a["Q20"]["answer"][0] == (
        "TLS www.example.test:443 accepts X25519MLKEM768, SecP384r1MLKEM1024."
    )
    assert a["Q21"]["answer"][0].startswith("TLS www.example.test:443: Ready,")
    assert "Nothing has to be switched on" in a["Q24"]["answer"][0]


def test_hybrid_partial_is_not_described_as_in_use() -> None:
    entry = tls("Hybrid partial", pq_groups_accepted=["X25519MLKEM768"])
    a = answers(scan([entry]))
    assert a["Q17"]["answer"] == [
        "TLS www.example.test:443: the server accepts the PQ/T hybrid "
        "X25519MLKEM768, but did not choose it for a browser-like client."
    ]
    assert "most clients still get classical" in a["Q21"]["answer"][0]
    assert "in use" not in a["Q21"]["answer"][0]
    assert a["Q24"]["answer"] == [
        "The scan observed nothing that answers this question."
    ]


def test_classical_only_endpoint() -> None:
    a = answers(scan([tls("Classical only")]))
    assert a["Q17"]["answer"] == [
        "TLS www.example.test:443: no PQ/T hybrid was negotiated."
    ]
    assert "did not show that they accept SecP384r1MLKEM1024" in (a["Q13"]["answer"][0])
    assert a["Q20"]["answer"] == [
        "The scan observed nothing that answers this question."
    ]


def test_could_not_test_makes_no_claim() -> None:
    entry = tls(
        "Could not test",
        t1_preferred={
            "offered": "-",
            "completed": False,
            "protocol": None,
            "group": None,
            "error": "timed out",
        },
        t3_baseline={
            "offered": "-",
            "completed": False,
            "protocol": None,
            "group": None,
            "error": "timed out",
        },
    )
    a = answers(scan([entry]))
    assert a["Q9"]["answer"] == [
        "The scan observed nothing that answers this question."
    ]
    assert a["Q17"]["answer"] == a["Q9"]["answer"]
    assert "no claim is made" in a["Q21"]["answer"][0]


def test_ssh_endpoint() -> None:
    entry = ssh(
        "Ready",
        kex=["mlkem768x25519-sha256", "curve25519-sha256"],
        pq_kex=["mlkem768x25519-sha256"],
    )
    a = answers(scan(ssh_entries=[entry]))
    assert a["Q9"]["answer"] == [
        "SSH git.example.test:22: offers post-quantum key exchange "
        "mlkem768x25519-sha256; offers key exchange methods that are not "
        "post-quantum methods we test: curve25519-sha256; "
        "host keys ssh-ed25519."
    ]
    assert a["Q14"]["answer"] == [
        "SSH git.example.test:22: host key types ssh-ed25519."
    ]
    assert a["Q20"]["answer"][0] == (
        "SSH git.example.test:22 offers mlkem768x25519-sha256."
    )
    assert "to every client" in a["Q24"]["answer"][0]
    assert a["Q24"]["answer"][-1] == (
        "In every case the customer's client must also support it."
    )


# --- in the Markdown report ----------------------------------------------------


def test_report_has_drafts_then_the_not_covered_list() -> None:
    md = report.render(scan([tls("Ready", t1_preferred=handshake("X25519MLKEM768"))]))
    drafts = md.index("## Questionnaire: suggested answers")
    assert md.index("### Q9. Which customer data flows") > drafts
    not_covered = md.index("### Not covered by this scan")
    assert md.index("- Q1. Do you maintain a current inventory") > not_covered
    assert "### Q1." not in md
    assert "© Commonwealth of Australia 2026, CC BY 4.0" in md


@pytest.mark.parametrize("field", ["kex", "pq_kex", "host_key_types"])
def test_hostile_ssh_names_are_escaped_in_answers(field: str) -> None:
    entry = ssh("Ready", **{field: [HOSTILE]})
    md = report.render(scan(ssh_entries=[entry]))
    section = md[md.index("## Questionnaire") :]
    for raw in ("<h3>", "`x`", "[link](", "\n# "):
        assert re.search(r"(?<!\\)" + re.escape(raw), section) is None, raw


def test_unknown_ssh_methods_are_not_called_classical() -> None:
    entry = ssh("Classical only", kex=["mlkem999example-sha256", "curve25519-sha256"])
    a = answers(scan(ssh_entries=[entry]))
    assert "classical" not in a["Q9"]["answer"][0]
    assert (
        "not post-quantum methods we test: mlkem999example-sha256"
        in (a["Q9"]["answer"][0])
    )
    assert a["Q17"]["answer"] == [
        "SSH git.example.test:22: none of the PQ/T hybrid methods we test is offered."
    ]


def test_q24_is_limited_to_the_browser_like_offer() -> None:
    entry = tls("Ready", t1_preferred=handshake("X25519MLKEM768"))
    [line, _] = answers(scan([entry]))["Q24"]["answer"]
    assert "the way current browsers do (hybrid listed first, with a key share)" in (
        line
    )


def test_ssh_hybrid_partial_meaning_does_not_say_the_server_chooses() -> None:
    entry = ssh(
        "Hybrid partial",
        kex=["mlkem768nistp256-sha256", "curve25519-sha256"],
        pq_kex=["mlkem768nistp256-sha256"],
    )
    [line, _] = answers(scan(ssh_entries=[entry]))["Q21"]["answer"]
    assert "do not propose by default" in line
    assert "does not choose" not in line


@pytest.mark.parametrize(
    "t1",
    [
        {"offered": "-", "completed": False, "protocol": None, "group": None,
         "error": "connect timed out"},
        {"offered": "-", "completed": False, "protocol": None, "group": None,
         "error": "handshake failure (TLS alert 40)"},
        handshake(None),  # completed, but reported no group
    ],
)  # fmt: skip
def test_q17_does_not_claim_a_choice_it_did_not_see(t1: dict[str, Any]) -> None:
    # Could not test: T2 accepted a hybrid, but T1 showed no choice (#113).
    entry = tls(
        "Could not test", t1_preferred=t1, pq_groups_accepted=["SecP256r1MLKEM768"]
    )
    assert answers(scan([entry]))["Q17"]["answer"] == [
        "TLS www.example.test:443: the server accepts the PQ/T hybrid "
        "SecP256r1MLKEM768. Our browser-like handshake did not show which group "
        "the server picks, so we could not observe what a browser gets."
    ]


def test_ssh_ready_is_not_described_as_in_use() -> None:
    # Q21 for SSH: what the server offers, not a session we saw (#123).
    a = answers(scan([], [ssh("Ready", pq_kex=["mlkem768x25519-sha256"])]))
    [line, closing] = a["Q21"]["answer"]
    assert line.startswith("SSH git.example.test:22: Ready, meaning the server offers")
    assert "will choose it" in line
    assert "in use" not in line
    assert closing == (
        "Only TLS endpoints graded Ready are described as having post-quantum "
        "key exchange in use. SSH endpoints are described by what the server "
        "offers."
    )
