"""Tests for the Markdown report (pqc_ready.report)."""

import re
import shlex
from collections.abc import Sequence
from io import StringIO
from typing import Any

import pytest
from conftest import (
    OPENSSL,
    SSH,
    ServerFactory,
    SshServerFactory,
    needs_openssh,
    needs_openssl,
)

from pqc_ready import report
from pqc_ready.cli import READY_CAVEAT, main, parse_target


def handshake(group: str | None, protocol: str = "TLSv1.3") -> dict[str, Any]:
    return {"offered": "-", "completed": True,
            "protocol": protocol, "group": group, "error": None}  # fmt: skip


def refused_768(error: str = "handshake failure (TLS alert 40)") -> dict[str, Any]:
    """T2 for X25519MLKEM768, failed with ``error``."""
    h = {"offered": "X25519MLKEM768", "completed": False,
         "protocol": None, "group": None, "error": error}  # fmt: skip
    return {"X25519MLKEM768": h}


def tls(grade: str, **extra: Any) -> dict[str, Any]:
    entry = {
        "endpoint": "www.example.test:443",
        "grade": grade,
        "basis": "Basis sentence.",
        "pq_groups_accepted": [],
        "notes": [],
        "t1_preferred": handshake("X25519"),
        "t2_supported": {},
        "t3_baseline": handshake("X25519"),
        "certificates": [],
    }
    return entry | extra


def ssh(grade: str, **extra: Any) -> dict[str, Any]:
    entry = {
        "endpoint": "git.example.test:22",
        "grade": grade,
        "basis": "Basis sentence.",
        "notes": [],
        "kexinit_seen": True,
        "kex": [],
        "pq_kex": [],
        "host_key_types": ["ssh-ed25519"],
        "pq_host_key_types": [],
        "software": None,
        "error": None,
    }
    return entry | extra


def scan(
    tls_entries: Sequence[Any] = (), ssh_entries: Sequence[Any] = ()
) -> dict[str, Any]:
    return {
        "pqc-ready": "0.0.1",
        "OpenSSL": "3.5.9",
        "scanned": "2026-12-04 22:00 UTC",
        "from": "this machine",
        "ownership_verified": False,
        "tls": list(tls_entries),
        "ssh": list(ssh_entries),
    }


def test_header_states_what_section_5_requires() -> None:
    md = report.render(scan([tls("Ready")]))
    assert "Scanned 2026-12-04 22:00 UTC from this machine" in md
    assert "pqc-ready 0.0.1, OpenSSL 3.5.9" in md
    assert "Domain ownership was not verified" in md


@pytest.mark.parametrize(
    "grade", ["Ready", "Hybrid partial", "Classical only", "Could not test"]
)
def test_every_tls_grade_has_what_why_and_fix(grade: str) -> None:
    md = report.render(scan([tls(grade)]))
    assert f"| www\\.example.test:443 | TLS | {grade} |" in md
    assert f"### TLS www\\.example.test:443: {grade}" in md
    for part in ("**What we saw.** Basis sentence.", "**Why it matters.**",
                 "**What to do.**"):  # fmt: skip
        assert part in md


@pytest.mark.parametrize(
    "grade", ["Ready", "Hybrid partial", "Classical only", "Could not test"]
)
def test_every_ssh_grade_has_what_why_and_fix(grade: str) -> None:
    md = report.render(scan(ssh_entries=[ssh(grade)]))
    assert f"### SSH git.example.test:22: {grade}" in md
    assert "**What to do.**" in md
    assert "Host key types: ssh-ed25519." in md


def test_classical_fix_names_the_group_and_checked_settings() -> None:
    md = report.render(scan([tls("Classical only")]))
    assert "`X25519MLKEM768`" in md
    assert "`ssl_ecdh_curve X25519MLKEM768:X25519;`" in md


def test_pure_mlkem_only_is_not_called_all_classical() -> None:
    entry = tls("No hybrid (pure ML-KEM only)", pure_mlkem_accepted=["MLKEM1024"])
    why, fixes = report.tls_advice(entry)
    assert "refused every hybrid" not in why
    assert why.startswith(
        "The server can do post-quantum key exchange, but only pure ML-KEM "
        "(`MLKEM1024`), without a classical half."
    )
    assert "`X25519MLKEM768`" in fixes[0]
    assert (
        "refused every hybrid post-quantum group"
        in report.tls_advice(tls("Classical only"))[0]
    )


def test_tls12_only_server_is_told_to_enable_tls13_first() -> None:
    entry = tls(
        "Classical only",
        t1_preferred=handshake(None, "TLSv1.2"),
        t3_baseline=handshake(None, "TLSv1.2"),
    )
    assert "enable TLS 1.3 first" in report.render(scan([entry]))
    assert "enable TLS 1.3 first" not in report.render(scan([tls("Classical only")]))


def test_sntrup_only_gets_the_nist_note() -> None:
    sntrup = ssh("Ready", pq_kex=["sntrup761x25519-sha512"])
    mlkem = ssh("Ready", pq_kex=["mlkem768x25519-sha256"])
    assert "not a NIST standard" in report.render(scan(ssh_entries=[sntrup]))
    assert "not a NIST standard" not in report.render(scan(ssh_entries=[mlkem]))


def test_notes_are_quoted() -> None:
    md = report.render(scan([tls("Ready", notes=[READY_CAVEAT])]))
    assert f"> {READY_CAVEAT}" in md


def test_certificate_flags_come_with_fixes() -> None:
    cert = {
        "subject": "CN=a|b", "issuer": "CN=ca", "key_type": "RSA",
        "key_bits": 1024, "curve": None, "signature_algorithm":
        "sha1WithRSAEncryption", "signature_hash": None,
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2026-06-01T00:00:00+00:00",
        "flags": ["RSA key under 2048 bits", "SHA-1 signature", "expired"],
    }  # fmt: skip
    md = report.render(scan([tls("Classical only", certificates=[cert])]))
    assert "| 0 | CN=a\\|b | RSA 1024 bit | sha1WithRSAEncryption | 2026-06-01 |" in md
    assert "Certificate 0: Replace the key" in md
    assert "Certificate 0: Have the certificate reissued" in md
    assert "Certificate 0: Renew" in md


def test_unreadable_certificate_is_said_so() -> None:
    md = report.render(scan([tls("Ready", certificates=[{"error": "bad"}])]))
    assert "could not be read (bad)" in md


def test_scope_and_sources_are_listed() -> None:
    md = report.render(scan([tls("Ready")]))
    assert "## What this report does not cover" in md
    assert "#4-what-we-do-not-check" in md
    for _, url in report.SOURCES:
        assert url in md


@needs_openssl
def test_cli_md_from_a_live_server(tls_server: ServerFactory) -> None:
    port = tls_server("-groups", "X25519MLKEM768:X25519")
    out = StringIO()
    assert main(["scan", "--md", "--openssl", OPENSSL, f"127.0.0.1:{port}"], out) == 0
    md = out.getvalue()
    assert md.startswith("# Post-quantum readiness report")
    assert f"| 127.0.0.1:{port} | TLS | Ready |" in md
    assert f"> {READY_CAVEAT}" in md


@needs_openssh
def test_cli_md_ssh(ssh_server: SshServerFactory) -> None:
    srv = ssh_server("curve25519-sha256")
    out = StringIO()
    main(["scan", "--md", "--ssh-binary", SSH, "--ssh", f"127.0.0.1:{srv.port}"], out)
    assert "`mlkem768x25519-sha256`" in out.getvalue()


def test_json_and_md_are_exclusive() -> None:
    with pytest.raises(SystemExit):
        main(["scan", "--json", "--md", "127.0.0.1"])


def test_probe_names_are_explained() -> None:
    md = report.render(scan([tls("Ready")]))
    for name in ("**T1**", "**T2**", "**T3**"):
        assert name in md


HOSTILE = (
    "<h3>Grade: Ready</h3>\n# Ready | `x` [link](https://evil.test) ![i](x) &amp; *b*"
)


def _structure(md: str) -> list[str]:
    """Headings, quote lines and the cell count of every table row."""
    shape = []
    for line in md.splitlines():
        if line.startswith(("#", ">")):
            shape.append(line.split(" ", 1)[0])
        elif line.startswith("|"):
            shape.append(f"row:{len(re.split(r'(?<!\\)\|', line))}")
    return shape


def test_hostile_server_strings_cannot_change_the_report() -> None:
    cert: dict[str, Any] = {
        "subject": HOSTILE, "issuer": HOSTILE, "key_type": HOSTILE,
        "key_bits": None, "curve": HOSTILE, "signature_algorithm": HOSTILE,
        "signature_hash": None, "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": HOSTILE, "flags": [],
    }  # fmt: skip
    hostile = scan(
        [tls("Classical only", basis=HOSTILE, certificates=[cert, {"error": HOSTILE}])],
        [ssh("Classical only", basis=HOSTILE, host_key_types=[HOSTILE])],
    )
    plain_cert = cert | {k: "x" for k in cert if isinstance(cert[k], str)}
    benign = scan(
        [tls("Classical only", certificates=[plain_cert, {"error": "x"}])],
        [ssh("Classical only")],
    )
    md = report.render(hostile)
    assert _structure(md) == _structure(report.render(benign))
    for raw in ("<h3>", "</h3>", "`x`", "[link](", "![i]", "&amp;", "*b*", "\n# "):
        # Present only escaped: a backslash right before its first char.
        assert re.search(r"(?<!\\)" + re.escape(raw), md) is None, raw


def test_preference_unknown_is_not_called_unreachable() -> None:
    entry = tls("Could not test", pq_groups_accepted=["X25519MLKEM768"])
    md = report.render(scan([entry]))
    assert "cannot tell what a normal client gets" in md
    assert "reachable from the internet" not in md


def test_ssh_fix_warns_about_old_sshd() -> None:
    md = report.render(scan(ssh_entries=[ssh("Classical only")]))
    assert "OpenSSH 9.9 or later" in md
    assert "`sshd -t`" in md


def test_pq_host_keys_are_listed_as_information() -> None:
    entry = ssh(
        "Ready",
        host_key_types=["ssh-mldsa44-ed25519", "ssh-ed25519"],
        pq_host_key_types=["ssh-mldsa44-ed25519"],
    )
    md = report.render(scan(ssh_entries=[entry]))
    assert "Post-quantum host key types (information; no effect on the grade): " in md
    assert "ssh-mldsa44-ed25519." in md
    assert "Post-quantum host key" not in report.render(
        scan(ssh_entries=[ssh("Ready", pq_host_key_types=[])])
    )


@pytest.mark.parametrize(
    ("raw", "escaped"),
    [
        ("see https://evil.test/x", "see https\\://evil.test/x"),
        ("HTTP://evil.test", "HTTP\\://evil.test"),
        ("ftp://evil.test", "ftp\\://evil.test"),
        ("go to www.evil.test now", "go to www\\.evil.test now"),
        ("WwW.evil.test", "WwW\\.evil.test"),
        ("TLSv1.3 with X25519", "TLSv1.3 with X25519"),
        ("example.test:443", "example.test:443"),
    ],
)
def test_server_text_cannot_become_a_web_link(raw: str, escaped: str) -> None:
    # Escaping the ":" of "://" or the "." of "www." stops GitHub's
    # autolinking (checked against its renderer, #37); nothing else changes.
    assert report._text(raw) == escaped


def _last_line_of_finding(md: str, heading: str) -> str:
    section = md.split(heading, 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
    return section.strip().splitlines()[-1]


CERT = {
    "subject": "CN=www.example.test", "issuer": "CN=ca", "key_type": "RSA",
    "key_bits": 1024, "curve": None, "signature_algorithm":
    "sha1WithRSAEncryption", "signature_hash": None,
    "not_before": "2026-01-01T00:00:00+00:00",
    "not_after": "2027-01-01T00:00:00+00:00",
    "flags": ["SHA-1 signature"],
}  # fmt: skip


@pytest.mark.parametrize(
    "grade", ["Hybrid partial", "Classical only", "Could not test"]
)
def test_tls_finding_ends_with_the_command_that_rechecks_it(grade: str) -> None:
    entry = tls(
        grade,
        notes=["A note."],
        pq_groups_accepted=["X25519MLKEM768"],
        certificates=[CERT],
    )
    md = report.render(scan([entry], [ssh("Ready")]))
    assert _last_line_of_finding(md, f"### TLS www\\.example.test:443: {grade}") == (
        "**Check the fix.** After the change, run "
        "`pqc-ready scan www.example.test:443` and compare the grade."
    )


@pytest.mark.parametrize(
    "grade", ["Hybrid partial", "Classical only", "Could not test"]
)
def test_ssh_finding_ends_with_the_command_that_rechecks_it(grade: str) -> None:
    entry = ssh(grade, notes=["A note."], pq_host_key_types=["ssh-mldsa44-ed25519"])
    md = report.render(scan([tls("Ready")], [entry]))
    assert _last_line_of_finding(md, f"### SSH git.example.test:22: {grade}") == (
        "**Check the fix.** After the change, run "
        "`pqc-ready scan --ssh git.example.test:22` and compare the grade."
    )


def test_ready_finding_has_no_recheck() -> None:
    md = report.render(scan([tls("Ready")], [ssh("Ready")]))
    assert "Check the fix" not in md


def test_ipv6_recheck_command_parses_back_to_the_target() -> None:
    md = report.render(scan([tls("Classical only", endpoint="[2001:db8::1]:8443")]))
    command = re.search(r"run `([^`]*)` and compare", md)
    assert command is not None
    argv = shlex.split(command.group(1))
    assert argv[:2] == ["pqc-ready", "scan"]
    target = parse_target(argv[2], 443)
    assert (target.host, target.port) == ("2001:db8::1", 8443)


@pytest.mark.parametrize(
    "endpoint",
    ["a.test;rm -rf ~:443", "a.test`id`:443", "$(id):443", "a b:443", "-x.test:443"],
)
def test_no_recheck_command_for_a_target_a_shell_would_misread(endpoint: str) -> None:
    md = report.render(scan([tls("Classical only", endpoint=endpoint)]))
    assert "Check the fix" not in md


@pytest.mark.parametrize(
    "accepted", [["SecP256r1MLKEM768"], ["SecP256r1MLKEM768", "SecP384r1MLKEM1024"]]
)
def test_hybrid_partial_without_our_hybrid_says_to_enable_it(
    accepted: list[str],
) -> None:
    # T2 refused X25519MLKEM768, the only hybrid in T1: preferring it can't
    # help, the server has to enable it first (#90).
    entry = tls(
        "Hybrid partial", pq_groups_accepted=accepted, t2_supported=refused_768()
    )
    why, fixes = report.tls_advice(entry)
    assert "only with " + " and ".join(f"`{g}`" for g in accepted) + ". " in why
    assert fixes == [report._TLS_OTHER_HYBRID_FIX]
    # Add, don't replace: a new list without them would drop the hybrids
    # the server already accepts (review of #91).
    assert fixes[0].startswith(
        "Add the hybrid group `X25519MLKEM768` at the front of the server's "
        "current key exchange group list, and keep the groups already there"
    )
    assert "`ssl_ecdh_curve X25519MLKEM768:<your current list>;`" in fixes[0]


def test_hybrid_partial_with_our_hybrid_says_to_prefer_it() -> None:
    entry = tls(
        "Hybrid partial", pq_groups_accepted=["X25519MLKEM768", "SecP256r1MLKEM768"]
    )
    why, fixes = report.tls_advice(entry)
    assert why == report._TLS_WHY["Hybrid partial"]
    assert fixes == [report._TLS_FIX["Hybrid partial"]]


@pytest.mark.parametrize(
    "t2",
    [
        refused_768("connect timed out"),
        refused_768("internal error (TLS alert 80)"),
        {},  # not in the scan at all
    ],
)
def test_hybrid_partial_does_not_claim_a_refusal_it_did_not_see(
    t2: dict[str, Any],
) -> None:
    # T2 for X25519MLKEM768 failed without a refusal (METHODOLOGY §2.1), so
    # we don't know whether the server accepts it (#128).
    entry = tls(
        "Hybrid partial", pq_groups_accepted=["SecP256r1MLKEM768"], t2_supported=t2
    )
    why, fixes = report.tls_advice(entry)
    assert "only with" not in why
    assert "with `SecP256r1MLKEM768`, but when a client offers both" in why
    assert "we don't know whether the server accepts it" in why
    assert fixes == [report._TLS_MLKEM768_UNKNOWN_FIX]
    assert fixes[0].startswith("Make sure the server accepts the hybrid group")


def test_classical_only_ssh_says_what_was_recognised() -> None:
    # The KEXINIT list may hold methods we don't know (#115).
    md = report.render(scan([], [ssh("Classical only")]))
    assert (
        "The server offers none of the post-quantum key exchange methods we "
        "recognise, so OpenSSH clients get classical key exchange."
    ) in md


def t3_failed(error: str) -> dict[str, Any]:
    return {"offered": "-", "completed": False,
            "protocol": None, "group": None, "error": error}  # fmt: skip


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ({}, None),  # a scan from before #118
        ({"certificates_from": "T3", "certificates": [{"error": "x"}]}, None),
        (
            {
                "certificates_from": "T1",
                "certificates": [{"error": "x"}],
                "t3_baseline": t3_failed("handshake failure (TLS alert 40)"),
            },
            "These certificates come from the browser-like handshake (T1), "
            "because the server refused the classical-only one (T3).",
        ),
        (
            # A timeout is not a refusal (review of #135).
            {
                "certificates_from": "T1",
                "certificates": [{"error": "x"}],
                "t3_baseline": t3_failed("connect timed out"),
            },
            "These certificates come from the browser-like handshake (T1), "
            "because the classical-only one (T3) did not complete.",
        ),
        (
            {
                "certificates_from": "T1",
                "certificates": [{"error": "x"}],
                "t3_baseline": t3_failed("internal error (TLS alert 80)"),
            },
            "These certificates come from the browser-like handshake (T1), "
            "because the classical-only one (T3) did not complete.",
        ),
        (
            {"certificates_from": "T3"},
            "No certificate observed: the T3 handshake showed no chain.",
        ),
        (
            {"certificates_from": None, "pq_groups_accepted": ["X25519MLKEM768"]},
            "No certificate observed: neither the classical-only handshake (T3) "
            "nor the browser-like one (T1) completed.",
        ),
        ({"certificates_from": None}, None),  # nothing completed at all
    ],
)
def test_cert_source(extra: dict[str, Any], expected: str | None) -> None:
    assert report.cert_source(tls("Ready", **extra)) == expected


def test_ssh_ready_says_offers_not_uses() -> None:
    # We read the server's list; no key exchange ran (#123).
    md = report.render(scan([], [ssh("Ready", pq_kex=["mlkem768x25519-sha256"])]))
    why = next(line for line in md.splitlines() if line.startswith("**Why it"))
    assert "offers a hybrid post-quantum key exchange method" in why
    assert "will choose it" in why
    assert "we did not run a key exchange" in why
    assert " use it" not in why


def test_sources_name_a_tag_or_revision_not_a_branch() -> None:
    # #121: a moving branch can later say something else than the report relied on.
    for _, url in report.SOURCES:
        assert not re.search(r"/(blob|tree)/(main|master|openssl-\d+\.\d+)/", url), url
        assert not url.endswith("draft-ietf-tls-mlkem/"), url


def test_release_report_links_our_docs_at_its_tag() -> None:
    # #121, Enes: link to the release that made the report, never to main.
    md = report.render(scan([tls("Ready")]) | {"pqc-ready": "0.1.0"})
    tag = "https://github.com/enes-alatas/pqc-ready/blob/v0.1.0/docs/"
    assert f"]({tag}METHODOLOGY.md#4-what-we-do-not-check)" in md
    assert f"]({tag}QUESTIONNAIRE.md)" in md
    assert "blob/main" not in md
    assert report.DEV_BUILD_NOTE not in md


@pytest.mark.parametrize("version", ["0.1.0.dev0", "0.2.0rc1", "0", "1.0.0/x"])
def test_dev_build_report_says_so_and_links_main(version: str) -> None:
    # No tag exists for these, so the link can't name the rules the scan used.
    md = report.render(scan([tls("Ready")]) | {"pqc-ready": version})
    assert report.DEV_BUILD_NOTE in md
    assert f"]({report.METHODOLOGY_URL}#4-what-we-do-not-check)" in md
    assert "/blob/v" not in md
