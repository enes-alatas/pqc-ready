"""Tests for the CLI (pqc_ready.cli). Live tests use local servers only."""

import json
import socket
from io import StringIO
from pathlib import Path

import pytest
from conftest import (
    OPENSSL,
    SSH,
    ServerFactory,
    SshServerFactory,
    needs_openssh,
    needs_openssl,
)

from pqc_ready.cli import (
    MLKEM1024_NOTE,
    OWNERSHIP_NOTE,
    READY_CAVEAT,
    Target,
    main,
    notes,
    parse_target,
    pure_mlkem_note,
)
from pqc_ready.grading import Grade, Graded


@pytest.mark.parametrize(
    ("text", "default", "expected"),
    [
        ("example.com", 443, Target("example.com", 443)),
        ("example.com:8443", 443, Target("example.com", 8443)),
        ("git.example.com", 22, Target("git.example.com", 22)),
        ("192.0.2.1:22", 443, Target("192.0.2.1", 22)),
        ("[2001:db8::1]:8443", 443, Target("2001:db8::1", 8443)),
        ("[2001:db8::1]", 443, Target("2001:db8::1", 443)),
        ("2001:db8::1", 443, Target("2001:db8::1", 443)),
    ],
)
def test_parse_target(text: str, default: int, expected: Target) -> None:
    assert parse_target(text, default) == expected


@pytest.mark.parametrize(
    "text", ["example.com:0", "example.com:99999", "example.com:x", ":443",
             "[::1", "[::1]x", "a:b:c"],
)  # fmt: skip
def test_bad_target_is_rejected(text: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        parse_target(text, 443)


@pytest.mark.parametrize("flag", [[], ["--ssh"]])
def test_non_ascii_host_asks_for_the_a_label(
    flag: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", *flag, "bücher.test"], StringIO())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "'bücher.test' is not ASCII" in err
    assert "A-label form (xn--...)" in err


def test_target_str_brackets_ipv6() -> None:
    assert str(Target("2001:db8::1", 443)) == "[2001:db8::1]:443"


def test_no_target_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan"])
    assert exc.value.code == 2


def test_old_openssl_exits_2(tmp_path: Path) -> None:
    fake = tmp_path / "openssl"
    fake.write_text("#!/bin/sh\necho 'OpenSSL 3.0.13 30 Jan 2024'\n")
    fake.chmod(0o755)
    assert main(["scan", "--openssl", str(fake), "127.0.0.1"], StringIO()) == 2


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "x"])
def test_bad_timeout_is_a_usage_error(value: str) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--timeout", value, "127.0.0.1"])
    assert exc.value.code == 2


@pytest.mark.parametrize("flag", ["--openssl", "--ssh-binary"])
def test_failing_tool_exits_2(flag: str, capsys: pytest.CaptureFixture[str]) -> None:
    target = ["--ssh", "127.0.0.1"] if flag == "--ssh-binary" else ["127.0.0.1"]
    assert main(["scan", flag, "/bin/false", *target], StringIO()) == 2
    assert capsys.readouterr().err.startswith("pqc-ready: ")


def test_ready_caveat_claims_nothing_about_authentication() -> None:
    # A Ready endpoint may serve an ML-DSA certificate, so the caveat must
    # not call its authentication classical.
    assert "classical" not in READY_CAVEAT


def test_ready_carries_the_caveat_and_mlkem1024_note() -> None:
    ready = Graded(grade=Grade.READY, basis="-")
    assert notes(ready) == [READY_CAVEAT]
    partial = Graded(grade=Grade.HYBRID_PARTIAL, basis="-")
    assert notes(partial, ["SecP384r1MLKEM1024"]) == [MLKEM1024_NOTE]
    assert notes(partial, ["X25519MLKEM768"]) == []


def test_pure_mlkem_gets_a_note_naming_the_groups() -> None:
    classical = Graded(grade=Grade.CLASSICAL_ONLY, basis="-")
    [note] = notes(classical, [], ["MLKEM768", "MLKEM1024"])
    assert note.startswith("The server also accepts pure ML-KEM (MLKEM768, MLKEM1024)")
    assert "does not change the grade" in note


@needs_openssl
class TestLiveTls:
    def test_text_report(self, tls_server: ServerFactory) -> None:
        port = tls_server("-groups", "X25519:X25519MLKEM768", "-serverpref")
        out = StringIO()
        assert main(["scan", "--openssl", OPENSSL, f"127.0.0.1:{port}"], out) == 0
        text = out.getvalue()
        assert OWNERSHIP_NOTE in text
        assert "· from this machine" in text
        assert f"TLS 127.0.0.1:{port}  Hybrid partial" in text
        assert "Post-quantum groups accepted: X25519MLKEM768" in text
        assert "Certificate 0: CN=localhost, ECDSA P-256 256 bit" in text

    def test_json_report(self, tls_server: ServerFactory) -> None:
        port = tls_server("-groups", "X25519MLKEM768:X25519")
        out = StringIO()
        main(["scan", "--json", "--openssl", OPENSSL, f"127.0.0.1:{port}"], out)
        data = json.loads(out.getvalue())
        assert data["ownership_verified"] is False
        [r] = data["tls"]
        assert r["grade"] == "Ready"
        assert r["notes"] == [READY_CAVEAT]
        assert r["t1_preferred"]["group"] == "X25519MLKEM768"
        assert r["certificates"][0]["key_type"] == "ECDSA"
        assert data["ssh"] == []
        q24 = next(q for q in data["questionnaire"] if q["id"] == "Q24")
        assert q24["answer"][0].startswith("TLS 127.0.0.1:")

    def test_pure_mlkem_only_server(self, tls_server: ServerFactory) -> None:
        port = tls_server("-groups", "MLKEM1024:X25519")
        out = StringIO()
        main(["scan", "--json", "--openssl", OPENSSL, f"127.0.0.1:{port}"], out)
        [r] = json.loads(out.getvalue())["tls"]
        assert r["grade"] == "Classical only"
        assert r["pq_groups_accepted"] == []
        assert r["pure_mlkem_accepted"] == ["MLKEM1024"]
        assert r["t2_pure_mlkem"]["MLKEM1024"]["group"] == "MLKEM1024"
        assert r["notes"] == [pure_mlkem_note(["MLKEM1024"])]

    def test_unreachable_is_could_not_test(self) -> None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]  # closed again before the scan
        out = StringIO()
        main(["scan", "--json", "--openssl", OPENSSL, f"127.0.0.1:{port}"], out)
        [r] = json.loads(out.getvalue())["tls"]
        assert r["grade"] == "Could not test"
        assert r["certificates"] == []


@needs_openssh
class TestLiveSsh:
    def test_ssh_report(self, ssh_server: SshServerFactory) -> None:
        srv = ssh_server("mlkem768x25519-sha256,curve25519-sha256")
        out = StringIO()
        target = f"127.0.0.1:{srv.port}"
        assert main(["scan", "--ssh-binary", SSH, "--ssh", target], out) == 0
        text = out.getvalue()
        assert f"SSH {target}  Ready" in text
        assert f"Note: {READY_CAVEAT}" in text
        assert "Host key types: ssh-ed25519" in text
        assert "Post-quantum host key types" not in text
