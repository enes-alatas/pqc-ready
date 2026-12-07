"""Tests for the CLI (pqc_ready.cli). Live tests use local servers only."""

import errno
import json
import os
import socket
import subprocess
from collections import Counter
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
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
from pqc_ready.cli import (
    MAX_ADDRESSES,
    MAX_TRIED,
    MLKEM1024_NOTE,
    OWNERSHIP_NOTE,
    READY_CAVEAT,
    SshResult,
    Target,
    first_reachable,
    main,
    notes,
    parse_target,
    pure_mlkem_note,
    refused_after_note,
    scan_ssh,
    scan_tls,
    tcp_accepts,
    tcp_failure,
    tls_notes,
    to_json,
    write_text,
)
from pqc_ready.grading import Grade, Graded, grade_ssh
from pqc_ready.probes.ssh import SshProbe
from pqc_ready.report import SAME_ADDRESS_NOTE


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
        assert r["grade"] == "No hybrid (pure ML-KEM only)"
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


# --- one address per endpoint (#11) ------------------------------------------


class Flapping:
    """A resolver that answers differently on every lookup, like round-robin."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, host: str, port: int) -> list[str]:
        self.calls += 1
        return [f"192.0.2.{self.calls}", f"2001:db8::{self.calls}"]


def test_each_address_gets_its_own_handshakes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands: list[list[str]] = []

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, "OpenSSL 3.5.9 1 Jul 2026\n", "")
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "connect:errno=111\n")

    monkeypatch.setattr("pqc_ready.probes.tls.subprocess.run", run)
    flapping = Flapping()
    target = Target("www.example.test", 443)
    r = scan_tls(
        target,
        openssl="openssl",
        timeout=1,
        resolver=flapping,
        tcp_check=lambda a, p, t: None,
    )
    # One lookup; then every handshake of an address goes to that address.
    assert flapping.calls == 1
    assert [a.address for a in r.addresses] == ["192.0.2.1", "2001:db8::1"]
    assert r.address == "192.0.2.1"  # nothing graded: the first
    connects = Counter(cmd[cmd.index("-connect") + 1] for cmd in commands)
    # T1, the six T2 groups, and T3. A failed connection says nothing about
    # key exchange, so each T2 group is tried once more on its own (#163).
    assert connects == {"192.0.2.1:443": 8 + 6, "[2001:db8::1]:443": 8 + 6}
    for cmd in commands:
        assert cmd[cmd.index("-servername") + 1] == "www.example.test"


def test_ssh_goes_to_the_one_resolved_address(monkeypatch: pytest.MonkeyPatch) -> None:
    commands: list[list[str]] = []

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "-V":
            return subprocess.CompletedProcess(cmd, 0, "", "OpenSSH_10.0p2\n")
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 255, "", "Connection refused\n")

    monkeypatch.setattr("pqc_ready.probes.ssh.subprocess.run", run)
    r = scan_ssh(
        Target("git.example.test", 22),
        ssh_binary="ssh",
        timeout=1,
        resolver=Flapping(),
        reachable=lambda a, p, t: True,
    )
    assert r.address == "192.0.2.1"
    [cmd] = commands
    assert cmd[-2:] == ["192.0.2.1", "true"]


def test_a_name_without_an_address_is_could_not_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert cmd[1] == "version", "no handshake may run"
        return subprocess.CompletedProcess(cmd, 0, "OpenSSL 3.5.9 1 Jul 2026\n", "")

    def nxdomain(host: str, port: int) -> list[str]:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr("pqc_ready.probes.tls.subprocess.run", run)
    target = Target("nx.example.test", 443)
    r = scan_tls(target, openssl="openssl", timeout=1, resolver=nxdomain)
    assert r.graded.grade is Grade.COULD_NOT_TEST
    assert r.address is None
    assert "name did not resolve" in r.graded.basis
    s = scan_ssh(Target("nx.example.test", 22), ssh_binary="ssh", timeout=1,
                 resolver=nxdomain)  # fmt: skip
    assert s.graded.grade is Grade.COULD_NOT_TEST
    assert s.address is None


@needs_openssl
def test_a_name_is_scanned_at_its_pinned_address(tls_server: ServerFactory) -> None:
    port = tls_server("-groups", "X25519MLKEM768:X25519")
    target = Target("pinned.example.test", port)
    r = scan_tls(
        target, openssl=OPENSSL, timeout=10, resolver=lambda h, p: ["127.0.0.1"]
    )
    assert r.graded.grade is Grade.READY
    assert r.address == "127.0.0.1"
    now = datetime.now(UTC)
    header = {"pqc-ready": "0", "OpenSSL": "3.5", "scanned": "-", "from": "a test"}
    out = StringIO()
    write_text(out, header, [r], [], now)
    assert f"  Address: 127.0.0.1. {SAME_ADDRESS_NOTE}\n" in out.getvalue()
    [entry] = to_json(header, [r], [], now)["tls"]
    assert entry["address"] == "127.0.0.1"
    md = report.render(to_json(header, [r], [], now))
    assert f"Address scanned: 127.0.0.1. {SAME_ADDRESS_NOTE}" in md
    # One address is listed too, so JSON readers need no special case.
    assert entry["addresses"] == [
        {"address": "127.0.0.1", "grade": "Ready", "basis": r.graded.basis}
    ]


@needs_openssl
def test_the_weakest_address_sets_the_grade(tls_server: ServerFactory) -> None:
    # One name, three addresses: a hybrid server, a classical one, and one
    # that refuses TCP. The grade is the classical one's (#183).
    port = tls_server("-groups", "X25519MLKEM768:X25519")
    tls_server("-groups", "X25519", host="127.0.0.2", port=port)
    target = Target("mixed.example.test", port)
    r = scan_tls(
        target,
        openssl=OPENSSL,
        timeout=10,
        resolver=lambda h, p: ["127.0.0.1", "127.0.0.2", "127.0.0.3"],
    )
    assert r.graded.grade is Grade.CLASSICAL_ONLY
    assert r.address == "127.0.0.2"
    assert [(a.address, a.graded.grade) for a in r.addresses] == [
        ("127.0.0.1", Grade.READY),
        ("127.0.0.2", Grade.CLASSICAL_ONLY),
        ("127.0.0.3", Grade.COULD_NOT_TEST),
    ]
    assert r.addresses[2].graded.basis == (
        f"The address refused a TCP connection on port {port}."
    )
    notes = tls_notes(r)
    assert any("the server at 127.0.0.2. Fix that one first." in n for n in notes)
    assert (
        "1 of the 3 addresses could not be tested. The grade covers the others."
        in notes
    )

    now = datetime.now(UTC)
    header = {"pqc-ready": "0", "OpenSSL": "3.5", "scanned": "-", "from": "a test"}
    [entry] = to_json(header, [r], [], now)["tls"]
    assert [a["grade"] for a in entry["addresses"]] == [
        "Ready",
        "Classical only",
        "Could not test",
    ]
    assert entry["addresses_not_scanned"] == 0
    md = report.render(to_json(header, [r], [], now))
    assert (
        "Addresses scanned (3):\n\n- 127.0.0.1: Ready\n- 127.0.0.2: Classical only\n"
        in md
    )
    out = StringIO()
    write_text(out, header, [r], [], now)
    assert "    127.0.0.2  Classical only\n" in out.getvalue()


@needs_openssl
def test_agreeing_addresses_need_no_note(tls_server: ServerFactory) -> None:
    port = tls_server("-groups", "X25519MLKEM768:X25519")
    tls_server("-groups", "X25519MLKEM768:X25519", host="127.0.0.2", port=port)
    r = scan_tls(
        Target("same.example.test", port),
        openssl=OPENSSL,
        timeout=10,
        resolver=lambda h, p: ["127.0.0.1", "127.0.0.2"],
    )
    assert r.graded.grade is Grade.READY
    assert r.address == "127.0.0.1"  # a tie goes to the first
    assert not any("addresses" in n for n in tls_notes(r))


def test_at_most_max_addresses_are_scanned(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, "OpenSSL 3.5.9 1 Jul 2026\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "connect:errno=111\n")

    monkeypatch.setattr("pqc_ready.probes.tls.subprocess.run", run)
    many = [f"192.0.2.{i}" for i in range(1, MAX_ADDRESSES + 4)]
    checked: list[str] = []

    def tcp_check(a: str, p: int, t: float) -> None:
        checked.append(a)

    r = scan_tls(
        Target("many.example.test", 443),
        openssl="openssl",
        timeout=1,
        resolver=lambda h, p: many,
        tcp_check=tcp_check,
    )
    assert [a.address for a in r.addresses] == many[:MAX_ADDRESSES]
    assert sorted(checked) == sorted(many[:MAX_ADDRESSES])
    assert r.not_scanned == 3


def test_a_name_getaddrinfo_cannot_encode_is_could_not_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A 64-character label makes getaddrinfo raise UnicodeError, a
    # ValueError, before any lookup. It must not stop the run.
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert cmd[1] == "version", "no handshake may run"
        return subprocess.CompletedProcess(cmd, 0, "OpenSSL 3.5.9 1 Jul 2026\n", "")

    monkeypatch.setattr("pqc_ready.probes.tls.subprocess.run", run)
    host = "a" * 64 + ".example.test"
    r = scan_tls(Target(host, 443), openssl="openssl", timeout=1)
    assert r.graded.grade is Grade.COULD_NOT_TEST
    assert r.address is None
    assert "not a valid host name" in (r.probe.preferred.error or "")
    s = scan_ssh(Target(host, 22), ssh_binary="ssh", timeout=1)
    assert s.graded.grade is Grade.COULD_NOT_TEST
    assert "not a valid host name" in (s.probe.error or "")


def test_falls_back_to_the_next_address_that_accepts_tcp() -> None:
    # A name with IPv6 and IPv4 whose server listens on IPv4 only (#11).
    tried: list[tuple[str, int, float]] = []

    def ipv4_only(address: str, port: int, timeout: float) -> bool:
        tried.append((address, port, timeout))
        return "." in address

    addresses = ["2001:db8::1", "192.0.2.1", "192.0.2.2"]
    assert first_reachable(addresses, 443, 3, ipv4_only) == "192.0.2.1"
    assert tried == [("2001:db8::1", 443, 1), ("192.0.2.1", 443, 1)]


def test_one_address_needs_no_extra_connection() -> None:
    def never(address: str, port: int, timeout: float) -> bool:
        raise AssertionError("no connection for a single address")

    assert first_reachable(["192.0.2.1"], 443, 3, never) == "192.0.2.1"


def test_when_no_address_accepts_the_first_is_probed() -> None:
    # The probes then record the real failure: Could not test, not a guess.
    addresses = ["2001:db8::1", "192.0.2.1"]
    assert first_reachable(addresses, 443, 3, lambda a, p, t: False) == "2001:db8::1"


def test_the_fallback_reaches_every_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    commands: list[list[str]] = []

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "-V":
            return subprocess.CompletedProcess(cmd, 0, "", "OpenSSH_10.0p2\n")
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 255, "", "Connection refused\n")

    monkeypatch.setattr("pqc_ready.probes.ssh.subprocess.run", run)
    r = scan_ssh(
        Target("git.example.test", 22),
        ssh_binary="ssh",
        timeout=1,
        resolver=lambda h, p: ["2001:db8::1", "192.0.2.1"],
        reachable=lambda a, p, t: a == "192.0.2.1",
    )
    assert r.address == "192.0.2.1"
    [cmd] = commands
    assert cmd[-2:] == ["192.0.2.1", "true"]


def test_tcp_accepts_a_local_listener() -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        assert tcp_accepts("127.0.0.1", port, 2)
    assert not tcp_accepts("127.0.0.1", port, 2)


def test_the_search_takes_at_most_one_timeout() -> None:
    # Dozens of addresses that all drop the SYN must not hold a scan slot
    # for dozens of timeouts: a few are tried, sharing one timeout.
    tried: list[tuple[str, float]] = []

    def drops(address: str, port: int, timeout: float) -> bool:
        tried.append((address, timeout))
        return False

    addresses = [f"192.0.2.{i}" for i in range(1, 41)]
    assert first_reachable(addresses, 443, 10, drops) == "192.0.2.1"
    assert [a for a, _ in tried] == addresses[:MAX_TRIED]
    assert sum(t for _, t in tried) == pytest.approx(10)


@needs_openssl
def test_a_hybrid_only_server_still_shows_its_certificate(
    tls_server: ServerFactory,
) -> None:
    # The server refuses T3 (classical groups only), so the chain comes
    # from T1, and the report says so (#118).
    port = tls_server("-groups", "X25519MLKEM768")
    r = scan_tls(Target("127.0.0.1", port), openssl=OPENSSL, timeout=10)
    assert r.graded.grade is Grade.READY
    assert not r.probe.baseline.completed
    assert r.certificates_from == "T1"
    assert r.certificates
    assert r.certificates[0].facts is not None
    now = datetime.now(UTC)
    header = {"pqc-ready": "0", "OpenSSL": "3.5", "scanned": "-", "from": "a test"}
    source = (
        "These certificates come from the browser-like handshake (T1), because "
        "the server refused the classical-only one (T3)."
    )
    out = StringIO()
    write_text(out, header, [r], [], now)
    assert f"  {source}\n  Certificate 0: " in out.getvalue()
    data = to_json(header, [r], [], now)
    assert data["tls"][0]["certificates_from"] == "T1"
    assert source in report.render(data)


@needs_openssl
def test_a_classical_server_shows_the_t3_chain_without_a_note(
    tls_server: ServerFactory,
) -> None:
    port = tls_server("-groups", "X25519")
    r = scan_tls(Target("127.0.0.1", port), openssl=OPENSSL, timeout=10)
    assert r.certificates_from == "T3"
    assert r.certificates
    data = to_json({"pqc-ready": "0"}, [r], [], datetime.now(UTC))
    assert report.cert_source(data["tls"][0]) is None


def test_ssh_json_says_the_kexinit_was_seen_not_a_key_exchange() -> None:
    # "completed" read as a finished key exchange, which never runs (#123).
    probe = SshProbe(host="h", port=22, completed=True, kex=("curve25519-sha256",))
    r = SshResult(target=Target("h", 22), probe=probe, graded=grade_ssh(probe))
    [entry] = to_json({"pqc-ready": "0"}, [], [r], datetime.now(UTC))["ssh"]
    assert entry["kexinit_seen"] is True
    assert "completed" not in entry


@needs_openssl
def test_a_server_that_requires_a_client_certificate(
    tls_server: ServerFactory,
) -> None:
    # The grade stands on the observed group; the report says the server
    # then refused us, and why (#116).
    port = tls_server("-Verify", "1", "-groups", "X25519MLKEM768:X25519")
    r = scan_tls(Target("127.0.0.1", port), openssl=OPENSSL, timeout=10)
    assert r.graded.grade is Grade.READY
    assert r.probe.preferred.refused_after == (
        "tlsv13 alert certificate required (TLS alert 116)"
    )
    note = refused_after_note(r.probe.preferred.refused_after)
    assert "requires a client certificate" in note
    assert "A browser without one cannot use this server." in note
    now = datetime.now(UTC)
    header = {"pqc-ready": "0", "OpenSSL": "3.5", "scanned": "-", "from": "a test"}
    out = StringIO()
    write_text(out, header, [r], [], now)
    assert f"  Note: {note}\n" in out.getvalue()
    data = to_json(header, [r], [], now)
    [entry] = data["tls"]
    assert note in entry["notes"]
    assert entry["t1_preferred"]["refused_after"] == r.probe.preferred.refused_after
    assert note in report.render(data)


def test_other_alerts_after_the_handshake_get_a_plain_note() -> None:
    note = refused_after_note("internal error (TLS alert 80)")
    assert note == (
        "After agreeing on the key exchange, the server refused the connection "
        "(internal error (TLS alert 80)). The grade describes the key exchange only."
    )


def test_tcp_failure_says_why() -> None:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        assert tcp_failure("127.0.0.1", port, 2) is None
    assert tcp_failure("127.0.0.1", port, 2) == (
        f"The address refused a TCP connection on port {port}."
    )


@pytest.mark.parametrize(
    "code", [errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL]
)
def test_no_route_from_the_scanner_is_not_a_refusal(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    # A scanner with no IPv6 route gets ENETUNREACH for every IPv6 address.
    # That is about the scanner, not the site (#187).
    def connect(*args: Any, **kwargs: Any) -> socket.socket:
        raise OSError(code, os.strerror(code))

    monkeypatch.setattr("pqc_ready.cli.socket.create_connection", connect)
    why = tcp_failure("2001:db8::1", 443, 2)
    assert why is not None
    assert "refused" not in why
    assert why.startswith(
        f"The scanner could not reach this address ({os.strerror(code)})."
    )
    assert "says nothing about the server" in why


def test_a_silent_address_is_said_to_time_out(monkeypatch: pytest.MonkeyPatch) -> None:
    def connect(*args: Any, **kwargs: Any) -> socket.socket:
        raise TimeoutError("timed out")

    monkeypatch.setattr("pqc_ready.cli.socket.create_connection", connect)
    assert tcp_failure("192.0.2.1", 443, 2.5) == (
        "The address did not answer a TCP connection on port 443 within 2.5 seconds."
    )


def test_an_unreachable_address_keeps_its_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, "OpenSSL 3.5.9 1 Jul 2026\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "connect:errno=111\n")

    monkeypatch.setattr("pqc_ready.probes.tls.subprocess.run", run)
    no_v6 = "The scanner could not reach this address (Network is unreachable)."
    r = scan_tls(
        Target("dual.example.test", 443),
        openssl="openssl",
        timeout=1,
        resolver=lambda h, p: ["192.0.2.1", "2001:db8::1"],
        tcp_check=lambda a, p, t: no_v6 if ":" in a else None,
    )
    assert [(a.address, a.graded.basis) for a in r.addresses][1] == (
        "2001:db8::1",
        no_v6,
    )
    assert r.address == "192.0.2.1"
