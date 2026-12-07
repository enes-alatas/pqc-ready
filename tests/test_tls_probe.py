"""Tests for the TLS probe (pqc_ready.probes.tls).

* Parser tests read real ``openssl s_client`` output recorded from local
  ``openssl s_server`` instances (tests/fixtures/tls/).
* Live tests start ``openssl s_server`` on 127.0.0.1 and probe it. They need
  OpenSSL 3.5+ as ``openssl`` on PATH, or PQC_READY_OPENSSL. They are skipped
  otherwise. No test connects anywhere but the local machine.
"""

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import (
    FIXTURES,
    OPENSSL,
    CapFactory,
    RelayFactory,
    ServerFactory,
    free_port,
    needs_openssl,
)

from pqc_ready.grading import Grade, grade_tls
from pqc_ready.probes import tls


def recorded(name: str) -> str:
    return (FIXTURES / "tls" / f"{name}.txt").read_text()


class TestParseSClient:
    def test_tls13_hybrid_group_is_read_from_the_negotiated_group_line(self) -> None:
        h = tls.parse_s_client(recorded("tls13-hybrid-picked"), tls.T1_GROUPS)
        assert h.completed
        assert h.protocol == "TLSv1.3"
        assert h.group == "X25519MLKEM768"
        assert h.error is None

    def test_a_refusal_after_the_handshake_is_recorded(self) -> None:
        # A server that requires a client certificate rejects us after our
        # Finished; s_client has already printed the cipher (#116).
        h = tls.parse_s_client(recorded("tls13-client-cert-required"), tls.T1_GROUPS)
        assert h.completed
        assert h.group == "X25519MLKEM768"
        assert h.error is None
        assert h.refused_after == "tlsv13 alert certificate required (TLS alert 116)"

    def test_a_clean_handshake_has_no_refusal_after(self) -> None:
        h = tls.parse_s_client(recorded("tls13-hybrid-picked"), tls.T1_GROUPS)
        assert h.refused_after is None

    def test_tls13_classical_group_is_read_from_the_temp_key_line(self) -> None:
        h = tls.parse_s_client(recorded("tls13-x25519"), "X25519:secp256r1")
        assert h.completed
        assert (h.protocol, h.group) == ("TLSv1.3", "X25519")

    def test_tls12_x25519(self) -> None:
        h = tls.parse_s_client(recorded("tls12-x25519"), tls.T1_GROUPS)
        assert h.completed
        assert (h.protocol, h.group) == ("TLSv1.2", "X25519")

    def test_tls12_curve_is_reported_by_its_iana_name(self) -> None:
        h = tls.parse_s_client(recorded("tls12-secp256r1"), "secp256r1")
        assert h.group == "secp256r1"

    def test_refused_group_is_not_completed_and_names_the_alert(self) -> None:
        h = tls.parse_s_client(recorded("tls13-group-refused"), "SecP384r1MLKEM1024")
        assert not h.completed
        assert h.group is None
        assert h.protocol is None
        assert h.error is not None
        assert "TLS alert 40" in h.error

    def test_connection_refused(self) -> None:
        h = tls.parse_s_client(recorded("connection-refused"), "X25519")
        assert not h.completed
        assert h.error == "connection failed"

    def test_unknown_output_is_never_read_as_a_result(self) -> None:
        h = tls.parse_s_client("garbage\n", "X25519")
        assert not h.completed
        assert h.group is None

    def test_raw_output_is_kept_as_evidence(self) -> None:
        out = recorded("tls13-hybrid-picked")
        assert tls.parse_s_client(out, tls.T1_GROUPS).raw == out


def probe(port: int) -> tls.TlsProbe:
    return tls.probe_tls(
        "127.0.0.1", port, servername="localhost", openssl=OPENSSL, timeout=10
    )


@needs_openssl
class TestLiveLocalServer:
    """Probe local s_server instances configured like real servers."""

    def test_server_preferring_hybrid(self, tls_server: ServerFactory) -> None:
        r = probe(tls_server("-groups", "X25519MLKEM768:X25519:secp256r1"))
        assert r.preferred.group == "X25519MLKEM768"
        assert r.pq_groups_accepted == ["X25519MLKEM768"]
        assert r.baseline.completed
        assert "BEGIN CERTIFICATE" in r.baseline.raw

    def test_server_supporting_but_not_preferring_hybrid(
        self, tls_server: ServerFactory
    ) -> None:
        # The server ranks X25519 first and will not ask for a hybrid share.
        port = tls_server("-groups", "X25519:X25519MLKEM768:secp256r1", "-serverpref")
        r = probe(port)
        assert r.preferred.group == "X25519"
        assert r.pq_groups_accepted == ["X25519MLKEM768"]

    def test_classical_only_server(self, tls_server: ServerFactory) -> None:
        r = probe(tls_server("-groups", "X25519:secp256r1"))
        assert r.preferred.group == "X25519"
        assert r.pq_groups_accepted == []
        assert not any(h.completed for h in r.supported.values())

    def test_tls12_only_server(self, tls_server: ServerFactory) -> None:
        r = probe(tls_server("-tls1_2"))
        assert r.preferred.protocol == "TLSv1.2"
        assert r.pq_groups_accepted == []

    def test_tls12_rsa_server_completes_no_t2_handshake(
        self, tls_server: ServerFactory, rsa_cert: tuple[Path, Path]
    ) -> None:
        # Without TLS 1.3 pinned, T2 would complete here with finite-field DH
        # and record a "completed" handshake that used no PQ group.
        cert, key = rsa_cert
        r = probe(tls_server("-tls1_2", "-cert", str(cert), "-key", str(key)))
        assert r.preferred.protocol == "TLSv1.2"
        assert not any(h.completed for h in r.supported.values())
        assert r.pq_groups_accepted == []

    def test_ip_literal_sends_no_sni(
        self, tls_server: ServerFactory, ec_cert: tuple[Path, Path]
    ) -> None:
        # A strict server refuses an IP address as SNI (RFC 6066 §3).
        cert, key = (str(p) for p in ec_cert)
        port = tls_server(
            "-cert2", cert, "-key2", key,
            "-servername", "localhost", "-servername_fatal",
        )  # fmt: skip
        assert tls.handshake("127.0.0.1", port, "X25519", openssl=OPENSSL).completed
        named = tls.handshake(
            "127.0.0.1", port, "X25519", servername="localhost", openssl=OPENSSL
        )
        assert named.completed

    def test_all_hybrid_groups(self, tls_server: ServerFactory) -> None:
        groups = ":".join((*tls.PQ_GROUPS, "X25519"))
        r = probe(tls_server("-groups", groups))
        assert r.pq_groups_accepted == list(tls.PQ_GROUPS)

    def test_pure_mlkem_is_probed_on_its_own(self, tls_server: ServerFactory) -> None:
        r = probe(tls_server("-groups", "MLKEM1024:X25519"))
        assert r.preferred.group == "X25519"
        assert r.pq_groups_accepted == []
        assert list(r.pure) == list(tls.PURE_MLKEM_GROUPS)
        assert r.pure_mlkem_accepted == ["MLKEM1024"]
        assert r.pure["MLKEM1024"].protocol == "TLSv1.3"

    def test_hybrid_server_accepts_no_pure_mlkem(
        self, tls_server: ServerFactory
    ) -> None:
        r = probe(tls_server("-groups", "X25519MLKEM768:X25519"))
        assert r.pure_mlkem_accepted == []
        assert not any(h.completed for h in r.pure.values())

    def test_timeout_keeps_what_openssl_printed(self) -> None:
        # A tarpit: the kernel accepts the connection, nobody ever answers.
        with socket.socket() as tarpit:
            tarpit.bind(("127.0.0.1", 0))
            tarpit.listen()
            port = tarpit.getsockname()[1]
            h = tls.handshake("127.0.0.1", port, "X25519", openssl=OPENSSL, timeout=1)
        assert not h.completed
        assert h.error == "timed out"
        assert "Connecting to 127.0.0.1" in h.raw

    def test_nothing_listening(self) -> None:
        h = tls.handshake("127.0.0.1", free_port(), "X25519", openssl=OPENSSL)
        assert not h.completed
        assert h.error == "connection failed"


def test_old_openssl_is_refused(tmp_path: Path) -> None:
    fake = tmp_path / "openssl"
    fake.write_text("#!/bin/sh\necho 'OpenSSL 3.0.13 30 Jan 2024'\n")
    fake.chmod(0o755)
    with pytest.raises(tls.OpenSSLTooOldError, match=r"3\.0\.13"):
        tls.require_openssl(str(fake))


# --- a refusal after the handshake, one round trip away (#116) ---------------

#: Each way, as a server across a network. On loopback alone s_client often
#: still sees the alert, which hid the problem (review of #137).
DELAY = 0.15
REQUIRED = "tlsv13 alert certificate required (TLS alert 116)"


def t1(port: int, *, check_after: bool = True) -> tls.Handshake:
    return tls.handshake(
        "127.0.0.1", port, tls.T1_GROUPS, openssl=OPENSSL, timeout=10,
        check_after=check_after,
    )  # fmt: skip


@needs_openssl
def test_a_required_client_certificate_is_seen_a_round_trip_away(
    tls_server: ServerFactory, delay_relay: RelayFactory
) -> None:
    port = delay_relay(tls_server("-Verify", "1", "-groups", "X25519MLKEM768"), DELAY)
    h = t1(port)
    assert h.completed
    assert h.group == "X25519MLKEM768"
    assert h.refused_after == REQUIRED
    assert "--- connected again with -ign_eof (#116) ---" in h.raw


@needs_openssl
def test_an_optional_client_certificate_is_not_a_refusal(
    tls_server: ServerFactory, delay_relay: RelayFactory
) -> None:
    # The server asks but lets us in: the check waits, then ends, bounded.
    port = delay_relay(tls_server("-verify", "1", "-groups", "X25519MLKEM768"), DELAY)
    start = time.monotonic()
    h = t1(port)
    assert time.monotonic() - start < 10 + tls.AFTER_HANDSHAKE_WAIT
    assert h.completed
    assert h.refused_after is None
    assert "--- connected again with -ign_eof (#116) ---" in h.raw


@needs_openssl
def test_no_second_connection_without_a_certificate_request(
    tls_server: ServerFactory, delay_relay: RelayFactory
) -> None:
    port = delay_relay(tls_server("-groups", "X25519MLKEM768"), DELAY)
    h = t1(port)
    assert h.completed
    assert h.refused_after is None
    assert "connected again" not in h.raw


@needs_openssl
def test_t1_and_t3_check_after_the_handshake(
    tls_server: ServerFactory, delay_relay: RelayFactory
) -> None:
    port = delay_relay(tls_server("-Verify", "1"), DELAY)
    p = tls.probe_tls("127.0.0.1", port, openssl=OPENSSL, timeout=10)
    assert p.preferred.refused_after == REQUIRED
    assert p.baseline.refused_after == REQUIRED


@pytest.fixture
def silent_server() -> Iterator[int]:
    """A TCP port that accepts connections and never sends a byte.

    Amazon CloudFront answers a ClientHello offering only groups it does
    not support like this: with nothing, until the client gives up (#163).
    """
    listener = socket.create_server(("127.0.0.1", 0))
    held: list[socket.socket] = []
    stop = threading.Event()

    def accept() -> None:
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            held.append(conn)

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    yield listener.getsockname()[1]
    stop.set()
    thread.join()
    for conn in held:
        conn.close()
    listener.close()


@needs_openssl
def test_t2_handshakes_wait_out_a_silent_server_together(silent_server: int) -> None:
    # #163: one after another, T2 alone would take 6 timeouts here.
    timeout = 2.0
    start = time.monotonic()
    p = tls.probe_tls("127.0.0.1", silent_server, openssl=OPENSSL, timeout=timeout)
    elapsed = time.monotonic() - start
    # T1, then T2 together, then T3: three timeouts, not eight.
    assert elapsed < 5 * timeout, elapsed
    assert list(p.supported) == list(tls.PQ_GROUPS)
    assert list(p.pure) == list(tls.PURE_MLKEM_GROUPS)
    for h in (p.preferred, *p.supported.values(), *p.pure.values(), p.baseline):
        assert not h.completed
        assert h.error == "timed out"


@needs_openssl
@pytest.mark.parametrize(
    ("groups", "grade"),
    [
        ("X25519:secp256r1", Grade.CLASSICAL_ONLY),
        ("X25519MLKEM768:X25519", Grade.READY),
    ],
)
def test_a_connection_cap_does_not_change_the_result(
    tls_server: ServerFactory, capped_relay: CapFactory, groups: str, grade: Grade
) -> None:
    # #163: behind a cap of 2 connections per client, T2's extra connections
    # are closed unanswered. Each is made again on its own, so every T2
    # group still gets the server's real answer, as one at a time would.
    port = capped_relay(tls_server("-groups", groups), 2)
    p = tls.probe_tls("127.0.0.1", port, openssl=OPENSSL, timeout=10)
    assert grade_tls(p).grade is grade
    for g, h in (*p.supported.items(), *p.pure.items()):
        accepted = g in groups.split(":")
        assert h.completed is accepted, (g, h.error)
        if not accepted:
            assert "(TLS alert 40)" in (h.error or ""), (g, h.error)


@needs_openssl
def test_on_step_names_each_handshake_as_it_starts(tls_server: ServerFactory) -> None:
    # #149: the web page's progress comes from these calls.
    port = tls_server("-groups", "X25519MLKEM768:X25519")
    seen: list[str] = []
    p = tls.probe_tls(
        "127.0.0.1", port, openssl=OPENSSL, timeout=10, on_step=seen.append
    )
    assert seen == list(tls.STEPS)
    assert p.preferred.group == "X25519MLKEM768"
