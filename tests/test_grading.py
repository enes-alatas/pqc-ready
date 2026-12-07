"""Tests for grading: every rule in METHODOLOGY.md §3, plus the gaps."""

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

from pqc_ready.grading import Grade, grade_ssh, grade_tls, weakest
from pqc_ready.probes.ssh import SshProbe, probe_ssh
from pqc_ready.probes.tls import PQ_GROUPS, Handshake, TlsProbe, probe_tls


def ok(group: str | None, protocol: str = "TLSv1.3") -> Handshake:
    return Handshake(offered="-", completed=True, protocol=protocol, group=group)


def failed(error: str = "handshake failure (TLS alert 40)") -> Handshake:
    return Handshake(offered="-", completed=False, error=error)


def probe(
    preferred: Handshake,
    accepted: tuple[str, ...] = (),
    baseline: Handshake | None = None,
    t2_failure: Handshake | None = None,
) -> TlsProbe:
    """T2 groups not in ``accepted`` end as ``t2_failure`` (default: alert 40)."""
    refused = t2_failure or failed()
    return TlsProbe(
        host="example.test",
        port=443,
        openssl_version="3.5.9",
        preferred=preferred,
        supported={g: ok(g) if g in accepted else refused for g in PQ_GROUPS},
        baseline=baseline or ok("X25519"),
    )


@pytest.mark.parametrize(
    ("p", "expected"),
    [
        pytest.param(
            probe(ok("X25519MLKEM768"), ("X25519MLKEM768",)),
            Grade.READY,
            id="hybrid-picked",
        ),
        pytest.param(
            probe(ok("X25519"), ("X25519MLKEM768",)),
            Grade.HYBRID_PARTIAL,
            id="hybrid-accepted-not-picked",
        ),
        pytest.param(
            probe(ok("secp256r1"), ("SecP384r1MLKEM1024",)),
            Grade.HYBRID_PARTIAL,
            id="only-mlkem1024-accepted",
        ),
        pytest.param(probe(ok("X25519")), Grade.CLASSICAL_ONLY, id="classical"),
        pytest.param(
            probe(ok("X25519", "TLSv1.2")), Grade.CLASSICAL_ONLY, id="tls12-only"
        ),
        pytest.param(
            probe(failed(), baseline=ok("secp256r1")),
            Grade.CLASSICAL_ONLY,
            id="t1-failed-baseline-classical",
        ),
        pytest.param(
            probe(failed("connection failed"), baseline=failed("connection failed")),
            Grade.COULD_NOT_TEST,
            id="unreachable",
        ),
        pytest.param(
            probe(failed(), ("X25519MLKEM768",)),
            Grade.COULD_NOT_TEST,
            id="preference-unobservable",
        ),
        pytest.param(
            probe(ok("X25519"), t2_failure=failed("timed out")),
            Grade.COULD_NOT_TEST,
            id="t2-timed-out",
        ),
        pytest.param(
            probe(ok("X25519"), t2_failure=failed("connection failed")),
            Grade.COULD_NOT_TEST,
            id="t2-connection-failed",
        ),
        pytest.param(
            probe(ok("X25519"), t2_failure=ok(None)),
            Grade.COULD_NOT_TEST,
            id="t2-group-unread",
        ),
        pytest.param(
            probe(ok("X25519"), t2_failure=ok("X25519")),
            Grade.CLASSICAL_ONLY,
            id="t2-completed-on-another-group",
        ),
        pytest.param(
            probe(ok(None), ("X25519MLKEM768",)),
            Grade.COULD_NOT_TEST,
            id="t1-group-unread-hybrid-accepted",
        ),
        pytest.param(
            probe(ok(None)),
            Grade.CLASSICAL_ONLY,
            id="t1-group-unread-hybrid-refused",
        ),
        pytest.param(
            probe(
                ok(None, "TLSv1.2"),
                baseline=ok(None, "TLSv1.2"),
                t2_failure=failed("unsupported protocol (TLS alert 70)"),
            ),
            Grade.CLASSICAL_ONLY,
            id="tls12-rsa-key-transport",
        ),
        pytest.param(
            probe(failed("timed out"), ("X25519MLKEM768",), failed("timed out")),
            Grade.COULD_NOT_TEST,
            id="only-t2-completed",
        ),
    ],
)
def test_grade_tls(p: TlsProbe, expected: Grade) -> None:
    assert grade_tls(p).grade is expected


@pytest.mark.parametrize(
    ("alert", "expected"),
    [
        ("handshake failure (TLS alert 40)", Grade.CLASSICAL_ONLY),
        ("unsupported protocol (TLS alert 70)", Grade.CLASSICAL_ONLY),
        ("insufficient security (TLS alert 71)", Grade.CLASSICAL_ONLY),
        ("access denied (TLS alert 49)", Grade.COULD_NOT_TEST),
        ("internal error (TLS alert 80)", Grade.COULD_NOT_TEST),
        ("unrecognized name (TLS alert 112)", Grade.COULD_NOT_TEST),
        ("certificate required (TLS alert 116)", Grade.COULD_NOT_TEST),
        ("handshake failure (TLS alert 400)", Grade.COULD_NOT_TEST),
    ],
)
def test_only_no_shared_parameters_alerts_are_a_refusal(
    alert: str, expected: Grade
) -> None:
    # T3 completes, so the server speaks TLS; T2's alert decides (#117).
    graded = grade_tls(probe(ok("X25519"), t2_failure=failed(alert)))
    assert graded.grade is expected
    if expected is Grade.COULD_NOT_TEST:
        assert alert in graded.basis


def test_basis_names_the_observation() -> None:
    graded = grade_tls(probe(ok("X25519"), ("X25519MLKEM768",)))
    assert "X25519MLKEM768" in graded.basis
    assert "X25519" in graded.basis


@pytest.mark.parametrize(
    "p",
    [
        probe(ok(None), ("X25519MLKEM768",)),
        probe(ok(None)),
        probe(ok(None, "TLSv1.2"), baseline=ok(None, "TLSv1.2")),
        probe(failed(), baseline=ok(None)),
    ],
)
def test_basis_never_prints_an_unknown_as_a_value(p: TlsProbe) -> None:
    assert "None" not in grade_tls(p).basis


def test_t1_group_unread_basis_reads_as_one_sentence() -> None:
    basis = grade_tls(probe(ok(None), ("X25519MLKEM768",))).basis
    assert basis.count(" but ") == 1
    assert "without reporting the key exchange group" in basis


def test_t2_failure_basis_names_group_and_reason() -> None:
    basis = grade_tls(probe(ok("X25519"), t2_failure=failed("timed out"))).basis
    assert "X25519MLKEM768 (timed out)" in basis


def test_only_t2_completed_states_both_results() -> None:
    basis = grade_tls(
        probe(failed("timed out"), ("X25519MLKEM768",), failed("timed out"))
    ).basis
    assert "T2 accepted X25519MLKEM768" in basis
    assert "T1 failed (timed out)" in basis
    assert "No handshake completed" not in basis


@needs_openssl
class TestLiveLocalServer:
    """Grade real probes of local s_server instances."""

    def test_hybrid_refused_with_an_alert_is_classical_only(
        self, tls_server: ServerFactory
    ) -> None:
        g = grade_tls(live(tls_server("-groups", "X25519:secp256r1")))
        assert g.grade is Grade.CLASSICAL_ONLY

    def test_pure_mlkem_only_gets_its_own_label(
        self, tls_server: ServerFactory
    ) -> None:
        # Browsers offer only the hybrid, so they get X25519 here (§3), but
        # "Classical only" would be false on its own (#125).
        g = grade_tls(live(tls_server("-groups", "MLKEM1024:MLKEM768:X25519")))
        assert g.grade is Grade.NO_HYBRID
        assert g.basis.endswith("accepted only pure ML-KEM (MLKEM768, MLKEM1024).")

    @pytest.mark.parametrize("groups", ["MLKEM768", "MLKEM768:MLKEM1024"])
    def test_a_server_with_only_pure_mlkem_is_not_could_not_test(
        self, tls_server: ServerFactory, groups: str
    ) -> None:
        # #125's own case: T1 and T3 are refused, only pure ML-KEM completes.
        g = grade_tls(live(tls_server("-groups", groups)))
        assert g.grade is Grade.NO_HYBRID, g.basis
        assert g.basis.startswith("T1 and T3 failed (T1: ")
        assert "No handshake completed" not in g.basis
        pure = ", ".join(sorted(groups.split(":"), key=["MLKEM768", "MLKEM1024"].index))
        assert g.basis.endswith(f"accepted only pure ML-KEM ({pure}).")

    def test_x25519_only_is_still_classical_only(
        self, tls_server: ServerFactory
    ) -> None:
        g = grade_tls(live(tls_server("-groups", "X25519")))
        assert g.grade is Grade.CLASSICAL_ONLY

    def test_tls12_rsa_key_transport_is_classical_only(
        self, tls_server: ServerFactory, rsa_cert: tuple[Path, Path]
    ) -> None:
        cert, key = rsa_cert
        port = tls_server(
            "-tls1_2", "-cipher", "AES128-SHA:@SECLEVEL=0",
            "-cert", str(cert), "-key", str(key),
        )  # fmt: skip
        g = grade_tls(live(port))
        assert g.grade is Grade.CLASSICAL_ONLY
        assert "None" not in g.basis


def live(port: int) -> TlsProbe:
    return probe_tls(
        "127.0.0.1", port, servername="localhost", openssl=OPENSSL, timeout=10
    )


# --- SSH --------------------------------------------------------------------


def ssh_seen(*kex: str) -> SshProbe:
    return SshProbe(host="example.test", port=22, completed=True, kex=kex)


@pytest.mark.parametrize(
    ("p", "expected"),
    [
        pytest.param(
            ssh_seen("mlkem768x25519-sha256", "curve25519-sha256"),
            Grade.READY,
            id="mlkem",
        ),
        pytest.param(
            ssh_seen("mlkem768nistp256-sha256", "curve25519-sha256"),
            Grade.HYBRID_PARTIAL,
            id="mlkem-nistp256-not-proposed-by-default-clients",
        ),
        pytest.param(
            ssh_seen("curve25519-sha256", "mlkem1024nistp384-sha384"),
            Grade.HYBRID_PARTIAL,
            id="mlkem1024-nistp384-not-implemented-by-openssh",
        ),
        pytest.param(
            ssh_seen("mlkem768nistp256-sha256", "mlkem768x25519-sha256"),
            Grade.READY,
            id="nistp256-plus-default-method",
        ),
        pytest.param(
            ssh_seen("mlkem999example-sha256", "curve25519-sha256"),
            Grade.CLASSICAL_ONLY,
            id="unknown-name-is-not-pq",
        ),
        pytest.param(
            ssh_seen("curve25519-sha256", "sntrup761x25519-sha512@openssh.com"),
            Grade.READY,
            id="sntrup-not-first",
        ),
        pytest.param(
            ssh_seen("curve25519-sha256", "ecdh-sha2-nistp256"),
            Grade.CLASSICAL_ONLY,
            id="classical",
        ),
        pytest.param(ssh_seen(), Grade.COULD_NOT_TEST, id="empty-list"),
        pytest.param(
            SshProbe(host="example.test", port=22, completed=False, error="timed out"),
            Grade.COULD_NOT_TEST,
            id="kexinit-not-seen",
        ),
    ],
)
def test_grade_ssh(p: SshProbe, expected: Grade) -> None:
    assert grade_ssh(p).grade is expected


def test_ssh_basis_names_methods_and_errors() -> None:
    assert (
        "sntrup761x25519-sha512"
        in grade_ssh(ssh_seen("sntrup761x25519-sha512", "curve25519-sha256")).basis
    )
    assert "curve25519-sha256" in grade_ssh(ssh_seen("curve25519-sha256")).basis
    not_seen = SshProbe(
        host="example.test", port=22, completed=False, error="connection refused"
    )
    assert "connection refused" in grade_ssh(not_seen).basis


@needs_openssh
class TestLiveSsh:
    def test_mlkem_sshd_is_ready(self, ssh_server: SshServerFactory) -> None:
        srv = ssh_server("mlkem768x25519-sha256,curve25519-sha256")
        p = probe_ssh("127.0.0.1", srv.port, ssh=SSH, timeout=10)
        assert grade_ssh(p).grade is Grade.READY

    def test_classical_sshd_is_classical_only(
        self, ssh_server: SshServerFactory
    ) -> None:
        srv = ssh_server("curve25519-sha256")
        p = probe_ssh("127.0.0.1", srv.port, ssh=SSH, timeout=10)
        assert grade_ssh(p).grade is Grade.CLASSICAL_ONLY


def test_grade_labels_match_the_methodology() -> None:
    assert [str(g) for g in Grade] == [
        "Ready",
        "Hybrid partial",
        "Classical only",
        "No hybrid (pure ML-KEM only)",
        "Could not test",
    ]


@pytest.mark.parametrize(
    ("grades", "index"),
    [
        ([Grade.READY, Grade.CLASSICAL_ONLY, Grade.HYBRID_PARTIAL], 1),
        ([Grade.READY, Grade.READY], 0),  # a tie goes to the first
        ([Grade.COULD_NOT_TEST, Grade.READY], 1),  # no grade is skipped
        ([Grade.READY, Grade.NO_HYBRID, Grade.CLASSICAL_ONLY], 1),  # same rank
        ([Grade.COULD_NOT_TEST], None),
        ([], None),
    ],
)
def test_weakest(grades: list[Grade], index: int | None) -> None:
    assert weakest(grades) == index
