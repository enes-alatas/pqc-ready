"""Tests for the SSH probe (pqc_ready.probes.ssh).

* Parser tests read real ``ssh -vv`` output recorded from local sshd
  instances (tests/fixtures/ssh/).
* Live tests start sshd on 127.0.0.1 and probe it. They need OpenSSH 9.9+
  and are skipped otherwise. No test connects anywhere but the local machine.
"""

import socket
import threading
from pathlib import Path

import pytest
from conftest import FIXTURES, SSH, SshServerFactory, free_port, needs_openssh

from pqc_ready.probes import ssh


def recorded(name: str) -> str:
    return (FIXTURES / "ssh" / f"{name}.txt").read_text()


class TestParseSshDebug:
    def test_server_kexinit_is_read_not_the_clients(self) -> None:
        p = ssh.parse_ssh_debug(recorded("mlkem-offered"), "127.0.0.1", 22)
        assert p.completed
        # The client's own proposal (printed first) lists sntrup too;
        # the server's does not.
        assert p.kex == ("mlkem768x25519-sha256", "curve25519-sha256")
        assert p.pq_kex == ["mlkem768x25519-sha256"]
        assert p.host_key_types == ("ssh-ed25519",)

    def test_pseudo_methods_are_not_key_exchange_methods(self) -> None:
        p = ssh.parse_ssh_debug(recorded("mlkem-offered"), "127.0.0.1", 22)
        assert not set(p.kex) & ssh.PSEUDO_KEX

    def test_banner_is_recorded(self) -> None:
        p = ssh.parse_ssh_debug(recorded("mlkem-offered"), "127.0.0.1", 22)
        assert p.software is not None
        assert p.software.startswith("OpenSSH_")

    def test_classical_only(self) -> None:
        p = ssh.parse_ssh_debug(recorded("classical-only"), "127.0.0.1", 22)
        assert p.completed
        assert p.pq_kex == []

    def test_sntrup_only(self) -> None:
        p = ssh.parse_ssh_debug(recorded("sntrup-only"), "127.0.0.1", 22)
        assert p.pq_kex == ["sntrup761x25519-sha512@openssh.com"]

    def test_connection_refused(self) -> None:
        p = ssh.parse_ssh_debug(recorded("connection-refused"), "127.0.0.1", 22)
        assert not p.completed
        assert p.kex == ()
        assert p.error == "connection refused"

    def test_unknown_output_is_never_read_as_a_result(self) -> None:
        p = ssh.parse_ssh_debug("garbage\n", "127.0.0.1", 22)
        assert not p.completed
        assert p.pq_kex == []


@needs_openssh
class TestLiveLocalServer:
    def test_mlkem_server(self, ssh_server: SshServerFactory) -> None:
        srv = ssh_server("mlkem768x25519-sha256,curve25519-sha256")
        p = ssh.probe_ssh("127.0.0.1", srv.port, ssh=SSH, timeout=10)
        assert p.kex == ("mlkem768x25519-sha256", "curve25519-sha256")
        assert p.pq_kex == ["mlkem768x25519-sha256"]

    def test_both_pq_methods(self, ssh_server: SshServerFactory) -> None:
        srv = ssh_server(
            "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"
        )
        p = ssh.probe_ssh("127.0.0.1", srv.port, ssh=SSH, timeout=10)
        assert p.pq_kex == ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]

    def test_classical_server(self, ssh_server: SshServerFactory) -> None:
        srv = ssh_server("curve25519-sha256,ecdh-sha2-nistp256", "ecdsa")
        p = ssh.probe_ssh("127.0.0.1", srv.port, ssh=SSH, timeout=10)
        assert p.completed
        assert p.pq_kex == []
        assert p.host_key_types == ("ecdsa-sha2-nistp256",)

    def test_no_login_is_attempted(self, ssh_server: SshServerFactory) -> None:
        srv = ssh_server("mlkem768x25519-sha256")
        ssh.probe_ssh("127.0.0.1", srv.port, ssh=SSH, timeout=10)
        log = srv.log.read_text()
        assert "no matching host key type found" in log
        assert "user" not in log.lower()

    def test_silent_server_times_out(self) -> None:
        # A tarpit: the kernel accepts the connection, nobody ever answers.
        # ssh's own ConnectTimeout ends this during the banner exchange.
        with socket.socket() as tarpit:
            tarpit.bind(("127.0.0.1", 0))
            tarpit.listen()
            port = tarpit.getsockname()[1]
            p = ssh.probe_ssh("127.0.0.1", port, ssh=SSH, timeout=1)
        assert not p.completed
        assert p.error == "timed out"
        assert "Connection established" in p.raw

    def test_stall_after_banner_keeps_what_ssh_printed(self) -> None:
        # The server sends its banner, then nothing. ssh has no timeout
        # after the banner, so the probe's own deadline must end it.
        with socket.socket() as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen()
            port = srv.getsockname()[1]
            conns: list[socket.socket] = []

            def serve() -> None:
                conn, _ = srv.accept()
                conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Stall\r\n")
                conns.append(conn)  # hold it open, say nothing more

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            p = ssh.probe_ssh("127.0.0.1", port, ssh=SSH, timeout=1)
            t.join(timeout=5)
            for conn in conns:
                conn.close()
        assert not p.completed
        assert p.error == "timed out"
        assert p.software == "OpenSSH_9.6p1 Stall"
        assert p.kex == ()

    def test_nothing_listening(self) -> None:
        p = ssh.probe_ssh("127.0.0.1", free_port(), ssh=SSH, timeout=5)
        assert not p.completed
        assert p.error == "connection refused"


def test_old_openssh_is_refused(tmp_path: Path) -> None:
    fake = tmp_path / "ssh"
    fake.write_text(
        "#!/bin/sh\necho 'OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13' >&2\n"
    )
    fake.chmod(0o755)
    with pytest.raises(ssh.OpenSSHTooOldError, match=r"9\.6"):
        ssh.require_openssh(str(fake))
