"""Shared fixtures: local OpenSSL and OpenSSH test servers on 127.0.0.1 only."""

import contextlib
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from pqc_ready.probes import ssh, tls

OPENSSL = os.environ.get("PQC_READY_OPENSSL", "openssl")
FIXTURES = Path(__file__).parent / "fixtures"


def _openssl_ok() -> bool:
    if shutil.which(OPENSSL) is None:
        return False
    try:
        tls.require_openssl(OPENSSL)
    except (tls.OpenSSLTooOldError, subprocess.SubprocessError, OSError):
        return False
    return True


OPENSSL_OK = _openssl_ok()

if os.environ.get("PQC_READY_REQUIRE_LIVE") and not OPENSSL_OK:
    # CI sets this so the live tests can never be skipped there unnoticed.
    msg = f"PQC_READY_REQUIRE_LIVE is set but {OPENSSL!r} is not OpenSSL 3.5+"
    raise RuntimeError(msg)

needs_openssl = pytest.mark.skipif(
    not OPENSSL_OK, reason="needs OpenSSL 3.5+ (set PQC_READY_OPENSSL)"
)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


@pytest.fixture(scope="session")
def ec_cert(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """A throwaway self-signed P-256 certificate for CN=localhost."""
    d = tmp_path_factory.mktemp("cert")
    cert, key = d / "cert.pem", d / "key.pem"
    subprocess.run(
        [
            OPENSSL, "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", key, "-out", cert, "-days", "1", "-nodes",
            "-subj", "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return cert, key


@pytest.fixture(scope="session")
def rsa_cert(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """A throwaway self-signed RSA-2048 certificate for CN=localhost."""
    d = tmp_path_factory.mktemp("rsa")
    cert, key = d / "cert.pem", d / "key.pem"
    subprocess.run(
        [
            OPENSSL, "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key, "-out", cert, "-days", "1", "-nodes",
            "-subj", "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return cert, key


type ServerFactory = Callable[..., int]


@pytest.fixture
def tls_server(ec_cert: tuple[Path, Path]) -> Iterator[ServerFactory]:
    """Start ``openssl s_server`` on 127.0.0.1 with extra args; return its port."""
    cert, key = ec_cert
    procs: list[subprocess.Popen[bytes]] = []

    def start(*args: str, host: str = "127.0.0.1", port: int | None = None) -> int:
        port = port or free_port()
        proc = subprocess.Popen(
            [
                OPENSSL, "s_server", "-accept", f"{host}:{port}",
                "-cert", cert, "-key", key, "-www", "-quiet", *args,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )  # fmt: skip
        procs.append(proc)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                socket.create_connection((host, port), timeout=0.2).close()
            except OSError:
                time.sleep(0.05)
            else:
                return port
        pytest.fail("s_server did not start")

    yield start
    for proc in procs:
        proc.terminate()
        proc.wait(timeout=5)


type RelayFactory = Callable[[int, float], int]


@pytest.fixture
def delay_relay() -> Iterator[RelayFactory]:
    """A TCP relay on 127.0.0.1 that delays every chunk by ``delay`` seconds
    each way, so a local server behaves like one a round trip away (#116)."""
    servers: list[socket.socket] = []

    def pump(src: socket.socket, dst: socket.socket, delay: float) -> None:
        with src, dst:
            while data := src.recv(65536):
                time.sleep(delay)
                try:
                    dst.sendall(data)
                except OSError:
                    return
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    def serve(listener: socket.socket, upstream: int, delay: float) -> None:
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return  # closed at teardown
            server = socket.create_connection(("127.0.0.1", upstream))
            for a, b in ((client, server), (server, client)):
                threading.Thread(
                    target=pump, args=(a.dup(), b.dup(), delay), daemon=True
                ).start()
            client.close()
            server.close()

    def start(upstream: int, delay: float) -> int:
        listener = socket.create_server(("127.0.0.1", 0))
        servers.append(listener)
        threading.Thread(
            target=serve, args=(listener, upstream, delay), daemon=True
        ).start()
        return int(listener.getsockname()[1])

    yield start
    for listener in servers:
        listener.close()


type CapFactory = Callable[[int, int], int]


@pytest.fixture
def capped_relay() -> Iterator[CapFactory]:
    """A TCP relay on 127.0.0.1 that lets at most ``cap`` connections through
    at once, and closes any extra one as soon as it connects. Some servers
    and firewalls limit connections per client like this (#163)."""
    servers: list[socket.socket] = []

    def pump(src: socket.socket, dst: socket.socket, done: Callable[[], None]) -> None:
        with src, dst:
            try:
                while data := src.recv(65536):
                    dst.sendall(data)
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        done()

    def serve(listener: socket.socket, upstream: int, cap: int) -> None:
        slots = threading.Semaphore(cap)
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return  # closed at teardown
            if not slots.acquire(blocking=False):
                client.close()
                continue
            server = socket.create_connection(("127.0.0.1", upstream))
            left = [2]
            lock = threading.Lock()

            def done(left: list[int] = left, lock: threading.Lock = lock) -> None:
                with lock:
                    left[0] -= 1
                    if left[0] == 0:
                        slots.release()

            for a, b in ((client, server), (server, client)):
                threading.Thread(
                    target=pump, args=(a.dup(), b.dup(), done), daemon=True
                ).start()
            client.close()
            server.close()

    def start(upstream: int, cap: int) -> int:
        listener = socket.create_server(("127.0.0.1", 0))
        servers.append(listener)
        threading.Thread(
            target=serve, args=(listener, upstream, cap), daemon=True
        ).start()
        return int(listener.getsockname()[1])

    yield start
    for listener in servers:
        listener.close()


# --- SSH --------------------------------------------------------------------

SSH = os.environ.get("PQC_READY_SSH", "ssh")
SSH_KEYGEN = os.environ.get("PQC_READY_SSH_KEYGEN", "ssh-keygen")
SSHD = os.environ.get("PQC_READY_SSHD") or shutil.which("sshd") or "/usr/sbin/sshd"
#: OpenSSH 10 sshd starts these helpers. A non-standard install must name them.
SSHD_SESSION = os.environ.get("PQC_READY_SSHD_SESSION")
SSHD_AUTH = os.environ.get("PQC_READY_SSHD_AUTH")


def _sshd_version() -> tuple[int, int] | None:
    # Older sshd has no -V; it then prints its version in the usage text.
    proc = subprocess.run(
        [SSHD, "-V"], capture_output=True, text=True, check=False, timeout=10
    )
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", proc.stderr + proc.stdout)
    return (int(m[1]), int(m[2])) if m else None


def _openssh_ok() -> bool:
    """Both the ssh client and sshd must be OpenSSH 9.9+."""
    if shutil.which(SSH) is None or not Path(SSHD).exists():
        return False
    try:
        ssh.require_openssh(SSH)
        sshd_version = _sshd_version()
    except (ssh.OpenSSHTooOldError, subprocess.SubprocessError, OSError):
        return False
    return sshd_version is not None and sshd_version >= ssh.MIN_OPENSSH


OPENSSH_OK = _openssh_ok()

if os.environ.get("PQC_READY_REQUIRE_LIVE") and not OPENSSH_OK:
    msg = f"PQC_READY_REQUIRE_LIVE is set but {SSH!r}/{SSHD!r} are not OpenSSH 9.9+"
    raise RuntimeError(msg)

needs_openssh = pytest.mark.skipif(
    not OPENSSH_OK, reason="needs OpenSSH 9.9+ ssh and sshd (set PQC_READY_SSH/SSHD)"
)


@dataclass(frozen=True, slots=True)
class SshServer:
    port: int
    log: Path
    """sshd's own log, to check what the probe did on the server side."""


type SshServerFactory = Callable[..., SshServer]


@pytest.fixture
def ssh_server(tmp_path: Path) -> Iterator[SshServerFactory]:
    """Start a throwaway sshd on 127.0.0.1 with the given KexAlgorithms."""
    procs: list[subprocess.Popen[bytes]] = []

    def start(kex: str, host_key_type: str = "ed25519") -> SshServer:
        d = tmp_path / f"sshd{len(procs)}"
        d.mkdir()
        host_key = d / "host_key"
        subprocess.run(
            [SSH_KEYGEN, "-q", "-t", host_key_type, "-N", "", "-f", host_key],
            check=True,
            capture_output=True,
        )
        port = free_port()
        log = d / "sshd.log"
        config = [
            f"Port {port}",
            "ListenAddress 127.0.0.1",
            f"HostKey {host_key}",
            "PidFile none",
            "UsePAM no",
            f"KexAlgorithms {kex}",
        ]
        if SSHD_SESSION:
            config.append(f"SshdSessionPath {SSHD_SESSION}")
        if SSHD_AUTH:
            config.append(f"SshdAuthPath {SSHD_AUTH}")
        (d / "sshd_config").write_text("\n".join(config) + "\n")
        proc = subprocess.Popen(
            [SSHD, "-D", "-f", d / "sshd_config", "-E", log],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(proc)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            except OSError:
                time.sleep(0.05)
            else:
                return SshServer(port=port, log=log)
        pytest.fail(f"sshd did not start: {log.read_text() if log.exists() else ''}")

    yield start
    for proc in procs:
        proc.terminate()
        proc.wait(timeout=5)
