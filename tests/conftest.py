"""Shared fixtures: local OpenSSL test servers. Nothing here leaves 127.0.0.1."""

import os
import shutil
import socket
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from pqc_ready.probes import tls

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

    def start(*args: str) -> int:
        port = free_port()
        proc = subprocess.Popen(
            [
                OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}",
                "-cert", cert, "-key", key, "-www", "-quiet", *args,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )  # fmt: skip
        procs.append(proc)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            except OSError:
                time.sleep(0.05)
            else:
                return port
        pytest.fail("s_server did not start")

    yield start
    for proc in procs:
        proc.terminate()
        proc.wait(timeout=5)
