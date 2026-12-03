"""Tests for certificate facts (pqc_ready.probes.cert).

Certificates are generated on the fly with the real openssl, never fetched.
"""

import subprocess
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import FIXTURES, OPENSSL, ServerFactory, needs_openssl

from pqc_ready.probes import cert, tls


def make_cert(tmp: Path, name: str, *args: str, days: str = "30") -> str:
    """Self-sign a test certificate with ``openssl req``; return its PEM."""
    key, pem = tmp / f"{name}.key", tmp / f"{name}.pem"
    subprocess.run(
        [OPENSSL, "req", "-x509", *args, "-keyout", key, "-out", pem,
         "-days", days, "-nodes", "-subj", f"/CN={name}.test"],
        check=True, capture_output=True,
    )  # fmt: skip
    return pem.read_text()


def test_parse_recorded_x509_text() -> None:
    c = cert.parse_x509_text((FIXTURES / "cert" / "ec-p256.txt").read_text())
    assert (c.key_type, c.key_bits, c.curve) == ("ECDSA", 256, "P-256")
    assert c.signature_algorithm == "ecdsa-with-SHA256"
    assert c.subject == "CN=ec.test"
    assert c.not_after == datetime(2026, 12, 4, 17, 28, 45, tzinfo=UTC)


def test_output_without_a_key_algorithm_is_an_error() -> None:
    with pytest.raises(ValueError, match="public key algorithm"):
        cert.parse_x509_text("Certificate:\n")


@pytest.mark.parametrize(
    ("sig", "sha1"),
    [
        ("sha1WithRSAEncryption", True),
        ("ecdsa-with-SHA1", True),
        ("dsaWithSHA1", True),
        ("sha256WithRSAEncryption", False),
        ("ecdsa-with-SHA384", False),
        ("ML-DSA-65", False),
    ],
)
def test_sha1_signature_names(sig: str, sha1: bool) -> None:
    c = cert.parse_x509_text((FIXTURES / "cert" / "ec-p256.txt").read_text())
    assert replace(c, signature_algorithm=sig).sha1_signature is sha1


def test_openssl_4_key_size_line() -> None:
    # OpenSSL 4.x adds the security level to the size line (seen on 4.1.1).
    out = (FIXTURES / "cert" / "ec-p256.txt").read_text()
    out4 = out.replace(
        "Public-Key: (256 bit)", "Public-Key: (256 bit field, 128 bit security level)"
    )
    assert out4 != out
    assert cert.parse_x509_text(out4).key_bits == 256


def test_split_chain_keeps_order() -> None:
    a = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
    b = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"
    out = f"CONNECTED\n 0 s:CN=leaf\n{a}\n 1 s:CN=ca\n{b}\n---\n"
    assert cert.split_chain(out) == [a + "\n", b + "\n"]


@needs_openssl
class TestDescribe:
    def test_rsa_2048(self, tmp_path: Path) -> None:
        c = cert.describe(make_cert(tmp_path, "rsa", "-newkey", "rsa:2048"),
                          openssl=OPENSSL)  # fmt: skip
        assert (c.key_type, c.key_bits) == ("RSA", 2048)
        assert c.signature_algorithm == "sha256WithRSAEncryption"
        assert not c.weak_rsa
        assert not c.pq_key

    def test_rsa_1024_is_weak(self, tmp_path: Path) -> None:
        pem = make_cert(tmp_path, "rsa1024", "-newkey", "rsa:1024")
        assert cert.describe(pem, openssl=OPENSSL).weak_rsa

    def test_sha1_signature_is_flagged(self, tmp_path: Path) -> None:
        pem = make_cert(tmp_path, "sha1", "-newkey", "rsa:2048", "-sha1")
        assert cert.describe(pem, openssl=OPENSSL).sha1_signature

    def test_rsa_pss_1024_with_sha1_is_flagged(self, tmp_path: Path) -> None:
        pem = make_cert(
            tmp_path, "pss1024", "-newkey", "rsa-pss",
            "-pkeyopt", "rsa_keygen_bits:1024",
            "-sha1", "-sigopt", "rsa_padding_mode:pss",
        )  # fmt: skip
        c = cert.describe(pem, openssl=OPENSSL)
        assert (c.key_type, c.key_bits) == ("RSA-PSS", 1024)
        assert (c.signature_algorithm, c.signature_hash) == ("rsassaPss", "sha1")
        assert c.weak_rsa
        assert c.sha1_signature

    def test_rsa_pss_2048_with_sha256_is_not_flagged(self, tmp_path: Path) -> None:
        pem = make_cert(
            tmp_path, "pss2048", "-newkey", "rsa-pss",
            "-pkeyopt", "rsa_keygen_bits:2048",
            "-sha256", "-sigopt", "rsa_padding_mode:pss",
        )  # fmt: skip
        c = cert.describe(pem, openssl=OPENSSL)
        assert c.signature_hash == "sha256"
        assert not c.weak_rsa
        assert not c.sha1_signature

    def test_ml_dsa_key_and_signature(self, tmp_path: Path) -> None:
        c = cert.describe(make_cert(tmp_path, "mldsa", "-newkey", "mldsa65"),
                          openssl=OPENSSL)  # fmt: skip
        assert c.key_type == "ML-DSA-65"
        assert c.pq_key
        assert c.pq_signature
        assert c.key_bits is None

    def test_expiry(self, tmp_path: Path) -> None:
        c = cert.describe(make_cert(tmp_path, "ed", "-newkey", "ed25519", days="1"),
                          openssl=OPENSSL)  # fmt: skip
        assert c.key_type == "ED25519"
        assert not c.expired(datetime.now(UTC))
        assert c.expired(datetime.now(UTC) + timedelta(days=2))

    def test_chain_from_a_live_baseline_handshake(
        self, tmp_path: Path, tls_server: ServerFactory
    ) -> None:
        # An ML-DSA-65 server certificate, served over TLS 1.3 by s_server.
        pem = make_cert(tmp_path, "pqserver", "-newkey", "mldsa65")
        port = tls_server(
            "-cert", str(tmp_path / "pqserver.pem"),
            "-key", str(tmp_path / "pqserver.key"),
        )  # fmt: skip
        probe = tls.probe_tls("127.0.0.1", port, servername="localhost",
                              openssl=OPENSSL, timeout=10)  # fmt: skip
        chain = cert.describe_chain(probe.baseline.raw, openssl=OPENSSL)
        assert [c.key_type for c in chain] == ["ML-DSA-65"]
        assert chain[0].pem == pem
