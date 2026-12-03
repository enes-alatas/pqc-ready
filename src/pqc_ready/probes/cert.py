"""Certificate facts (docs/METHODOLOGY.md §2.3).

The chain comes from the TLS baseline handshake (T3, ``s_client
-showcerts``). Each certificate is described by ``openssl x509``. Nothing
here lowers a grade: certificates are reported as information, and the
flags below say what a reader should know.
"""

import re
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

_PEM_RE: Final = re.compile(
    r"-----BEGIN CERTIFICATE-----\n.+?\n-----END CERTIFICATE-----", re.DOTALL
)
_NOT_BEFORE_RE: Final = re.compile(r"^notBefore=(.+)$", re.MULTILINE)
_NOT_AFTER_RE: Final = re.compile(r"^notAfter=(.+)$", re.MULTILINE)
_SIG_RE: Final = re.compile(r"^\s+Signature Algorithm: (.+)$", re.MULTILINE)
#: RSA-PSS names its hash on the line right under the algorithm.
_SIG_HASH_RE: Final = re.compile(
    r"^\s+Signature Algorithm: .+\n\s+Hash Algorithm: (\S+)", re.MULTILINE
)
_SUBJECT_RE: Final = re.compile(r"^\s+Subject: ?(.*)$", re.MULTILINE)
_ISSUER_RE: Final = re.compile(r"^\s+Issuer: ?(.*)$", re.MULTILINE)
_KEY_ALG_RE: Final = re.compile(r"^\s+Public Key Algorithm: (.+)$", re.MULTILINE)
# OpenSSL 3.x: "(256 bit)". OpenSSL 4.x: "(256 bit field, 128 bit security level)".
_KEY_BITS_RE: Final = re.compile(r"Public-Key: \((\d+) bit")
_CURVE_RE: Final = re.compile(r"^\s+NIST CURVE: (.+)$", re.MULTILINE)
_SHA1_RE: Final = re.compile(r"sha-?1(?!\d)", re.IGNORECASE)
_OID_RE: Final = re.compile(r"^\s+ASN1 OID: (.+)$", re.MULTILINE)

# OpenSSL's names for key types, as the report shows them.
_KEY_NAMES: Final = {
    "rsaEncryption": "RSA",
    "rsassaPss": "RSA-PSS",
    "id-ecPublicKey": "ECDSA",
}
_RSA_KEY_TYPES: Final = frozenset({"RSA", "RSA-PSS"})

#: Post-quantum signature algorithm families (FIPS 204 and FIPS 205).
PQ_SIGNATURE_PREFIXES: Final = ("ML-DSA-", "SLH-DSA-")


@dataclass(frozen=True, slots=True, kw_only=True)
class Certificate:
    subject: str
    issuer: str
    key_type: str
    """RSA, RSA-PSS, ECDSA, ED25519, ML-DSA-65, and so on."""
    key_bits: int | None
    """Key size for RSA and ECDSA. None where OpenSSL prints none."""
    curve: str | None
    """For ECDSA keys, for example P-256."""
    signature_algorithm: str
    """How the issuer signed this certificate, as OpenSSL names it."""
    signature_hash: str | None = None
    """The hash OpenSSL prints under the algorithm (RSA-PSS), else None."""
    not_before: datetime
    not_after: datetime
    pem: str

    @property
    def pq_key(self) -> bool:
        return self.key_type.startswith(PQ_SIGNATURE_PREFIXES)

    @property
    def pq_signature(self) -> bool:
        return self.signature_algorithm.startswith(PQ_SIGNATURE_PREFIXES)

    @property
    def weak_rsa(self) -> bool:
        """RSA under 2048 bits: weak today, without any quantum computer."""
        return (
            self.key_type in _RSA_KEY_TYPES
            and self.key_bits is not None
            and (self.key_bits < 2048)
        )

    @property
    def sha1_signature(self) -> bool:
        """sha1WithRSAEncryption, ecdsa-with-SHA1, RSA-PSS with sha1, etc."""
        return any(
            _SHA1_RE.search(name) is not None
            for name in (self.signature_algorithm, self.signature_hash or "")
        )

    def expired(self, now: datetime) -> bool:
        return now > self.not_after


def split_chain(s_client_output: str) -> list[str]:
    """The PEM certificates in ``s_client -showcerts`` output, leaf first."""
    return [m[0] + "\n" for m in _PEM_RE.finditer(s_client_output)]


def describe(pem: str, *, openssl: str = "openssl") -> Certificate:
    """Describe one PEM certificate with ``openssl x509``."""
    out = subprocess.run(
        [
            openssl, "x509", "-noout",
            "-startdate", "-enddate", "-dateopt", "iso_8601",
            "-text", "-certopt", "no_sigdump,no_extensions,no_version,no_serial",
            "-nameopt", "RFC2253",
        ],
        input=pem,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout  # fmt: skip
    return parse_x509_text(out, pem)


def parse_x509_text(out: str, pem: str = "") -> Certificate:
    """Parse ``openssl x509 -text`` output (with ISO 8601 start/end dates)."""
    key_alg = _required(_KEY_ALG_RE, out, "public key algorithm")
    curve = _CURVE_RE.search(out) or _OID_RE.search(out)
    bits = _KEY_BITS_RE.search(out)
    sig_hash = _SIG_HASH_RE.search(out)
    return Certificate(
        subject=_required(_SUBJECT_RE, out, "subject"),
        issuer=_required(_ISSUER_RE, out, "issuer"),
        key_type=_KEY_NAMES.get(key_alg, key_alg),
        key_bits=int(bits[1]) if bits else None,
        curve=curve[1].strip() if curve else None,
        signature_algorithm=_required(_SIG_RE, out, "signature algorithm"),
        signature_hash=sig_hash[1] if sig_hash else None,
        not_before=_iso(_required(_NOT_BEFORE_RE, out, "notBefore")),
        not_after=_iso(_required(_NOT_AFTER_RE, out, "notAfter")),
        pem=pem,
    )


def describe_chain(
    s_client_output: str, *, openssl: str = "openssl"
) -> list[Certificate]:
    return [describe(pem, openssl=openssl) for pem in split_chain(s_client_output)]


def _required(pattern: re.Pattern[str], text: str, what: str) -> str:
    if (m := pattern.search(text)) is None:
        raise ValueError(f"openssl x509 printed no {what}")
    return m[1].strip()


def _iso(value: str) -> datetime:
    # "2026-12-04 17:28:45Z"
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%SZ").replace(tzinfo=UTC)
