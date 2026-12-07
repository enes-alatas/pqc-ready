"""TLS key exchange probe (docs/METHODOLOGY.md §2.1).

Every observation comes from a real handshake made by ``openssl s_client``
(OpenSSL 3.5 or newer). This module only builds the command lines and parses
what OpenSSL prints. It never decides a grade, and it never guesses: a value
OpenSSL did not print stays ``None``.
"""

import ipaddress
import re
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import Final

#: Hybrid ML-KEM groups (RFC 10024), probed one by one in T2.
PQ_GROUPS: Final = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")

#: Pure ML-KEM groups (IANA, from draft-ietf-tls-mlkem), with no classical
#: half. Also probed one by one in T2, as information: browsers don't offer
#: them, so they never change the grade (METHODOLOGY.md §3).
PURE_MLKEM_GROUPS: Final = ("MLKEM512", "MLKEM768", "MLKEM1024")

#: T1: the shape a current browser offers. A key share is sent for the
#: hybrid and for X25519 (the ``*`` prefix), hybrid first. secp256r1 and
#: secp384r1 are listed without key shares. A TLS 1.2 server with an ECDSA
#: certificate needs its certificate's curve listed (RFC 8422 §5.1), and
#: browsers list these too.
T1_GROUPS: Final = "*X25519MLKEM768:*X25519:secp256r1:secp384r1"

#: T3: classical groups only. This is the baseline that shows the endpoint
#: speaks TLS at all, and it captures the certificate chain.
T3_GROUPS: Final = "X25519:secp256r1:secp384r1:secp521r1:X448"

#: The steps of ``probe_tls``, in order, by the name it passes to
#: ``on_step``. "T2" is every group of PQ_GROUPS and PURE_MLKEM_GROUPS, each
#: in its own handshake, all at the same time (#163).
STEPS: Final = ("T1", "T2", "T3")

#: T2's handshakes, run at the same time. Some servers never answer a
#: ClientHello whose groups they don't support, so each of those handshakes
#: waits out its timeout; together they wait once, not six times (#163).
T2_GROUPS: Final = (*PQ_GROUPS, *PURE_MLKEM_GROUPS)

MIN_OPENSSL: Final = (3, 5, 0)

type Version = tuple[int, int, int]

# OpenSSL prints the curve's own name for classical ECDHE. Report the IANA
# registry name instead, so names match the methodology and the registry.
_IANA_NAMES: Final = {"prime256v1": "secp256r1"}

_PROTOCOL_RE: Final = re.compile(r"^Protocol: (\S+)$", re.MULTILINE)
_CIPHER_RE: Final = re.compile(r"^New, (\S+), Cipher is (\S+)$", re.MULTILINE)
_TLS13_GROUP_RE: Final = re.compile(r"^Negotiated TLS1\.3 group: (\S+)$", re.MULTILINE)
_TEMP_KEY_RE: Final = re.compile(r"^(?:Peer|Server) Temp Key: (.+)$", re.MULTILINE)
_ERROR_RE: Final = re.compile(r":error:[0-9A-F]+:[^:]*:[^:]*:([^:\n]+)")
_ALERT_RE: Final = re.compile(r"SSL alert number (\d+)")
#: s_client prints this only when the server sent a CertificateRequest.
_CERT_REQUEST_RE: Final = re.compile(r"^Requested Signature Algorithms:", re.MULTILINE)
#: The alerts that mean "no shared parameters" (METHODOLOGY §2.1):
#: handshake_failure and insufficient_security (RFC 8446 §4.1.1), and
#: protocol_version, from a server that does not speak TLS 1.3 at all.
REFUSAL_ALERTS: Final = frozenset({40, 70, 71})
_ALERT_IN_ERROR_RE: Final = re.compile(r"\(TLS alert (\d+)\)")
#: How long the check after the handshake waits for the server's alert.
AFTER_HANDSHAKE_WAIT: Final = 5.0
_VERSION_RE: Final = re.compile(r"^OpenSSL (\d+)\.(\d+)\.(\d+)")


class OpenSSLTooOldError(RuntimeError):
    """The openssl binary cannot speak the hybrid ML-KEM groups."""


@dataclass(frozen=True, slots=True, kw_only=True)
class Handshake:
    """One ``openssl s_client`` run, as observed."""

    offered: str
    """The ``-groups`` value the client offered."""
    completed: bool
    """True only if OpenSSL reports a negotiated cipher."""
    protocol: str | None = None
    """For example ``TLSv1.3``. None if the handshake did not complete."""
    group: str | None = None
    """The key exchange group the server picked, by IANA name. For finite-field
    DH (TLS 1.2 only), OpenSSL's own description, such as ``DH, 2048 bits``,
    because OpenSSL does not name the group."""
    error: str | None = None
    """Why the handshake did not complete, in OpenSSL's words."""
    refused_after: str | None = None
    """An alert the server sent after the handshake completed, such as
    ``certificate required (TLS alert 116)``. The key exchange still
    happened, so ``group`` stands; the server then closed the connection."""
    raw: str = field(default="", repr=False)
    """The tool's full output (stdout, then stderr), kept as evidence."""


def parse_s_client(output: str, offered: str) -> Handshake:
    """Parse ``openssl s_client`` output into a :class:`Handshake`."""
    cipher = _CIPHER_RE.search(output)
    if cipher is None or cipher[2] == "(NONE)":
        return Handshake(
            offered=offered,
            completed=False,
            error=_failure_reason(output),
            raw=output,
        )
    protocol = _PROTOCOL_RE.search(output)
    return Handshake(
        offered=offered,
        completed=True,
        protocol=protocol[1] if protocol else cipher[1],
        group=_negotiated_group(output),
        # In TLS 1.3 a server that requires a client certificate rejects us
        # only after our Finished, when s_client has already printed the
        # cipher (#116).
        refused_after=_failure_reason(output) if _ALERT_RE.search(output) else None,
        raw=output,
    )


def _negotiated_group(output: str) -> str | None:
    # OpenSSL 3.5 prints this line in TLS 1.3 when it knows the group name,
    # and always for the hybrid groups.
    if (tls13 := _TLS13_GROUP_RE.search(output)) and tls13[1] != "<NULL>":
        return tls13[1]
    # Otherwise it names the server's ephemeral key: "X25519, 253 bits",
    # or "ECDH, prime256v1, 256 bits", or "DH, 2048 bits".
    if (temp := _TEMP_KEY_RE.search(output)) is None:
        return None
    match [part.strip() for part in temp[1].split(",")]:
        case ["ECDH", curve, *_]:
            return _IANA_NAMES.get(curve, curve)
        case ["DH", *_]:
            # Finite-field DH (TLS 1.2). Keep OpenSSL's own description,
            # because we cannot name the group from this line.
            return temp[1].strip()
        case [name, *_]:
            return name
    return None


def _failure_reason(output: str) -> str:
    reason = _ERROR_RE.search(output)
    if alert := _ALERT_RE.search(output):
        text = reason[1].strip() if reason else "alert"
        return f"{text} (TLS alert {alert[1]})"
    if "connect:errno=" in output or "BIO_connect" in output:
        return "connection failed"
    if reason:
        return reason[1].strip()
    return "handshake did not complete"


def openssl_version(openssl: str = "openssl") -> Version:
    """Return the version of the ``openssl`` binary as (major, minor, patch)."""
    out = subprocess.run(
        [openssl, "version"], capture_output=True, text=True, check=True, timeout=10
    ).stdout
    if (match := _VERSION_RE.match(out)) is None:
        raise OpenSSLTooOldError(f"cannot read the OpenSSL version from {out!r}")
    major, minor, patch = (int(x) for x in match.groups())
    return major, minor, patch


def require_openssl(openssl: str = "openssl") -> Version:
    """Fail unless ``openssl`` is 3.5 or newer (needed for ML-KEM groups)."""
    version = openssl_version(openssl)
    if version < MIN_OPENSSL:
        found = ".".join(map(str, version))
        raise OpenSSLTooOldError(f"OpenSSL {found} found; 3.5.0 or newer is needed")
    return version


def handshake(
    host: str,
    port: int,
    groups: str,
    *,
    servername: str | None = None,
    openssl: str = "openssl",
    timeout: float = 15.0,
    showcerts: bool = False,
    tls13_only: bool = False,
    check_after: bool = False,
) -> Handshake:
    """Run one real handshake offering ``groups`` and return what was seen.

    SNI is ``servername``, else ``host``. When ``host`` is an IP literal and
    no ``servername`` is given, no SNI is sent: RFC 6066 §3 does not allow
    IP addresses in it.

    With ``check_after``, a server that asked for a client certificate is
    connected to once more and given time to refuse us (#116), see
    :func:`_refusal_after`.
    """
    connect = f"[{host}]:{port}" if _is_ipv6(host) else f"{host}:{port}"
    cmd = [openssl, "s_client", "-connect", connect, "-groups", groups]
    if sni := servername or (None if is_ip(host) else host):
        cmd += ["-servername", sni]
    else:
        cmd.append("-noservername")
    if tls13_only:
        cmd.append("-tls1_3")
    if showcerts:
        cmd.append("-showcerts")
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,  # a refused handshake is a result, not an exception
        )
    except subprocess.TimeoutExpired as exc:
        # Keep whatever OpenSSL printed before the deadline, as evidence.
        # TimeoutExpired carries bytes even when text=True.
        raw = "".join(
            part.decode(errors="replace") if isinstance(part, bytes) else part
            for part in (exc.stdout, exc.stderr)
            if part
        )
        return Handshake(offered=groups, completed=False, error="timed out", raw=raw)
    h = parse_s_client(proc.stdout + proc.stderr, groups)
    if (
        check_after
        and h.completed
        and h.refused_after is None
        and _CERT_REQUEST_RE.search(h.raw)
    ):
        return _refusal_after(h, cmd, min(timeout, AFTER_HANDSHAKE_WAIT))
    return h


def _refusal_after(h: Handshake, cmd: list[str], wait: float) -> Handshake:
    """Connect again and wait up to ``wait`` seconds for a refusal (#116).

    A TLS 1.3 server that requires a client certificate sends its alert one
    round trip after our Finished. With stdin closed, s_client has usually
    exited by then, so only a loopback server is seen refusing. This run
    passes ``-ign_eof``, so s_client keeps reading until the server closes
    the connection or ``wait`` runs out. A server that asked for a
    certificate but does not require one sends nothing, and the wait ends.
    Only the refusal is taken from this run; both outputs are kept.
    """
    try:
        proc = subprocess.run(
            [*cmd, "-ign_eof"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=wait,
            check=False,
        )
        out = proc.stdout + proc.stderr
    except subprocess.TimeoutExpired as exc:
        out = "".join(
            part.decode(errors="replace") if isinstance(part, bytes) else part
            for part in (exc.stdout, exc.stderr)
            if part
        )
    again = parse_s_client(out, h.offered)
    raw = f"{h.raw}\n--- connected again with -ign_eof (#116) ---\n{out}"
    if again.completed and again.refused_after:
        return replace(h, refused_after=again.refused_after, raw=raw)
    return replace(h, raw=raw)


def refusal_alert(h: Handshake) -> bool:
    """True if the handshake failed with one of ``REFUSAL_ALERTS``."""
    alert = _ALERT_IN_ERROR_RE.search(h.error or "")
    return alert is not None and int(alert[1]) in REFUSAL_ALERTS


def _said_nothing(h: Handshake) -> bool:
    """A T2 handshake that ended without an answer about key exchange, and
    not by waiting out its timeout: a closed or failed connection, or an
    alert that is not a refusal."""
    return not h.completed and h.error != "timed out" and not refusal_alert(h)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_ipv6(host: str) -> bool:
    return is_ip(host) and ":" in host


@dataclass(frozen=True, slots=True, kw_only=True)
class TlsProbe:
    """The three TLS probes of METHODOLOGY.md §2.1 for one endpoint."""

    host: str
    port: int
    openssl_version: str
    preferred: Handshake
    """T1: what the server picks when offered PQ and classical together."""
    supported: dict[str, Handshake]
    """T2: each PQ group offered on its own over TLS 1.3, keyed by group name.

    The hybrid groups exist only in TLS 1.3, so T2 offers TLS 1.3 only. A
    TLS 1.2-only server cannot complete a T2 handshake."""
    baseline: Handshake
    """T3: classical groups only. It includes the certificate chain."""
    pure: dict[str, Handshake] = field(default_factory=dict)
    """T2, pure ML-KEM: each group of PURE_MLKEM_GROUPS on its own, over
    TLS 1.3 only, keyed by group name. Information only."""

    @property
    def pq_groups_accepted(self) -> list[str]:
        """PQ groups that T2 saw the server accept, in PQ_GROUPS order."""
        return [g for g, h in self.supported.items() if h.completed and h.group == g]

    @property
    def pure_mlkem_accepted(self) -> list[str]:
        """Pure ML-KEM groups that T2 saw the server accept."""
        return [g for g, h in self.pure.items() if h.completed and h.group == g]


def probe_tls(
    host: str,
    port: int = 443,
    *,
    servername: str | None = None,
    openssl: str = "openssl",
    timeout: float = 15.0,
    on_step: Callable[[str], None] | None = None,
) -> TlsProbe:
    """Run T1, T2 and T3 against ``host:port``.

    Any public domain may be scanned: these are the handshakes a browser
    makes (METHODOLOGY.md §5). ``on_step`` is called with each name in
    ``STEPS`` as that step starts, so a caller can show progress.
    """
    version = require_openssl(openssl)

    def step(name: str) -> None:
        if on_step is not None:
            on_step(name)

    def run(
        groups: str,
        *,
        showcerts: bool = False,
        tls13_only: bool = False,
        check_after: bool = False,
    ) -> Handshake:
        return handshake(
            host,
            port,
            groups,
            servername=servername,
            openssl=openssl,
            timeout=timeout,
            showcerts=showcerts,
            tls13_only=tls13_only,
            check_after=check_after,
        )

    # T1 asks for the chain too: a server that refuses T3 (hybrid groups
    # only) still shows its certificate there (#118).
    # T1 and T3 also check for a refusal after the handshake (#116); the
    # report's note comes from them. The order is STEPS.
    step("T1")
    preferred = run(T1_GROUPS, showcerts=True, check_after=True)
    step("T2")
    # Each group is still its own handshake and its own s_client process,
    # with the same timeout; only the waiting overlaps.
    with ThreadPoolExecutor(max_workers=len(T2_GROUPS)) as pool:
        t2 = dict(
            zip(
                T2_GROUPS,
                pool.map(lambda g: run(g, tls13_only=True), T2_GROUPS),
                strict=True,
            )
        )
    # A server that allows fewer connections per client than T2 makes at
    # once closes the extra ones, and those say nothing. Each of them is
    # made again on its own, as before #163, so such a server gets the
    # same results as one-after-another handshakes would give. A timeout is
    # not made again: that is the silent server the parallel run is for.
    for g, h in t2.items():
        if _said_nothing(h):
            again = run(g, tls13_only=True)
            raw = f"{h.raw}\n--- made again on its own (#163) ---\n{again.raw}"
            t2[g] = replace(again, raw=raw)
    supported = {g: t2[g] for g in PQ_GROUPS}
    pure = {g: t2[g] for g in PURE_MLKEM_GROUPS}
    step("T3")
    baseline = run(T3_GROUPS, showcerts=True, check_after=True)
    return TlsProbe(
        host=host,
        port=port,
        openssl_version=".".join(map(str, version)),
        preferred=preferred,
        supported=supported,
        baseline=baseline,
        pure=pure,
    )
