"""Command line: ``pqc-ready scan``.

Runs the real probes (METHODOLOGY.md §2), grades each endpoint (§3), and
prints the result as text or JSON. TLS targets may be any public host;
SSH targets are for hosts you run or are authorised to test (§5).
"""

import argparse
import errno
import ipaddress
import json
import math
import socket
import subprocess
import sys
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, TextIO

from pqc_ready import __version__, questionnaire, report
from pqc_ready.grading import Grade, Graded, grade_ssh, grade_tls, weakest
from pqc_ready.probes import cert, ssh, tls

OWNERSHIP_NOTE = "Domain ownership was not verified (METHODOLOGY.md §5)."

#: The steps ``scan_tls`` reports to ``on_step``, in order: each handshake,
#: then reading the certificate chain.
TLS_STEPS = (*tls.STEPS, "certificates")

#: Shown next to every Ready grade (METHODOLOGY.md §3).
READY_CAVEAT = (
    "Ready covers key exchange only: traffic is protected against "
    '"harvest now, decrypt later" if the client also supports post-quantum '
    "key exchange. It says nothing about authentication (certificates and "
    "host keys), which is listed separately as observed."
)
MLKEM1024_GROUP = "SecP384r1MLKEM1024"
MLKEM1024_NOTE = (
    "The server also accepts SecP384r1MLKEM1024 (ML-KEM-1024), the "
    "higher-strength hybrid. This is a strength; it does not change the grade."
)


@dataclass(frozen=True, slots=True)
class Target:
    host: str
    port: int

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


def parse_target(text: str, default_port: int) -> Target:
    """``host``, ``host:port``, ``[v6]`` or ``[v6]:port``; a bare v6 address too."""
    host, port = text, default_port
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"unclosed '[' in {text!r}")
        host, rest = text[1:end], text[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"unexpected {rest!r} after ']' in {text!r}")
            port = _port(rest[1:], text)
    elif text.count(":") == 1:
        host, port_text = text.split(":")
        port = _port(port_text, text)
    elif ":" in text:
        ipaddress.IPv6Address(text)  # a bare IPv6 address, else ValueError
    if not host:
        raise ValueError(f"no host in {text!r}")
    return Target(host, port)


def _port(text: str, whole: str) -> int:
    if not text.isdigit() or not 0 < int(text) < 65536:
        raise ValueError(f"bad port in {whole!r}")
    return int(text)


@dataclass(frozen=True, slots=True, kw_only=True)
class CertResult:
    facts: cert.Certificate | None
    error: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class AddressResult:
    """One address of a TLS endpoint and its grade (#183)."""

    address: str
    graded: Graded


@dataclass(frozen=True, slots=True, kw_only=True)
class TlsResult:
    target: Target
    probe: tls.TlsProbe
    graded: Graded
    certificates: list[CertResult]
    certificates_from: str | None = None
    """"T3", or "T1" when T3 did not complete; None if neither did (#118)."""
    address: str | None = None
    """The IP address this result's handshakes went to; None if none was found.

    With several addresses, the one with the weakest grade (#183)."""
    addresses: tuple[AddressResult, ...] = ()
    """Every address scanned, in resolver order, when there were several."""
    not_scanned: int = 0
    """Addresses beyond ``MAX_ADDRESSES``, which were not scanned."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SshResult:
    target: Target
    probe: ssh.SshProbe
    graded: Graded
    address: str | None = None
    """The IP address the probe connected to; None if none was found."""


type Resolver = Callable[[str, int], list[str]]


def resolve(host: str, port: int) -> list[str]:
    """The addresses of ``host``, in the order the system resolver prefers.

    Raises OSError for every failure, including a name ``getaddrinfo``
    cannot encode (a label over 63 characters raises UnicodeError, a
    ValueError), so one bad name never stops the run.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except ValueError as exc:
        raise OSError(f"{host} is not a valid host name: {exc}") from exc
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


MAX_TRIED = 4
"""How many addresses of one name ``first_reachable`` tries, at most."""

type Reachable = Callable[[str, int, float], bool]


def tcp_accepts(address: str, port: int, timeout: float) -> bool:
    """Whether ``address`` accepts a TCP connection on ``port``.

    The connection is closed at once, before any byte is sent.
    """
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


type TcpCheck = Callable[[str, int, float], str | None]

LOCAL_UNREACHABLE = frozenset(
    {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}
)
"""Errors that say the scanner found no way to the address, not that the
server turned the connection down: a scanner with no IPv6 route gets
ENETUNREACH for every IPv6 address (#187)."""


def tcp_failure(address: str, port: int, timeout: float) -> str | None:
    """Why ``address`` did not take a TCP connection on ``port``; None if it did.

    The connection is closed at once, before any byte is sent. The reason
    is said as it was seen, so a route the scanner lacks is never reported
    as the server refusing.
    """
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return None
    except TimeoutError:
        return (
            f"The address did not answer a TCP connection on port {port} "
            f"within {timeout:g} seconds."
        )
    except ConnectionRefusedError:
        return f"The address refused a TCP connection on port {port}."
    except OSError as exc:
        why = exc.strerror or str(exc)
        if exc.errno in LOCAL_UNREACHABLE:
            return (
                f"The scanner could not reach this address ({why}). This can "
                "be on the scanner's side, for example when it has no IPv6 "
                "connection, so it says nothing about the server."
            )
        return f"The TCP connection to the address on port {port} failed ({why})."


def first_reachable(
    addresses: Sequence[str],
    port: int,
    timeout: float,
    reachable: Reachable = tcp_accepts,
) -> str:
    """The address every probe of an endpoint goes to (#11).

    The first of ``addresses``, in resolver order, that accepts a TCP
    connection, much as a client falls back from one address to the next. A
    single address is used as it is, with no extra connection. If none
    accepts, the first is used, and the probes record why it failed.

    The search is bounded: only the first ``MAX_TRIED`` addresses are
    tried, and they share ``timeout`` equally, so it takes at most
    ``timeout`` however many addresses a name has, even if every one
    drops the connection attempt.
    """
    if len(addresses) > 1:
        tried = addresses[:MAX_TRIED]
        each = timeout / len(tried)
        for address in tried:
            if reachable(address, port, each):
                return address
    return addresses[0]


def pin_address(
    target: Target,
    resolver: Resolver,
    timeout: float,
    reachable: Reachable = tcp_accepts,
) -> str:
    """Resolve ``target`` once and return the address to probe (#11).

    Every handshake of an endpoint goes to this one address, so they all
    reach the same server, and the report can say which one. Raises OSError
    when the name has no address.
    """
    if tls.is_ip(target.host):
        return target.host
    addresses = resolver(target.host, target.port)
    if not addresses:
        raise OSError(f"{target.host} has no address")
    return first_reachable(addresses, target.port, timeout, reachable)


MAX_ADDRESSES = 8
"""How many addresses of one name a TLS scan probes, at most (#183)."""
PARALLEL_ADDRESSES = 4
"""How many addresses are probed at once."""


def scan_tls(
    target: Target,
    *,
    openssl: str,
    timeout: float,
    addresses: Sequence[str] | None = None,
    resolver: Resolver = resolve,
    tcp_check: TcpCheck = tcp_failure,
    on_step: Callable[[str], None] | None = None,
) -> TlsResult:
    """Probe and grade ``target`` at each of its addresses (#183).

    ``on_step`` hears each name in ``TLS_STEPS`` as that step starts, for
    the first address.

    A caller that has checked the addresses (the web app, METHODOLOGY.md
    §5) passes them, so we connect to exactly what it checked; otherwise the
    name is resolved here, once. With several addresses, the first
    ``MAX_ADDRESSES`` are probed, each at one address with SNI set to the
    target's name. An address that does not take a TCP connection is not
    probed, and is listed with the reason ``tcp_check`` gives.
    The result is the address with the weakest grade, and lists them all.
    """
    if isinstance(addresses, str):
        raise TypeError("addresses must be a list of addresses, not one string")
    if addresses is None:
        if tls.is_ip(target.host):
            addresses = [target.host]
        else:
            try:
                addresses = resolver(target.host, target.port)
            except OSError as exc:
                return _unresolved_tls(target, exc, openssl)
            if not addresses:
                return _unresolved_tls(
                    target, OSError(f"{target.host} has no address"), openssl
                )
    found = list(dict.fromkeys(addresses))
    addresses = found[:MAX_ADDRESSES]
    if len(addresses) == 1:
        return _scan_tls_at(target, addresses[0], openssl, timeout, on_step)

    # Every address at once, so finding the open ones takes at most ``timeout``.
    with ThreadPoolExecutor(max_workers=len(addresses)) as pool:
        failures = list(
            pool.map(lambda a: tcp_check(a, target.port, timeout), addresses)
        )
    if all(failures):
        # Probe the first anyway: its handshakes record why it failed.
        failures[0] = None
    open_ = [a for a, why in zip(addresses, failures, strict=True) if why is None]
    with ThreadPoolExecutor(max_workers=PARALLEL_ADDRESSES) as pool:
        results = list(
            pool.map(
                lambda a: _scan_tls_at(
                    target, a, openssl, timeout, on_step if a == open_[0] else None
                ),
                open_,
            )
        )
    probed = dict(zip(open_, results, strict=True))
    every = tuple(
        AddressResult(
            address=a,
            graded=probed[a].graded
            if a in probed
            else Graded(grade=Grade.COULD_NOT_TEST, basis=str(why)),
        )
        for a, why in zip(addresses, failures, strict=True)
    )
    pick = weakest([r.graded.grade for r in results])
    main = results[pick if pick is not None else 0]
    return replace(main, addresses=every, not_scanned=len(found) - len(addresses))


def _scan_tls_at(
    target: Target,
    address: str,
    openssl: str,
    timeout: float,
    on_step: Callable[[str], None] | None,
) -> TlsResult:
    """Probe and grade ``target``, every handshake at ``address``."""
    probe = tls.probe_tls(
        address,
        target.port,
        # No SNI for an IP literal (RFC 6066 §3), as without ``address``.
        servername=None if tls.is_ip(target.host) else target.host,
        openssl=openssl,
        timeout=timeout,
        on_step=on_step,
    )
    if on_step is not None:
        on_step("certificates")
    certificates = []
    # The chain comes from T3, or from T1 when the server refused T3, as a
    # server that accepts only hybrid groups does (METHODOLOGY §2.3).
    source, certificates_from = next(
        ((h, name) for h, name in ((probe.baseline, "T3"), (probe.preferred, "T1"))
         if h.completed),
        (None, None),
    )  # fmt: skip
    if source is not None:
        for pem in cert.split_chain(source.raw):
            try:
                facts = cert.describe(pem, openssl=openssl)
            except (ValueError, subprocess.SubprocessError) as exc:
                certificates.append(CertResult(facts=None, error=str(exc)))
            else:
                certificates.append(CertResult(facts=facts))
    return TlsResult(
        target=target,
        probe=probe,
        graded=grade_tls(probe),
        certificates=certificates,
        certificates_from=certificates_from,
        address=address,
    )


def _unresolved_tls(target: Target, exc: OSError, openssl: str) -> TlsResult:
    def failed(groups: str) -> tls.Handshake:
        return tls.Handshake(
            offered=groups, completed=False, error=f"name did not resolve: {exc}"
        )

    probe = tls.TlsProbe(
        host=target.host,
        port=target.port,
        openssl_version=".".join(map(str, tls.openssl_version(openssl))),
        preferred=failed(tls.T1_GROUPS),
        supported={g: failed(g) for g in tls.PQ_GROUPS},
        baseline=failed(tls.T3_GROUPS),
        pure={g: failed(g) for g in tls.PURE_MLKEM_GROUPS},
    )
    return TlsResult(
        target=target, probe=probe, graded=grade_tls(probe), certificates=[]
    )


def scan_ssh(
    target: Target,
    *,
    ssh_binary: str,
    timeout: float,
    resolver: Resolver = resolve,
    reachable: Reachable = tcp_accepts,
) -> SshResult:
    """Read ``target``'s KEXINIT, connecting to one resolved IP address."""
    try:
        address = pin_address(target, resolver, timeout, reachable)
    except OSError as exc:
        probe = ssh.SshProbe(
            host=target.host,
            port=target.port,
            completed=False,
            error=f"name did not resolve: {exc}",
        )
        return SshResult(target=target, probe=probe, graded=grade_ssh(probe))
    probe = ssh.probe_ssh(address, target.port, ssh=ssh_binary, timeout=timeout)
    return SshResult(
        target=target, probe=probe, graded=grade_ssh(probe), address=address
    )


# --- output -----------------------------------------------------------------


def cert_flags(c: cert.Certificate, now: datetime) -> list[str]:
    flags = []
    if c.weak_rsa:
        flags.append("RSA key under 2048 bits")
    if c.sha1_signature:
        flags.append("SHA-1 signature")
    if c.expired(now):
        flags.append("expired")
    if c.pq_key:
        flags.append("post-quantum key")
    if c.pq_signature:
        flags.append("post-quantum signature")
    return flags


def pure_mlkem_note(groups: Sequence[str]) -> str:
    return (
        f"The server also accepts pure ML-KEM ({', '.join(groups)}): "
        "post-quantum key exchange without a classical half. Browsers offer "
        "only the hybrid, so this does not change the grade."
    )


def refused_after_note(reason: str) -> str:
    """The server agreed on a key exchange, then closed the connection (#116)."""
    if reason.endswith("(TLS alert 116)"):
        return (
            "After agreeing on the key exchange, the server refused the "
            "connection because it requires a client certificate "
            f"({reason}). A browser without one cannot use this server. The "
            "grade describes the key exchange only."
        )
    return (
        "After agreeing on the key exchange, the server refused the "
        f"connection ({reason}). The grade describes the key exchange only."
    )


def notes(
    graded: Graded,
    pq_groups_accepted: Sequence[str] = (),
    pure_mlkem_accepted: Sequence[str] = (),
    *,
    refused_after: str | None = None,
) -> list[str]:
    """The §3 notes that go with a grade."""
    out = []
    if graded.grade is Grade.READY:
        out.append(READY_CAVEAT)
    if MLKEM1024_GROUP in pq_groups_accepted:
        out.append(MLKEM1024_NOTE)
    if pure_mlkem_accepted:
        out.append(pure_mlkem_note(pure_mlkem_accepted))
    if refused_after:
        out.append(refused_after_note(refused_after))
    return out


def tls_notes(r: TlsResult) -> list[str]:
    """The notes for one TLS result. A refusal after the handshake is taken
    from T1, the browser-like handshake, or else from T3."""
    p = r.probe
    return notes(
        r.graded,
        p.pq_groups_accepted,
        p.pure_mlkem_accepted,
        refused_after=p.preferred.refused_after or p.baseline.refused_after,
    ) + addresses_notes(r)


def addresses_notes(r: TlsResult) -> list[str]:
    """What the grade means when the name has several addresses (#183)."""
    if not r.addresses:
        return []
    out = []
    graded = {a.graded.grade for a in r.addresses} - {Grade.COULD_NOT_TEST}
    if len(graded) > 1:
        out.append(
            "The addresses of this name give different results. A visitor "
            "can land on any of them, so the grade is the weakest: the server "
            f"at {r.address}. Fix that one first."
        )
    untested = sum(a.graded.grade is Grade.COULD_NOT_TEST for a in r.addresses)
    if untested and graded:
        out.append(
            f"{untested} of the {len(r.addresses)} addresses could not be "
            "tested. The grade covers the others."
        )
    return out


def addresses_json(r: TlsResult) -> list[dict[str, str]]:
    """Every address scanned; a name with one address lists that one."""
    every = r.addresses or (
        (AddressResult(address=r.address, graded=r.graded),) if r.address else ()
    )
    return [
        {"address": a.address, "grade": str(a.graded.grade), "basis": a.graded.basis}
        for a in every
    ]


def _key(c: cert.Certificate) -> str:
    parts = [c.key_type]
    if c.curve:
        parts.append(c.curve)
    if c.key_bits:
        parts.append(f"{c.key_bits} bit")
    return " ".join(parts)


def write_text(
    out: TextIO,
    header: dict[str, str],
    tls_results: Sequence[TlsResult],
    ssh_results: Sequence[SshResult],
    now: datetime,
) -> None:
    out.write(" · ".join(f"{k} {v}" for k, v in header.items()) + "\n")
    out.write(OWNERSHIP_NOTE + "\n")
    for r in tls_results:
        out.write(f"\nTLS {r.target}  {r.graded.grade}\n  {r.graded.basis}\n")
        if len(r.addresses) > 1:
            out.write(f"  Addresses ({len(r.addresses)}):\n")
            for a in r.addresses:
                out.write(f"    {a.address}  {a.graded.grade}\n")
            if r.not_scanned:
                out.write(f"  {r.not_scanned} more addresses were not scanned.\n")
            out.write(f"  {report.SAME_ADDRESS_NOTE}\n")
        elif r.address:
            out.write(f"  Address: {r.address}. {report.SAME_ADDRESS_NOTE}\n")
        if accepted := r.probe.pq_groups_accepted:
            out.write(f"  Post-quantum groups accepted: {', '.join(accepted)}\n")
        for note in tls_notes(r):
            out.write(f"  Note: {note}\n")
        source = report.cert_source(
            {
                "certificates_from": r.certificates_from,
                "certificates": r.certificates,
                "pq_groups_accepted": r.probe.pq_groups_accepted,
                "t3_baseline": handshake_json(r.probe.baseline),
            }
        )
        if source:
            out.write(f"  {source}\n")
        for i, c in enumerate(r.certificates):
            if c.facts is None:
                out.write(f"  Certificate {i}: could not be read ({c.error})\n")
                continue
            f = c.facts
            line = (
                f"  Certificate {i}: {f.subject or '(empty subject)'}, {_key(f)}, "
                f"signed with {f.signature_algorithm}, "
                f"valid until {f.not_after:%Y-%m-%d}"
            )
            if flags := cert_flags(f, now):
                line += f"  [{'; '.join(flags)}]"
            out.write(line + "\n")
    for s in ssh_results:
        out.write(f"\nSSH {s.target}  {s.graded.grade}\n  {s.graded.basis}\n")
        if s.address:
            out.write(f"  Address: {s.address}. {report.ONE_ADDRESS_NOTE}\n")
        if s.probe.host_key_types:
            out.write(f"  Host key types: {', '.join(s.probe.host_key_types)}\n")
        if pq_keys := s.probe.pq_host_key_types:
            out.write(f"  Post-quantum host key types: {', '.join(pq_keys)}\n")
        for note in notes(s.graded):
            out.write(f"  Note: {note}\n")


def handshake_json(h: tls.Handshake) -> dict[str, Any]:
    """One handshake as the JSON records it (no raw output)."""
    return {
        "offered": h.offered,
        "completed": h.completed,
        "protocol": h.protocol,
        "group": h.group,
        "error": h.error,
        "refused_after": h.refused_after,
    }


def to_json(
    header: dict[str, str],
    tls_results: Sequence[TlsResult],
    ssh_results: Sequence[SshResult],
    now: datetime,
) -> dict[str, Any]:
    def certificate(c: CertResult) -> dict[str, Any]:
        if c.facts is None:
            return {"error": c.error}
        f = c.facts
        return {
            "subject": f.subject,
            "issuer": f.issuer,
            "key_type": f.key_type,
            "key_bits": f.key_bits,
            "curve": f.curve,
            "signature_algorithm": f.signature_algorithm,
            "signature_hash": f.signature_hash,
            "not_before": f.not_before.isoformat(),
            "not_after": f.not_after.isoformat(),
            "flags": cert_flags(f, now),
        }

    scan: dict[str, Any] = {
        **header,
        "ownership_verified": False,
        "tls": [
            {
                "endpoint": str(r.target),
                "address": r.address,
                "addresses": addresses_json(r),
                "addresses_not_scanned": r.not_scanned,
                "grade": str(r.graded.grade),
                "basis": r.graded.basis,
                "pq_groups_accepted": r.probe.pq_groups_accepted,
                "pure_mlkem_accepted": r.probe.pure_mlkem_accepted,
                "notes": tls_notes(r),
                "t1_preferred": handshake_json(r.probe.preferred),
                "t2_supported": {
                    g: handshake_json(h) for g, h in r.probe.supported.items()
                },
                "t2_pure_mlkem": {
                    g: handshake_json(h) for g, h in r.probe.pure.items()
                },
                "t3_baseline": handshake_json(r.probe.baseline),
                "certificates": [certificate(c) for c in r.certificates],
                "certificates_from": r.certificates_from,
            }
            for r in tls_results
        ],
        "ssh": [
            {
                "endpoint": str(s.target),
                "address": s.address,
                "grade": str(s.graded.grade),
                "basis": s.graded.basis,
                "notes": notes(s.graded),
                "kexinit_seen": s.probe.completed,
                "kex": list(s.probe.kex),
                "pq_kex": s.probe.pq_kex,
                "host_key_types": list(s.probe.host_key_types),
                "pq_host_key_types": s.probe.pq_host_key_types,
                "software": s.probe.software,
                "error": s.probe.error,
            }
            for s in ssh_results
        ],
    }
    scan["questionnaire"] = questionnaire.build(scan)
    return scan


# --- entry point ------------------------------------------------------------


def _positive(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not (math.isfinite(value) and value > 0):
        raise argparse.ArgumentTypeError(f"must be a number above 0: {text!r}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-ready",
        description="Post-quantum readiness scanner for TLS and SSH endpoints.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser(
        "scan",
        help="probe endpoints and grade them",
        description=(
            "Probe TLS endpoints (any public host) and SSH endpoints (only "
            "hosts you run or are authorised to test), then grade each one "
            "as METHODOLOGY.md §3 defines."
        ),
    )
    scan.add_argument(
        "targets", nargs="*", metavar="HOST[:PORT]", help="TLS endpoint, port 443"
    )
    scan.add_argument(
        "--ssh",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="SSH endpoint, port 22 (repeatable)",
    )
    fmt = scan.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="print JSON")
    fmt.add_argument(
        "--md", action="store_true", help="print the Markdown report with fixes"
    )
    scan.add_argument(
        "--timeout", type=_positive, default=15.0, help="seconds per probe"
    )
    scan.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ binary")
    scan.add_argument("--ssh-binary", default="ssh", help="OpenSSH 9.9+ ssh binary")
    return parser


def main(argv: Sequence[str] | None = None, out: TextIO = sys.stdout) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.targets and not args.ssh:
        parser.error("give at least one TLS target or --ssh target")
    try:
        tls_targets = [parse_target(t, 443) for t in args.targets]
        ssh_targets = [parse_target(t, 22) for t in args.ssh]
    except ValueError as exc:
        parser.error(str(exc))
    for t in (*tls_targets, *ssh_targets):
        # SNI and DNS carry A-labels (RFC 6066 §3). Python's own codec is
        # IDNA 2003, which maps some names differently from browsers, and
        # the CLI has no dependencies, so it asks for the A-label instead.
        if not t.host.isascii():
            parser.error(
                f"{t.host!r} is not ASCII: enter an internationalized domain "
                "name in its A-label form (xn--...), as DNS and TLS carry it"
            )

    header = {"pqc-ready": __version__}
    try:
        if tls_targets:
            header["OpenSSL"] = ".".join(map(str, tls.require_openssl(args.openssl)))
        if ssh_targets:
            header["OpenSSH"] = ".".join(map(str, ssh.require_openssh(args.ssh_binary)))
    except (
        tls.OpenSSLTooOldError,
        ssh.OpenSSHTooOldError,
        subprocess.SubprocessError,
        OSError,
    ) as exc:
        print(f"pqc-ready: {exc}", file=sys.stderr)
        return 2
    started = datetime.now(UTC)
    header["scanned"] = started.strftime("%Y-%m-%d %H:%M UTC")
    header["from"] = "this machine"

    tls_results = [
        scan_tls(t, openssl=args.openssl, timeout=args.timeout) for t in tls_targets
    ]
    ssh_results = [
        scan_ssh(t, ssh_binary=args.ssh_binary, timeout=args.timeout)
        for t in ssh_targets
    ]
    if args.json:
        json.dump(to_json(header, tls_results, ssh_results, started), out, indent=2)
        out.write("\n")
    elif args.md:
        out.write(report.render(to_json(header, tls_results, ssh_results, started)))
    else:
        write_text(out, header, tls_results, ssh_results, started)
    return 0


if __name__ == "__main__":
    sys.exit(main())
