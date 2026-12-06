"""Command line: ``pqc-ready scan``.

Runs the real probes (METHODOLOGY.md §2), grades each endpoint (§3), and
prints the result as text or JSON. TLS targets may be any public host;
SSH targets are for hosts you run or are authorised to test (§5).
"""

import argparse
import ipaddress
import json
import math
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TextIO

from pqc_ready import __version__, questionnaire, report
from pqc_ready.grading import Grade, Graded, grade_ssh, grade_tls
from pqc_ready.probes import cert, ssh, tls

OWNERSHIP_NOTE = "Domain ownership was not verified (METHODOLOGY.md §5)."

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
class TlsResult:
    target: Target
    probe: tls.TlsProbe
    graded: Graded
    certificates: list[CertResult]


@dataclass(frozen=True, slots=True, kw_only=True)
class SshResult:
    target: Target
    probe: ssh.SshProbe
    graded: Graded


def scan_tls(
    target: Target, *, openssl: str, timeout: float, address: str | None = None
) -> TlsResult:
    """Probe and grade ``target``; connect to ``address`` if given.

    With ``address``, the handshakes go to that IP with SNI set to the
    target's name, so a caller that has checked the address (the web app,
    METHODOLOGY.md §5) connects to exactly what it checked.
    """
    probe = tls.probe_tls(
        address or target.host,
        target.port,
        # No SNI for an IP literal (RFC 6066 §3), as without ``address``.
        servername=target.host if address and not tls.is_ip(target.host) else None,
        openssl=openssl,
        timeout=timeout,
    )
    certificates = []
    if probe.baseline.completed:
        for pem in cert.split_chain(probe.baseline.raw):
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
    )


def scan_ssh(target: Target, *, ssh_binary: str, timeout: float) -> SshResult:
    probe = ssh.probe_ssh(target.host, target.port, ssh=ssh_binary, timeout=timeout)
    return SshResult(target=target, probe=probe, graded=grade_ssh(probe))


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


def notes(
    graded: Graded,
    pq_groups_accepted: Sequence[str] = (),
    pure_mlkem_accepted: Sequence[str] = (),
) -> list[str]:
    """The §3 notes that go with a grade."""
    out = []
    if graded.grade is Grade.READY:
        out.append(READY_CAVEAT)
    if MLKEM1024_GROUP in pq_groups_accepted:
        out.append(MLKEM1024_NOTE)
    if pure_mlkem_accepted:
        out.append(pure_mlkem_note(pure_mlkem_accepted))
    return out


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
        if accepted := r.probe.pq_groups_accepted:
            out.write(f"  Post-quantum groups accepted: {', '.join(accepted)}\n")
        for note in notes(
            r.graded, r.probe.pq_groups_accepted, r.probe.pure_mlkem_accepted
        ):
            out.write(f"  Note: {note}\n")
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
        if s.probe.host_key_types:
            out.write(f"  Host key types: {', '.join(s.probe.host_key_types)}\n")
        if pq_keys := s.probe.pq_host_key_types:
            out.write(f"  Post-quantum host key types: {', '.join(pq_keys)}\n")
        for note in notes(s.graded):
            out.write(f"  Note: {note}\n")


def to_json(
    header: dict[str, str],
    tls_results: Sequence[TlsResult],
    ssh_results: Sequence[SshResult],
    now: datetime,
) -> dict[str, Any]:
    def handshake(h: tls.Handshake) -> dict[str, Any]:
        return {
            "offered": h.offered,
            "completed": h.completed,
            "protocol": h.protocol,
            "group": h.group,
            "error": h.error,
        }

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
                "grade": str(r.graded.grade),
                "basis": r.graded.basis,
                "pq_groups_accepted": r.probe.pq_groups_accepted,
                "pure_mlkem_accepted": r.probe.pure_mlkem_accepted,
                "notes": notes(
                    r.graded, r.probe.pq_groups_accepted, r.probe.pure_mlkem_accepted
                ),
                "t1_preferred": handshake(r.probe.preferred),
                "t2_supported": {g: handshake(h) for g, h in r.probe.supported.items()},
                "t2_pure_mlkem": {g: handshake(h) for g, h in r.probe.pure.items()},
                "t3_baseline": handshake(r.probe.baseline),
                "certificates": [certificate(c) for c in r.certificates],
            }
            for r in tls_results
        ],
        "ssh": [
            {
                "endpoint": str(s.target),
                "grade": str(s.graded.grade),
                "basis": s.graded.basis,
                "notes": notes(s.graded),
                "completed": s.probe.completed,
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
