"""SSH key exchange probe (docs/METHODOLOGY.md §2.2).

The server sends its full list of key exchange methods in its first
message, ``KEXINIT`` (RFC 4253 §7.1). We connect with OpenSSH's ``ssh -vv``
and read that list from ssh's debug output.

No login is ever attempted. Two independent measures make sure of it:

1. The client offers a single host key type that servers almost never use
   (``sk-ssh-ed25519-cert-v01@openssh.com``, a FIDO host certificate). On
   nearly every server, negotiation stops right after both sides have sent
   KEXINIT, with "no matching host key type found".
2. If a server does have such a host key, the key exchange completes. ssh
   then checks the host key against an empty known-hosts list with
   ``StrictHostKeyChecking=yes`` and aborts, still before authentication.
"""

import re
import subprocess
from dataclasses import dataclass, field, replace
from typing import Final

#: Post-quantum hybrid methods named in METHODOLOGY.md §2.2.
PQ_KEX: Final = (
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)

#: Post-quantum hybrid host key types (METHODOLOGY.md §2.2), exactly as
#: OpenSSH names them in ssh-mldsa-eddsa.c: the vendor names of OpenSSH
#: 10.4 and 10.5, and the IANA names that replaced them in 10.6.
PQ_HOST_KEYS: Final = (
    "ssh-mldsa44-ed25519",
    "ssh-mldsa44-ed25519-cert",
    "ssh-mldsa44-ed25519@openssh.com",
    "ssh-mldsa44-ed25519-cert-v01@openssh.com",
)

#: The PQ_KEX methods current OpenSSH clients propose by default (OpenSSH
#: myproposal.h). Offering one of these is what makes an SSH endpoint Ready
#: (METHODOLOGY.md §3); offering only the others is Hybrid partial.
DEFAULT_CLIENT_PQ_KEX: Final = frozenset(
    {
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    }
)

#: Names in a KEXINIT list that are protocol signals, not key exchange
#: methods (RFC 8308 ext-info, and the "strict KEX" Terrapin countermeasure).
PSEUDO_KEX: Final = frozenset({"ext-info-s", "kex-strict-s-v00@openssh.com"})

#: Ends negotiation after KEXINIT, before any key exchange or login.
_UNMATCHABLE_HOSTKEY: Final = "sk-ssh-ed25519-cert-v01@openssh.com"

MIN_OPENSSH: Final = (9, 9)

_PEER_KEXINIT: Final = "debug2: peer server KEXINIT proposal"
_KEX_RE: Final = re.compile(r"^debug2: KEX algorithms: (.*)$")
_HOSTKEY_RE: Final = re.compile(r"^debug2: host key algorithms: (.*)$")
_BANNER_RE: Final = re.compile(
    r"^debug1: Remote protocol version [\d.]+, remote software version (.*)$",
    re.MULTILINE,
)
_SSH_VERSION_RE: Final = re.compile(r"OpenSSH_(\d+)\.(\d+)")


class OpenSSHTooOldError(RuntimeError):
    """The ssh binary is older than the methodology requires."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SshProbe:
    """What one SSH server announced, as observed."""

    host: str
    port: int
    completed: bool
    """True only if the server's KEXINIT was seen."""
    kex: tuple[str, ...] = ()
    """The server's key exchange methods, in its order, pseudo-names removed."""
    host_key_types: tuple[str, ...] = ()
    """The server's host key algorithms, in its order."""
    software: str | None = None
    """The server's version banner. Shown as information, never graded."""
    error: str | None = None
    raw: str = field(default="", repr=False)
    """ssh's full debug output, kept as evidence."""

    @property
    def pq_kex(self) -> list[str]:
        """Post-quantum methods the server offers, in its order."""
        return [k for k in self.kex if k in PQ_KEX]

    @property
    def pq_host_key_types(self) -> list[str]:
        """Post-quantum host key types the server offers, in its order."""
        return [k for k in self.host_key_types if k in PQ_HOST_KEYS]


def parse_ssh_debug(output: str, host: str, port: int) -> SshProbe:
    """Parse ``ssh -vv`` output into an :class:`SshProbe`."""
    banner = _BANNER_RE.search(output)
    software = banner[1].strip() if banner else None
    lines = output.splitlines()
    try:
        start = lines.index(_PEER_KEXINIT)
    except ValueError:
        return SshProbe(
            host=host,
            port=port,
            completed=False,
            software=software,
            error=_failure_reason(output),
            raw=output,
        )

    # The proposal block lists KEX first, then host key types.
    kex: list[str] | None = None
    host_keys: list[str] | None = None
    for line in lines[start + 1 : start + 4]:
        if (m := _KEX_RE.match(line)) and kex is None:
            kex = [k for k in m[1].split(",") if k and k not in PSEUDO_KEX]
        elif (m := _HOSTKEY_RE.match(line)) and host_keys is None:
            host_keys = [k for k in m[1].split(",") if k]
    if kex is None:
        return SshProbe(
            host=host,
            port=port,
            completed=False,
            software=software,
            error="the server's KEXINIT could not be read",
            raw=output,
        )
    return SshProbe(
        host=host,
        port=port,
        completed=True,
        kex=tuple(kex),
        host_key_types=tuple(host_keys or ()),
        software=software,
        raw=output,
    )


def _failure_reason(output: str) -> str:
    for needle, reason in (
        ("Connection refused", "connection refused"),
        ("Connection timed out", "timed out"),
        ("Could not resolve hostname", "host name did not resolve"),
        ("kex_exchange_identification", "no SSH server answered"),
    ):
        if needle in output:
            return reason
    return "the server's KEXINIT was not seen"


def openssh_version(ssh: str = "ssh") -> tuple[int, int]:
    """Return the version of the ``ssh`` binary as (major, minor)."""
    proc = subprocess.run(
        [ssh, "-V"], capture_output=True, text=True, check=True, timeout=10
    )
    if (m := _SSH_VERSION_RE.search(proc.stderr + proc.stdout)) is None:
        raise OpenSSHTooOldError(
            f"cannot read the OpenSSH version from {proc.stderr!r}"
        )
    return int(m[1]), int(m[2])


def require_openssh(ssh: str = "ssh") -> tuple[int, int]:
    """Fail unless ``ssh`` is OpenSSH 9.9 or newer."""
    version = openssh_version(ssh)
    if version < MIN_OPENSSH:
        raise OpenSSHTooOldError(
            f"OpenSSH {version[0]}.{version[1]} found; 9.9 or newer is needed"
        )
    return version


def probe_ssh(
    host: str, port: int = 22, *, ssh: str = "ssh", timeout: float = 15.0
) -> SshProbe:
    """Read the KEXINIT proposal of the SSH server at ``host:port``.

    Only the CLI calls this, for hosts its user runs or is authorised to
    test. The hosted web app never scans SSH (METHODOLOGY.md §5).
    """
    require_openssh(ssh)
    cmd = [
        ssh, "-vv",
        "-F", "none",  # ignore every ssh_config: only our options apply
        "-p", str(port),
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={max(1, int(timeout))}",
        "-o", f"HostKeyAlgorithms={_UNMATCHABLE_HOSTKEY}",
        # Backstop: an unknown host key aborts before authentication.
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "IdentityAgent=none",
        "-o", "IdentitiesOnly=yes",
        "-o", "IdentityFile=none",
        "-l", "pqc-ready-probe",
        "--", host, "true",
    ]  # fmt: skip
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout + 5,
            check=False,  # ssh exits 255 by design: negotiation is refused
        )
    except subprocess.TimeoutExpired as exc:
        # Keep whatever ssh printed before the deadline, as evidence.
        # TimeoutExpired carries bytes even when text=True.
        raw = "".join(
            part.decode(errors="replace") if isinstance(part, bytes) else part
            for part in (exc.stdout, exc.stderr)
            if part
        )
        result = parse_ssh_debug(raw, host, port)
        if result.completed:
            return result  # the KEXINIT was seen before ssh stalled
        return replace(result, error="timed out")
    return parse_ssh_debug(proc.stdout + proc.stderr, host, port)
