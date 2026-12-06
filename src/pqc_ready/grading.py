"""Endpoint grades (docs/METHODOLOGY.md §3).

A grade is computed only from what the probes observed. When the
observations do not fit a rule in §3, the grade is ``COULD_NOT_TEST``,
never a best guess.
"""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from pqc_ready.probes.ssh import DEFAULT_CLIENT_PQ_KEX, SshProbe
from pqc_ready.probes.tls import PQ_GROUPS, Handshake, TlsProbe


class Grade(StrEnum):
    READY = "Ready"
    HYBRID_PARTIAL = "Hybrid partial"
    CLASSICAL_ONLY = "Classical only"
    #: No hybrid accepted, but pure ML-KEM is (METHODOLOGY §3, #125). Ranks
    #: with Classical only: browsers offer only hybrids, so they still get
    #: classical key exchange. Only the name differs.
    NO_HYBRID = "No hybrid (pure ML-KEM only)"
    COULD_NOT_TEST = "Could not test"


@dataclass(frozen=True, slots=True, kw_only=True)
class Graded:
    grade: Grade
    basis: str
    """Which observations led to the grade, in one sentence."""


#: The alerts that mean "no shared parameters" (METHODOLOGY §2.1):
#: handshake_failure and insufficient_security (RFC 8446 §4.1.1), and
#: protocol_version, from a server that does not speak TLS 1.3 at all.
REFUSAL_ALERTS: Final = frozenset({40, 70, 71})

_ALERT: Final = re.compile(r"\(TLS alert (\d+)\)")


def refused(group: str, h: Handshake) -> bool:
    """True if the server answered the T2 handshake for ``group`` and said no.

    Only a refusal alert (REFUSAL_ALERTS), or a handshake completed on
    another group, is a refusal. Any other alert, a timeout or a failed
    connection says nothing about key exchange.
    """
    if h.completed:
        return h.group is not None and h.group != group
    alert = _ALERT.search(h.error or "")
    return alert is not None and int(alert[1]) in REFUSAL_ALERTS


def _describe(h: Handshake) -> str:
    """What one completed handshake showed, without printing an unknown."""
    if h.group is None:
        return f"{h.protocol} without reporting the key exchange group"
    return f"{h.protocol} with {h.group}"


def grade_tls(probe: TlsProbe) -> Graded:
    """Grade one TLS endpoint from its T1, T2 and T3 handshakes."""
    t1, t3 = probe.preferred, probe.baseline
    t1_seen = t1.completed and t1.group is not None
    accepted = probe.pq_groups_accepted
    unobserved = {
        g: h
        for g, h in probe.supported.items()
        if g not in accepted and not refused(g, h)
    }

    if t1_seen and t1.group in PQ_GROUPS:
        return Graded(
            grade=Grade.READY,
            basis=f"T1 negotiated {t1.group} when offered hybrid and classical.",
        )
    if accepted:
        if t1_seen:
            return Graded(
                grade=Grade.HYBRID_PARTIAL,
                basis=(
                    f"T1 negotiated {t1.group}, but T2 shows the server accepts "
                    f"{', '.join(accepted)}."
                ),
            )
        # A hybrid group alone works, but the server's preference was not
        # observed, so §3 says "Could not test".
        t1_state = (
            f"T1 completed {_describe(t1)}"
            if t1.completed
            else f"T1 failed ({t1.error})"
        )
        return Graded(
            grade=Grade.COULD_NOT_TEST,
            basis=(
                f"T2 accepted {', '.join(accepted)}, but {t1_state}, "
                "so the server's preference is unknown."
            ),
        )
    pure = probe.pure_mlkem_accepted
    if not (t1.completed or t3.completed):
        if pure and not unobserved:
            # Only pure ML-KEM works: a refusal of every classical and hybrid
            # offer is about key exchange, so this is a grade, not "Could
            # not test" (#125).
            return Graded(
                grade=Grade.NO_HYBRID,
                basis=(
                    f"T1 and T3 failed (T1: {t1.error}; T3: {t3.error}), T2 "
                    "refused every hybrid ML-KEM group, and the server accepted "
                    f"only pure ML-KEM ({', '.join(pure)})."
                ),
            )
        return Graded(
            grade=Grade.COULD_NOT_TEST,
            basis=f"No handshake completed (T1: {t1.error}; T3: {t3.error}).",
        )
    if unobserved:
        failures = ", ".join(
            f"{g} ({h.error or 'no group reported'})" for g, h in unobserved.items()
        )
        return Graded(
            grade=Grade.COULD_NOT_TEST,
            basis=(
                f"T2 could not test {failures}, so it is unknown whether the "
                "server accepts a hybrid ML-KEM group."
            ),
        )
    spoke = t1 if t1.completed else t3
    if pure:
        return Graded(
            grade=Grade.NO_HYBRID,
            basis=(
                f"The server completed {_describe(spoke)}, refused every "
                "hybrid ML-KEM group in T2, and accepted only pure ML-KEM "
                f"({', '.join(pure)})."
            ),
        )
    return Graded(
        grade=Grade.CLASSICAL_ONLY,
        basis=(
            f"The server completed {_describe(spoke)}, and refused every "
            "hybrid ML-KEM group in T2."
        ),
    )


def grade_ssh(probe: SshProbe) -> Graded:
    """Grade one SSH endpoint from the server's KEXINIT list.

    In SSH the client chooses from the server's list. A post-quantum method
    that current OpenSSH clients propose by default makes the endpoint Ready;
    post-quantum methods they don't propose make it Hybrid partial (§3).
    """
    if not probe.completed:
        return Graded(
            grade=Grade.COULD_NOT_TEST,
            basis=f"The server's key exchange list was not seen ({probe.error}).",
        )
    if not probe.kex:
        return Graded(
            grade=Grade.COULD_NOT_TEST,
            basis="The server's key exchange list named no method.",
        )
    pq = probe.pq_kex
    if any(k in DEFAULT_CLIENT_PQ_KEX for k in pq):
        return Graded(
            grade=Grade.READY,
            basis=f"The server offers {', '.join(pq)}.",
        )
    if pq:
        return Graded(
            grade=Grade.HYBRID_PARTIAL,
            basis=(
                f"The server offers {', '.join(pq)}, which current OpenSSH "
                "clients do not propose by default."
            ),
        )
    return Graded(
        grade=Grade.CLASSICAL_ONLY,
        basis=(
            "The server offers none of the post-quantum key exchange methods "
            f"we test, only {', '.join(probe.kex)}."
        ),
    )
