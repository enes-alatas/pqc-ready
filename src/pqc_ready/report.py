"""Markdown report (METHODOLOGY.md §3 "Every finding comes with a fix").

Every string that a scanned server or a tool controls (method names, host
key types, certificate fields, error text, and the basis sentences that
quote them) is escaped before it goes into the Markdown, so a hostile
server cannot add headings, links, HTML or table cells to its own report.

Built from the scan's JSON (``pqc_ready.cli.to_json``), so the CLI and the
web app produce the same report from the same data. Each finding says what
we saw, why it matters, and what to do. Product settings are named only
where we checked them against the product's own source or documentation;
those sources are listed at the end of the report.
"""

import re
import shlex
from collections.abc import Mapping, Sequence
from typing import Any

from pqc_ready import questionnaire
from pqc_ready.grading import refused
from pqc_ready.probes.tls import T3_GROUPS, Handshake

REPO = "https://github.com/enes-alatas/pqc-ready"

#: Linked from reports made by a build that is not a release.
METHODOLOGY_URL = f"{REPO}/blob/main/docs/METHODOLOGY.md"

#: Said in reports made by a build that is not a release, whose rules may
#: differ from every published version of the methodology.
DEV_BUILD_NOTE = (
    "**Made by a development build of pqc-ready, not a release.** The "
    "methodology links point to the latest text, which may differ from the "
    "rules this scan used."
)

_TLS_ANCHOR = "#21-tls-https-and-other-tls-services"

_QUESTIONNAIRE_URL = f"{REPO}/blob/main/docs/QUESTIONNAIRE.md"


def release_docs(version: str) -> str | None:
    """Our docs at the tag of release ``version``, or None for other builds.

    A release (``0.1.0``) links to its tag ``v0.1.0``, so an old report keeps
    pointing at the rules it was graded by (#121, docs/RELEASING.md). A
    development build (``0.1.0.dev0``) has no tag.
    """
    if re.fullmatch(r"\d+\.\d+\.\d+", version):
        return f"{REPO}/blob/v{version}/docs"
    return None


#: Where every product-specific statement below comes from. Each link
#: names a tag or a document revision, not a branch, so an old
#: report keeps pointing at the text it relied on (#121).
SOURCES: Sequence[tuple[str, str]] = (
    (
        "OpenSSL 3.5 changes: default TLS groups start with X25519MLKEM768",
        "https://github.com/openssl/openssl/blob/openssl-3.5.0/CHANGES.md#L116-L121",
    ),
    (
        "nginx: ssl_ecdh_curve is passed to OpenSSL's group list",
        "https://github.com/nginx/nginx/blob/release-1.31.10/src/event/ngx_event_openssl.c#L1799",
    ),
    (
        "OpenSSH: default key exchange list starts with mlkem768x25519-sha256",
        "https://github.com/openssh/openssh-portable/blob/V_10_0_P1/myproposal.h#L27-L28",
    ),
    (
        "RFC 10024: hybrid ML-KEM key agreement for TLS 1.3",
        "https://www.rfc-editor.org/rfc/rfc10024",
    ),
    (
        "RFC 10042: hybrid ML-KEM key exchange for SSH",
        "https://www.rfc-editor.org/rfc/rfc10042",
    ),
    (
        "draft-ietf-tls-mlkem: pure ML-KEM key agreement for TLS 1.3 "
        "(approved, not yet an RFC)",
        "https://datatracker.ietf.org/doc/html/draft-ietf-tls-mlkem-11",
    ),
)

#: Said next to the one address an SSH scan reports: one sample, not the
#: whole service.
ONE_ADDRESS_NOTE = (
    "Scanned one address. Other addresses of this name, and other servers "
    "behind the same address, were not tested."
)
#: Said next to a TLS scan's addresses: it scans every address of the name,
#: up to a limit, but cannot see servers sharing one address (#183).
SAME_ADDRESS_NOTE = "Other servers behind the same address were not tested."

_HNDL = (
    "Traffic recorded today could be decrypted later by a quantum computer "
    '("harvest now, decrypt later").'
)

_TLS_WHY = {
    "Ready": (
        "When a client also supports it, the server picks a hybrid "
        "post-quantum key exchange. That traffic is protected against "
        '"harvest now, decrypt later".'
    ),
    "Hybrid partial": (
        "The server can do post-quantum key exchange, but when a client offers "
        "both kinds, as our browser-like test did, it picks the classical one. "
        "So most clients still get classical key exchange. " + _HNDL
    ),
    # Only what the probes showed (#115): every hybrid we offered was
    # refused, not every possible connection.
    "Classical only": (
        "The server refused every hybrid post-quantum group we offered, "
        "including `X25519MLKEM768`, the one current browsers use. So they "
        "get classical key exchange. " + _HNDL
    ),
    # Replaced by _TLS_PURE_ONLY_WHY, which names the groups; kept so every
    # grade has a "why".
    "No hybrid (pure ML-KEM only)": (
        "The server can do post-quantum key exchange, but only pure ML-KEM, "
        "without a classical half. Current browsers offer only the hybrid, so "
        "they and most other clients still get classical key exchange. " + _HNDL
    ),
    "Could not test": (
        "We could not observe the key exchange, so we give no grade. We never "
        "guess one."
    ),
}

_TLS_FIX = {
    "Ready": "Nothing to change. Keep the hybrid group enabled when you upgrade.",
    "Hybrid partial": (
        "Make the server prefer a hybrid group (`X25519MLKEM768`) over "
        "classical ones when the client offers both. Where and how depends on "
        "your TLS server or CDN; check its documentation for key exchange "
        "group preference."
    ),
    "Classical only": (
        "Enable the hybrid group `X25519MLKEM768`. It needs TLS 1.3 and a TLS "
        "library that supports it. OpenSSL 3.5 and later offers it by default. "
        "In nginx built with OpenSSL 3.5 or later, for example: "
        "`ssl_ecdh_curve X25519MLKEM768:X25519;`. Many CDNs can enable it "
        "for you."
    ),
    # Ranks with Classical only (#125): the same fix gets browsers there.
    "No hybrid (pure ML-KEM only)": (
        "Enable the hybrid group `X25519MLKEM768` too. Current browsers offer "
        "only hybrid groups, so pure ML-KEM alone gives them classical key "
        "exchange. It needs TLS 1.3 and a TLS library that supports it. "
        "OpenSSL 3.5 and later offers it by default. In nginx built with "
        "OpenSSL 3.5 or later, for example: "
        "`ssl_ecdh_curve X25519MLKEM768:X25519;`. Many CDNs can enable it "
        "for you."
    ),
    "Could not test": (
        "Check that the endpoint is reachable from the internet on this port "
        "and serves TLS, then scan again."
    ),
}

# No hybrid (pure ML-KEM only), METHODOLOGY §3: say what was observed, not
# "no post-quantum".
_TLS_PURE_ONLY_WHY = (
    "The server can do post-quantum key exchange, but only pure ML-KEM "
    "({groups}), without a classical half. Current browsers offer only the "
    "hybrid, so they and most other clients still get classical key "
    "exchange. " + _HNDL
)

# Hybrid partial when the server refused X25519MLKEM768, the only hybrid in
# T1 (METHODOLOGY §2.1): preferring is not enough, it has to be enabled.
# Only for a refusal: if its T2 handshake failed any other way, we do not
# know whether the server accepts it (#128), and the text says so.
_TLS_OTHER_HYBRID_WHY = (
    "The server can do post-quantum key exchange, but only with {groups}. "
    "Our browser-like test, like current Chrome and Firefox, offers "
    "`X25519MLKEM768` as its hybrid, so the server picked a classical group. "
    "Most clients still get classical key exchange. " + _HNDL
)
_TLS_OTHER_HYBRID_FIX = (
    "Add the hybrid group `X25519MLKEM768` at the front of the server's "
    "current key exchange group list, and keep the groups already there, "
    "including the hybrids it accepts now. It needs TLS 1.3 and a TLS library that "
    "supports it, such as OpenSSL 3.5 or later. In nginx, for example: "
    "`ssl_ecdh_curve X25519MLKEM768:<your current list>;`. Many CDNs can "
    "enable it for you."
)
_TLS_MLKEM768_UNKNOWN_WHY = (
    "The server can do post-quantum key exchange with {groups}, but when a "
    "client offers both kinds, as our browser-like test did, it picks the "
    "classical one. Our test of `X25519MLKEM768` on its own did not finish, "
    "so we don't know whether the server accepts it. Most clients still get "
    "classical key exchange. " + _HNDL
)
_TLS_MLKEM768_UNKNOWN_FIX = (
    "Make sure the server accepts the hybrid group `X25519MLKEM768`, and put "
    "it at the front of its key exchange group list, keeping the groups "
    "already there. It needs TLS 1.3 and a TLS library that supports it, "
    "such as OpenSSL 3.5 or later. In nginx, for example: "
    "`ssl_ecdh_curve X25519MLKEM768:<your current list>;`. Many CDNs can "
    "enable it for you."
)

_TLS_PREFERENCE_UNKNOWN_WHY = (
    "The server accepts a hybrid post-quantum group, but our browser-like "
    "test did not complete, so we cannot tell what a normal client gets. "
    "We never guess a grade."
)
_TLS_PREFERENCE_UNKNOWN_FIX = (
    "Find out why a browser-like connection fails (the reason is above), "
    "then scan again."
)

_TLS12_FIX = (
    "This server completed only TLS 1.2. Hybrid groups exist only in TLS 1.3, "
    "so enable TLS 1.3 first."
)

_SSH_WHY = {
    "Hybrid partial": (
        "The server offers post-quantum key exchange, but only methods that "
        "current OpenSSH clients do not propose by default. So most clients "
        "still get classical key exchange. " + _HNDL
    ),
    # We read the server's list; no key exchange ran (METHODOLOGY §2.2), so
    # say "offers" and "will choose", never "uses" (#123).
    "Ready": (
        "The server offers a hybrid post-quantum key exchange method that "
        "current OpenSSH clients propose by default. In SSH the client picks "
        "the first method on its own list that the server also offers "
        "(RFC 4253 §7.1), so such a client will choose it, and those sessions "
        'are protected against "harvest now, decrypt later". We read the '
        "server's list of methods; we did not run a key exchange."
    ),
    "Classical only": (
        "The server offers none of the post-quantum key exchange methods we "
        "recognise, so OpenSSH clients get classical key exchange. " + _HNDL
    ),
    "Could not test": _TLS_WHY["Could not test"],
}

_SSH_FIX = {
    "Hybrid partial": (
        "Also offer `mlkem768x25519-sha256`. OpenSSH 10.0 and later offer it "
        "by default. If you set `KexAlgorithms` in `sshd_config`, add it there; "
        "this needs OpenSSH 9.9 or later. Check the configuration with "
        "`sshd -t` before restarting sshd."
    ),
    "Ready": "Nothing to change. Keep the hybrid method enabled when you upgrade.",
    "Classical only": (
        "Upgrade the server to OpenSSH 10.0 or later, which offers "
        "`mlkem768x25519-sha256` first by default. If you set `KexAlgorithms` "
        "in `sshd_config`, add `mlkem768x25519-sha256` to it; this needs "
        "OpenSSH 9.9 or later, and older versions refuse to start with it. "
        "Check the configuration with `sshd -t` before restarting sshd."
    ),
    "Could not test": (
        "Check that the SSH server is reachable from where the scan ran, "
        "then scan again."
    ),
}

_SNTRUP_ONLY = (
    "The server offers only sntrup761x25519, which is post-quantum but not a "
    "NIST standard. If you need NIST-standardised algorithms, also enable "
    "`mlkem768x25519-sha256` (OpenSSH 10.0 and later offer it by default)."
)

_CERT_FIX = {
    "RSA key under 2048 bits": (
        "Replace the key with RSA 2048 bits or more, or ECDSA P-256. "
        "This is weak today, with no quantum computer needed."
    ),
    "SHA-1 signature": "Have the certificate reissued with a SHA-256 signature.",
    "expired": "Renew the certificate.",
}


def render(scan: Mapping[str, Any], *, docs_url: str | None = None) -> str:
    """The Markdown report for one scan (the dict from ``cli.to_json``).

    ``docs_url`` is the web app's address. When it is set, the report links
    to the methodology and questionnaire pages the app serves, so the links
    work while the repository is private (#121). The CLI leaves it unset.
    """
    methodology_url = METHODOLOGY_URL
    questionnaire_url = _QUESTIONNAIRE_URL
    dev_note: list[str] = []
    if docs_url is not None:
        methodology_url = f"{docs_url}/methodology"
        questionnaire_url = f"{docs_url}/questionnaire"
    elif (tagged := release_docs(str(scan["pqc-ready"]))) is not None:
        methodology_url = f"{tagged}/METHODOLOGY.md"
        questionnaire_url = f"{tagged}/QUESTIONNAIRE.md"
    else:
        dev_note = [DEV_BUILD_NOTE, ""]
    out: list[str] = ["# Post-quantum readiness report", ""]
    tools = [f"pqc-ready {scan['pqc-ready']}"]
    tools += [f"{t} {scan[t]}" for t in ("OpenSSL", "OpenSSH") if t in scan]
    out += [
        f"Scanned {scan['scanned']} from {scan['from']}, with {', '.join(tools)}.",
        "",
        "**Domain ownership was not verified.** This report is a snapshot of "
        "what the scanned endpoints showed at that time, not a certification.",
        "",
        *dev_note,
        "## Summary",
        "",
        "How to read the TLS results: **T1** connects the way current browsers "
        "do, offering post-quantum and classical key exchange together. **T2** "
        "offers one post-quantum group at a time. **T3** offers only classical "
        f"groups ([METHODOLOGY §2.1]({methodology_url}{_TLS_ANCHOR})).",
        "",
        "| Endpoint | Protocol | Grade |",
        "|---|---|---|",
    ]
    out += [f"| {_text(r['endpoint'])} | TLS | {r['grade']} |" for r in scan["tls"]]
    out += [f"| {_text(s['endpoint'])} | SSH | {s['grade']} |" for s in scan["ssh"]]
    out += ["", "## Findings", ""]
    for r in scan["tls"]:
        out += _tls_finding(r)
    for s in scan["ssh"]:
        out += _ssh_finding(s)
    out += _questionnaire(scan, questionnaire_url)
    out += [
        "## What this report does not cover",
        "",
        "Grades cover key exchange on the endpoints listed above, and nothing "
        "else. Internal systems, what sits behind a CDN, data at rest, your "
        "clients, and your migration plan are out of scope. See "
        f"[METHODOLOGY §4]({methodology_url}#4-what-we-do-not-check).",
        "",
        "## Sources",
        "",
        f"- How we test and grade: [METHODOLOGY]({methodology_url})",
    ]
    out += [f"- {title}: {url}" for title, url in SOURCES]
    return "\n".join(out) + "\n"


def _questionnaire(scan: Mapping[str, Any], questionnaire_url: str) -> list[str]:
    """Draft answers to the vendor questions (docs/QUESTIONNAIRE.md)."""
    entries = questionnaire.build(scan)
    out = [
        "## Questionnaire: suggested answers",
        "",
        "Draft answers to the questions in "
        f"[*Post-quantum questions to ask your vendors*]({questionnaire.SOURCE_URL}) "
        "(ASD's ACSC with CISA and NSA). They state only what this scan observed "
        "on the endpoints above, at the time above. Review them before you send "
        "them. Questions a scan cannot answer are listed after the drafts, with "
        "no suggested wording. "
        f"[How we chose what to answer]({questionnaire_url}).",
        "",
    ]
    for e in entries:
        if e["coverage"] != "partly":
            continue
        out += [f"### {e['id']}. {e['question']}", ""]
        out += [f"- {_text(line)}" for line in e["answer"]]
        out += ["", f"*Not covered by this scan:* {e['not_covered']}", ""]
    out += [
        "### Not covered by this scan",
        "",
        "Answer these from your own records.",
        "",
    ]
    out += [
        f"- {e['id']}. {e['question']}" for e in entries if e["coverage"] != "partly"
    ]
    out += ["", f"*{questionnaire.SOURCE}*", ""]
    return out


# What a scan target looks like once it is a host name, an IP address or a
# bracketed IPv6 address, with a port. Anything else gets no re-check command,
# so the report never prints a command line that a hostile target shaped. The
# first character can't be "-", which the CLI would read as an option.
_TARGET = re.compile(r"[A-Za-z0-9\[][A-Za-z0-9.\-\[\]:]*")


def _recheck(entry: Mapping[str, Any], ssh: bool) -> list[str]:
    """The last line of a finding: the command that re-runs its probes.

    Only for findings that are not Ready. It leaves out --openssl and
    --ssh-binary: the reader runs it on their own machine, with their tools.
    """
    endpoint = entry["endpoint"]
    if entry["grade"] == "Ready" or not _TARGET.fullmatch(endpoint):
        return []
    args = ["pqc-ready", "scan"] + (["--ssh"] if ssh else []) + [endpoint]
    return [
        f"**Check the fix.** After the change, run `{shlex.join(args)}` and "
        "compare the grade.",
        "",
    ]


def _finding(
    title: str,
    grade: str,
    basis: str,
    why: str,
    fixes: Sequence[str],
    notes: Sequence[str],
) -> list[str]:
    out = [
        f"### {title}: {grade}",
        "",
        f"**What we saw.** {basis}",
        "",
        f"**Why it matters.** {why}",
        "",
    ]
    out += [f"**What to do.** {fix}" + "\n" for fix in fixes]
    out += [f"> {note}\n" for note in notes]
    return out


def tls_advice(r: Mapping[str, Any]) -> tuple[str, list[str]]:
    """Why a TLS result matters and what to do, for one ``to_json`` entry.

    Our own sentences, not server text; `backticks` mark code. The Markdown
    report and the web page both use them, so they always say the same.
    """
    grade = r["grade"]
    why, fixes = _TLS_WHY[grade], [_TLS_FIX[grade]]
    if grade == "Could not test" and r["pq_groups_accepted"]:
        why, fixes = _TLS_PREFERENCE_UNKNOWN_WHY, [_TLS_PREFERENCE_UNKNOWN_FIX]
    accepted = r["pq_groups_accepted"]
    if grade == "Hybrid partial" and accepted and "X25519MLKEM768" not in accepted:
        groups = " and ".join(f"`{g}`" for g in accepted)
        t2 = r["t2_supported"].get("X25519MLKEM768")
        if t2 is not None and refused("X25519MLKEM768", Handshake(**t2)):
            why, fixes = (
                _TLS_OTHER_HYBRID_WHY.format(groups=groups),
                [_TLS_OTHER_HYBRID_FIX],
            )
        else:
            why, fixes = (
                _TLS_MLKEM768_UNKNOWN_WHY.format(groups=groups),
                [_TLS_MLKEM768_UNKNOWN_FIX],
            )
    pure = r.get("pure_mlkem_accepted", [])
    if grade == "No hybrid (pure ML-KEM only)" and pure:
        why = _TLS_PURE_ONLY_WHY.format(groups=" and ".join(f"`{g}`" for g in pure))
    completed = [r["t1_preferred"], r["t3_baseline"]]
    protocols = {h["protocol"] for h in completed if h["completed"]}
    if grade == "Classical only" and protocols == {"TLSv1.2"}:
        fixes.insert(0, _TLS12_FIX)
    return why, fixes


def tls_finding(r: Mapping[str, Any]) -> str:
    """One TLS endpoint's finding, exactly as the Markdown report writes it."""
    return "\n".join(_tls_finding(r))


def cert_advice(certs: Sequence[Mapping[str, Any]]) -> list[str]:
    """What to do about each flagged certificate, numbered as in the chain."""
    return [
        f"Certificate {i}: {_CERT_FIX[f]}"
        for i, c in enumerate(certs)
        if "error" not in c
        for f in c["flags"]
        if f in _CERT_FIX
    ]


def _tls_finding(r: Mapping[str, Any]) -> list[str]:
    grade = r["grade"]
    why, fixes = tls_advice(r)
    out = _finding(
        f"TLS {_text(r['endpoint'])}",
        grade,
        _text(r["basis"]),
        why,
        fixes,
        r["notes"],
    )
    out += _tls_addresses(r)
    if r["pq_groups_accepted"]:
        out += [
            "Post-quantum groups the server accepts: "
            + ", ".join(_text(g) for g in r["pq_groups_accepted"])
            + ".",
            "",
        ]
    if source := cert_source(r):
        out += [source, ""]
    out += _certificates(r["certificates"])
    return out + _recheck(r, ssh=False)


def _tls_addresses(r: Mapping[str, Any]) -> list[str]:
    """The addresses a TLS scan reached, each with its grade (#183)."""
    every = r.get("addresses") or []
    if len(every) < 2:
        if not r.get("address"):
            return []
        return [f"Address scanned: {_text(r['address'])}. {SAME_ADDRESS_NOTE}", ""]
    out = [f"Addresses scanned ({len(every)}):", ""]
    out += [f"- {_text(a['address'])}: {_text(a['grade'])}" for a in every]
    rest = f"{SAME_ADDRESS_NOTE}"
    if skipped := r.get("addresses_not_scanned"):
        rest = f"{skipped} more addresses of this name were not scanned. " + rest
    return [*out, "", rest, ""]


def _address(r: Mapping[str, Any]) -> list[str]:
    if not r.get("address"):
        return []
    return [f"Address scanned: {_text(r['address'])}. {ONE_ADDRESS_NOTE}", ""]


def _ssh_finding(s: Mapping[str, Any]) -> list[str]:
    grade = s["grade"]
    fixes = [_SSH_FIX[grade]]
    pq = s["pq_kex"]
    if pq and not any(k.startswith("mlkem") for k in pq):
        fixes.append(_SNTRUP_ONLY)
    out = _finding(
        f"SSH {_text(s['endpoint'])}",
        grade,
        _text(s["basis"]),
        _SSH_WHY[grade],
        fixes,
        s["notes"],
    )
    out += _address(s)
    if s["host_key_types"]:
        out += [
            "Host key types: " + ", ".join(_text(k) for k in s["host_key_types"]) + ".",
            "",
        ]
    if pq_keys := s.get("pq_host_key_types"):
        out += [
            "Post-quantum host key types (information; no effect on the grade): "
            + ", ".join(_text(k) for k in pq_keys)
            + ".",
            "",
        ]
    return out + _recheck(s, ssh=True)


def cert_source(r: Mapping[str, Any]) -> str | None:
    """Where a TLS entry's certificate chain came from, when that needs saying.

    Nothing for the usual case, T3. A scan from before #118 has no
    ``certificates_from`` and gets nothing either.
    """
    if "certificates_from" not in r:
        return None
    source = r["certificates_from"]
    if source is None:
        if not r["pq_groups_accepted"]:
            return None  # nothing completed; the grade already says so
        return (
            "No certificate observed: neither the classical-only handshake (T3) "
            "nor the browser-like one (T1) completed."
        )
    if not r["certificates"]:
        return f"No certificate observed: the {source} handshake showed no chain."
    if source == "T1":
        # Say "refused" only for a refusal (METHODOLOGY §2.1), not a timeout.
        t3 = Handshake(**r["t3_baseline"])
        why = (
            "the server refused the classical-only one (T3)"
            if refused(T3_GROUPS, t3)
            else "the classical-only one (T3) did not complete"
        )
        return (
            f"These certificates come from the browser-like handshake (T1), "
            f"because {why}."
        )
    return None


def _certificates(certs: Sequence[Mapping[str, Any]]) -> list[str]:
    if not certs:
        return []
    out = [
        "| # | Subject | Key | Signature | Valid until | Flags |",
        "|---|---|---|---|---|---|",
    ]
    for i, c in enumerate(certs):
        if "error" in c:
            out.append(f"| {i} | could not be read ({_text(c['error'])}) | | | | |")
            continue
        key = " ".join(
            _text(str(p)) for p in (c["key_type"], c["curve"], c["key_bits"]) if p
        )
        if c["key_bits"]:
            key += " bit"
        out.append(
            f"| {i} | {_text(c['subject'] or '(empty)')} | {key} "
            f"| {_text(c['signature_algorithm'])} | {_text(c['not_after'][:10])} "
            f"| {_text(', '.join(c['flags']))} |"
        )
    out.append("")
    todo = cert_advice(certs)
    out += [f"- {t}" for t in todo]
    if todo:
        out.append("")
    return out


#: Characters that can start Markdown or HTML markup inside a line. Each
#: is escaped with a backslash (CommonMark §2.4), which renders as the
#: character itself.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>#|!~&])")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")

#: What makes GitHub-flavoured Markdown turn plain text into a link: a
#: scheme's "://" and "www.". Escaping that ":" or "." stops it; checked
#: against GitHub's own renderer (#37). Email-style "x@y.z" is still linked
#: there whatever is escaped, so a server can at most add a mailto: or
#: xmpp: link to its own report: a known limitation (SECURITY.md, #61).
_AUTOLINK = re.compile(r":(?=//)|(?<=[wW]{3})\.")


def _text(text: str) -> str:
    """Untrusted text as inert Markdown on one line."""
    text = _MD_SPECIAL.sub(r"\\\1", _CONTROL.sub(" ", text))
    return _AUTOLINK.sub(lambda m: "\\" + m.group(), text)
