"""Tests for scanning from the web app (pqc_ready.web.scans and /scan)."""

import html
import logging
import re
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette", reason="the web extra is not installed")

from conftest import OPENSSL, ServerFactory
from starlette.testclient import TestClient
from test_report import scan as scan_json
from test_report import tls as tls_json

from pqc_ready import questionnaire, report
from pqc_ready.address import NotPublicError
from pqc_ready.cli import TLS_STEPS, Target, TlsResult, scan_tls
from pqc_ready.probes.tls import T1_GROUPS, T3_GROUPS
from pqc_ready.web import create_app
from pqc_ready.web.app import (
    address_summary,
    code,
    default_scan,
    grade_class,
    handshake_strip,
    parse_domain,
)
from pqc_ready.web.scans import Scanner, Step, client_key


def resolver(answer: Sequence[str] = ("203.0.113.7",)):  # type: ignore[no-untyped-def]
    def resolve(host: str) -> list[str]:
        return list(answer)

    return resolve


class FakeScan:
    """Records calls; each scan waits for ``release`` and tracks concurrency."""

    def __init__(self) -> None:
        self.calls: list[tuple[Target, list[str]]] = []
        self.release = threading.Event()
        self.running = 0
        self.most = 0
        self._lock = threading.Lock()

    def __call__(
        self, target: Target, addresses: Sequence[str], step: Step
    ) -> dict[str, Any]:
        with self._lock:
            self.calls.append((target, list(addresses)))
            self.running += 1
            self.most = max(self.most, self.running)
        self.release.wait(10)
        with self._lock:
            self.running -= 1
        return scan_json(
            [
                tls_json(
                    "Hybrid partial",
                    endpoint=str(target),
                    basis="T1 negotiated X25519.",
                    pq_groups_accepted=["X25519MLKEM768"],
                )
            ]
        )


@pytest.fixture
def fake() -> Iterator[FakeScan]:
    f = FakeScan()
    yield f
    f.release.set()


def client_for(scanner: Scanner) -> TestClient:
    return TestClient(create_app(scanner), follow_redirects=False)


def wait_for(client: TestClient, url: str, text: str) -> str:
    end = time.monotonic() + 5
    while time.monotonic() < end:
        page = client.get(url).text
        if text in page:
            return page
        time.sleep(0.02)
    raise AssertionError(f"{text!r} never appeared at {url}:\n{page}")


def test_submit_redirects_at_once_and_shows_progress(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        start = time.monotonic()
        r = c.post("/scan", data={"domain": "www.example.test"})
        assert time.monotonic() - start < 1  # the fake scan blocks; we must not
        assert r.status_code == 303
        url = r.headers["location"]
        assert re.fullmatch(r"/scan/[A-Za-z0-9_-]{22}", url)
        page = wait_for(c, url, "Scanning")
        # Without JavaScript the page reloads; with it, scan.js polls instead.
        assert '<noscript><meta http-equiv="refresh" content="2"></noscript>' in page
        assert '<script src="/static/scan.js" defer></script>' in page
        assert 'data-poll="2000"' in page
        assert c.get(url).headers["cache-control"] == "no-store"
        fake.release.set()
        page = wait_for(c, url, "Hybrid partial")
        assert "T1 negotiated X25519." in page
        assert "www.example.test:443" in page
        assert 'http-equiv="refresh"' not in page
        assert "scan.js" not in page
        assert "data-poll" not in page
        assert 'class="ind"' not in page


def test_connects_to_the_resolved_address_with_the_name(fake: FakeScan) -> None:
    fake.release.set()
    with client_for(Scanner(fake, resolve=resolver(["203.0.113.7"]))) as c:
        url = c.post("/scan", data={"domain": "WWW.Example.test."}).headers["location"]
        wait_for(c, url, "Hybrid partial")
    assert fake.calls == [(Target("www.example.test", 443), ["203.0.113.7"])]


def test_no_more_than_the_limit_run_at_once_and_the_rest_wait(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver(), max_running=2)) as c:
        urls = [
            c.post("/scan", data={"domain": f"h{i}.example.test"}).headers["location"]
            for i in range(5)
        ]
        wait_for(c, urls[1], "Scanning")
        assert "You are number 1 in line" in c.get(urls[2]).text
        assert "You are number 3 in line" in c.get(urls[4]).text
        fake.release.set()
        for url in urls:
            wait_for(c, url, "Hybrid partial")
    assert fake.most == 2
    assert {t.host for t, _ in fake.calls} == {f"h{i}.example.test" for i in range(5)}


def test_waiting_scans_start_in_the_order_they_came(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver(), max_running=1)) as c:
        urls = [
            c.post("/scan", data={"domain": f"h{i}.example.test"}).headers["location"]
            for i in range(4)
        ]
        wait_for(c, urls[0], "Scanning")
        fake.release.set()
        for url in urls:
            wait_for(c, url, "Hybrid partial")
    assert [t.host for t, _ in fake.calls] == [f"h{i}.example.test" for i in range(4)]


def test_full_queue_says_busy_with_retry_after(fake: FakeScan) -> None:
    scanner = Scanner(fake, resolve=resolver(), max_running=1, max_waiting=1)
    with client_for(scanner) as c:
        first = c.post("/scan", data={"domain": "a.example.test"}).headers["location"]
        wait_for(c, first, "Scanning")
        assert c.post("/scan", data={"domain": "b.example.test"}).status_code == 303
        r = c.post("/scan", data={"domain": "c.example.test"})
        assert r.status_code == 503
        assert r.headers["retry-after"] == "60"
        assert "try again in a minute" in r.text
        fake.release.set()


def test_non_public_address_is_refused_and_never_probed(fake: FakeScan) -> None:
    def resolve(host: str) -> list[str]:
        raise NotPublicError(f"{host} resolves to 127.0.0.1: loopback")

    with client_for(Scanner(fake, resolve=resolve)) as c:
        url = c.post("/scan", data={"domain": "evil.example.test"}).headers["location"]
        page = wait_for(c, url, "Not scanned")
        assert "resolves to 127.0.0.1: loopback" in page
    assert fake.calls == []


def test_slow_resolver_ends_the_scan(fake: FakeScan) -> None:
    def resolve(host: str) -> list[str]:
        time.sleep(1)
        return ["203.0.113.7"]

    with client_for(Scanner(fake, resolve=resolve, resolve_timeout=0.1)) as c:
        url = c.post("/scan", data={"domain": "slow.example.test"}).headers["location"]
        assert "did not resolve in time" in wait_for(c, url, "Not scanned")
    assert fake.calls == []


def test_a_crashing_scan_ends_the_job_not_the_app() -> None:
    def crash(target: Target, addresses: Sequence[str], step: Step) -> dict[str, Any]:
        raise RuntimeError("/secret/path exploded")

    with client_for(Scanner(crash, resolve=resolver())) as c:
        url = c.post("/scan", data={"domain": "x.example.test"}).headers["location"]
        page = wait_for(c, url, "Not scanned")
        assert "could not finish" in page
        assert "/secret/path" not in page
        assert c.get("/healthz").text == "ok"


@pytest.mark.parametrize(
    ("typed", "host"),
    [
        ("www.example.com", "www.example.com"),
        ("  https://WWW.Example.com/path?q=1 ", "www.example.com"),
        ("example.com/", "example.com"),
        ("example.com:443", "example.com"),
        ("2001:db8::1", "2001:db8::1"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("faß.de", "xn--fa-hia.de"),  # IDNA 2008, not 2003's "fass.de"
        ("WWW.Example.COM.", "www.example.com"),
    ],
)
def test_parse_domain(typed: str, host: str) -> None:
    assert parse_domain(typed) == Target(host, 443)


@pytest.mark.parametrize(
    "typed",
    ["", "   ", "example.com:8443", "http://example.com", "a b.com", "u@example.com"],
)
def test_bad_input_gets_a_400_saying_what_to_enter(fake: FakeScan, typed: str) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        r = c.post("/scan", data={"domain": typed})
        assert r.status_code == 400
        assert "Enter a domain" in r.text or "Only port 443" in r.text
    assert fake.calls == []


@pytest.mark.parametrize("typed", ["<b>x</b>.example.test", "x<b>.test", "a_b.test"])
def test_markup_is_not_a_domain(fake: FakeScan, typed: str) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        r = c.post("/scan", data={"domain": typed})
        assert r.status_code == 400
        assert "<b>" not in r.text
    assert fake.calls == []


def test_unknown_scan_is_404(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        assert c.get("/scan/nope").status_code == 404


def test_finished_jobs_are_capped_oldest_first(fake: FakeScan) -> None:
    fake.release.set()
    with client_for(Scanner(fake, resolve=resolver(), max_kept=2)) as c:
        urls = []
        for i in range(3):
            url = c.post("/scan", data={"domain": f"h{i}.example.test"}).headers[
                "location"
            ]
            wait_for(c, url, "Hybrid partial")
            urls.append(url)
        c.post("/scan", data={"domain": "h3.example.test"})
        assert c.get(urls[0]).status_code == 404
        assert c.get(urls[2]).status_code == 200


def test_slow_lookups_hold_their_slot_and_cannot_starve_others(fake: FakeScan) -> None:
    fake.release.set()
    stuck = threading.Event()
    lookups = {"now": 0, "most": 0}
    lock = threading.Lock()

    def resolve(host: str) -> list[str]:
        with lock:
            lookups["now"] += 1
            lookups["most"] = max(lookups["most"], lookups["now"])
        if host.startswith("slow"):
            stuck.wait(10)
        with lock:
            lookups["now"] -= 1
        return ["203.0.113.7"]

    scanner = Scanner(fake, resolve=resolve, max_running=2, resolve_timeout=0.1)
    try:
        with client_for(scanner) as c:
            slow = [
                c.post("/scan", data={"domain": f"slow{i}.example.test"}).headers[
                    "location"
                ]
                for i in range(6)
            ]
            good = c.post("/scan", data={"domain": "good.example.test"}).headers[
                "location"
            ]
            for url in slow[:2]:
                wait_for(c, url, "did not resolve in time")
            time.sleep(0.3)
            # The stuck lookups still hold both slots: the rest wait in line
            # instead of timing out one after another.
            assert "Waiting to scan" in c.get(slow[2]).text
            assert "Waiting to scan" in c.get(good).text
            assert lookups["most"] == 2
            stuck.set()
            wait_for(c, good, "Hybrid partial")
    finally:
        stuck.set()
    assert lookups["most"] == 2


def test_scan_tls_sends_the_name_as_sni_to_the_address(
    tls_server: ServerFactory, ec_cert: tuple[Path, Path]
) -> None:
    # The web scan's real probe call: connect to the checked IP and send the
    # name as SNI. With -servername_fatal, s_server refuses any other SNI.
    cert, key = (str(p) for p in ec_cert)
    port = tls_server(
        "-cert2", cert, "-key2", key,
        "-servername", "www.example.test", "-servername_fatal",
    )  # fmt: skip

    def scan(host: str) -> TlsResult:
        return scan_tls(
            Target(host, port), openssl=OPENSSL, timeout=10, addresses=["127.0.0.1"]
        )

    right = scan("www.example.test")
    assert right.probe.host == "127.0.0.1"
    assert right.probe.baseline.completed
    assert not scan("other.example.test").probe.baseline.completed
    # An IP literal goes out with no SNI at all (RFC 6066 §3), so the strict
    # server has no name to refuse.
    assert scan("127.0.0.1").probe.baseline.completed


def test_each_unfinished_step_shows_its_indicator_and_what_is_happening(
    fake: FakeScan,
) -> None:
    looked_up = threading.Event()

    def resolve(host: str) -> list[str]:
        looked_up.wait(5)
        return ["203.0.113.7"]

    with client_for(Scanner(fake, resolve=resolve, max_running=1)) as c:
        first = c.post("/scan", data={"domain": "a.example.test"}).headers["location"]
        second = c.post("/scan", data={"domain": "b.example.test"}).headers["location"]

        page = wait_for(c, first, "Looking up a.example.test.")
        assert 'class="busy" role="progressbar"' in page
        assert "pulse" not in page

        page = c.get(second).text
        assert "You are number 1 in line" in page
        assert '<span class="pulse"></span>' in page
        assert "busy" not in page

        looked_up.set()
        page = wait_for(c, first, "Running real TLS handshakes with 203.0.113.7.")
        assert 'class="busy" role="progressbar"' in page
        assert "Looking up" not in page
        fake.release.set()
        wait_for(c, second, "Hybrid partial")


def test_progress_script_is_served_and_the_page_has_no_inline_script(
    fake: FakeScan,
) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        url = c.post("/scan", data={"domain": "www.example.test"}).headers["location"]
        page = wait_for(c, url, "Scanning")
        assert re.findall(r"<script[^>]*>", page) == [
            '<script src="/static/scan.js" defer>',
            '<script src="/static/copy.js" defer>',
        ]
        assert " style=" not in page
        assert "<style" not in page
        js = c.get("/static/scan.js")
        assert js.status_code == 200
        assert "javascript" in js.headers["content-type"]
        # It reads only the same page, and stops once the scan has finished.
        assert "fetch(location.href" in js.text
        assert "setTimeout(poll, every);" in js.text
        # Once finished, it adds what surrounds the status (#84 B1), but keeps
        # #status, the aria-live region, and updates it in place (#84 S1).
        assert "status.replaceChildren(" in js.text
        assert "if (n !== status) n.remove();" in js.text
        assert "main.replaceChildren(" not in js.text
        # Each function is defined once, at the top level of the script (#84 S2).
        for name in ("poll", "update", "finish"):
            assert (
                len(re.findall(rf"^  (?:async )?function {name}\(", js.text, re.M)) == 1
            )
            assert js.text.count(f"function {name}(") == 1
        fake.release.set()


def test_nothing_moves_for_visitors_who_ask_for_reduced_motion(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        css = c.get("/static/app.css").text
    block = css.split("@media (prefers-reduced-motion: reduce)", 1)[1].split(
        "\n}\n", 1
    )[0]
    assert ".pulse, .busy::after { animation: none; }" in block


# --- the finished page and its downloads ---------------------------------------

LEAF = {
    "subject": "CN=www.example.test", "issuer": "CN=ca", "key_type": "RSA",
    "key_bits": 1024, "curve": None, "signature_algorithm": "sha1WithRSAEncryption",
    "signature_hash": None, "not_before": "2026-01-01T00:00:00+00:00",
    "not_after": "2027-01-01T00:00:00+00:00",
    "flags": ["RSA key under 2048 bits", "SHA-1 signature"],
}  # fmt: skip


@contextmanager
def finished(entry: dict[str, Any]) -> Iterator[tuple[TestClient, str]]:
    """A client, and the URL of a scan that finished with ``entry``."""

    def done(target: Target, addresses: Sequence[str], step: Step) -> dict[str, Any]:
        return scan_json([entry | {"endpoint": str(target)}])

    with client_for(Scanner(done, resolve=resolver())) as c:
        url = c.post("/scan", data={"domain": "www.example.test"}).headers["location"]
        wait_for(c, url, "What to do")
        yield c, url


@pytest.mark.parametrize(
    "grade", ["Ready", "Hybrid partial", "Classical only", "Could not test"]
)
def test_finished_page_says_why_and_what_to_do_as_the_report_does(grade: str) -> None:
    entry = tls_json(grade)
    with finished(entry) as (c, url):
        page = c.get(url).text
        why, fixes = report.tls_advice(entry)
        assert str(code(why)) in page
        for fix in fixes:
            assert str(code(fix)) in page
        assert "domain ownership not verified" in page
        assert "Scanned 2026-12-04 22:00 UTC from this machine" in page
        assert "OpenSSL 3.5.9" in page
        assert ("Fixed it? Scan again" in page) == (grade != "Ready")


@pytest.mark.parametrize("grade", ["Ready", "Could not test"])
def test_finished_page_keeps_the_result_short_and_invites_contributions(
    grade: str,
) -> None:
    # #169: Scan another under the domain box, or with the downloads when
    # there is no strip; the scan details in the card; a contribute button.
    entry = tls_json(grade, t1_preferred=t1("X25519MLKEM768"))
    if grade == "Could not test":
        entry = tls_json(grade)
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert "Scan another domain" not in page
    strip = '<section class="stage res"' in page
    assert strip == (grade == "Ready")
    midc = re.search(r'<div class="midc">(.*?)</section>', page, re.S)
    acts = re.search(r'<p class="acts">(.*?)</p>', page, re.S)
    assert acts is not None
    scan_another = '<a class="btn ghost sm" href="/">Scan another</a>'
    if strip:
        assert midc is not None
        assert scan_another in midc[1]
        assert 'href="/"' not in acts[1]
    else:
        assert midc is None
        assert '<a class="btn ghost" href="/">Scan another</a>' in acts[1]
    assert 'href="/go/contribute"><svg class="gh"' in acts[1]
    assert "Help us cover more</a>" in acts[1]
    card = re.search(r'<section class="card"(.*?)</section>', page, re.S)
    assert card is not None
    assert '<p class="scanned">Scanned 2026-12-04 22:00 UTC' in card[1]
    assert page.count("domain ownership not verified") == 1


def t1(group: str | None, completed: bool = True) -> dict[str, Any]:
    """A T1 handshake with the real T1 offer."""
    return {"offered": T1_GROUPS, "completed": completed, "protocol": "TLSv1.3",
            "group": group, "error": None if completed else "refused"}  # fmt: skip


@pytest.mark.parametrize(
    ("grade", "group", "heading", "chosen_row"),
    [
        ("Ready", "X25519MLKEM768", "Picked the hybrid, X25519MLKEM768.", 0),
        ("Hybrid partial", "X25519", "Supports the hybrid, but picked X25519.", 1),
        (
            "Classical only",
            "secp256r1",
            "Picked secp256r1, and refused every hybrid ML-KEM group we tried.",
            2,
        ),
    ],
)
def test_finished_page_shows_what_we_offered_and_what_the_server_picked(
    grade: str, group: str, heading: str, chosen_row: int
) -> None:
    accepted = ["X25519MLKEM768"] if grade != "Classical only" else []
    entry = tls_json(grade, t1_preferred=t1(group), pq_groups_accepted=accepted)
    with finished(entry) as (c, url):
        page = c.get(url).text
    h1 = re.search(r'<h1 class="pick">(.*?)</h1>', page, re.S)
    assert h1 is not None
    assert re.sub(r"<[^>]+>", "", h1[1]) == heading
    offer = re.search(r'<ol class="side left">(.*?)</ol>', page, re.S)
    assert offer is not None
    rows = re.findall(
        r'<li class="row r(\d)([^"]*)"><span class="grp[^"]*">([^<]+)</span>'
        r'<span class="kind">([^<]+)</span>',
        offer[1],
    )
    # Every group of the real T1 offer, in order, the chosen one marked.
    assert [r[2] for r in rows] == [
        "X25519MLKEM768",
        "X25519",
        "secp256r1",
        "secp384r1",
    ]
    kinds = ["hybrid post-quantum", "classical", "classical", "classical"]
    kinds[chosen_row] = "chosen"
    assert [r[3] for r in rows] == kinds
    assert [" on " in r[1] for r in rows] == [i == chosen_row for i in range(4)]
    assert f'TLS 1.3 · chose <span class="{grade_class(grade)}">{group}</span>' in page
    # The grade's row is highlighted and says so in words.
    right = re.search(r'<ul class="side right">(.*?)</ul>', page, re.S)
    assert right is not None
    on = re.findall(r'<li class="row r\d on [^"]*">.*?</li>', right[1], re.S)
    assert len(on) == 1
    assert f'{grade}<span class="vh"> (this server)</span>' in on[0]
    assert right[1].count(" off") == 2


@pytest.mark.parametrize(
    ("accepted", "heading"),
    [
        (
            ["SecP256r1MLKEM768"],
            "Accepts SecP256r1MLKEM768, but picked X25519.",
        ),
        (
            ["SecP256r1MLKEM768", "SecP384r1MLKEM1024"],
            "Accepts SecP256r1MLKEM768 and SecP384r1MLKEM1024, but picked X25519.",
        ),
    ],
)
def test_hybrid_partial_names_the_hybrids_when_ours_was_refused(
    accepted: list[str], heading: str
) -> None:
    # "the hybrid" would read as X25519MLKEM768, the one T2 saw refused.
    entry = tls_json(
        "Hybrid partial", t1_preferred=t1("X25519"), pq_groups_accepted=accepted
    )
    strip = handshake_strip(entry)
    assert strip is not None
    assert strip.before + strip.chosen + strip.after == heading


@pytest.mark.parametrize(
    "entry",
    [
        tls_json("Could not test", t1_preferred=t1(None, completed=False)),
        # Classical only from T3 alone: T1 failed, so there is no choice to show.
        tls_json("Classical only", t1_preferred=t1(None, completed=False)),
        # A group we never offered: we don't draw a choice we can't place.
        tls_json(
            "Hybrid partial",
            t1_preferred=t1("ffdhe2048"),
            pq_groups_accepted=["X25519MLKEM768"],
        ),
    ],
)
def test_no_strip_without_an_observed_choice(entry: dict[str, Any]) -> None:
    assert handshake_strip(entry) is None
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert 'class="stage res"' not in page
    assert f'<h1 class="grade-{entry["grade"].lower().replace(" ", "_")}">' in page


def test_strip_escapes_server_text() -> None:
    hostile = "<img src=x>"
    t = t1(hostile) | {"offered": f"X25519MLKEM768:{hostile}"}
    with finished(tls_json("Classical only", t1_preferred=t)) as (c, url):
        page = c.get(url).text
    assert "<img src=x>" not in page
    assert "&lt;img src=x&gt;" in page


@pytest.mark.parametrize(
    ("grade", "group", "accepted", "title", "caption"),
    [
        ("Ready", "X25519MLKEM768", ["X25519MLKEM768"],
         "Ready. Nothing to change.", None),
        ("Hybrid partial", "X25519", ["X25519MLKEM768"],
         "A preference change away from Ready.",
         "Only the server&#39;s preference changes."),
        ("Hybrid partial", "X25519", ["SecP256r1MLKEM768"],
         "One group away from Ready.",
         "The server has to accept the hybrid before it can pick it."),
        ("Classical only", "X25519", [], "Not post-quantum yet.",
         "The server has to accept the hybrid before it can pick it."),
    ],
)  # fmt: skip
def test_finding_card_says_how_far_from_ready_and_compares_today_with_ready(
    grade: str, group: str, accepted: list[str], title: str, caption: str | None
) -> None:
    entry = tls_json(grade, t1_preferred=t1(group), pq_groups_accepted=accepted)
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert f'<h2 id="card-title">{title}</h2>' in page
    here = re.findall(r'<li class="grade-[a-z_]+ here">([^<]+)', page)
    assert [h.strip() for h in here] == [grade]
    # Ready is the goal on the track unless the endpoint is already there.
    assert (' goal">Ready' in page) == (grade != "Ready")
    rows = re.findall(r'<p class="vs"><span class="k">(\w+)</span>.*?</p>', page)
    if caption is None:
        assert rows == []
        return
    assert rows == ["Today", "Ready"]
    assert f'<span class="chip {grade_class(grade)}">{group}</span>' in page
    assert '<span class="chip grade-ready">X25519MLKEM768</span>' in page
    assert caption in page


def test_comparison_shows_the_whole_offer_so_the_pick_is_in_it() -> None:
    # A P-384 server picks a group outside the first two we offered (#94 S1).
    t = t1("secp384r1") | {"offered": "X25519MLKEM768:X25519:secp256r1:secp384r1"}
    with finished(tls_json("Classical only", t1_preferred=t)) as (c, url):
        page = c.get(url).text
    rows = re.findall(r'<p class="vs">(.*?)</p>', page)
    assert len(rows) == 2
    for row in rows:
        groups = re.findall(r'<span class="grp">([^<]+)</span>', row)
        assert groups == ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
    assert '<span class="chip grade-classical_only">secp384r1</span>' in rows[0]


@pytest.mark.parametrize(
    "entry",
    [
        tls_json("Could not test", t1_preferred=t1(None, completed=False)),
        tls_json("Classical only", t1_preferred=t1(None, completed=False)),
    ],
)
def test_no_comparison_without_an_observed_choice(entry: dict[str, Any]) -> None:
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert 'class="vs"' not in page
    # The fix is still there, in full.
    for fix in report.tls_advice(entry)[1]:
        assert str(code(fix)) in page
    if entry["grade"] == "Could not test":
        assert '<ol class="track"' not in page
        assert "No grade: we could not see what a browser gets." in page


def copied(page: str, name: str) -> str:
    found = re.search(rf'<pre id="copy-{name}" hidden>(.*?)</pre>', page, re.S)
    assert found
    return html.unescape(found.group(1))


@pytest.mark.parametrize(
    "grade", ["Hybrid partial", "Classical only", "Could not test"]
)
def test_fix_box_copies_the_fix_and_the_finding_for_an_agent(grade: str) -> None:
    entry = tls_json(grade, t1_preferred=t1("X25519"))
    entry["endpoint"] = "www.example.test:443"  # as finished() scans it
    with finished(entry) as (c, url):
        page = c.get(url).text
        md = c.get(url + ".md").text
    # Hidden until copy.js finds a clipboard it can use.
    assert '<span class="cps" hidden>' in page
    assert (
        '<button class="copy" type="button" data-copy="copy-fix">Copy</button>' in page
    )
    assert (
        '<button class="copy" type="button" data-copy="copy-agent">'
        "Copy for an AI agent</button>"
    ) in page
    fixes = report.tls_advice(entry)[1]
    # As the report writes it: `backticks` still mark the code.
    assert copied(page, "fix") == "\n\n".join(fixes)
    # The agent text is this endpoint's finding, as the .md download has it.
    agent = copied(page, "agent")
    assert agent == report.tls_finding(entry)
    assert agent.startswith(f"### TLS www\\.example.test:443: {grade}\n")
    assert agent in md
    assert "pqc-ready scan" in agent


def test_ready_has_nothing_to_copy() -> None:
    entry = tls_json("Ready", t1_preferred=t1("X25519MLKEM768"))
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert 'class="cps"' not in page
    assert 'id="copy-' not in page


def test_copied_text_is_escaped_in_the_page() -> None:
    hostile = "</pre><img src=x>"
    entry = tls_json("Classical only", t1_preferred=t1("X25519"))
    entry["basis"] = hostile
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert "<img src=x>" not in page
    # The report's own Markdown escaping, then the page's HTML escaping.
    assert r"\</pre\>\<img src=x\>" in copied(page, "agent")


def test_copy_script_is_static_and_waits_for_a_clipboard() -> None:
    with client_for(Scanner(FakeScan(), resolve=resolver())) as c:
        js = c.get("/static/copy.js")
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"]
    assert "navigator.clipboard.writeText(source.textContent)" in js.text
    assert "if (!navigator.clipboard || !window.isSecureContext) return;" in js.text
    # One document listener, so a card that scan.js adds later works too.
    assert 'document.addEventListener("click"' in js.text


def test_advice_code_is_escaped_then_marked_up() -> None:
    assert str(code("Use `<b>` & `X25519MLKEM768`.")) == (
        "Use <code>&lt;b&gt;</code> &amp; <code>X25519MLKEM768</code>."
    )


def test_certificates_are_listed_with_their_fixes_and_server_text_is_escaped() -> None:
    hostile = LEAF | {"subject": "CN=<script>alert(1)</script>"}
    with finished(tls_json("Ready", certificates=[hostile, {"error": "<bad>"}])) as (
        c,
        url,
    ):
        page = c.get(url).text
    assert "CN=&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<script>alert" not in page
    assert "could not be read (&lt;bad&gt;)" in page
    assert "RSA 1024 bit" in page
    assert "Certificate 0: Replace the key with RSA 2048 bits or more" in page
    assert (
        "Certificate 0: Have the certificate reissued with a SHA-256 signature." in page
    )


def test_scan_again_resubmits_the_same_host() -> None:
    with finished(tls_json("Classical only")) as (c, url):
        page = c.get(url).text
        assert '<input type="hidden" name="domain" value="www.example.test">' in page
        r = c.post("/scan", data={"domain": "www.example.test"})
        assert r.status_code == 303


def test_downloads_are_the_report_and_the_json_of_the_same_scan() -> None:
    with finished(tls_json("Hybrid partial")) as (c, url):
        page = c.get(url).text
        assert f'href="{url}.md" download' in page
        assert f'href="{url}.json" download' in page
        md = c.get(f"{url}.md")
        js = c.get(f"{url}.json")
    assert md.status_code == 200
    assert md.headers["content-type"] == "text/markdown; charset=utf-8"
    # The download links to the methodology this app serves (#121).
    assert "](http://testserver/methodology" in md.text
    assert "blob/main/docs" not in md.text
    assert md.headers["content-disposition"] == (
        'attachment; filename="pqc-ready-www.example.test.md"'
    )
    assert js.headers["content-disposition"] == (
        'attachment; filename="pqc-ready-www.example.test.json"'
    )
    data = js.json()
    assert data["tls"][0]["grade"] == "Hybrid partial"
    assert data["ownership_verified"] is False
    assert md.text == report.render(data, docs_url="http://testserver")


def test_downloads_of_unfinished_or_unknown_scans_are_404(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        url = c.post("/scan", data={"domain": "www.example.test"}).headers["location"]
        wait_for(c, url, "Scanning")
        assert c.get(f"{url}.md").status_code == 404
        assert c.get(f"{url}.json").status_code == 404
        assert c.get("/scan/nope.md").status_code == 404
        fake.release.set()


def test_default_scan_returns_the_cli_json_with_the_vantage_point(
    tls_server: ServerFactory,
    ec_cert: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    port = tls_server()
    monkeypatch.setenv("PQC_READY_OPENSSL", OPENSSL)
    monkeypatch.setenv("PQC_READY_FROM", "a test runner")
    seen: list[str] = []
    data = default_scan(Target("www.example.test", port), ["127.0.0.1"], seen.append)
    # The page's progress (#149) hears every step, in order.
    assert tuple(seen) == TLS_STEPS
    assert data["from"] == "a test runner"
    assert re.fullmatch(r"\d+\.\d+\.\d+", data["OpenSSL"])
    assert data["ownership_verified"] is False
    [entry] = data["tls"]
    assert entry["endpoint"] == f"www.example.test:{port}"
    assert entry["t3_baseline"]["completed"]
    assert entry["certificates"][0]["key_type"] == "ECDSA"
    assert data["questionnaire"]


def test_questionnaire_shows_the_draft_answers_of_the_report() -> None:
    entry = tls_json("Hybrid partial", t1_preferred=t1("X25519"))
    with finished(entry) as (c, url):
        page = c.get(url).text
        md = c.get(url + ".md").text
    section = re.search(r'<section class="qs".*?</section>', page, re.S)
    assert section
    qs = html.unescape(section.group(0))
    entries = questionnaire.build(
        scan_json([entry | {"endpoint": "www.example.test:443"}])
    )
    partly = [e for e in entries if e["coverage"] == "partly"]
    rest = [e for e in entries if e["coverage"] != "partly"]
    assert len(partly) + len(rest) == 31
    found = re.findall(
        r'<details class="q">\s*<summary><span class="id">(Q\d+)</span>', qs
    )
    assert found == [e["id"] for e in partly]
    for e in partly:
        assert f'<span class="qt">{e["question"]}</span>' in qs
        for line in e["answer"]:
            assert f"<li>{line}</li>" in qs
        assert e["not_covered"] in qs
    # The questions a scan can't answer, folded away, all listed.
    assert f"{len(rest)} more questions can't be answered by a scan" in qs
    listed = re.findall(r'<li><span class="id">(Q\d+)</span>', qs)
    assert listed == [e["id"] for e in rest]
    # The source, its licence, and our notes on coverage.
    assert questionnaire.SOURCE in qs
    assert f'href="{questionnaire.SOURCE_URL}"' in qs
    assert 'href="/questionnaire"' in qs
    # The page and the .md draft the same answers.
    for e in partly:
        assert f"### {e['id']}. {e['question']}" in md


def test_questionnaire_waits_for_the_result(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        url = c.post("/scan", data={"domain": "www.example.test"}).headers["location"]
        page = wait_for(c, url, "Scanning")
        fake.release.set()
    assert 'class="qs"' not in page


def test_questionnaire_escapes_server_text() -> None:
    # Q9's answer names the group the server picked: server text.
    entry = tls_json("Classical only", t1_preferred=t1("<img src=x>"))
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert "<img src=x>" not in page
    section = re.search(r'<section class="qs".*?</section>', page, re.S)
    assert section
    assert "got &lt;img src=x&gt; (classical) key exchange" in section.group(0)


def test_finding_card_shows_the_three_handshakes() -> None:
    entry = tls_json("Hybrid partial", t1_preferred=t1("X25519"))
    entry["t2_supported"] = {
        "X25519MLKEM768": {"offered": "X25519MLKEM768", "completed": True,
                           "protocol": "TLSv1.3", "group": "X25519MLKEM768",
                           "error": None},
        "SecP256r1MLKEM768": {"offered": "SecP256r1MLKEM768", "completed": False,
                              "protocol": None, "group": None,
                              "error": "handshake failure (TLS alert 40)"},
    }  # fmt: skip
    entry["t3_baseline"] = {"offered": T3_GROUPS, "completed": False, "protocol": None,
                            "group": None, "error": "<b>reset</b>"}  # fmt: skip
    with finished(entry) as (c, url):
        page = c.get(url).text
    hs = re.search(r'<details class="hs">(.*?)</details>', page, re.S)
    assert hs
    body = hs.group(1)
    assert "<summary>Show the three handshakes we ran</summary>" in body
    assert [h for h in re.findall(r"<h3>([^<]+)</h3>", body)] == [
        "T1 preferred", "T2 supported", "T3 baseline"
    ]  # fmt: skip
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", body))
    assert f"We offered {T1_GROUPS}" in text
    assert "Result completed TLS 1.3 · X25519" in text
    assert "X25519MLKEM768 completed TLS 1.3 · X25519MLKEM768" in text
    assert (
        "SecP256r1MLKEM768 did not complete: handshake failure (TLS alert 40)" in text
    )
    assert f"We offered {T3_GROUPS}" in text
    # Server and OpenSSL text is escaped.
    assert "<b>reset</b>" not in body
    assert "Result did not complete: &lt;b&gt;reset&lt;/b&gt;" in re.sub(
        r"<[^>]+>", "", body
    )
    assert "/methodology#21-tls-https-and-other-tls-services" in body


def test_pure_mlkem_is_shown_as_information() -> None:
    entry = tls_json("No hybrid (pure ML-KEM only)", t1_preferred=t1("X25519"))
    entry["t2_pure_mlkem"] = {
        "MLKEM1024": {"offered": "MLKEM1024", "completed": True,
                      "protocol": "TLSv1.3", "group": "MLKEM1024", "error": None},
    }  # fmt: skip
    entry["notes"] = ["The server also accepts pure ML-KEM (MLKEM1024): ..."]
    entry["pure_mlkem_accepted"] = ["MLKEM1024"]
    with finished(entry) as (c, url):
        page = c.get(url).text
    hs = re.search(r'<details class="hs">(.*?)</details>', page, re.S)
    assert hs
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", hs.group(1)))
    assert "Pure ML-KEM, with no classical half. Information only" in text
    assert "MLKEM1024 completed TLS 1.3 · MLKEM1024" in text
    assert "The server also accepts pure ML-KEM (MLKEM1024)" in page
    title = "Post-quantum, but not the kind browsers use."
    assert f'<h2 id="card-title">{title}</h2>' in page
    assert "refused every hybrid post-quantum group" not in page
    # #125: its own label, in Classical only's place and colour.
    label = "No hybrid (pure ML-KEM only)"
    assert f'<span class="grade-classical_only">{label}.</span>' in page
    assert f"{label} <i>you are here</i>" in page
    assert "Classical only <i>you are here</i>" not in page
    assert f'{label}<span class="vh"> (this server)</span>' in page
    assert f'aria-label="Grades, from {label} to Ready"' in page


def test_pure_mlkem_with_no_classical_handshake_renders() -> None:
    # #125's own case: T1 and T3 are refused, only pure ML-KEM completes.
    entry = tls_json(
        "No hybrid (pure ML-KEM only)", t1_preferred=t1(None, completed=False)
    )
    entry["t2_pure_mlkem"] = {
        "MLKEM768": {"offered": "MLKEM768", "completed": True,
                     "protocol": "TLSv1.3", "group": "MLKEM768", "error": None},
    }  # fmt: skip
    entry["pure_mlkem_accepted"] = ["MLKEM768"]
    with finished(entry) as (c, url):
        r = c.get(url)
    assert r.status_code == 200
    label = "No hybrid (pure ML-KEM only)"
    assert f'<h1 class="grade-classical_only">{label}</h1>' in r.text
    assert f'aria-label="Grades, from {label} to Ready"' in r.text


def test_three_handshakes_say_when_t2_did_not_run() -> None:
    entry = tls_json("Could not test", t1_preferred=t1(None, completed=False))
    entry["t2_supported"] = {}
    with finished(entry) as (c, url):
        page = c.get(url).text
    hs = re.search(r'<details class="hs">(.*?)</details>', page, re.S)
    assert hs
    assert "<p>Not run.</p>" in hs.group(1)
    assert "did not complete: refused" in re.sub(
        r"\s+", " ", re.sub(r"<[^>]+>", "", hs.group(1))
    )


def test_three_handshakes_never_print_an_unknown_group() -> None:
    # TLS 1.2 with RSA key exchange: OpenSSL reports no group (#101 S1).
    tls12 = {"offered": T1_GROUPS, "completed": True, "protocol": "TLSv1.2",
             "group": None, "error": None}  # fmt: skip
    entry = tls_json("Could not test", t1_preferred=tls12)
    entry["t3_baseline"] = tls12 | {"offered": T3_GROUPS}
    with finished(entry) as (c, url):
        page = c.get(url).text
    hs = re.search(r'<details class="hs">(.*?)</details>', page, re.S)
    assert hs
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", hs.group(1)))
    assert "None" not in text
    assert (
        text.count("completed TLS 1.2, without reporting the key exchange group") == 2
    )


class Clock:
    """A clock the test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def post(c: TestClient, domain: str) -> Any:
    return c.post("/scan", data={"domain": domain})


def test_a_target_being_scanned_is_not_scanned_twice(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        first = post(c, "www.example.test").headers["location"]
        # Also when typed differently: the parsed target is what counts.
        assert post(c, "WWW.example.test.").headers["location"] == first
        fake.release.set()
        wait_for(c, first, "What to do")
    assert len(fake.calls) == 1


def test_an_ipv6_literal_is_one_target_however_it_is_written(fake: FakeScan) -> None:
    spellings = [
        "2001:db8::1",
        "[2001:DB8::1]",
        "[2001:0db8::0001]",
        "[2001:db8:0:0:0:0:0:1]",
        "https://[2001:db8::0:1]/",
    ]
    with client_for(Scanner(fake, resolve=resolver())) as c:
        locations = {post(c, s).headers["location"] for s in spellings}
        fake.release.set()
        page = wait_for(c, locations.pop(), "What to do")
    assert not locations
    assert len(fake.calls) == 1
    assert "2001:db8::1" in page


def test_visitors_without_a_client_address_share_one_limit(
    fake: FakeScan, caplog: pytest.LogCaptureFixture
) -> None:
    fake.release.set()
    app = create_app(Scanner(fake, resolve=resolver(), per_client=2))
    with (
        caplog.at_level(logging.WARNING, logger="pqc_ready.web.app"),
        TestClient(app, follow_redirects=False, client=None) as c,  # type: ignore[arg-type]
    ):
        codes = [post(c, f"h{i}.example.test").status_code for i in range(4)]
    assert codes == [303, 303, 429, 429]
    warnings = [r for r in caplog.records if "no client address" in r.getMessage()]
    assert len(warnings) == 1


def test_a_recent_result_is_reused_then_expires(fake: FakeScan) -> None:
    clock = Clock()
    fake.release.set()
    scanner = Scanner(fake, resolve=resolver(), reuse_seconds=120, clock=clock)
    with client_for(scanner) as c:
        first = post(c, "www.example.test").headers["location"]
        page = wait_for(c, first, "What to do")
        assert (
            "We scan a domain at most once every 2 minutes, so for about 2 minutes "
            "more, Scan again shows this result."
        ) in page
        clock.now += 100
        assert post(c, "www.example.test").headers["location"] == first
        assert "for about 1 minute more" in c.get(first).text
        clock.now += 21
        assert "Scan again shows this result" not in c.get(first).text
        second = post(c, "www.example.test").headers["location"]
        assert second != first
        wait_for(c, second, "What to do")
    assert len(fake.calls) == 2


def test_a_failed_scan_is_not_reused() -> None:
    def broken(target: Target, addresses: Sequence[str], step: Step) -> dict[str, Any]:
        raise RuntimeError("probe crashed")

    with client_for(Scanner(broken, resolve=resolver())) as c:
        first = post(c, "www.example.test").headers["location"]
        wait_for(c, first, "could not finish")
        assert post(c, "www.example.test").headers["location"] != first


def test_each_client_gets_its_share_of_scans_per_window(fake: FakeScan) -> None:
    clock = Clock()
    fake.release.set()
    scanner = Scanner(fake, resolve=resolver(), per_client=2, window=3600, clock=clock)
    app = create_app(scanner)
    with (
        TestClient(app, follow_redirects=False, client=("198.51.100.7", 5000)) as a,
        TestClient(app, follow_redirects=False, client=("198.51.100.8", 5000)) as b,
    ):
        assert post(a, "h1.example.test").status_code == 303
        clock.now += 600
        assert post(a, "h2.example.test").status_code == 303
        # A reused scan is not a new one, so it doesn't count.
        assert post(a, "h2.example.test").status_code == 303
        r = post(a, "h3.example.test")
        assert r.status_code == 429
        assert r.headers["retry-after"] == "3000"
        assert "Please try again in 50 minutes." in r.text
        # Another client has its own share.
        assert post(b, "h3.example.test").status_code == 303
        # The first scan leaves the window, and with it a place.
        clock.now += 3000
        assert post(a, "h4.example.test").status_code == 303
        assert post(a, "h5.example.test").status_code == 429
    assert len(fake.calls) == 4


@pytest.mark.parametrize(
    ("address", "key"),
    [
        ("198.51.100.7", "198.51.100.7"),
        ("2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:bbbb::9", "2001:db8:1:2::/64"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("testclient", "testclient"),
    ],
)
def test_client_key_groups_an_ipv6_64(address: str, key: str) -> None:
    assert client_key(address) == key


def test_a_busy_answer_does_not_count_as_a_scan(fake: FakeScan) -> None:
    scanner = Scanner(
        fake, resolve=resolver(), max_running=1, max_waiting=1, per_client=3
    )
    with client_for(scanner) as c:
        first = post(c, "a.example.test").headers["location"]
        wait_for(c, first, "Scanning")
        assert post(c, "b.example.test").status_code == 303
        assert post(c, "c.example.test").status_code == 503
        fake.release.set()
        wait_for(c, first, "What to do")
        assert post(c, "d.example.test").status_code == 303
        assert post(c, "e.example.test").status_code == 429


def test_scans_every_checked_address(fake: FakeScan) -> None:
    # The scan gets every address the lookup checked, in its order (#183).
    fake.release.set()
    answer = ["2001:db8::7", "203.0.113.7"]
    with client_for(Scanner(fake, resolve=resolver(answer))) as c:
        url = c.post("/scan", data={"domain": "www.example.test"}).headers["location"]
        wait_for(c, url, "Hybrid partial")
    assert fake.calls == [(Target("www.example.test", 443), answer)]


def test_reports_are_kept_up_to_max_kept(fake: FakeScan) -> None:
    # Below and at the limit nothing is dropped; above it, the oldest (#112).
    fake.release.set()
    scanner = Scanner(fake, resolve=resolver(), max_kept=10, per_client=100)
    with client_for(scanner) as c:
        urls = []
        for i in range(11):
            url = c.post("/scan", data={"domain": f"h{i}.example.test"}).headers[
                "location"
            ]
            wait_for(c, url, "Hybrid partial")
            urls.append(url)
            kept = [c.get(u).status_code == 200 for u in urls]
            if i < 10:
                assert all(kept), f"{kept.count(False)} dropped at {i + 1} of 10"
        assert kept == [False] + [True] * 10


def test_the_page_says_where_the_certificates_came_from() -> None:
    # A hybrid-only server refuses T3; its chain comes from T1 (#118).
    t3 = {"offered": "-", "completed": False, "protocol": None, "group": None,
          "error": "handshake failure (TLS alert 40)"}  # fmt: skip
    entry = tls_json(
        "Ready", certificates=[LEAF], certificates_from="T1", t3_baseline=t3
    )
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert (
        "<p>These certificates come from the browser-like handshake (T1), "
        "because the server refused the classical-only one (T3).</p>"
    ) in page
    assert "<h2>Certificates</h2>" in page


def test_no_certificate_observed_is_said_without_a_table() -> None:
    entry = tls_json(
        "Could not test",
        certificates=[],
        certificates_from=None,
        pq_groups_accepted=["X25519MLKEM768"],
    )
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert "<h2>Certificates</h2>" in page
    assert "No certificate observed: neither the classical-only handshake" in page
    assert "<th>Subject</th>" not in page


def test_the_handshake_strip_says_when_the_server_refused_us_after() -> None:
    alert = "tlsv13 alert certificate required (TLS alert 116)"
    t1 = {"offered": T1_GROUPS, "completed": True, "protocol": "TLSv1.3",
          "group": "X25519MLKEM768", "error": None, "refused_after": alert}  # fmt: skip
    with finished(tls_json("Ready", t1_preferred=t1)) as (c, url):
        page = c.get(url).text
    assert (
        '<span class="ok">completed</span> TLS 1.3 · X25519MLKEM768, '
        '<span class="no">then refused:</span> tlsv13 alert certificate required '
        "(TLS alert 116)"
    ) in page


def test_running_page_lists_the_real_steps_done_now_and_to_come() -> None:
    # #149: each step is marked done only once the scan has reported the next.
    reached = threading.Event()
    go = threading.Event()

    def scan(target: Target, addresses: Sequence[str], step: Step) -> dict[str, Any]:
        for name in ("T1", "T2"):
            step(name)
        reached.set()
        go.wait(10)
        return scan_json([tls_json("Ready", endpoint=str(target))])

    with client_for(Scanner(scan, resolve=resolver())) as c:
        url = c.post("/scan", data={"domain": "www.example.test"}).headers["location"]
        assert reached.wait(5)
        page = wait_for(c, url, "Scanning")
        steps = re.findall(r'<li class="(done|now|todo)"><i></i>(.*?)</li>', page)
        assert [(state, re.sub(r"<[^>]+>", "", text)) for state, text in steps] == [
            ("done", "Find the address of www.example.test"),
            ("done", "Connect the way a browser does"),
            ("now", "Try 6 post-quantum groups, each on its own, at the same time"),
            ("todo", "Connect with classical encryption only"),
            ("todo", "Read the certificates"),
        ]
        # One short line for screen readers; the list itself is hidden from
        # them, so the live region doesn't re-read it at every step.
        assert '<ol class="steps" aria-hidden="true">' in page
        live = re.findall(r'<p class="vh">(Step [^<]*)</p>', page)
        assert live == [
            "Step 3 of 5: Try 6 post-quantum groups, each on its own, at the same time"
        ]
        go.set()
        wait_for(c, url, "Ready")


def test_cli_steps_are_the_probe_order_then_certificates() -> None:
    # #163: T2's handshakes run at the same time, so T2 is one step.
    assert TLS_STEPS == ("T1", "T2", "T3", "certificates")


def test_finished_page_lists_every_address_with_its_grade() -> None:
    # Several addresses (#183): a table, and the scanned line names the
    # weakest, whose details the page shows.
    every = [
        {"address": "192.0.2.1", "grade": "Ready", "basis": "b"},
        {"address": "192.0.2.2", "grade": "Classical only", "basis": "b"},
    ]
    entry = tls_json(
        "Classical only",
        address="192.0.2.2",
        addresses=every,
        addresses_not_scanned=2,
    )
    with finished(entry) as (c, url):
        page = c.get(url).text
    assert '<td><code>192.0.2.1</code></td><td class="grade-ready">Ready</td>' in page
    assert (
        '<td><code>192.0.2.2</code></td><td class="grade-classical_only">'
        "Classical only</td>"
    ) in page
    assert (
        "connected to 2 addresses (2 more not scanned); the details above are "
        "from 192.0.2.2, the weakest"
    ) in page


def test_finished_page_with_one_address_has_no_table() -> None:
    with finished(tls_json("Ready", address="192.0.2.1", addresses=[])) as (c, url):
        page = c.get(url).text
    assert 'class="addrs"' not in page
    assert "connected to 192.0.2.1 ·" in page


def test_address_summary() -> None:
    def entry(*grades: str) -> dict[str, Any]:
        every = [
            {"address": f"192.0.2.{i}", "grade": g, "basis": "-"}
            for i, g in enumerate(grades, 1)
        ]
        return {"address": "192.0.2.2", "addresses": every}

    assert address_summary(entry("Ready")) is None
    assert address_summary({"address": "192.0.2.1"}) is None  # an older scan
    assert (
        address_summary(entry("Ready", "Ready"))
        == "All 2 addresses of this name gave the same result."
    )
    assert address_summary(entry("Ready", "Classical only", "Ready")) == (
        "This is the server at 192.0.2.2, the weakest of 3 addresses "
        "(2 Ready, 1 Classical only)."
    )
