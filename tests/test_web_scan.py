"""Tests for scanning from the web app (pqc_ready.web.scans and /scan)."""

import re
import threading
import time
from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest

pytest.importorskip("starlette", reason="the web extra is not installed")

from conftest import OPENSSL, ServerFactory
from starlette.testclient import TestClient

from pqc_ready.address import NotPublicError
from pqc_ready.cli import Target, TlsResult, scan_tls
from pqc_ready.grading import Grade, Graded
from pqc_ready.web import create_app
from pqc_ready.web.app import parse_domain
from pqc_ready.web.scans import Scanner


def resolver(answer: Sequence[str] = ("203.0.113.7",)):  # type: ignore[no-untyped-def]
    def resolve(host: str) -> list[str]:
        return list(answer)

    return resolve


class FakeScan:
    """Records calls; each scan waits for ``release`` and tracks concurrency."""

    def __init__(self) -> None:
        self.calls: list[tuple[Target, str]] = []
        self.release = threading.Event()
        self.running = 0
        self.most = 0
        self._lock = threading.Lock()

    def __call__(self, target: Target, address: str) -> TlsResult:
        with self._lock:
            self.calls.append((target, address))
            self.running += 1
            self.most = max(self.most, self.running)
        self.release.wait(10)
        with self._lock:
            self.running -= 1
        graded = Graded(grade=Grade.HYBRID_PARTIAL, basis="T1 negotiated X25519.")
        return TlsResult(target=target, probe=None, graded=graded, certificates=[])  # type: ignore[arg-type]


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
    assert fake.calls == [(Target("www.example.test", 443), "203.0.113.7")]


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
    def crash(target: Target, address: str) -> TlsResult:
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
            Target(host, port), openssl=OPENSSL, timeout=10, address="127.0.0.1"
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
            '<script src="/static/scan.js" defer>'
        ]
        assert " style=" not in page
        assert "<style" not in page
        js = c.get("/static/scan.js")
        assert js.status_code == 200
        assert "javascript" in js.headers["content-type"]
        # It reads only the same page, and stops once the scan has finished.
        assert "fetch(location.href" in js.text
        assert "if (next.dataset.poll) setTimeout(poll, every);" in js.text
        fake.release.set()


def test_nothing_moves_for_visitors_who_ask_for_reduced_motion(fake: FakeScan) -> None:
    with client_for(Scanner(fake, resolve=resolver())) as c:
        css = c.get("/static/app.css").text
    block = css.split("@media (prefers-reduced-motion: reduce)", 1)[1].split(
        "\n}\n", 1
    )[0]
    assert ".pulse, .busy::after { animation: none; }" in block
