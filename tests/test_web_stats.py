"""Tests for the operator's visitor stats (pqc_ready.web.stats, /stats, /go)."""

import sqlite3
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette", reason="the web extra is not installed")

from starlette.testclient import TestClient
from test_report import scan as scan_json
from test_report import tls as tls_json
from test_web_scan import resolver, wait_for

from pqc_ready import report
from pqc_ready.address import NotPublicError
from pqc_ready.cli import Target
from pqc_ready.web import create_app, stats
from pqc_ready.web.scans import Scanner, Step

TOKEN = "0123456789abcdef" * 4  # synthetic
DAY = 1_796_601_600.0  # 2026-12-07 00:00 UTC
CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
)
IPHONE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
)


class Clock:
    def __init__(self) -> None:
        self.now = DAY + 10 * 3600 + 30 * 60  # 10:30 UTC

    def __call__(self) -> float:
        return self.now


def done(target: Target, addresses: Sequence[str], step: Step) -> dict[str, Any]:
    return scan_json([tls_json("Ready", endpoint=str(target))])


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def counts(tmp_path: Path, clock: Clock) -> stats.Stats:
    return stats.Stats(tmp_path / "stats.sqlite", clock=clock)


@pytest.fixture
def client(counts: stats.Stats) -> Iterator[TestClient]:
    app = create_app(Scanner(done, resolve=resolver()), counts, TOKEN)
    with TestClient(app, follow_redirects=False) as c:
        yield c


def page(client: TestClient) -> str:
    r = client.get(f"/stats/{TOKEN}")
    assert r.status_code == 200
    return r.text


def breakdown(counts: stats.Stats, metric: str) -> dict[str, int]:
    return dict(counts.summary().breakdowns.get(metric, []))


# --- what a request says about the visitor --------------------------------------


@pytest.mark.parametrize(
    ("ua", "name", "system", "kind"),
    [
        (CHROME, "Chrome", "Windows", "desktop"),
        (IPHONE, "Safari", "iOS", "mobile"),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) "
            "Gecko/20100101 Firefox/133.0",
            "Firefox",
            "macOS",
            "desktop",
        ),
        (
            CHROME.replace("Safari/537.36", "Safari/537.36 Edg/143.0.0.0"),
            "Edge",
            "Windows",
            "desktop",
        ),
        (
            "Mozilla/5.0 (Linux; Android 15; SM-X710) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
            "Chrome",
            "Android",
            "tablet",
        ),
    ],
)
def test_user_agent_is_reduced_to_family_system_and_device(
    ua: str, name: str, system: str, kind: str
) -> None:
    assert not stats.is_bot(ua)
    assert (stats.browser(ua), stats.system(ua), stats.device(ua)) == (
        name,
        system,
        kind,
    )


@pytest.mark.parametrize(
    "ua",
    [
        "",
        "curl/8.11.0",
        "Googlebot/2.1 (+http://www.google.com/bot.html)",
        "python-httpx/0.28.1",
        "Slackbot-LinkExpanding 1.0",
    ],
)
def test_bots(ua: str) -> None:
    assert stats.is_bot(ua)


@pytest.mark.parametrize(
    ("header", "lang"),
    [
        ("en-GB,en;q=0.9", "en-GB"),
        ("tr", "tr"),
        ("de_de", "de-DE"),
        ("*", "not given"),
        ("", "not given"),
        ("english", "not given"),
    ],
)
def test_language_is_the_first_tag(header: str, lang: str) -> None:
    assert stats.language(header) == lang


@pytest.mark.parametrize(
    ("header", "site"),
    [
        ("https://www.google.com/", "google.com"),
        ("https://www.linkedin.com/feed/?x=1", "linkedin.com"),
        ("https://pqc.example/scan/abc", "this site"),
        ("", "direct"),
        ("not a url", "direct"),
        ("http://[::1", "direct"),
    ],
)
def test_referrer_is_the_host_only(header: str, site: str) -> None:
    assert stats.referrer(header, "pqc.example") == site


# --- counting -------------------------------------------------------------------


def test_off_without_a_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("PQC_READY_STATS_TOKEN", raising=False)
    monkeypatch.chdir(tmp_path)
    app = create_app(Scanner(done, resolve=resolver()))
    with TestClient(app, follow_redirects=False) as c:
        c.get("/")
        assert c.get(f"/stats/{TOKEN}").status_code == 404
        assert c.get("/stats/").status_code == 404
        assert c.get("/go/github").status_code == 302
    assert list(tmp_path.iterdir()) == []


def test_a_short_token_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PQC_READY_STATS_TOKEN", "short")
    with pytest.raises(ValueError, match="openssl rand -hex 32"):
        stats.from_env()


def test_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PQC_READY_STATS_TOKEN", TOKEN)
    monkeypatch.setenv("PQC_READY_STATS_DB", str(tmp_path / "s.sqlite"))
    counts, token = stats.from_env()
    assert counts.on
    assert token == TOKEN
    assert (tmp_path / "s.sqlite").exists()


def test_only_the_token_opens_the_page(client: TestClient) -> None:
    assert client.get(f"/stats/{TOKEN[:-1]}x").status_code == 404
    assert client.get(f"/stats/{TOKEN}x").status_code == 404
    r = client.get(f"/stats/{TOKEN}")
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-robots-tag"] == "noindex"


def test_page_views_count_the_visitor_once_a_day(
    client: TestClient, counts: stats.Stats, clock: Clock
) -> None:
    alice = {"user-agent": CHROME, "accept-language": "en-GB,en;q=0.8",
             "referer": "https://www.google.com/"}  # fmt: skip
    client.get("/", headers=alice)
    client.get("/methodology", headers=alice | {"referer": "http://testserver/"})
    client.get("/", headers={"user-agent": IPHONE, "accept-language": "tr"})
    days = counts.summary().days
    assert (days[0].day, days[0].views, days[0].visitors) == ("2026-12-07", 3, 2)
    assert breakdown(counts, stats.VIEW) == {"/": 2, "/methodology": 1}
    assert breakdown(counts, stats.REFERRER) == {
        "google.com": 1,
        "this site": 1,
        "direct": 1,
    }
    assert breakdown(counts, stats.BROWSER) == {"Chrome": 2, "Safari": 1}
    assert breakdown(counts, stats.DEVICE) == {"desktop": 2, "mobile": 1}
    assert breakdown(counts, stats.LANGUAGE) == {"en-GB": 2, "tr": 1}
    assert breakdown(counts, stats.HOUR) == {"10": 3}
    # The next day, the same visitor counts again.
    clock.now += 86400
    client.get("/", headers=alice)
    assert [d.visitors for d in counts.summary().days[:2]] == [1, 2]


def test_bots_and_polling_are_not_page_views(
    client: TestClient, counts: stats.Stats
) -> None:
    client.get("/", headers={"user-agent": "Googlebot/2.1"})
    client.get("/", headers={"user-agent": CHROME, "sec-fetch-mode": "cors"})
    assert breakdown(counts, stats.VIEW) == {}
    assert breakdown(counts, stats.BOT) == {"/": 1}
    assert counts.summary().days[0].visitors == 0


def test_scans_downloads_and_clicks(client: TestClient, counts: stats.Stats) -> None:
    url = client.post("/scan", data={"domain": "www.example.test"}).headers["location"]
    wait_for(client, url, "What to do")
    client.post("/scan", data={"domain": "www.example.test"})  # the recent result
    client.post("/scan", data={"domain": "not a domain"})
    client.get(f"{url}.md")
    client.get(f"{url}.json")
    r = client.get("/go/contribute")
    assert r.status_code == 302
    assert r.headers["location"] == f"{report.REPO}#lets-build-this-together"
    assert client.get("/go/github").headers["location"] == report.REPO
    assert client.get("/go/elsewhere").status_code == 404
    assert breakdown(counts, stats.SCAN) == {
        "started": 1,
        "finished": 1,
        "shown a recent result": 1,
        "not a valid domain": 1,
    }
    assert breakdown(counts, stats.GRADE) == {"Ready": 1}
    assert sum(breakdown(counts, stats.DURATION).values()) == 1
    assert breakdown(counts, stats.DOWNLOAD) == {"Markdown": 1, "JSON": 1}
    assert breakdown(counts, stats.CLICK) == {"contribute": 1, "github": 1}
    assert [(d.domain, d.scans, d.grade) for d in counts.summary().domains] == [
        ("www.example.test", 1, "Ready")
    ]
    text = page(client)
    assert "<code>www.example.test</code>" in text
    assert "shown a recent result" in text


def test_refused_scans_keep_their_outcome(tmp_path: Path, clock: Clock) -> None:
    def resolve(host: str) -> list[str]:
        raise NotPublicError(f"{host} resolves to 127.0.0.1: loopback")

    counts = stats.Stats(tmp_path / "s.sqlite", clock=clock)
    app = create_app(Scanner(done, resolve=resolve), counts, TOKEN)
    with TestClient(app, follow_redirects=False) as c:
        url = c.post("/scan", data={"domain": "local.example.test"}).headers["location"]
        wait_for(c, url, "Not scanned")
    assert breakdown(counts, stats.SCAN) == {"started": 1, "refused": 1}
    assert [(d.domain, d.grade) for d in counts.summary().domains] == [
        ("local.example.test", "refused")
    ]


def test_domains_are_forgotten_after_30_days(counts: stats.Stats, clock: Clock) -> None:
    counts.scanned("old.example.test", "Ready")
    clock.now += 86400
    counts.scanned("new.example.test", "Hybrid partial")
    clock.now += 30 * 86400
    assert [d.domain for d in counts.summary().domains] == ["new.example.test"]


def test_no_address_and_no_cookie(
    client: TestClient, counts: stats.Stats, tmp_path: Path
) -> None:
    r = client.get("/", headers={"user-agent": CHROME})
    assert "set-cookie" not in r.headers
    db = sqlite3.connect(tmp_path / "stats.sqlite")
    stored = repr(db.execute("SELECT * FROM counts").fetchall())
    assert "testclient" not in stored  # TestClient's client address
    assert stored.count("visitors") == 1


def test_counts_survive_a_restart(tmp_path: Path, clock: Clock) -> None:
    path = tmp_path / "s.sqlite"
    stats.Stats(path, clock=clock).count(stats.DOWNLOAD, "JSON")
    stats.Stats(path, clock=clock).count(stats.DOWNLOAD, "JSON")
    assert breakdown(stats.Stats(path, clock=clock), stats.DOWNLOAD) == {"JSON": 2}


def test_breakdowns_list_hours_in_order_and_the_rest_by_count(
    counts: stats.Stats,
) -> None:
    for hour, n in (("14", 1), ("09", 5)):
        counts.count(stats.HOUR, hour, n)
    for key, n in (("a.example", 1), ("b.example", 3)):
        counts.count(stats.REFERRER, key, n)
    b = counts.summary().breakdowns
    assert b[stats.HOUR] == [("09", 5), ("14", 1)]
    assert b[stats.REFERRER] == [("b.example", 3), ("a.example", 1)]


@pytest.mark.parametrize(
    ("seconds", "label"),
    [
        (0.4, "under 5 s"),
        (5, "5 to 15 s"),
        (29.9, "15 to 30 s"),
        (59, "30 to 60 s"),
        (60, "60 s or more"),
    ],
)
def test_duration_buckets(seconds: float, label: str) -> None:
    assert stats.duration(seconds) == label


def test_page_escapes_what_visitors_send(
    client: TestClient, counts: stats.Stats
) -> None:
    client.get("/", headers={"user-agent": CHROME,
                             "referer": "https://<b>x</b>.example/"})  # fmt: skip
    counts.scanned("<script>.example", "Ready")
    text = page(client)
    assert "<script>.example" not in text
    assert "<b>" not in text


def test_header_values_cannot_grow_the_file_or_the_page(
    client: TestClient, counts: stats.Stats, clock: Clock, tmp_path: Path
) -> None:
    # #176 B1: referrers and languages come from request headers.
    for i in range(stats.MAX_KEYS + 30):
        client.get("/", headers={"user-agent": CHROME,
                                 "referer": f"https://r{i}.example/"})  # fmt: skip
    db = sqlite3.connect(tmp_path / "stats.sqlite")
    (rows,) = db.execute(
        "SELECT count(*) FROM counts WHERE metric = ?", (stats.REFERRER,)
    ).fetchone()
    assert rows == stats.MAX_KEYS + 1
    came_from = counts.summary().breakdowns[stats.REFERRER]
    assert came_from[-1] == (stats.OTHER, 30)
    assert sum(n for _, n in came_from) == stats.MAX_KEYS + 30
    # Keys seen before the cap still count; a new day starts afresh.
    client.get("/", headers={"user-agent": CHROME, "referer": "https://r0.example/"})
    assert dict(counts.summary().breakdowns[stats.REFERRER])["r0.example"] == 2
    clock.now += 86400
    client.get("/", headers={"user-agent": CHROME, "referer": "https://new.example/"})
    assert "new.example" in dict(counts.summary().breakdowns[stats.REFERRER])


def test_over_30_days_the_page_shows_the_biggest_keys_and_the_rest_as_other(
    counts: stats.Stats, clock: Clock
) -> None:
    for day in range(3):
        for i in range(stats.MAX_KEYS):
            counts.count(stats.LANGUAGE, f"l{day}-{i}", 1 + (day == 0 and i == 0))
        clock.now += 86400
    rows = counts.summary().breakdowns[stats.LANGUAGE]
    assert len(rows) == stats.MAX_KEYS + 1
    assert rows[0] == ("l0-0", 2)
    assert rows[-1] == (stats.OTHER, 2 * stats.MAX_KEYS)


def test_one_transaction_per_page_view(client: TestClient, counts: stats.Stats) -> None:
    # #176 S1: a page view is one commit, not one per count.
    db = counts._db
    assert db is not None
    commits = []
    db.set_trace_callback(lambda sql: commits.append(sql) if sql == "COMMIT" else None)
    client.get("/", headers={"user-agent": CHROME})
    db.set_trace_callback(None)
    assert commits == ["COMMIT"]
