"""Tests for the visitor's country (pqc_ready.web.country) in the stats."""

import gzip
import io
import logging
from pathlib import Path

import pytest

pytest.importorskip("starlette", reason="the web extra is not installed")

from starlette.testclient import TestClient
from test_web_scan import resolver
from test_web_stats import CHROME, TOKEN, Clock, breakdown, done

from pqc_ready.web import create_app, stats
from pqc_ready.web.country import UNKNOWN, Countries
from pqc_ready.web.scans import Scanner

# Synthetic ranges in DB-IP's CSV layout, on documentation addresses.
CSV = """\
0.0.0.0,0.255.255.255,ZZ
192.0.2.0,192.0.2.127,DE
192.0.2.128,192.0.2.255,NL
198.51.100.0,198.51.100.255,TR
2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,FR
2001:db8:1::,2001:db8:1:ffff:ffff:ffff:ffff:ffff,US
"""


@pytest.fixture
def countries() -> Countries:
    return Countries(io.StringIO(CSV))


@pytest.mark.parametrize(
    ("address", "code"),
    [
        ("192.0.2.0", "DE"),
        ("192.0.2.127", "DE"),
        ("192.0.2.128", "NL"),
        ("198.51.100.42", "TR"),
        ("::ffff:198.51.100.42", "TR"),
        ("2001:db8::1", "FR"),
        ("2001:db8:1:2:3:4:5:6", "US"),
        ("203.0.113.9", UNKNOWN),  # between ranges
        ("0.1.2.3", UNKNOWN),  # ZZ
        ("2001:db8:2::1", UNKNOWN),  # after the last range
        ("1.0.0.0", UNKNOWN),
        ("testclient", UNKNOWN),
        (None, UNKNOWN),
    ],
)
def test_lookup(countries: Countries, address: str | None, code: str) -> None:
    assert countries.lookup(address) == code


def test_load_reads_gzip_and_plain(tmp_path: Path) -> None:
    (tmp_path / "c.csv").write_text(CSV)
    (tmp_path / "c.csv.gz").write_bytes(gzip.compress(CSV.encode()))
    for name in ("c.csv", "c.csv.gz"):
        loaded = Countries.load(tmp_path / name)
        assert loaded is not None
        assert len(loaded) == 5
        assert loaded.lookup("192.0.2.200") == "NL"


@pytest.mark.parametrize(
    "content",
    [
        None,
        b"not gzip at all",
        # A gzip header, then damaged compressed data: zlib.error.
        (good := gzip.compress(CSV.encode()))[:12] + b"\xff" * 8 + good[20:],
        gzip.compress(b"9.9.9.9,1.1.1.1,DE\n8.8.8.8,8.8.8.9,US\n1.1.1.1,1.1.1.2,FR\n"),
    ],
)
def test_an_unreadable_file_turns_countries_off(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, content: bytes | None
) -> None:
    path = tmp_path / "c.csv.gz"
    if content is not None:
        path.write_bytes(content)
    with caplog.at_level(logging.WARNING):
        assert Countries.load(path) is None
    assert "country lookup is off" in caplog.text


def test_page_views_count_the_country_and_the_page_credits_db_ip(
    tmp_path: Path, countries: Countries
) -> None:
    counts = stats.Stats(tmp_path / "s.sqlite", clock=Clock(), countries=countries)
    app = create_app(Scanner(done, resolve=resolver()), counts, TOKEN)
    with TestClient(app, client=("198.51.100.7", 50000)) as c:
        c.get("/", headers={"user-agent": CHROME})
        page = c.get(f"/stats/{TOKEN}").text
    assert breakdown(counts, stats.COUNTRY) == {"TR": 1}
    assert "IP Geolocation by DB-IP" in page
    assert "<td>TR</td>" in page
    # Only the country is stored.
    db = counts._db
    assert db is not None
    assert "198.51.100" not in repr(db.execute("SELECT * FROM counts").fetchall())


def test_no_country_breakdown_without_the_file(tmp_path: Path) -> None:
    counts = stats.Stats(tmp_path / "s.sqlite", clock=Clock())
    app = create_app(Scanner(done, resolve=resolver()), counts, TOKEN)
    with TestClient(app) as c:
        c.get("/", headers={"user-agent": CHROME})
        page = c.get(f"/stats/{TOKEN}").text
    assert stats.COUNTRY not in counts.summary().breakdowns
    assert "DB-IP" not in page


def test_from_env_loads_the_country_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "c.csv").write_text(CSV)
    monkeypatch.setenv("PQC_READY_STATS_TOKEN", TOKEN)
    monkeypatch.setenv("PQC_READY_STATS_DB", str(tmp_path / "s.sqlite"))
    monkeypatch.setenv("PQC_READY_COUNTRY_DB", str(tmp_path / "c.csv"))
    counts, _ = stats.from_env()
    assert counts.countries is not None
    assert counts.countries.lookup("2001:db8::9") == "FR"
    monkeypatch.setenv("PQC_READY_COUNTRY_DB", "")
    assert stats.from_env()[0].countries is None
