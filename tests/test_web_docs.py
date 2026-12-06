"""Tests for the methodology and questionnaire pages (pqc_ready.web.docs)."""

import re
from pathlib import Path

import pytest

pytest.importorskip("starlette", reason="the web extra is not installed")

from starlette.testclient import TestClient

from pqc_ready import report
from pqc_ready.web import create_app, docs

DOCS = Path(__file__).resolve().parents[1] / "docs"


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


@pytest.mark.parametrize(("name", "path"), sorted(docs.PAGES.items()))
def test_each_doc_is_served_as_a_page(client: TestClient, name: str, path: str) -> None:
    r = client.get(path)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    title = (DOCS / name).read_text(encoding="utf-8").splitlines()[0][2:]
    assert f"<title>{title} · pqc-ready</title>" in r.text
    assert "<h1 id=" in r.text


def test_the_page_is_the_file_in_docs() -> None:
    # One copy only: the page renders docs/, not a second file.
    for name in docs.PAGES:
        assert docs.read(name) == (DOCS / name).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("heading", "anchor"),
    [
        (
            "2.1 TLS (HTTPS and other TLS services)",
            "21-tls-https-and-other-tls-services",
        ),
        ("4. What we do not check", "4-what-we-do-not-check"),
        ("The standards", "the-standards"),
        (
            "Triage and prioritise systems for PQC transition",
            "triage-and-prioritise-systems-for-pqc-transition",
        ),
    ],
)
def test_slugs_match_github(heading: str, anchor: str) -> None:
    assert docs.slug(heading) == anchor


def test_every_link_between_the_docs_lands_on_a_heading(client: TestClient) -> None:
    pages = {path: client.get(path).text for path in docs.PAGES.values()}
    ids = {
        path: set(re.findall(r'<h[1-6] id="([^"]+)"', html))
        for path, html in pages.items()
    }
    checked = 0
    for path, html in pages.items():
        for href in re.findall(r'href="([^"]+)"', html):
            if href.startswith(("http://", "https://", "/static/")) or href == "/":
                continue
            target, _, anchor = href.partition("#")
            target = target or path
            assert target in ids, f"{path} links to {href}"
            if anchor:
                assert anchor in ids[target], f"{path} links to {href}"
            checked += 1
    assert checked > 20


def test_bold_in_a_heading_keeps_the_github_anchor(client: TestClient) -> None:
    # "## 4. What we do **not** check" must still be #4-what-we-do-not-check.
    assert '<h2 id="4-what-we-do-not-check">' in client.get("/methodology").text


def test_raw_html_in_a_doc_is_escaped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docs, "read", lambda name: "# T\n\n<script>x</script>\n")
    docs.page.cache_clear()
    try:
        html = docs.page("METHODOLOGY.md").html
    finally:
        docs.page.cache_clear()
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_site_pages_link_to_the_served_docs_not_the_repo(client: TestClient) -> None:
    page = client.get("/").text
    assert 'href="/methodology"' in page
    assert 'href="/questionnaire"' in page
    assert "blob/main/docs" not in page


def test_web_report_links_to_the_site_and_cli_report_to_the_repo() -> None:
    scan = {
        "pqc-ready": "0.1.0.dev0",
        "scanned": "2026-12-06T18:00:00Z",
        "from": "a test",
        "tls": [],
        "ssh": [],
    }
    web = report.render(scan, docs_url="https://pqc.example.test")
    assert "https://pqc.example.test/methodology#4-what-we-do-not-check" in web
    assert "https://pqc.example.test/methodology#21-tls-" in web
    assert (
        "[How we chose what to answer](https://pqc.example.test/questionnaire)" in web
    )
    assert "blob/main/docs" not in web
    cli = report.render(scan)
    assert report.METHODOLOGY_URL in cli


def test_bare_source_urls_are_links_as_on_github(client: TestClient) -> None:
    page = client.get("/questionnaire").text
    url = "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors"
    assert f'<a href="{url}">' in page
