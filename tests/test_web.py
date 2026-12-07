"""Tests for the web app skeleton (pqc_ready.web)."""

import re
from pathlib import Path

import pytest

pytest.importorskip("starlette", reason="the web extra is not installed")

from starlette.testclient import TestClient

from pqc_ready.web import create_app, docs


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


def test_start_page_has_the_header_strip_and_scope(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    page = r.text
    assert "What does your server pick?" in page
    assert "a browser offers post-quantum key exchange" in page
    assert '<input id="domain" name="domain"' in page
    for outcome in ("Ready", "Hybrid partial", "Classical only"):
        assert outcome in page
    assert "key exchange and certificates only" in page
    assert "open source, Apache-2.0" in page


def test_healthz(client: TestClient) -> None:
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert r.text == "ok"


def test_every_static_url_on_the_start_page_is_served(client: TestClient) -> None:
    page = client.get("/").text
    css_urls = re.findall(r'href="(/static/[^"]+)"', page)
    assert any(u.endswith("/app.css") for u in css_urls)
    css = client.get("/static/app.css")
    assert css.status_code == 200
    fonts = re.findall(r'url\("(fonts/[^"]+)"\)', css.text)
    assert len(fonts) == 3
    for url in css_urls + [f"/static/{f}" for f in fonts]:
        assert client.get(url).status_code == 200, url


def test_page_loads_nothing_from_other_origins(client: TestClient) -> None:
    # Own resources use root-relative paths, so they follow the page's scheme
    # behind a TLS proxy instead of becoming blocked http:// mixed content.
    page = client.get("/", headers={"host": "pqc.example"}).text
    assert "http://pqc.example" not in page
    for url in re.findall(r'(?:src|href)="([^"]+)"', page):
        if url.startswith(("http://", "https://")):
            # Links out (to the docs on GitHub) are fine; resources are not.
            assert url.startswith("https://github.com/"), url
    for tag in re.findall(r"<(?:script|link|img)\b[^>]*>", page):
        assert "github.com" not in tag, tag


@pytest.mark.parametrize("path", ["/", "/healthz", "/static/app.css", "/nope"])
def test_security_headers_on_every_response(client: TestClient, path: str) -> None:
    r = client.get(path)
    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp
    assert r.headers["x-content-type-options"] == "nosniff"


def test_page_has_no_inline_style_or_script(client: TestClient) -> None:
    # The CSP forbids them, so a browser would silently drop them.
    page = client.get("/").text
    assert " style=" not in page
    assert "<style" not in page
    assert "<script" not in page


def test_pages_are_set_up_for_narrow_screens(client: TestClient) -> None:
    page = client.get("/").text
    assert (
        '<meta name="viewport" content="width=device-width, initial-scale=1">' in page
    )
    css = client.get("/static/app.css").text
    assert "@media (max-width: 1220px)" in css
    assert "@media (max-width: 600px)" in css
    assert "@media (max-width: 400px)" in css


def test_links_hidden_on_phones_are_also_in_the_footer(client: TestClient) -> None:
    page = client.get("/").text
    footer = page.split('<footer class="foot">', 1)[1]
    for wide in re.findall(r'<a class="wide" href="([^"]+)"', page):
        assert f'href="{wide}"' in footer, wide


def test_links_into_the_readme_land_on_a_heading() -> None:
    # #172: the CLI links pointed at a README heading that had been renamed.
    root = Path(__file__).parent.parent
    headings = re.findall(r"^#+ (.+)$", (root / "README.md").read_text(), re.M)
    anchors = {docs.slug(h) for h in headings}
    templates = root / "src/pqc_ready/web/templates"
    links = [
        a
        for t in templates.glob("*.html")
        for a in re.findall(r"\{\{ repo \}\}#([\w-]+)", t.read_text())
    ]
    assert links
    assert set(links) <= anchors
