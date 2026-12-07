"""Tests for the logo files and where the web app uses them (#165)."""

import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _logo_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("logo", ROOT / "scripts" / "logo.py")
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


logo = _logo_script()


@pytest.mark.parametrize("path", sorted(logo.FILES))
def test_each_logo_file_is_what_the_script_writes(path: str) -> None:
    # One drawing: run scripts/logo.py after changing it.
    assert (ROOT / path).read_text(encoding="utf-8") == logo.FILES[path]


def test_the_mark_stays_inside_its_square_on_whole_units() -> None:
    for x, y, w, h in logo.rects():
        assert all(isinstance(v, int) for v in (x, y, w, h))
        assert min(x, y) >= 0
        assert max(x + w, y + h) <= logo.SIZE


def test_the_corner_square_is_centred_on_the_frame_lines() -> None:
    corner = logo.rects()[4]
    centre = corner[0] + corner[2] / 2
    assert centre == logo.SIZE - logo.FRAME / 2


def test_the_steps_and_the_corner_square_do_not_touch_the_frame() -> None:
    frame, small = logo.rects()[:4], logo.rects()[4:]

    def overlap(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
        return (
            a[0] < b[0] + b[2]
            and b[0] < a[0] + a[2]
            and (a[1] < b[1] + b[3] and b[1] < a[1] + a[3])
        )

    for s in small:
        assert not any(overlap(s, f) for f in frame), s


pytest.importorskip("starlette", reason="the web extra is not installed")

from starlette.testclient import TestClient  # noqa: E402

from pqc_ready.web import create_app  # noqa: E402


def test_pages_name_the_favicon_and_the_header_uses_the_mark() -> None:
    c = TestClient(create_app())
    page = c.get("/").text
    assert '<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">' in page
    css = c.get("/static/app.css").text
    assert re.search(r'\.brand i \{[^}]*mask: url\("logo\.svg"\)', css)
    for name in ("logo.svg", "favicon.svg"):
        r = c.get(f"/static/{name}")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("image/svg+xml")


def test_favicon_ico_points_at_the_svg() -> None:
    r = TestClient(create_app()).get("/favicon.ico", follow_redirects=False)
    assert r.status_code == 301
    assert r.headers["location"] == "/static/favicon.svg"
