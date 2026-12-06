"""Serve docs/METHODOLOGY.md and docs/QUESTIONNAIRE.md as web pages.

Reports link to these pages, so the methodology a grade rests on can be read
whether or not the repository is public (#121). The Markdown files in
``docs/`` stay the only copy: the wheel carries them as package data, and a
source checkout reads them from ``docs/`` directly.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from pathlib import Path

from markdown_it import MarkdownIt
from markdown_it.token import Token

#: Page path for each document, by its file name in ``docs/``.
PAGES: Mapping[str, str] = {
    "METHODOLOGY.md": "/methodology",
    "QUESTIONNAIRE.md": "/questionnaire",
}

_SOURCE_DOCS = Path(__file__).resolve().parents[3] / "docs"


@dataclass(frozen=True, slots=True, kw_only=True)
class Page:
    title: str
    html: str


def read(name: str) -> str:
    """The Markdown text of ``docs/<name>``."""
    packaged = resources.files("pqc_ready") / "docs" / name
    if packaged.is_file():
        return packaged.read_text(encoding="utf-8")
    return (_SOURCE_DOCS / name).read_text(encoding="utf-8")


def slug(text: str) -> str:
    """The anchor GitHub gives a heading, so links like ``#3-grades`` work.

    GitHub lower-cases the text, drops punctuation other than ``-`` and
    ``_``, and turns each space into ``-``.
    """
    kept = re.sub(r"[^\w\- ]", "", text.lower())
    return kept.replace(" ", "-")


def _href(href: str) -> str:
    """Point links between the two documents at their pages."""
    name, hash_, anchor = href.partition("#")
    if name in PAGES:
        return PAGES[name] + hash_ + anchor
    return href


def _rewrite(tokens: list[Token]) -> None:
    seen: dict[str, int] = {}
    for i, token in enumerate(tokens):
        if token.type == "heading_open":
            text = "".join(
                child.content
                for child in tokens[i + 1].children or ()
                if child.type in {"text", "code_inline"}
            )
            base = slug(text)
            count = seen.get(base, 0)
            seen[base] = count + 1
            token.attrSet("id", base if count == 0 else f"{base}-{count}")
        for child in token.children or ():
            if child.type == "link_open":
                child.attrSet("href", _href(str(child.attrGet("href"))))


@cache
def page(name: str) -> Page:
    """``docs/<name>`` rendered to HTML. Raw HTML in the source is escaped."""
    md = MarkdownIt("commonmark", {"html": False, "linkify": True}).enable(
        ["table", "linkify"]
    )
    text = read(name)
    tokens = md.parse(text)
    _rewrite(tokens)
    title = text.splitlines()[0].removeprefix("# ").strip()
    return Page(title=title, html=md.renderer.render(tokens, md.options, {}))
