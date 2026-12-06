"""Serve docs/METHODOLOGY.md and docs/QUESTIONNAIRE.md as web pages.

Reports link to these pages, so the methodology a grade rests on can be read
whether or not the repository is public (#121). The Markdown files in
``docs/`` stay the only copy: the wheel carries them as package data, and a
source checkout reads them from ``docs/`` directly.
"""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import cache
from html import escape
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


#: Columns whose cells are a word or two: they never wrap inside a word.
_SHORT_COLUMNS = frozenset({"#", "Coverage", "Grade", "Probe"})

#: A table cell that is just a grade name gets the report's icon and colour.
_GRADES: Mapping[str, str] = {
    "Ready": "ready",
    "Hybrid partial": "hybrid",
    "Classical only": "classic",
    "No hybrid (pure ML-KEM only)": "classic",
    "Could not test": "untested",
}

#: Coverage values in the questionnaire, shown as pills.
_COVERAGE: Mapping[str, str] = {
    "Partly": "partly",
    "Partly, from scan evidence": "partly",
    "Not covered": "none",
}

_CROSS = (
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" '
    'stroke-width="2" aria-hidden="true"><path d="M4.5 4.5l7 7M11.5 4.5l-7 7"/></svg>'
)

#: The shapes in web/templates/_icons.html, so a grade looks the same here.
_ICONS: Mapping[str, str] = {
    "ready": '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" '
    'stroke-width="2" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7"/></svg>',
    "hybrid": '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" '
    'r="6" fill="none" stroke="currentColor" stroke-width="1.6"/>'
    '<path d="M8 2a6 6 0 0 1 0 12z" fill="currentColor"/></svg>',
    "classic": _CROSS,
    "untested": _CROSS,
}


def _html(content: str, *, block: bool = False) -> Token:
    """Markup we add. Text from the source never goes in here."""
    return Token("html_block" if block else "html_inline", "", 0, content=content)


def _text(inline: Token) -> str:
    return "".join(
        child.content
        for child in inline.children or ()
        if child.type in {"text", "code_inline"}
    )


def _cells(tokens: list[Token], start: int) -> Iterator[tuple[int, int]]:
    """``(column, index of the cell's inline token)`` for the row at ``start``."""
    column = 0
    for i in range(start + 1, len(tokens)):
        match tokens[i].type:
            case "tr_close":
                return
            case "th_open" | "td_open":
                yield column, i + 1
                column += 1


def _tables(tokens: list[Token]) -> list[tuple[str, str]]:
    """Style each table, and return its ``(question, coverage)`` rows.

    Short columns get ``nw``. A grade name gets the report's icon, and a
    coverage value becomes a pill. A question row gets an anchor (``#q9``).
    Each table is wrapped so that on a narrow screen it scrolls sideways
    instead of squeezing its columns.
    """
    rows: list[tuple[str, str]] = []
    out: list[Token] = []
    headers: list[str] = []
    for i, token in enumerate(tokens):
        if token.type == "table_open":
            out.append(_html('<div class="tw">\n', block=True))
        elif token.type == "tr_open":
            cells = list(_cells(tokens, i))
            texts = [_text(tokens[at]) for _, at in cells]
            if tokens[i - 1].type == "thead_open":
                headers = texts
            else:
                row = dict(zip(headers, texts, strict=False))
                number = row.get("#", "")
                if re.fullmatch(r"[QX]\d+", number):
                    token.attrSet("id", number.lower())
                    rows.append((number, row.get("Coverage", "")))
            for (column, at), text in zip(cells, texts, strict=True):
                cell, inline = tokens[at - 1], tokens[at]
                if column < len(headers) and headers[column] in _SHORT_COLUMNS:
                    cell.attrJoin("class", "nw")
                if cell.type != "td_open":
                    continue
                if kind := _GRADES.get(text):
                    cell.attrJoin("class", f"g {kind}")
                    inline.children = [_html(_ICONS[kind]), *(inline.children or ())]
                elif kind := _COVERAGE.get(text):
                    inline.children = [
                        _html(f'<span class="cov {kind}">'),
                        *(inline.children or ()),
                        _html("</span>"),
                    ]
        out.append(token)
        if token.type == "table_close":
            out.append(_html("</div>\n", block=True))
    tokens[:] = out
    return rows


def _strip(rows: list[tuple[str, str]]) -> str:
    """One square per publication question, filled where a scan helps.

    It is drawn from the questionnaire's own tables, so it cannot drift from
    them. The tables say the same in text, so the strip is hidden from
    screen readers and its links are out of the tab order.
    """
    asked = [(q, c) for q, c in rows if q.startswith("Q")]
    partly = sum(_COVERAGE.get(c) == "partly" for _, c in asked)
    squares = "".join(
        f'<a href="#{q.lower()}" tabindex="-1" title="{escape(f"{q}: {c}")}" '
        f'class="{_COVERAGE.get(c, "none")}">{q[1:]}</a>'
        for q, c in asked
    )
    return (
        f'<figure class="qstrip" aria-hidden="true"><div>{squares}</div>'
        f"<figcaption>{partly} of {len(asked)} questions are partly answered "
        "by scan evidence</figcaption></figure>\n"
    )


def _rewrite(tokens: list[Token]) -> None:
    seen: dict[str, int] = {}
    for i, token in enumerate(tokens):
        if token.type == "heading_open":
            text = _text(tokens[i + 1])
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
    rows = _tables(tokens)
    if rows:
        # The questionnaire: the strip goes under its first table, the summary.
        end = next(i for i, t in enumerate(tokens) if t.content == "</div>\n")
        tokens.insert(end + 1, _html(_strip(rows), block=True))
    title = text.splitlines()[0].removeprefix("# ").strip()
    return Page(title=title, html=md.renderer.render(tokens, md.options, {}))
