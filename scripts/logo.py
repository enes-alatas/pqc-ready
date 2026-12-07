"""Write the pqc-ready logo files from one drawing (#165).

The mark is the site's square: a frame, with a small square split off in the
bottom-right corner and three small steps running diagonally to it. It is
drawn on a 240-unit grid, so every edge is a whole number.

Run from the repository root: ``uv run python scripts/logo.py``.
"""

from pathlib import Path

SIZE = 240
FRAME = 32  # thickness of the frame lines
GAP = 13  # between the end of a frame line and the corner square
SQUARE = 28  # the corner square and each step
PITCH = 35  # from one step to the next, along the diagonal
STEPS = 3
INSET = 12  # between the last step and the frame's inner corner


def rects() -> list[tuple[int, int, int, int]]:
    """``(x, y, width, height)`` of every rectangle in the mark."""
    # The corner square is centred on the middle of both frame lines.
    corner = SIZE - FRAME // 2 - SQUARE // 2
    shapes = [
        (0, 0, SIZE, FRAME),  # top
        (0, 0, FRAME, SIZE),  # left
        (0, SIZE - FRAME, corner - GAP, FRAME),  # bottom, up to the gap
        (SIZE - FRAME, 0, FRAME, corner - GAP),  # right, up to the gap
        (corner, corner, SQUARE, SQUARE),
    ]
    end = SIZE - FRAME - INSET
    for i in range(STEPS):
        at = end - SQUARE - i * PITCH
        shapes.append((at, at, SQUARE, SQUARE))
    return shapes


def svg(attrs: str = "", style: str = "") -> str:
    body = "".join(
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}"/>' for x, y, w, h in rects()
    )
    extra = f" {attrs}" if attrs else ""
    styled = f"<style>{style}</style>" if style else ""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}"'
        f"{extra}>{styled}{body}</svg>\n"
    )


FILES = {
    # The web app's header, in the text colour (a CSS mask).
    "src/pqc_ready/web/static/logo.svg": svg('fill="currentColor"'),
    # The favicon: dark on light tab bars, light on dark ones.
    "src/pqc_ready/web/static/favicon.svg": svg(
        style="rect{fill:#111}@media (prefers-color-scheme:dark){rect{fill:#ededed}}"
    ),
    # The README, on GitHub's light and dark themes.
    "docs/assets/logo-light.svg": svg('fill="#111"'),
    "docs/assets/logo-dark.svg": svg('fill="#ededed"'),
}


def main() -> None:
    for path, text in FILES.items():
        Path(path).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
