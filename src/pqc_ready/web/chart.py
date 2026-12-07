"""The stats page's bar chart (#179): numbers in, what to draw out.

The page draws the bars with CSS and small inline SVGs, so the Content
Security Policy needs no inline style and no script. This module picks the
scale, the labels and each bar's height; the template only places them.
"""

from dataclasses import dataclass
from datetime import date

from pqc_ready.web.stats import PERIODS, Period

#: What the bars can show: query value, then the label.
SHOWS = {"views": "Page views", "visitors": "Visitors", "scans": "Scans started"}
#: Period lengths: query value, then the label.
BYS = {"day": "Day", "week": "Week", "month": "Month"}
#: Gridlines above zero; the scale's top is a round multiple of this.
STEPS = 4
#: The day chart labels every this many bars, counted back from today.
DAY_LABEL_EVERY = 7


@dataclass(frozen=True, slots=True, kw_only=True)
class Bar:
    label: str
    title: str
    value: int
    #: The bar's height as a percentage of the plot, 0 to 100.
    height: float
    views: int
    visitors: int
    scans: int
    partial: bool
    #: The tooltip opens to the left of bars in the chart's right half.
    left: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class Chart:
    show: str
    by: str
    bars: list[Bar]
    #: Gridline values from the top down, ending with 0.
    ticks: list[int]
    total: int
    #: The last full period, and the change from the one before it.
    last: Bar
    change: str | None
    #: What the total covers, e.g. "last 13 weeks".
    span: str


def nice_top(highest: int) -> int:
    """The smallest round scale top at or above ``highest``.

    The top is ``STEPS`` times a step of 1, 1.5, 2, 2.5, 3, 4, 5, 6 or 8
    times a power of ten, whole steps only, so every gridline is a whole
    number.
    """
    need = max(highest, 1) / STEPS
    power = 1
    while True:
        for f in (1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0):
            step = f * power
            if step >= need and step.is_integer():
                return int(step * STEPS)
        power *= 10


def change(now: int, before: int) -> str | None:
    """``now`` against ``before`` as a signed percentage, if ``before`` > 0."""
    if before <= 0:
        return None
    pct = round((now - before) * 100 / before)
    return f"{pct:+d}%" if pct else "no change"


def _when(start: date, end: date, by: str) -> str:
    if by == "day":
        return f"{start:%a %b} {start.day}, {start.year}"
    if by == "month":
        return f"{start:%B %Y}"
    first = f"{start:%b} {start.day}"
    if start.year != end.year:
        first += f", {start.year}"
    return f"{first} \N{EN DASH} {end:%b} {end.day}, {end.year}"


def _label(p: Period, by: str, i: int, n: int) -> str:
    if by == "month":
        jan_or_first = p.start.month == 1 or i == 0
        return f"{p.start:%b}" + (f" {p.start.year}" if jan_or_first else "")
    if by == "day" and (n - 1 - i) % DAY_LABEL_EVERY:
        return ""
    return f"{p.start:%b} {p.start.day}"


def build(periods: list[Period], show: str, by: str) -> Chart:
    """The chart of ``show`` over ``periods``, which are ``by`` long."""
    values = [getattr(p, show) for p in periods]
    top = nice_top(max(values, default=0))
    n = len(periods)
    bars = [
        Bar(
            label=_label(p, by, i, n),
            title=_when(p.start, p.end, by) + (" (so far)" if p.partial else ""),
            value=v,
            height=round(v * 100 / top, 2),
            views=p.views,
            visitors=p.visitors,
            scans=p.scans,
            partial=p.partial,
            left=i >= n / 2,
        )
        for i, (p, v) in enumerate(zip(periods, values, strict=True))
    ]
    last, before = bars[-2], bars[-3]
    unit = {"day": "days", "week": "weeks", "month": "months"}[by]
    return Chart(
        show=show,
        by=by,
        bars=bars,
        ticks=[top * k // STEPS for k in range(STEPS, -1, -1)],
        total=sum(values),
        last=last,
        change=change(last.value, before.value),
        span=f"last {PERIODS[by]} {unit}",
    )
