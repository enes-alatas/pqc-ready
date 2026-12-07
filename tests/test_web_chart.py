"""Tests for the stats page's bar chart (#179): periods, scale, page."""

import re
from datetime import date

import pytest

pytest.importorskip("starlette", reason="the web extra is not installed")

from starlette.testclient import TestClient
from test_web_stats import DAY, TOKEN, Clock, page
from test_web_stats import client as client
from test_web_stats import clock as clock
from test_web_stats import counts as counts

from pqc_ready.web import chart, stats

TODAY = date(2026, 12, 7)  # a Monday; DAY in test_web_stats


def on(clock: Clock, iso: str) -> None:
    """Move ``clock`` to noon UTC on the day ``iso``."""
    clock.now = DAY + (date.fromisoformat(iso) - TODAY).days * 86400 + 12 * 3600


def test_week_starts_are_mondays_with_today_in_the_last() -> None:
    starts = stats.period_starts("week", date(2026, 12, 9))
    assert len(starts) == 13
    assert starts[-1] == date(2026, 12, 7)
    assert starts[0] == date(2026, 9, 14)
    assert {s.weekday() for s in starts} == {0}


def test_month_starts_cross_the_year() -> None:
    starts = stats.period_starts("month", date(2027, 2, 28))
    assert starts[0] == date(2026, 3, 1)
    assert starts[-2:] == [date(2027, 1, 1), date(2027, 2, 1)]


def test_day_starts_end_today() -> None:
    starts = stats.period_starts("day", TODAY)
    assert (len(starts), starts[0], starts[-1]) == (30, date(2026, 11, 8), TODAY)


def test_periods_add_up_days_into_weeks_and_months(
    counts: stats.Stats,
    clock: Clock,
) -> None:
    for iso, n in (
        ("2026-11-29", 1),  # Sunday: the week of Nov 23, and November
        ("2026-11-30", 10),  # Monday: the week of Nov 30
        ("2026-12-06", 100),  # Sunday: the week of Nov 30, and December
        ("2026-12-07", 1000),  # today
    ):
        on(clock, iso)
        counts.count(stats.VIEW, "/", n)
        counts.count(stats.VISITORS, "", 1)
        counts.count(stats.SCAN, "started", 2)
        counts.count(stats.SCAN, "finished", 7)  # not a scan started
    on(clock, "2026-12-07")

    weeks = counts.periods("week")
    assert [(p.start.isoformat(), p.views) for p in weeks[-3:]] == [
        ("2026-11-23", 1),
        ("2026-11-30", 110),
        ("2026-12-07", 1000),
    ]
    assert (weeks[-2].end, weeks[-2].visitors, weeks[-2].scans) == (
        date(2026, 12, 6),
        2,  # one a day, added up
        4,
    )
    assert [p.partial for p in weeks[-2:]] == [False, True]

    months = counts.periods("month")
    assert [(p.start.isoformat(), p.end.isoformat(), p.views) for p in months[-2:]] == [
        ("2026-11-01", "2026-11-30", 11),
        ("2026-12-01", "2026-12-31", 1100),
    ]

    days = counts.periods("day")
    assert [p.views for p in days[-2:]] == [100, 1000]


def test_counts_before_the_first_period_are_left_out(
    counts: stats.Stats,
    clock: Clock,
) -> None:
    on(clock, "2026-09-13")  # the Sunday before the first of 13 weeks
    counts.count(stats.VIEW, "/", 5)
    on(clock, "2026-12-07")
    assert sum(p.views for p in counts.periods("week")) == 0


def test_no_stats_file_gives_empty_periods() -> None:
    periods = stats.Stats(None).periods("month")
    assert len(periods) == 12
    assert not any(p.views for p in periods)


@pytest.mark.parametrize(
    ("highest", "top"),
    [(0, 4), (3, 4), (5, 8), (9, 12), (405, 600), (1000, 1000), (1001, 1200)],
)
def test_nice_top(highest: int, top: int) -> None:
    assert chart.nice_top(highest) == top
    assert top % chart.STEPS == 0


@pytest.mark.parametrize(
    ("now", "before", "text"),
    [(212, 131, "+62%"), (50, 100, "-50%"), (7, 7, "no change"), (5, 0, None)],
)
def test_change(now: int, before: int, text: str | None) -> None:
    assert chart.change(now, before) == text


def test_build_scales_labels_and_compares_the_last_full_period(
    counts: stats.Stats,
    clock: Clock,
) -> None:
    on(clock, "2026-11-23")
    counts.count(stats.VIEW, "/", 100)
    on(clock, "2026-12-01")
    counts.count(stats.VIEW, "/", 150)
    on(clock, "2026-12-07")
    counts.count(stats.VIEW, "/", 9)

    c = chart.build(counts.periods("week"), "views", "week")
    assert (c.total, c.ticks) == (259, [160, 120, 80, 40, 0])
    assert (c.last.value, c.last.height, c.change) == (150, 93.75, "+50%")
    assert c.last.title == "Nov 30 \N{EN DASH} Dec 6, 2026"
    assert c.bars[-1].title == "Dec 7 \N{EN DASH} Dec 13, 2026 (so far)"
    assert c.bars[-1].label == "Dec 7"
    assert c.bars[-1].partial
    assert not c.bars[0].left
    assert c.bars[-1].left
    assert c.span == "last 13 weeks"


def test_day_labels_every_week_back_from_today(
    counts: stats.Stats,
    clock: Clock,
) -> None:
    c = chart.build(counts.periods("day"), "scans", "day")
    labelled = [b.label for b in c.bars if b.label]
    assert labelled == ["Nov 9", "Nov 16", "Nov 23", "Nov 30", "Dec 7"]
    assert c.bars[-1].title == "Mon Dec 7, 2026 (so far)"


def test_month_labels_name_the_year_at_january_and_the_start(
    counts: stats.Stats,
    clock: Clock,
) -> None:
    c = chart.build(counts.periods("month"), "visitors", "month")
    assert [b.label for b in c.bars][:2] == ["Jan 2026", "Feb"]
    assert c.bars[-1].title == "December 2026 (so far)"


def test_page_switches_what_and_how_long(client: TestClient) -> None:
    text = client.get(f"/stats/{TOKEN}?show=scans&by=month").text
    assert '<a href="?show=scans&amp;by=month" aria-current="page">Month</a>' in text
    assert 'aria-current="page">Scans started</a>' in text
    assert text.count('<li class="col') == 12
    assert "Scans started · last 12 months" in text


def test_page_defaults_to_page_views_by_week(client: TestClient) -> None:
    for query in ("", "?show=<x>&by=year"):
        text = client.get(f"/stats/{TOKEN}{query}").text
        assert 'aria-current="page">Page views</a>' in text
        assert 'aria-current="page">Week</a>' in text
        assert text.count('<li class="col') == 13
        assert "<x>" not in text


def test_page_has_no_inline_style(client: TestClient) -> None:
    # The Content Security Policy allows only the stylesheet (ADR-0004).
    assert not re.search(r"\sstyle=|<style", page(client))
