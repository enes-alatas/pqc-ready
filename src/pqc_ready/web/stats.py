"""Private visitor stats for the operator (#171, ADR-0007).

The app counts what visitors do, per UTC day, in a SQLite file, and shows
the counts on a page only the operator can open. It sets no cookie, makes
no third-party request, and writes no visitor address anywhere:

- Unique visitors are counted with a hash of the client (``client_key``)
  and its User-Agent, salted with a random value that lives only in
  memory and changes every UTC day. The hashes are kept in memory for that
  day only; the file gets one number.
- Everything else is a count of a coarse value: the page, the hour, the
  referring site's host, the browser family, the operating system, the
  device type, the first language tag, the country (``country``; the
  address is looked up in memory and dropped), and the scans' outcomes.
- Scanned domains are kept with their count, last grade and last day, and
  deleted once they were last scanned more than ``KEEP_DOMAINS_DAYS`` ago.

Stats are off unless ``PQC_READY_STATS_TOKEN`` is set (``from_env``).
"""

import bisect
import hashlib
import os
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from pqc_ready.web.country import Countries
from pqc_ready.web.scans import client_key

#: Scanned domains are deleted this many days after they were last scanned.
KEEP_DOMAINS_DAYS = 30
#: The shortest token the stats page accepts: about 128 bits as hex.
MIN_TOKEN_LENGTH = 32
#: Unique visitors counted per day, at most; beyond it the count stops
#: growing rather than memory.
MAX_SEEN = 200_000
#: Different keys one metric keeps per day; later new keys count as
#: ``OTHER``. Referrers and languages come from request headers, so
#: without this anyone could grow the file and the page at will (#176).
MAX_KEYS = 50
OTHER = "(other)"

# The metrics, each a column of counts by key.
VIEW = "page"
HOUR = "hour (UTC)"
VISITORS = "visitors"
REFERRER = "came from"
BROWSER = "browser"
OS = "operating system"
DEVICE = "device"
LANGUAGE = "language"
COUNTRY = "country"
BOT = "bot views"
SCAN = "scans"
GRADE = "grade"
DURATION = "scan took"
DOWNLOAD = "download"
CLICK = "click"
#: The order the stats page shows the breakdowns in.
BREAKDOWNS = (
    VIEW,
    REFERRER,
    COUNTRY,
    BROWSER,
    OS,
    DEVICE,
    LANGUAGE,
    HOUR,
    SCAN,
    GRADE,
    DURATION,
    DOWNLOAD,
    CLICK,
    BOT,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS counts (
  day TEXT NOT NULL, metric TEXT NOT NULL, key TEXT NOT NULL,
  n INTEGER NOT NULL, PRIMARY KEY (day, metric, key));
CREATE TABLE IF NOT EXISTS domains (
  domain TEXT PRIMARY KEY, scans INTEGER NOT NULL, grade TEXT NOT NULL,
  last_day TEXT NOT NULL);
"""

_BOT = re.compile(
    r"bot|crawl|spider|slurp|curl|wget|python|go-http|httpx|java/|okhttp|"
    r"headless|lighthouse|preview|monitor|scan|fetch|^$",
    re.I,
)
_BROWSERS = (
    ("Edge", re.compile(r"Edg(e|A|iOS)?/")),
    ("Opera", re.compile(r"OPR/|Opera")),
    ("Samsung Internet", re.compile(r"SamsungBrowser/")),
    ("Firefox", re.compile(r"Firefox/|FxiOS/")),
    ("Chrome", re.compile(r"Chrome/|CriOS/")),
    ("Safari", re.compile(r"Safari/")),
)
_SYSTEMS = (
    ("iOS", re.compile(r"iPhone|iPad|iPod")),
    ("Android", re.compile(r"Android")),
    ("ChromeOS", re.compile(r"CrOS")),
    ("Windows", re.compile(r"Windows")),
    ("macOS", re.compile(r"Mac OS X|Macintosh")),
    ("Linux", re.compile(r"Linux|X11")),
)
_LANGUAGE = re.compile(r"\s*([A-Za-z]{2,3})(?:[-_]([A-Za-z]{2}))?(?![A-Za-z])")


def is_bot(user_agent: str) -> bool:
    return _BOT.search(user_agent) is not None


def browser(user_agent: str) -> str:
    return next((n for n, p in _BROWSERS if p.search(user_agent)), "other")


def system(user_agent: str) -> str:
    return next((n for n, p in _SYSTEMS if p.search(user_agent)), "other")


def device(user_agent: str) -> str:
    if re.search(r"iPad|Tablet", user_agent) or (
        "Android" in user_agent and "Mobile" not in user_agent
    ):
        return "tablet"
    if re.search(r"Mobi|iPhone|iPod", user_agent):
        return "mobile"
    return "desktop"


def language(accept_language: str) -> str:
    """The visitor's first language tag, as ``en`` or ``en-GB``."""
    m = _LANGUAGE.match(accept_language)
    if m is None:
        return "not given"
    lang, region = m.groups()
    return lang.lower() + (f"-{region.upper()}" if region else "")


def referrer(referer: str, own_host: str | None) -> str:
    """The referring site's host, without ``www.``; ``direct`` for none."""
    try:
        host = urlsplit(referer).hostname
    except ValueError:
        host = None
    if not host:
        return "direct"
    if host == own_host:
        return "this site"
    return host.removeprefix("www.")[:100]


def duration(seconds: float) -> str:
    for limit, label in ((5, "under 5 s"), (15, "5 to 15 s"), (30, "15 to 30 s")):
        if seconds < limit:
            return label
    return "30 to 60 s" if seconds < 60 else "60 s or more"


@dataclass(frozen=True, slots=True, kw_only=True)
class Day:
    day: str
    views: int
    visitors: int
    scans: int


#: How many periods the chart shows for each period length (#179).
PERIODS = {"day": 30, "week": 13, "month": 12}


@dataclass(frozen=True, slots=True, kw_only=True)
class Period:
    """The counts from ``start`` to ``end``, both UTC days included.

    ``visitors`` adds up each day's unique visitors: the daily salt means
    one person seen on three days counts three times in a week.
    ``partial`` is true for the period that holds today, still going on.
    """

    start: date
    end: date
    views: int
    visitors: int
    scans: int
    partial: bool


def period_starts(by: str, today: date) -> list[date]:
    """The first days of the last ``PERIODS[by]`` periods, oldest first.

    Weeks start on Monday, months on the 1st; the last period holds today.
    """
    n = PERIODS[by]
    if by == "day":
        return [today - timedelta(days=i) for i in range(n - 1, -1, -1)]
    if by == "week":
        monday = today - timedelta(days=today.weekday())
        return [monday - timedelta(weeks=i) for i in range(n - 1, -1, -1)]
    first = today.replace(day=1)
    months = first.year * 12 + first.month - 1
    return [date((m := months - i) // 12, m % 12 + 1, 1) for i in range(n - 1, -1, -1)]


def _period_end(by: str, start: date) -> date:
    if by == "day":
        return start
    if by == "week":
        return start + timedelta(days=6)
    following = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    return following - timedelta(days=1)


@dataclass(frozen=True, slots=True, kw_only=True)
class Domain:
    domain: str
    scans: int
    grade: str
    last_day: str


@dataclass(frozen=True, slots=True, kw_only=True)
class Summary:
    days: list[Day]
    breakdowns: dict[str, list[tuple[str, int]]]
    domains: list[Domain]


class Stats:
    """Counts in a SQLite file at ``path``; with no path, counts nothing."""

    def __init__(
        self,
        path: Path | str | None,
        *,
        clock: Callable[[], float] = time.time,
        countries: Countries | None = None,
    ) -> None:
        self._clock = clock
        self.countries = countries
        self._lock = threading.Lock()
        self._db: sqlite3.Connection | None = None
        if path is not None:
            self._db = sqlite3.connect(path, check_same_thread=False)
            self._db.execute("PRAGMA journal_mode=WAL")
            # With WAL, a power cut can lose the last few counts, never the file.
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(SCHEMA)
        self._salt_day = ""
        self._salt = b""
        self._seen: set[bytes] = set()

    @property
    def on(self) -> bool:
        return self._db is not None

    def _today(self) -> date:
        return datetime.fromtimestamp(self._clock(), UTC).date()

    def count(self, metric: str, key: str, n: int = 1) -> None:
        self._add([(metric, key, n)])

    def _add(self, counts: list[tuple[str, str, int]]) -> None:
        """Add ``counts`` to today's, in one transaction."""
        if self._db is None:
            return
        day = self._today().isoformat()
        with self._lock, self._db:
            for metric, key, n in counts:
                if (
                    self._db.execute(
                        "SELECT 1 FROM counts WHERE day = ? AND metric = ? AND key = ?",
                        (day, metric, key),
                    ).fetchone()
                    is None
                    and self._db.execute(
                        "SELECT count(*) FROM counts WHERE day = ? AND metric = ?",
                        (day, metric),
                    ).fetchone()[0]
                    >= MAX_KEYS
                ):
                    key = OTHER
                self._db.execute(
                    "INSERT INTO counts VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE "
                    "SET n = n + excluded.n",
                    (day, metric, key, n),
                )

    def view(
        self,
        page: str,
        *,
        client: str | None,
        headers: Mapping[str, str],
        own_host: str | None,
    ) -> None:
        """One page view, with what the request says about the visitor."""
        if self._db is None:
            return
        ua = headers.get("user-agent", "")
        if is_bot(ua):
            self.count(BOT, page)
            return
        now = datetime.fromtimestamp(self._clock(), UTC)
        counts = [
            (VIEW, page, 1),
            (HOUR, f"{now.hour:02d}", 1),
            (REFERRER, referrer(headers.get("referer", ""), own_host), 1),
            (BROWSER, browser(ua), 1),
            (OS, system(ua), 1),
            (DEVICE, device(ua), 1),
            (LANGUAGE, language(headers.get("accept-language", "")), 1),
        ]
        if self.countries is not None:
            counts.append((COUNTRY, self.countries.lookup(client), 1))
        if self._new_visitor(client or "unknown", ua, now.date().isoformat()):
            counts.append((VISITORS, "", 1))
        self._add(counts)

    def _new_visitor(self, client: str, ua: str, day: str) -> bool:
        with self._lock:
            if day != self._salt_day:
                self._salt_day, self._salt = day, secrets.token_bytes(16)
                self._seen.clear()
            h = hashlib.blake2b(
                f"{client_key(client)}\n{ua}".encode(), key=self._salt, digest_size=16
            ).digest()
            if h in self._seen or len(self._seen) >= MAX_SEEN:
                return False
            self._seen.add(h)
            return True

    def scanned(self, domain: str, outcome: str) -> None:
        """A scan of ``domain`` ended with ``outcome``: its grade, or why not."""
        if self._db is None:
            return
        today = self._today()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO domains VALUES (?, 1, ?, ?) ON CONFLICT DO UPDATE "
                "SET scans = scans + 1, grade = excluded.grade, "
                "last_day = excluded.last_day",
                (domain, outcome, today.isoformat()),
            )
            self._forget(self._db, today)

    @staticmethod
    def _forget(db: sqlite3.Connection, today: date) -> None:
        oldest = (today - timedelta(days=KEEP_DOMAINS_DAYS)).isoformat()
        db.execute("DELETE FROM domains WHERE last_day < ?", (oldest,))

    def summary(self, days: int = 30) -> Summary:
        """The last ``days`` UTC days, today included."""
        if self._db is None:
            return Summary(days=[], breakdowns={}, domains=[])
        today = self._today()
        since = (today - timedelta(days=days - 1)).isoformat()
        with self._lock, self._db:
            self._forget(self._db, today)
            rows = self._db.execute(
                "SELECT day, metric, key, n FROM counts WHERE day >= ?", (since,)
            ).fetchall()
            domains = [
                Domain(domain=d, scans=n, grade=g, last_day=last)
                for d, n, g, last in self._db.execute(
                    "SELECT domain, scans, grade, last_day FROM domains "
                    "ORDER BY last_day DESC, scans DESC, domain"
                )
            ]
        per_day: dict[str, dict[str, int]] = {}
        totals: dict[str, dict[str, int]] = {}
        for day, metric, key, n in rows:
            d = per_day.setdefault(day, {})
            if metric == VIEW:
                d["views"] = d.get("views", 0) + n
            elif metric == VISITORS:
                d["visitors"] = d.get("visitors", 0) + n
            elif metric == SCAN and key == "started":
                d["scans"] = n
            t = totals.setdefault(metric, {})
            t[key] = t.get(key, 0) + n
        return Summary(
            days=[
                Day(
                    day=(day := (today - timedelta(days=i)).isoformat()),
                    views=per_day.get(day, {}).get("views", 0),
                    visitors=per_day.get(day, {}).get("visitors", 0),
                    scans=per_day.get(day, {}).get("scans", 0),
                )
                for i in range(days)
            ],
            breakdowns={m: _top(m, totals[m]) for m in BREAKDOWNS if m in totals},
            domains=domains,
        )

    def periods(self, by: str) -> list[Period]:
        """Views, visitors and scans started per day, week or month (#179)."""
        today = self._today()
        starts = period_starts(by, today)
        rows: list[tuple[str, str, str, int]] = []
        if self._db is not None:
            with self._lock:
                rows = self._db.execute(
                    "SELECT day, metric, key, n FROM counts WHERE day >= ? "
                    "AND (metric IN (?, ?) OR (metric = ? AND key = 'started'))",
                    (starts[0].isoformat(), VIEW, VISITORS, SCAN),
                ).fetchall()
        field = {VIEW: "views", VISITORS: "visitors", SCAN: "scans"}
        sums = [dict.fromkeys(field.values(), 0) for _ in starts]
        bounds = [s.isoformat() for s in starts]
        for day, metric, _key, n in rows:
            i = bisect.bisect_right(bounds, day) - 1
            sums[i][field[metric]] += n
        return [
            Period(
                start=start,
                end=_period_end(by, start),
                partial=start == starts[-1],
                **sums[i],
            )
            for i, start in enumerate(starts)
        ]


def _top(metric: str, totals: dict[str, int]) -> list[tuple[str, int]]:
    """The ``MAX_KEYS`` biggest keys, the rest added to ``OTHER``, last.

    Hours are listed in order of the hour.
    """
    rest = totals.pop(OTHER, 0)
    rows = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))
    rest += sum(n for _, n in rows[MAX_KEYS:])
    rows = rows[:MAX_KEYS]
    if metric == HOUR:
        rows.sort()
    return rows + ([(OTHER, rest)] if rest else [])


def from_env() -> tuple[Stats, str | None]:
    """The stats and the page's token, from the environment.

    Off (and no token) unless ``PQC_READY_STATS_TOKEN`` is set. The file is
    ``PQC_READY_STATS_DB``, by default ``stats.sqlite`` in the working
    directory. Countries are counted if ``PQC_READY_COUNTRY_DB`` names
    DB-IP's country CSV.
    """
    token = os.environ.get("PQC_READY_STATS_TOKEN", "").strip()
    if not token:
        return Stats(None), None
    if len(token) < MIN_TOKEN_LENGTH:
        raise ValueError(
            f"PQC_READY_STATS_TOKEN must be at least {MIN_TOKEN_LENGTH} "
            "characters; make one with: openssl rand -hex 32"
        )
    countries_path = os.environ.get("PQC_READY_COUNTRY_DB", "").strip()
    countries = Countries.load(countries_path) if countries_path else None
    path = os.environ.get("PQC_READY_STATS_DB", "stats.sqlite")
    return Stats(path, countries=countries), token
