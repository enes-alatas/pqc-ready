"""Routes and response headers for the web app."""

import hmac
import ipaddress
import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import idna
from markupsafe import Markup, escape
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import (
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from pqc_ready import __version__, questionnaire, report
from pqc_ready.cli import TLS_STEPS, Target, parse_target, scan_tls, to_json
from pqc_ready.grading import Grade
from pqc_ready.probes.tls import PQ_GROUPS, PURE_MLKEM_GROUPS, is_ip
from pqc_ready.web import chart, docs, stats
from pqc_ready.web.scans import Busy, Job, Scanner, Status, Step, TooMany

log = logging.getLogger(__name__)

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals["version"] = __version__
templates.env.globals["repo"] = report.REPO


def code(text: str) -> Markup:
    """Our own advice text as HTML: escaped, with `backticks` as <code>."""
    # Markup.join and Markup.format escape every plain string they are given.
    return Markup("").join(
        Markup("<code>{}</code>").format(p) if i % 2 else escape(p)
        for i, p in enumerate(text.split("`"))
    )


@dataclass(slots=True, kw_only=True, frozen=True)
class Offer:
    group: str
    hybrid: bool
    chosen: bool


@dataclass(slots=True, kw_only=True, frozen=True)
class Strip:
    """What one finished TLS scan offered in T1 and what the server picked."""

    #: The heading is ``before``, the chosen group, then ``after``.
    before: str
    after: str
    offers: list[Offer]
    chosen: str
    protocol: str

    @property
    def chosen_index(self) -> int:
        """Where the chosen group is in the offer."""
        return next(i for i, o in enumerate(self.offers) if o.chosen)


def handshake_strip(entry: dict[str, Any]) -> Strip | None:
    """The handshake strip for one TLS entry of the scan JSON.

    None when there is no choice to show: the grade is Could not test, or
    T1 did not complete with a group.
    """
    t1 = entry["t1_preferred"]
    chosen = t1["group"]
    if not (t1["completed"] and chosen):
        return None
    match entry["grade"]:
        case Grade.READY:
            before, after = "Picked the hybrid, ", "."
        case Grade.HYBRID_PARTIAL:
            # "the hybrid" is the one we offer in T1 (the left column); a
            # server that accepts only other hybrids gets them by name.
            accepted = entry["pq_groups_accepted"]
            if not accepted:  # not a Hybrid partial grading.py would give
                return None
            if "X25519MLKEM768" in accepted:
                before = "Supports the hybrid, but picked "
            else:
                before = f"Accepts {' and '.join(accepted)}, but picked "
            after = "."
        case Grade.CLASSICAL_ONLY | Grade.NO_HYBRID:
            before, after = (
                "Picked ",
                ", and refused every hybrid ML-KEM group we tried.",
            )
        case _:
            return None
    groups = [g.removeprefix("*") for g in t1["offered"].split(":")]
    if chosen not in groups:  # a server that answers with a group we never offered
        return None
    return Strip(
        before=before,
        after=after,
        offers=[
            Offer(group=g, hybrid=g in PQ_GROUPS, chosen=g == chosen) for g in groups
        ],
        chosen=chosen,
        protocol=(t1["protocol"] or "").replace("TLSv", "TLS "),
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class ProgressStep:
    label: str
    state: str
    """"done", "now" or "todo"."""


def _step_label(name: str) -> str:
    match name:
        case "T1":
            return "Connect the way a browser does"
        case "T2":
            n = len(PQ_GROUPS) + len(PURE_MLKEM_GROUPS)
            return f"Try {n} post-quantum groups, each on its own, at the same time"
        case "T3":
            return "Connect with classical encryption only"
        case "certificates":
            return "Read the certificates"
    raise ValueError(name)


def progress(job: Job) -> list[ProgressStep]:
    """The steps of a running scan, from the step the scan reports (#149).

    Each step is done only once the scan has moved past it: nothing here
    is estimated.
    """
    if job.addresses is None:
        now = 0
    else:
        now = 1 + (TLS_STEPS.index(job.step) if job.step in TLS_STEPS else 0)
    labels = [f"Find the address of {job.target.host}"]
    labels += [_step_label(name) for name in TLS_STEPS]
    return [
        ProgressStep(
            label=label, state="done" if i < now else "now" if i == now else "todo"
        )
        for i, label in enumerate(labels)
    ]


def card_title(entry: dict[str, Any]) -> str:
    """The finding card's heading: how far this endpoint is from Ready."""
    match entry["grade"]:
        case Grade.READY:
            return "Ready. Nothing to change."
        case Grade.HYBRID_PARTIAL if "X25519MLKEM768" in entry["pq_groups_accepted"]:
            return "A preference change away from Ready."
        case Grade.HYBRID_PARTIAL:
            return "One group away from Ready."
        case Grade.NO_HYBRID:
            return "Post-quantum, but not the kind browsers use."
        case Grade.CLASSICAL_ONLY:
            return "Not post-quantum yet."
        case _:
            return "No grade: we could not see what a browser gets."


def minutes(seconds: int) -> str:
    """``seconds`` as whole minutes for a sentence, rounded up: "3 minutes"."""
    n = max(1, -(-seconds // 60))
    return f"{n} minute{'s' if n != 1 else ''}"


def grade_class(grade: str) -> str:
    """The CSS class that colours a grade, e.g. ``grade-hybrid_partial``.

    No hybrid (pure ML-KEM only) ranks with Classical only, so it shares
    its colour (#125).
    """
    if grade == Grade.NO_HYBRID:
        grade = Grade.CLASSICAL_ONLY
    return "grade-" + grade.lower().replace(" ", "_")


templates.env.filters["code"] = code


def address_summary(entry: dict[str, Any]) -> str | None:
    """One line on a name's several addresses, for the top of the page (#183).

    None for a single address. The counts are in the order grades first
    appear, so the line reads like the table below it.
    """
    every = entry.get("addresses") or []
    if len(every) < 2:
        return None
    counts: dict[str, int] = {}
    for a in every:
        counts[a["grade"]] = counts.get(a["grade"], 0) + 1
    tally = ", ".join(f"{n} {grade}" for grade, n in counts.items())
    if len(counts) == 1:
        return f"All {len(every)} addresses of this name gave the same result."
    return (
        f"This is the server at {entry['address']}, the weakest of "
        f"{len(every)} addresses ({tally})."
    )


templates.env.globals["grade_class"] = grade_class
templates.env.globals["address_summary"] = address_summary
templates.env.globals["card_title"] = card_title
templates.env.globals["handshake_strip"] = handshake_strip
templates.env.globals["tls_advice"] = report.tls_advice
templates.env.globals["cert_advice"] = report.cert_advice
templates.env.globals["cert_source"] = report.cert_source
templates.env.globals["tls_finding"] = report.tls_finding
templates.env.globals["questionnaire"] = questionnaire
templates.env.globals["minutes"] = minutes
templates.env.globals["progress"] = progress

#: Only this app's own files: no third-party scripts, styles, fonts or
#: frames, no inline script or style, and no embedding in other sites.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "font-src 'self'; img-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

SECURITY_HEADERS = (
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
)

#: Seconds between refreshes of a scan that has not finished.
REFRESH = 2
RETRY_AFTER = 60


class SecurityHeaders:
    """Adds ``SECURITY_HEADERS`` to every HTTP response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), *SECURITY_HEADERS]
            await send(message)

        await self.app(scope, receive, send_with_headers)


def parse_domain(text: str) -> Target:
    """The TLS target a visitor typed, on port 443; ValueError says what's wrong.

    A pasted URL is reduced to its host: ``https://www.example.com/x`` is
    ``www.example.com``.
    """
    text = text.strip()
    if "://" in text:
        parts = urlsplit(text)
        if parts.scheme.lower() != "https":
            raise ValueError("Enter a domain, such as www.example.com.")
        text = parts.netloc
    elif "/" in text:
        text = text.split("/", 1)[0]
    if not text or any(c.isspace() for c in text) or "@" in text:
        raise ValueError("Enter a domain, such as www.example.com.")
    try:
        target = parse_target(text, 443)
    except ValueError:
        raise ValueError("Enter a domain, such as www.example.com.") from None
    if target.port != 443:
        raise ValueError("Only port 443 can be scanned here. Use the CLI for others.")
    host = target.host.rstrip(".")
    if is_ip(host):
        # One spelling per address, so reuse sees "[2001:DB8::0001]" and
        # "2001:db8::1" as the one target they are.
        return Target(str(ipaddress.ip_address(host)), 443)
    if not all(c.isalnum() or c in ".-" for c in host):
        raise ValueError("Enter a domain, such as www.example.com.")
    try:
        # IDNA 2008 with UTS #46 mapping, as browsers do: "faß.de" stays
        # distinct from "fass.de". The A-label goes to DNS and SNI alike.
        host = idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        raise ValueError("Enter a domain, such as www.example.com.") from None
    return Target(host, 443)


def default_scan(
    target: Target, addresses: Sequence[str], step: Step
) -> dict[str, Any]:
    openssl = os.environ.get("PQC_READY_OPENSSL", "openssl")
    started = datetime.now(UTC)
    result = scan_tls(
        target, openssl=openssl, timeout=10.0, addresses=addresses, on_step=step
    )
    header = {
        "pqc-ready": __version__,
        "OpenSSL": result.probe.openssl_version,
        "scanned": started.strftime("%Y-%m-%d %H:%M UTC"),
        # The vantage point every report states (METHODOLOGY §5): where
        # this server runs. The operator sets it; the default says only
        # that the web app ran the scan.
        "from": os.environ.get("PQC_READY_FROM", "the pqc-ready web app"),
    }
    return to_json(header, [result], [], started)


#: Where the /go/ links lead; each click is counted (#171).
GO = {
    "github": report.REPO,
    "contribute": f"{report.REPO}#lets-build-this-together",
}


def create_app(
    scanner: Scanner | None = None,
    counts: stats.Stats | None = None,
    stats_token: str | None = None,
) -> ASGIApp:
    """The web app. Stats come from the environment unless ``counts`` is given."""
    scans = scanner or Scanner(
        default_scan,
        reuse_seconds=float(os.environ.get("PQC_READY_REUSE_SECONDS", "120")),
        per_client=int(os.environ.get("PQC_READY_SCANS_PER_HOUR", "10")),
    )
    if counts is None:
        counts, stats_token = stats.from_env()

    def finished(job: Job) -> None:
        outcome = str(job.status)
        counts.count(stats.SCAN, "finished" if job.status == Status.DONE else outcome)
        if job.status == Status.DONE and job.result is not None:
            outcome = job.result["tls"][0]["grade"]
            counts.count(stats.GRADE, outcome)
            took = scans.ran_for(job)
            if took is not None:
                counts.count(stats.DURATION, stats.duration(took))
        counts.scanned(job.target.host, outcome)

    if scans.on_finish is None:
        scans.on_finish = finished

    def seen(request: Request, page: str) -> None:
        # Only pages a person navigated to: not the scan page's own polling.
        if request.headers.get("sec-fetch-mode", "navigate") != "navigate":
            return
        counts.view(
            page,
            client=request.client.host if request.client else None,
            headers=request.headers,
            own_host=request.url.hostname,
        )

    unknown_client_warned = False

    async def start(request: Request) -> Response:
        seen(request, "/")
        return templates.TemplateResponse(request, "start.html")

    async def healthz(request: Request) -> Response:
        return PlainTextResponse("ok")

    async def submit(request: Request) -> Response:
        nonlocal unknown_client_warned
        form = await request.form()
        domain = form.get("domain")
        try:
            target = parse_domain(domain if isinstance(domain, str) else "")
        except ValueError as e:
            counts.count(stats.SCAN, "not a valid domain")
            return templates.TemplateResponse(
                request,
                "message.html",
                {"title": "Check the domain", "text": str(e)},
                status_code=400,
            )
        # One scan per target at a time, and none again for a short while:
        # however many people ask, a site gets few handshakes from us.
        recent = scans.recent(target)
        if recent is not None:
            counts.count(stats.SCAN, "shown a recent result")
            return RedirectResponse(f"/scan/{recent.id}", status_code=303)
        # Behind a reverse proxy, the ASGI server sets the client from the
        # proxy's forwarding header; the app never reads that header itself.
        # Without one (a Unix socket and no forwarding header), every such
        # visitor shares one limit rather than having none, and we say so.
        if request.client is None:
            if not unknown_client_warned:
                log.warning(
                    "the ASGI server gives no client address, so all visitors "
                    "share one scan limit; set up the proxy's forwarding header"
                )
                unknown_client_warned = True
            client = "unknown"
        else:
            client = request.client.host
        try:
            job = scans.submit(target, client)
        except TooMany as e:
            counts.count(stats.SCAN, "over the hourly limit")
            return templates.TemplateResponse(
                request,
                "message.html",
                {
                    "title": "That's a lot of scans",
                    "text": "You have started as many scans as one visitor can "
                    f"in an hour. Please try again in {minutes(e.retry_after)}.",
                },
                status_code=429,
                headers={"retry-after": str(e.retry_after)},
            )
        except Busy:
            counts.count(stats.SCAN, "queue full")
            return templates.TemplateResponse(
                request,
                "message.html",
                {
                    "title": "Busy right now",
                    "text": "Too many scans are waiting. Please try again in a minute.",
                },
                status_code=503,
                headers={"retry-after": str(RETRY_AFTER)},
            )
        counts.count(stats.SCAN, "started")
        return RedirectResponse(f"/scan/{job.id}", status_code=303)

    def not_found(request: Request) -> Response:
        return templates.TemplateResponse(
            request,
            "message.html",
            {
                "title": "Scan not found",
                "text": "It may have expired. Start a new one.",
            },
            status_code=404,
        )

    def download_name(job: Job, suffix: str) -> dict[str, str]:
        # The host is an A-label or an IP literal; ":" (IPv6) is not
        # allowed in file names everywhere.
        name = job.target.host.replace(":", "-")
        return {
            "content-disposition": f'attachment; filename="pqc-ready-{name}.{suffix}"',
            "cache-control": "no-store",
        }

    def doc_route(name: str) -> Route:
        async def endpoint(request: Request) -> Response:
            seen(request, docs.PAGES[name])
            return templates.TemplateResponse(
                request, "doc.html", {"page": docs.page(name)}
            )

        return Route(docs.PAGES[name], endpoint)

    async def markdown(request: Request) -> Response:
        job = scans.get(request.path_params["job_id"])
        if job is None or job.result is None:
            return not_found(request)
        counts.count(stats.DOWNLOAD, "Markdown")
        return Response(
            report.render(job.result, docs_url=str(request.base_url).rstrip("/")),
            media_type="text/markdown; charset=utf-8",
            headers=download_name(job, "md"),
        )

    async def json_download(request: Request) -> Response:
        job = scans.get(request.path_params["job_id"])
        if job is None or job.result is None:
            return not_found(request)
        counts.count(stats.DOWNLOAD, "JSON")
        return JSONResponse(job.result, headers=download_name(job, "json"))

    async def show(request: Request) -> Response:
        job = scans.get(request.path_params["job_id"])
        if job is None:
            return not_found(request)
        seen(request, "/scan/…")
        return templates.TemplateResponse(
            request,
            "scan.html",
            {
                "job": job,
                "place": scans.place(job),
                "again_in": scans.again_in(job),
                "scans_every": int(scans.reuse_seconds),
                "refresh": None if job.finished else REFRESH,
                "Status": Status,
            },
            headers={"cache-control": "no-store"},
        )

    async def go(request: Request) -> Response:
        where = request.path_params["where"]
        if where not in GO:
            return not_found(request)
        counts.count(stats.CLICK, where)
        return RedirectResponse(GO[where], status_code=302)

    async def stats_page(request: Request) -> Response:
        given = request.path_params["token"]
        if stats_token is None or not hmac.compare_digest(
            given.encode(), stats_token.encode()
        ):
            return templates.TemplateResponse(
                request,
                "message.html",
                {"title": "Page not found", "text": "There is nothing here."},
                status_code=404,
            )
        # Unknown values fall back to the defaults rather than an error.
        show = request.query_params.get("show", "views")
        show = show if show in chart.SHOWS else "views"
        by = request.query_params.get("by", "week")
        by = by if by in chart.BYS else "week"
        return templates.TemplateResponse(
            request,
            "stats.html",
            {
                "summary": counts.summary(),
                "keep_days": stats.KEEP_DOMAINS_DAYS,
                "chart": chart.build(counts.periods(by), show, by),
                "shows": chart.SHOWS,
                "bys": chart.BYS,
            },
            headers={"cache-control": "no-store", "x-robots-tag": "noindex"},
        )

    async def favicon(request: Request) -> Response:
        # Some clients ask for /favicon.ico without reading the page (#165).
        return RedirectResponse("/static/favicon.svg", status_code=301)

    starlette = Starlette(
        routes=[
            *(doc_route(name) for name in docs.PAGES),
            Route("/", start),
            Route("/healthz", healthz),
            Route("/favicon.ico", favicon),
            Route("/scan", submit, methods=["POST"]),
            Route("/scan/{job_id}.md", markdown),
            Route("/scan/{job_id}.json", json_download),
            Route("/scan/{job_id}", show),
            Route("/go/{where}", go),
            Route("/stats/{token}", stats_page),
            Mount("/static", StaticFiles(directory=HERE / "static"), name="static"),
        ]
    )
    return SecurityHeaders(starlette)


app = create_app()
