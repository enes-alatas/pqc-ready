"""Routes and response headers for the web app."""

import os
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

from pqc_ready import __version__, report
from pqc_ready.cli import Target, parse_target, scan_tls, to_json
from pqc_ready.probes.tls import is_ip
from pqc_ready.web.scans import Busy, Job, Scanner, Status

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals["version"] = __version__


def code(text: str) -> Markup:
    """Our own advice text as HTML: escaped, with `backticks` as <code>."""
    # Markup.join and Markup.format escape every plain string they are given.
    return Markup("").join(
        Markup("<code>{}</code>").format(p) if i % 2 else escape(p)
        for i, p in enumerate(text.split("`"))
    )


templates.env.filters["code"] = code
templates.env.globals["tls_advice"] = report.tls_advice
templates.env.globals["cert_advice"] = report.cert_advice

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
        return Target(host, 443)
    if not all(c.isalnum() or c in ".-" for c in host):
        raise ValueError("Enter a domain, such as www.example.com.")
    try:
        # IDNA 2008 with UTS #46 mapping, as browsers do: "faß.de" stays
        # distinct from "fass.de". The A-label goes to DNS and SNI alike.
        host = idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        raise ValueError("Enter a domain, such as www.example.com.") from None
    return Target(host, 443)


def default_scan(target: Target, address: str) -> dict[str, Any]:
    openssl = os.environ.get("PQC_READY_OPENSSL", "openssl")
    started = datetime.now(UTC)
    result = scan_tls(target, openssl=openssl, timeout=10.0, address=address)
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


def create_app(scanner: Scanner | None = None) -> ASGIApp:
    scans = scanner or Scanner(default_scan)

    async def start(request: Request) -> Response:
        return templates.TemplateResponse(request, "start.html")

    async def healthz(request: Request) -> Response:
        return PlainTextResponse("ok")

    async def submit(request: Request) -> Response:
        form = await request.form()
        domain = form.get("domain")
        try:
            target = parse_domain(domain if isinstance(domain, str) else "")
        except ValueError as e:
            return templates.TemplateResponse(
                request,
                "message.html",
                {"title": "Check the domain", "text": str(e)},
                status_code=400,
            )
        try:
            job = scans.submit(target)
        except Busy:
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

    async def markdown(request: Request) -> Response:
        job = scans.get(request.path_params["job_id"])
        if job is None or job.result is None:
            return not_found(request)
        return Response(
            report.render(job.result),
            media_type="text/markdown; charset=utf-8",
            headers=download_name(job, "md"),
        )

    async def json_download(request: Request) -> Response:
        job = scans.get(request.path_params["job_id"])
        if job is None or job.result is None:
            return not_found(request)
        return JSONResponse(job.result, headers=download_name(job, "json"))

    async def show(request: Request) -> Response:
        job = scans.get(request.path_params["job_id"])
        if job is None:
            return not_found(request)
        return templates.TemplateResponse(
            request,
            "scan.html",
            {
                "job": job,
                "place": scans.place(job),
                "refresh": None if job.finished else REFRESH,
                "Status": Status,
            },
            headers={"cache-control": "no-store"},
        )

    starlette = Starlette(
        routes=[
            Route("/", start),
            Route("/healthz", healthz),
            Route("/scan", submit, methods=["POST"]),
            Route("/scan/{job_id}.md", markdown),
            Route("/scan/{job_id}.json", json_download),
            Route("/scan/{job_id}", show),
            Mount("/static", StaticFiles(directory=HERE / "static"), name="static"),
        ]
    )
    return SecurityHeaders(starlette)


app = create_app()
