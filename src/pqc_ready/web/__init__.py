"""The pqc-ready web app (install with the ``web`` extra).

Server-rendered with Starlette and Jinja2; run it with
``uvicorn pqc_ready.web:app``. It uses the same probes, grading and report
code as the CLI, so both give the same result for the same endpoint.
"""

from pqc_ready.web.app import app, create_app

__all__ = ["app", "create_app"]
