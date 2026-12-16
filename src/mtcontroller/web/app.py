"""ASGI application (Starlette).

One application serves two hostnames and the routes are strictly separated by them:
- admin UI and API (`/`, `/static/…`, `/api/admin/…`) only on web.ui_host,
- check-in, adoption and enrollment (`/api/checkin…`, `/adopt/…`, `/enroll/…`) only on web.checkin_host.
Anything else is 404. nginx additionally lets the admin hostname in only from the admin network.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from dataclasses import dataclass, field
from typing import Any

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from .. import __version__
from ..config import Settings
from ..db import Database
from ..security import SecretBox
from ..tunnel import TunnelProvider

log = logging.getLogger("mtc.web")

CHECKIN_PREFIXES = ("/api/checkin", "/adopt/", "/enroll/", "/vpn/")
SHARED_PATHS = ("/healthz",)


@dataclass
class AppState:
    settings: Settings
    db: Database
    box: SecretBox
    providers: list[TunnelProvider] = field(default_factory=list)


def json_response(data: Any, status: int = 200, headers: dict | None = None) -> Response:
    return Response(json.dumps(data, default=str, ensure_ascii=False), status_code=status,
                    media_type="application/json", headers=headers)


def script_response(script: str, status: int = 200) -> Response:
    return Response(script, status_code=status, media_type="text/plain; charset=us-ascii")


_TOKEN_PATH = re.compile(r"^(/(?:adopt|enroll|vpn/i)/)[^/?\s]+")


def redact_path(path: str) -> str:
    """The adoption token and the site key are in the path (RouterOS fetch cannot do otherwise) – they do not belong in the log."""
    return _TOKEN_PATH.sub(r"\1***", path)


class RedactTokens(logging.Filter):
    """uvicorn access log filter: args = (client, method, path, HTTP version, status)."""

    def filter(self, record: logging.LogRecord) -> bool:
        a = record.args
        if isinstance(a, tuple) and len(a) >= 3 and isinstance(a[2], str):
            record.args = (*a[:2], redact_path(a[2]), *a[3:])
        return True


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def create_app(state: AppState) -> Starlette:
    from . import admin, checkin, devices

    from .. import regional

    settings = state.settings
    regional.apply(settings)
    ui_host, checkin_host = settings.web.ui_host, settings.web.checkin_host

    async def host_separation(request: Request, call_next):
        host = (request.headers.get("host") or "").split(":")[0].lower()
        path = request.url.path
        is_checkin = path.startswith(CHECKIN_PREFIXES)
        if path not in SHARED_PATHS:
            if is_checkin and host != checkin_host:
                return json_response({"detail": "not found"}, 404)
            if not is_checkin and host != ui_host:
                return json_response({"detail": "not found"}, 404)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        # exception only for images (client logos): private cache and its own stricter CSP
        if "cache-control" not in response.headers:
            response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not is_checkin and "content-security-policy" not in response.headers:
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        elif not is_checkin:
            response.headers["X-Frame-Options"] = "DENY"
        return response

    async def healthz(request: Request) -> Response:
        return json_response({"status": "ok", "version": __version__})

    async def internal_error(request: Request, exc: Exception) -> Response:
        # Unhandled error: the user gets a code that can be found in the log (journalctl -u mtc-web | grep CODE).
        # uvicorn prints the traceback right after this line; the exception text does not belong in the response (it may carry data).
        code = secrets.token_hex(4)
        log.error("mtc-error %s %s %s: %s", code, request.method, redact_path(request.url.path), type(exc).__name__)
        return json_response({"detail": f"Vnitřní chyba controlleru (kód {code})", "error_id": code, "kind": "internal"},
                             status=500)

    routes = [Route("/healthz", healthz)] + checkin.routes() + admin.routes() + devices.routes()
    app = Starlette(routes=routes, middleware=[Middleware(BaseHTTPMiddleware, dispatch=host_separation)],
                    exception_handlers={Exception: internal_error})
    app.state.mtc = state
    return app


def get_state(request: Request) -> AppState:
    return request.app.state.mtc
