"""FastAPI application factory: envelope, request IDs, body limits, security headers, metrics."""
from __future__ import annotations

import logging
import re
import time
import uuid
from collections import defaultdict
from threading import Lock
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import db
from .errors import ApiError

_RID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
log = logging.getLogger("mtr.api")

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


def request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "")


def ok(request: Request, data: Any, status: int = 200, headers: dict | None = None) -> JSONResponse:
    return JSONResponse({"success": True, "data": data, "request_id": request_id(request)},
                        status_code=status, headers=headers)


def no_content() -> Response:
    return Response(status_code=204)


def _error(request: Request, status: int, code: str, message: str, details=None, headers=None) -> JSONResponse:
    body = {"success": False, "error": {"code": code, "message": message, "details": details},
            "request_id": request_id(request)}
    return JSONResponse(body, status_code=status, headers=headers)


class Metrics:
    """Minimal Prometheus text metrics. Labels carry route templates only, never values."""

    def __init__(self, service: str):
        self.service = service
        self._lock = Lock()
        self.requests: dict[tuple, int] = defaultdict(int)
        self.latency_sum: dict[str, float] = defaultdict(float)
        self.latency_count: dict[str, int] = defaultdict(int)
        self.buckets = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
        self.latency_buckets: dict[tuple, int] = defaultdict(int)
        self.gauges: dict[str, Callable[[], float]] = {}

    def observe(self, route: str, method: str, status: int, seconds: float) -> None:
        with self._lock:
            self.requests[(route, method, status)] += 1
            self.latency_sum[route] += seconds
            self.latency_count[route] += 1
            for b in self.buckets:
                if seconds <= b:
                    self.latency_buckets[(route, b)] += 1

    def render(self) -> str:
        lines = [f"# TYPE mtr_http_requests_total counter"]
        with self._lock:
            for (route, method, status), n in sorted(self.requests.items()):
                lines.append(f'mtr_http_requests_total{{service="{self.service}",route="{route}",'
                             f'method="{method}",status="{status}"}} {n}')
            lines.append("# TYPE mtr_http_request_seconds histogram")
            for route, count in sorted(self.latency_count.items()):
                for b in self.buckets:
                    lines.append(f'mtr_http_request_seconds_bucket{{service="{self.service}",route="{route}",'
                                 f'le="{b}"}} {self.latency_buckets[(route, b)]}')
                lines.append(f'mtr_http_request_seconds_bucket{{service="{self.service}",route="{route}",le="+Inf"}} {count}')
                lines.append(f'mtr_http_request_seconds_sum{{service="{self.service}",route="{route}"}} '
                             f'{self.latency_sum[route]:.6f}')
                lines.append(f'mtr_http_request_seconds_count{{service="{self.service}",route="{route}"}} {count}')
        for name, fn in self.gauges.items():
            try:
                value = float(fn())
            except Exception:  # noqa: BLE001 - a failing gauge is left out, the scrape still succeeds
                continue
            lines.append(f"# TYPE {name} gauge")
            lines.append(f'{name}{{service="{self.service}"}} {value}')
        return "\n".join(lines) + "\n"


# Operations an anonymous caller may reach. Everything else under /v1/ needs credentials, and a request without any is
# refused here, before body or query validation, so anonymous callers learn nothing about the expected input.
ANONYMOUS_ALLOWED: tuple[tuple[str, re.Pattern], ...] = (
    ("POST", re.compile(r"^/v1/auth/(register|login|refresh|verify-email|logout|2fa/verify|password/reset(/confirm)?)$")),
    ("POST", re.compile(r"^/v1/invitations/accept$")),
    ("GET", re.compile(r"^/v1/compliance/evidence/[^/]+/download$")),  # authorised by a signed, expiring link
)


def anonymous_allowed(method: str, path: str) -> bool:
    return any(method == m and rx.match(path) for m, rx in ANONYMOUS_ALLOWED)


def create_app(service: str, *, max_body_bytes: int = 262_144, body_limits: dict[str, int] | None = None,
               ready_checks: list[Callable[[], bool]] | None = None) -> FastAPI:
    app = FastAPI(title=f"metras-{service}", docs_url=None, redoc_url=None, openapi_url=None)
    metrics = Metrics(service)
    app.state.metrics = metrics
    body_limits = body_limits or {}

    @app.middleware("http")
    async def envelope_middleware(request: Request, call_next):
        rid = request.headers.get("X-Request-ID", "")
        request.state.request_id = rid if _RID_RE.match(rid) else str(uuid.uuid4())
        limit = max_body_bytes
        for prefix, special in body_limits.items():
            if request.url.path.startswith(prefix):
                limit = special
        declared = request.headers.get("content-length")
        if declared is not None:
            try:
                if int(declared) > limit:
                    return _error(request, 413 if limit > 0 else 400, "payload_too_large",
                                  "Request body exceeds the allowed size", {"limit_bytes": limit})
            except ValueError:
                return _error(request, 400, "bad_request", "Invalid Content-Length")
        elif request.method in {"POST", "PUT", "PATCH"}:
            body = await request.body()
            if len(body) > limit:
                return _error(request, 413, "payload_too_large", "Request body exceeds the allowed size",
                              {"limit_bytes": limit})
        path = request.url.path
        if (path.startswith("/v1/") and request.method != "OPTIONS" and not request.headers.get("authorization")
                and not request.headers.get("x-api-key") and not anonymous_allowed(request.method, path)):
            return _error(request, 401, "unauthorized", "Authentication required")
        start = time.perf_counter()
        response = await call_next(request)
        elapsed = time.perf_counter() - start
        route = request.scope.get("route")
        template = getattr(route, "path", "unmatched")
        metrics.observe(template, request.method, response.status_code, elapsed)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        response.headers["X-Request-ID"] = request.state.request_id
        log.info("request", extra={"request_id": request.state.request_id, "route": template,
                                   "status": response.status_code, "duration_ms": round(elapsed * 1000, 2)})
        return response

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError):
        return _error(request, exc.status, exc.code, exc.message, exc.details, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError):
        # Never echo the submitted values back (they may hold secrets or markup).
        details = [{"loc": [str(p) for p in e.get("loc", [])], "msg": e.get("msg", ""), "type": e.get("type", "")}
                   for e in exc.errors()]
        return _error(request, 422, "validation_error", "Request validation failed", details)

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return _error(request, exc.status_code, code, str(exc.detail) if exc.status_code != 404 else "Resource not found")

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.exception("unhandled error", extra={"request_id": request_id(request)})
        return _error(request, 500, "internal_error", "Unexpected server error")

    @app.get("/health/live", include_in_schema=False)
    async def live():
        return PlainTextResponse("ok")

    @app.get("/health/ready", include_in_schema=False)
    def ready(request: Request):
        checks = {"database": db.ping()} if db.has_pool() else {}
        for fn in ready_checks or []:
            checks[fn.__name__] = bool(fn())
        status = 200 if all(checks.values()) else 503
        return JSONResponse({"success": status == 200, "data": {"checks": checks},
                             "request_id": request_id(request)}, status_code=status)

    @app.get("/metrics", include_in_schema=False)
    async def prom():
        return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")

    return app
