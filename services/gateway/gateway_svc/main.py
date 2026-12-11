"""API gateway: the only public entry point. Routes by path prefix to internal services.

It assigns the request id, enforces body size and per-client rate limits, strips hop-by-hop and
spoofable headers, sets X-Mtr-Client-Ip itself, and never exposes /internal or service health routes.
"""
from __future__ import annotations

import ipaddress

import httpx
from fastapi import Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

from mtr_common.api import create_app
from mtr_common.config import env_bool, env_int, env_json
from mtr_common.errors import ApiError, not_found, too_many, unavailable
from mtr_common.ratelimit import RateLimiter
from mtr_common.runtime import Runtime

rt = Runtime("gateway")
ROUTES: list[tuple[str, str]] = sorted([
    ("/v1/auth/", "identity"), ("/v1/account", "identity"), ("/v1/organizations", "identity"),
    ("/v1/invitations/", "identity"), ("/v1/admin/users", "identity"), ("/v1/admin/organizations", "identity"),
    ("/v1/admin/mail-deliveries", "identity"),
    ("/v1/analyze/url/reputation", "url_intel"), ("/v1/analyze/url/sources", "url_intel"),
    ("/v1/reference-domains", "url_intel"),
    ("/v1/analyze/", "analysis"), ("/v1/analyses", "analysis"), ("/v1/jobs", "analysis"),
    ("/v1/privacy/", "analysis"),
    ("/v1/feedback", "ml"), ("/v1/intelligence/model/", "ml"), ("/v1/admin/models", "ml"),
    ("/v1/intelligence/", "threat_intel"), ("/v1/dashboard/threats/", "threat_intel"),
    ("/v1/admin/feeds", "threat_intel"),
    ("/v1/compliance/", "compliance"), ("/v1/admin/frameworks", "compliance"),
    ("/v1/webhooks", "integrations"), ("/v1/dashboard/", "integrations"), ("/v1/plans", "integrations"),
    ("/v1/admin/audit", "integrations"), ("/v1/notifications", "integrations"), ("/v1/audit", "integrations"),
], key=lambda r: -len(r[0]))
FORWARD = {"authorization", "x-api-key", "x-org-id", "content-type", "accept", "accept-language",
           "idempotency-key", "if-match"}
RETURN_DROP = {"connection", "keep-alive", "transfer-encoding", "content-length", "server", "date"}
UPLOAD_PREFIX = "/v1/compliance/"
UPLOAD_LIMIT = env_int("MTR_UPLOAD_MAX_BYTES", 10 * 1024 * 1024 + 65536)

limiter = RateLimiter(rt.settings.redis_url, "gw")
PER_MIN = env_int("MTR_GATEWAY_RPM", 600)
TRUSTED_PROXIES = [ipaddress.ip_network(c) for c in env_json("MTR_TRUSTED_PROXIES", [])]
HSTS = env_bool("MTR_HSTS", rt.settings.is_prod)
client = httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=3.0), follow_redirects=False, trust_env=False,
                      limits=httpx.Limits(max_connections=200, max_keepalive_connections=50))

app = create_app("gateway", max_body_bytes=rt.settings.max_body_bytes, body_limits={UPLOAD_PREFIX: UPLOAD_LIMIT, "/v1/admin/feeds/": 2_000_000},
                 ready_checks=[limiter.ping])


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "0.0.0.0"
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return "0.0.0.0"
    # X-Forwarded-For is honoured only when the direct peer is a configured load balancer.
    if any(peer_ip in net for net in TRUSTED_PROXIES):
        fwd = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(fwd))
        except ValueError:
            pass
    return str(peer_ip)


def route_for(path: str) -> str | None:
    if path.startswith("/internal") or ".." in path or "//" in path:
        return None
    for prefix, service in ROUTES:
        if path == prefix.rstrip("/") or path.startswith(prefix):
            return service
    return None


@app.api_route("/v1/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def proxy(request: Request, rest: str):
    path = request.url.path
    service = route_for(path)
    if service is None:
        raise not_found()
    ip = client_ip(request)
    try:
        allowed, retry = await run_in_threadpool(limiter.hit, f"ip:{ip}", PER_MIN, 60)
    except Exception:  # noqa: BLE001
        raise unavailable("Rate limiter unavailable")
    if not allowed:
        raise too_many(retry)
    base = rt.settings.service_urls.get(service)
    if not base:
        raise unavailable(f"{service} is not configured", "service_unavailable")
    headers = {k: v for k, v in request.headers.items() if k.lower() in FORWARD}
    headers["X-Request-ID"] = request.state.request_id
    headers["X-Mtr-Client-Ip"] = ip
    body = await request.body()
    url = base.rstrip("/") + path + (("?" + request.url.query) if request.url.query else "")
    try:
        upstream = await client.request(request.method, url, content=body, headers=headers)
    except httpx.HTTPError:
        raise ApiError(502, "bad_gateway", "Upstream service did not respond")
    out = {k: v for k, v in upstream.headers.items() if k.lower() not in RETURN_DROP}
    if HSTS:
        out["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return Response(upstream.content, status_code=upstream.status_code, headers=out)
