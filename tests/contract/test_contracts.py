"""Contract tests: committed OpenAPI documents match the code, every public operation is routed by the gateway to the
service that owns it, and every operation that is not explicitly public refuses an anonymous caller with the standard
error envelope (checked live through the gateway)."""
from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts" / "openapi"
SERVICES = ["identity", "ml", "url_intel", "threat_intel", "analysis", "compliance", "integrations"]

# Operations an anonymous caller may use (sign-up, sign-in and token flows, public plan list).
PUBLIC = {
    ("POST", "/v1/auth/register"), ("POST", "/v1/auth/login"), ("POST", "/v1/auth/refresh"),
    ("POST", "/v1/auth/verify-email"), ("POST", "/v1/auth/password/reset"), ("POST", "/v1/auth/password/reset/confirm"),
    ("POST", "/v1/auth/2fa/verify"), ("POST", "/v1/auth/logout"), ("POST", "/v1/invitations/accept"),
    ("GET", "/v1/compliance/evidence/{eid}/download"),  # authorised by a short-lived signed link, tested in TC-15
}


def gateway_routes() -> list[tuple[str, str]]:
    src = (ROOT / "services/gateway/gateway_svc/main.py").read_text()
    node = ast.parse(src)
    for n in ast.walk(node):
        if isinstance(n, ast.AnnAssign) and getattr(n.target, "id", "") == "ROUTES":
            return ast.literal_eval(n.value.args[0])
    raise AssertionError("ROUTES not found")


def route_for(path: str) -> str | None:
    for prefix, svc in sorted(gateway_routes(), key=lambda r: -len(r[0])):
        if path.startswith(prefix) or path == prefix.rstrip("/"):
            return svc
    return None


def operations(service: str):
    spec = json.loads((CONTRACTS / f"{service}.v1.json").read_text())
    for path, item in spec["paths"].items():
        for method in item:
            if method in ("get", "post", "put", "patch", "delete"):
                yield method.upper(), path, item[method]


ALL = [(s, m, p) for s in SERVICES for m, p, _ in operations(s)]
PUBLIC_V1 = [(s, m, p) for s, m, p in ALL if p.startswith("/v1/")]


def test_contracts_match_code():
    r = subprocess.run([sys.executable, str(ROOT / "scripts/export_openapi.py"), "--check"], capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr


def test_contracts_are_versioned_and_complete():
    for s in SERVICES + ["gateway"]:
        spec = json.loads((CONTRACTS / f"{s}.v1.json").read_text())
        assert spec["info"]["version"] == "1.0.0+v1"
        assert spec["paths"], s
    assert len(PUBLIC_V1) >= 100, len(PUBLIC_V1)


@pytest.mark.parametrize("service,method,path", PUBLIC_V1, ids=[f"{m} {p}" for _, m, p in PUBLIC_V1])
def test_gateway_routes_each_operation_to_its_owner(service, method, path):
    assert route_for(path) == service, f"{method} {path} is owned by {service} but routed to {route_for(path)}"


def test_internal_operations_are_not_routable():
    internal = [(s, m, p) for s, m, p in ALL if not p.startswith("/v1/")]
    assert internal, "expected internal operations"
    assert all(p.startswith(("/internal/", "/healthz", "/readyz", "/metrics")) for _, _, p in internal), internal
    assert all(route_for(p) is None for _, _, p in internal)


def concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", lambda m: "1" if m.group(0) in ("{version}",) else str(uuid.uuid4()), path)


@pytest.mark.parametrize("service,method,path", [x for x in PUBLIC_V1 if (x[1], x[2]) not in PUBLIC],
                         ids=[f"{m} {p}" for s, m, p in PUBLIC_V1 if (m, p) not in PUBLIC])
def test_anonymous_caller_is_refused_with_envelope(st, service, method, path):
    ip = f"198.18.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250 + 1}"
    r = httpx.request(method, st.gateway + concrete(path), json={} if method in ("POST", "PUT", "PATCH") else None,
                      headers={"X-Forwarded-For": ip}, timeout=10)
    assert r.status_code == 401, (r.status_code, r.text[:300])
    body = r.json()
    assert body["success"] is False and body["error"]["code"] and body["request_id"]
    assert "traceback" not in r.text.lower()


def test_internal_endpoints_refuse_unsigned_calls_on_the_service_port(st):
    cfg = st.cfg["services"]
    checked = 0
    for s in SERVICES:
        for m, p, _ in operations(s):
            if not p.startswith("/internal/"):
                continue
            r = httpx.request(m, f"http://127.0.0.1:{cfg[s]['port']}{concrete(p)}", json={} if m == "POST" else None,
                              timeout=10)
            assert r.status_code in (401, 403), (s, m, p, r.status_code)
            checked += 1
    assert checked >= 10
