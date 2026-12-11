"""Security tests across services (NFR-01 tenant isolation sweep, NFR-02 secrets, NFR-05 output, NFR-11 telemetry
hygiene) plus a repository secret scan. Runs against the real local stack."""
from __future__ import annotations

import json
import re
import secrets
import stat
import subprocess
import uuid
from pathlib import Path

import pytest

from tests.conftest import idem, next_totp, stack, wait_analysis
from tests.integration.test_compliance import demo_version, import_fw, pdf, upload

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def tenants(st, platform_admin):
    """Org A with one resource of every kind; org B is a separate owner with MFA (so refusals are about tenancy)."""
    a = st.new_user(mfa=True)
    b = st.new_user(mfa=True)
    api = a["api"]
    ids: dict[str, str] = {"org": api.org, "user": a["user_id"]}
    r = api.post("/v1/analyze/text", {"text": "عاجل: حسابك موقوف أرسل الرمز " + secrets.token_hex(3), "context": "sms"},
                 headers=idem())
    ids["analysis"], ids["job"] = r.json()["data"]["analysis_id"], r.json()["data"]["job_id"]
    wait_analysis(api, ids["analysis"])
    fw = import_fw(platform_admin, demo_version())
    ids["assessment"] = api.post("/v1/compliance/assessments", {"framework_id": fw["id"], "title": "Tenant A check"}).json()["data"]["id"]
    ids["evidence"] = upload(api, ids["assessment"], pdf("tenant-a"), "application/pdf").json()["data"]["id"]
    api.post(f"/v1/compliance/assessments/{ids['assessment']}/generate-report", {})
    r = api.post("/v1/webhooks", {"url": f"http://127.0.0.77:{st.cfg['fixtures']['port']}/hooks/sec{secrets.token_hex(4)}", "topics": ["webhook.test"]})
    assert r.status_code == 201, r.text
    ids["webhook"] = r.json()["data"]["id"]
    d = api.post(f"/v1/webhooks/{ids['webhook']}/test", {}).json()["data"]
    ids["delivery"] = d["delivery_id"]
    ids["notification"] = api.get("/v1/notifications").json()["data"]["items"][0]["id"] if \
        api.get("/v1/notifications").json()["data"]["items"] else str(uuid.uuid4())
    r = api.post(f"/v1/organizations/{api.org}/api-keys", {"name": "ci", "scopes": ["analysis:read"]}, org=False)
    assert r.status_code == 201, r.text
    ids["api_key"] = r.json()["data"]["id"]
    r = api.post("/v1/intelligence/iocs", {"type": "domain", "value": f"t-{secrets.token_hex(4)}.example", "region": "PS",
                                           "level": "high"}, headers=idem())
    ids["report"] = r.json()["data"]["report_id"]
    return a, b, ids


CROSS = [
    ("GET", "/v1/analyses/{analysis}", None), ("DELETE", "/v1/analyses/{analysis}", None),
    ("GET", "/v1/jobs/{job}", None), ("POST", "/v1/jobs/{job}/cancel", {}),
    ("GET", "/v1/compliance/assessments/{assessment}", None),
    ("POST", "/v1/compliance/assessments/{assessment}/answers", {"answers": [{"control_code": "GOV-1", "status": "compliant"}]}),
    ("POST", "/v1/compliance/assessments/{assessment}/complete", {"expected_version": 1}),
    ("POST", "/v1/compliance/assessments/{assessment}/generate-report", {}),
    ("GET", "/v1/compliance/assessments/{assessment}/reports", None),
    ("GET", "/v1/compliance/assessments/{assessment}/reports/1", None),
    ("POST", "/v1/compliance/evidence/{evidence}/link", {}), ("DELETE", "/v1/compliance/evidence/{evidence}", None),
    ("PATCH", "/v1/webhooks/{webhook}", {"status": "disabled", "expected_version": 1}),
    ("DELETE", "/v1/webhooks/{webhook}", None), ("POST", "/v1/webhooks/{webhook}/test", {}),
    ("POST", "/v1/webhooks/{webhook}/rotate-secret", {}), ("GET", "/v1/webhooks/{webhook}/deliveries", None),
    ("POST", "/v1/webhooks/{webhook}/deliveries/{delivery}/redeliver", {}),
    ("POST", "/v1/notifications/{notification}/read", {}),
    ("POST", "/v1/feedback", {"analysis_id": "{analysis}", "label": "legitimate", "consent": True}),
]
ORG_SCOPED = [  # paths that name org A directly; B is not a member
    ("GET", "/v1/organizations/{org}", None), ("PATCH", "/v1/organizations/{org}", {"name": "pwned", "expected_version": 1}),
    ("GET", "/v1/organizations/{org}/members", None), ("GET", "/v1/organizations/{org}/api-keys", None),
    ("DELETE", "/v1/organizations/{org}/api-keys/{api_key}", None),
    ("DELETE", "/v1/organizations/{org}/members/{user}", None),
    ("POST", "/v1/organizations/{org}/members/invite", {"email": "x@example.test", "role": "analyst"}),
    ("POST", "/v1/organizations/{org}/api-keys", {"name": "x", "scopes": ["analysis:read"]}),
]


def fill(template, ids):
    if isinstance(template, str):
        return re.sub(r"\{(\w+)\}", lambda m: ids[m.group(1)], template)
    if isinstance(template, dict):
        return {k: fill(v, ids) for k, v in template.items()}
    if isinstance(template, list):
        return [fill(v, ids) for v in template]
    return template


@pytest.mark.parametrize("method,path,body", CROSS, ids=[f"{m} {p}" for m, p, _ in CROSS])
def test_nfr01_foreign_resource_ids_are_indistinguishable_from_missing(tenants, method, path, body):
    a, b, ids = tenants
    fake = {k: str(uuid.uuid4()) for k in ids}
    real = b["api"].req(method, fill(path, ids), json_body=fill(body, ids))
    missing = b["api"].req(method, fill(path, fake), json_body=fill(body, fake))
    assert real.status_code == 404, (real.status_code, real.text[:300])
    assert missing.status_code == 404
    assert real.json()["error"]["code"] == missing.json()["error"]["code"]
    # and with org A's id in X-Org-Id, B is still refused the same way as for an unknown org
    spoof = b["api"].req(method, fill(path, ids), json_body=fill(body, ids), headers={"X-Org-Id": ids["org"]})
    nobody = b["api"].req(method, fill(path, ids), json_body=fill(body, ids), headers={"X-Org-Id": str(uuid.uuid4())})
    assert spoof.status_code == nobody.status_code and spoof.status_code in (403, 404)


@pytest.mark.parametrize("method,path,body", ORG_SCOPED, ids=[f"{m} {p}" for m, p, _ in ORG_SCOPED])
def test_nfr01_other_orgs_management_endpoints_refuse_non_members(tenants, method, path, body):
    a, b, ids = tenants
    r = b["api"].req(method, fill(path, ids), json_body=body, org=False)
    fake = b["api"].req(method, fill(path, {**ids, "org": str(uuid.uuid4())}), json_body=body, org=False)
    assert r.status_code == fake.status_code and r.status_code in (403, 404), (r.status_code, r.text[:200])


def test_nfr01_org_a_resources_unchanged_after_the_sweep(tenants):
    a, _, ids = tenants
    api = a["api"]
    assert api.get(f"/v1/analyses/{ids['analysis']}").status_code == 200
    assert api.get(f"/v1/webhooks").json()["data"]["items"][0]["status"] == "active"
    assert api.get(f"/v1/compliance/assessments/{ids['assessment']}").status_code == 200
    keys = api.get(f"/v1/organizations/{ids['org']}/api-keys", org=False).json()["data"]
    assert any(k["id"] == ids["api_key"] and not k.get("revoked_at") for k in keys)
    assert api.get(f"/v1/organizations/{ids['org']}", org=False).json()["data"]["name"] != "pwned"


def test_nfr01_unverified_member_report_not_visible_to_others(tenants):
    a, b, ids = tenants
    mine = a["api"].get("/v1/intelligence/reports").json()["data"]["items"]
    assert any(r["report_id"] == ids["report"] for r in mine)
    theirs = b["api"].get("/v1/intelligence/reports").json()["data"]["items"]
    assert all(r["report_id"] != ids["report"] for r in theirs)


def test_nfr02_passwords_argon2id_api_keys_hashed_and_nothing_raw_in_logs(st, tenants):
    a, _, ids = tenants
    raw_key = a["api"].post(f"/v1/organizations/{ids['org']}/api-keys", {"name": "scan", "scopes": ["analysis:read"]},
                            org=False).json()["data"]["secret"]
    assert a["api"].client.get("/v1/analyses", headers={"X-API-Key": raw_key}).status_code == 200
    with st.db("identity") as conn:
        hashes = [r["password_hash"] for r in conn.execute("SELECT password_hash FROM users WHERE password_hash IS NOT NULL")]
        assert hashes and all(h.startswith("$argon2id$") for h in hashes)
        dump = json.dumps([dict(r) for r in conn.execute("SELECT * FROM api_keys")], default=str)
        assert raw_key not in dump and raw_key[-16:] not in dump
        sessions = json.dumps([dict(r) for r in conn.execute("SELECT * FROM sessions LIMIT 500")], default=str)
        assert a["refresh"] not in sessions
    secrets_seen = [a["password"], raw_key, a["refresh"], a["api"].token]
    for log in (stack.VAR / "log").glob("*.log"):
        text = log.read_text(errors="replace")
        for s in secrets_seen:
            assert s not in text, f"a secret value appears in {log.name}"
        assert not re.search(r"Bearer\s+[A-Za-z0-9._-]{20,}", text), log.name


def test_nfr05_errors_and_headers(st):
    api = st.api()
    for path in ["/v1/does-not-exist", "/v1/analyses/not-a-uuid"]:
        r = api.client.get(path, headers={"Authorization": "Bearer x"})
        assert r.headers["content-type"].startswith("application/json")
        assert r.headers["x-content-type-options"] == "nosniff"
        assert "traceback" not in r.text.lower() and "psycopg" not in r.text.lower()
        assert r.json()["success"] is False
    r = api.client.get("/health/live")
    assert r.status_code == 200
    assert "server" not in {k.lower() for k in r.headers} or "uvicorn" not in r.headers.get("server", "").lower()


def test_nfr11_metrics_have_route_templates_only_and_request_ids_propagate(st, tenants):
    a, _, ids = tenants
    rid = str(uuid.uuid4())
    r = a["api"].client.get(f"/v1/analyses/{ids['analysis']}", headers=a["api"].h({"X-Request-ID": rid}))
    assert r.headers["x-request-id"] == rid
    log = (stack.VAR / "log" / "analysis.log").read_text(errors="replace")
    assert rid in log, "request id reaches the downstream service log"
    for name, svc in st.cfg["services"].items():
        m = __import__("httpx").get(f"http://127.0.0.1:{svc['port']}/metrics", timeout=5)
        if m.status_code != 200:
            continue
        assert "mtr_http_requests_total" in m.text
        assert ids["analysis"] not in m.text and ids["org"] not in m.text
        assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", m.text), name


def test_local_secrets_file_private_and_untracked():
    path = stack.VAR / "secrets.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    assert not [f for f in tracked if f.startswith("var/") or f.endswith((".env", ".pem", ".key"))]


def test_repository_secret_scan():
    out = subprocess.run([str(ROOT / ".venv/bin/python"), str(ROOT / "scripts/secret_scan.py")], cwd=ROOT,
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
