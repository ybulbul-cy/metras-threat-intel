"""Smoke tests for a running compose deployment (NFR-15). Point METRAS_COMPOSE_DIR at the checkout whose
infra/compose stack is up; without it these tests are skipped.

    METRAS_COMPOSE_DIR=/path/to/clone .venv/bin/python -m pytest -q tests/deploy
"""
from __future__ import annotations

import email
import json
import os
import re
import secrets
import subprocess
import time
import uuid
from email import policy
from pathlib import Path

import httpx
import pytest

DIR = os.environ.get("METRAS_COMPOSE_DIR")
pytestmark = pytest.mark.skipif(not DIR, reason="METRAS_COMPOSE_DIR not set")

APP = ["identity", "ml", "url-intel", "threat-intel", "analysis", "compliance", "integrations", "gateway"]


def compose(*args: str, check=True) -> str:
    cmd = ["docker", "compose", "--project-directory", f"{DIR}/infra/compose", "-f", f"{DIR}/infra/compose/compose.yaml",
           *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=check).stdout


@pytest.fixture(scope="module")
def env():
    values = dict(line.split("=", 1) for line in Path(DIR, "infra/compose/.env").read_text().split())
    return {"api": f"http://127.0.0.1:{values['METRAS_GATEWAY_PORT']}", "web": f"http://127.0.0.1:{values['METRAS_WEB_PORT']}",
            "project": values["COMPOSE_PROJECT_NAME"]}


def latest_mail(to_addr: str, after: float, timeout=30) -> email.message.EmailMessage:
    code = ("import pathlib,sys\n"
            "fs=sorted(pathlib.Path('/var/lib/metras/mail').glob('*.eml'))\n"
            f"fs=[f for f in fs if int(f.name.split('-')[0])/1e9>={after - 1}]\n"
            "sys.stdout.write(''.join(f.read_bytes().decode('utf-8','replace')+'\\n===MSG===\\n' for f in fs))")
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = compose("exec", "-T", "mailsink", "python", "-c", code, check=False)
        for raw in out.split("\n===MSG===\n"):
            if raw.strip():
                msg = email.message_from_string(raw, policy=policy.default)
                if msg["To"] == to_addr:
                    return msg
        time.sleep(1)
    raise AssertionError("verification mail did not arrive")


def test_all_services_healthy_and_only_two_ports_published(env):
    rows = [json.loads(line) for line in compose("ps", "--format", "json").splitlines() if line.strip()]
    state = {r["Service"]: r for r in rows}
    for name in APP + ["web", "db", "cache", "mailsink"]:
        assert state[name]["State"] == "running", name
    for name in APP + ["web", "db", "cache"]:
        assert "healthy" in state[name]["Status"], (name, state[name]["Status"])
    published = [p for r in rows for p in r.get("Publishers") or [] if p.get("PublishedPort")]
    assert sorted(r["TargetPort"] for r in published) == [3000, 8000]
    assert all(p["URL"] in ("127.0.0.1",) for p in published), published


def test_containers_are_hardened(env):
    for name in APP + ["web", "cache", "mailsink"]:
        cid = compose("ps", "-q", name).strip()
        info = json.loads(subprocess.run(["docker", "inspect", cid], capture_output=True, text=True, check=True).stdout)[0]
        host, cfg = info["HostConfig"], info["Config"]
        assert host["ReadonlyRootfs"] is True, name
        assert host["CapDrop"] == ["ALL"] and not host.get("CapAdd"), name
        assert "no-new-privileges:true" in host["SecurityOpt"], name
        assert cfg["User"] and cfg["User"].split(":")[0] not in ("", "0", "root"), (name, cfg["User"])
        assert host["Memory"] > 0, name
        # secrets are files, not container environment
        assert not [e for e in cfg["Env"] if re.search(r"PASSWORD|_KEY=|DSN|SECRET", e) and not e.startswith("GPG_KEY=")
                     and not e.split("=", 1)[1].startswith("/run/secrets/")], name
        uid = compose("exec", "-T", name, "id", "-u", check=False).strip()
        assert uid and uid != "0", name


def test_internal_services_not_reachable_from_host(env):
    for name in ["identity", "analysis", "db", "cache"]:
        cid = compose("ps", "-q", name).strip()
        nets = json.loads(subprocess.run(["docker", "inspect", cid], capture_output=True, text=True,
                                         check=True).stdout)[0]["NetworkSettings"]["Ports"]
        assert all(not v for v in (nets or {}).values()), name


def test_end_to_end_register_verify_login_analyze(env):
    c = httpx.Client(base_url=env["api"], timeout=15, trust_env=False)
    addr = f"s{secrets.token_hex(6)}@example.test"
    pw = "Cmp-" + secrets.token_urlsafe(18)
    t0 = time.time()
    r = c.post("/v1/auth/register", json={"email": addr, "password": pw, "display_name": "Smoke",
                                          "org_name": f"Org {secrets.token_hex(3)}", "region": "levant", "locale": "ar"})
    assert r.status_code == 201, r.text
    token = re.search(r"token=([A-Za-z0-9_\-]+)", latest_mail(addr, t0).get_content()).group(1)
    assert c.post("/v1/auth/verify-email", json={"token": token}).status_code == 200
    r = c.post("/v1/auth/login", json={"email": addr, "password": pw})
    assert r.status_code == 200, r.text
    access = r.json()["data"]["access_token"]
    org = c.get("/v1/account", headers={"Authorization": f"Bearer {access}"}).json()["data"]["memberships"][0]["org_id"]
    h = {"Authorization": f"Bearer {access}", "X-Org-Id": org}
    r = c.post("/v1/analyze/text", headers={**h, "Idempotency-Key": str(uuid.uuid4())},
               json={"text": "عاجل: تم إيقاف حسابك البنكي، أرسل رمز التحقق فوراً على هذا الرقم", "context": "sms"})
    assert r.status_code == 202, r.text
    aid = r.json()["data"]["analysis_id"]
    deadline = time.time() + 60
    while time.time() < deadline:
        view = c.get(f"/v1/analyses/{aid}", headers=h).json()["data"]
        if view["status"] in ("SUCCEEDED", "PARTIAL", "FAILED"):
            break
        time.sleep(0.5)
    assert view["status"] in ("SUCCEEDED", "PARTIAL"), view
    assert view["result"]["risk_level"] in ("medium", "high", "critical"), view["result"]
    assert c.get("/v1/analyses", headers={"Authorization": "Bearer " + access}).status_code in (400, 403, 422)


def test_web_app_served_with_nonce_csp_and_bff(env):
    c = httpx.Client(base_url=env["web"], timeout=15, trust_env=False)
    r = c.get("/login")
    assert r.status_code == 200
    csp = r.headers["content-security-policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert "frame-ancestors 'none'" in csp and f'nonce="{nonce}"' in r.text
    assert '<html lang="ar" dir="rtl"' in r.text
    assert c.post("/api/session/login", json={"email": "x@example.test", "password": "y" * 12}).status_code == 403
    r = c.post("/api/session/login", json={"email": "nobody@example.test", "password": "Wrong-" + secrets.token_hex(8)},
               headers={"X-Metras-CSRF": "1"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_credentials"
