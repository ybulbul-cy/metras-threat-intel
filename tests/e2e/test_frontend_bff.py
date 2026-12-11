"""Journey through the real Next.js server (production build) in front of the real stack.

Browser automation (Playwright) is not available in this environment, so this drives the same HTTP requests a browser
makes: pages, the same-origin session routes (BFF) and the /gw rewrite. Rendering, RTL and accessibility of the
components are covered by frontend/tests (vitest + jsdom + axe)."""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from tests.conftest import idem

ROOT = Path(__file__).resolve().parents[2]
FRONT = ROOT / "frontend"
NODE_BIN = "/opt/node22/bin"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def web(st):
    if not (FRONT / "node_modules").exists() or not (shutil.which("node") or Path(NODE_BIN, "node").exists()):
        pytest.skip("frontend dependencies or Node.js are not installed")
    # minimal environment: the web server gets no credentials or settings meant for other programs
    env = {"PATH": f"{NODE_BIN}:/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"), "NEXT_TELEMETRY_DISABLED": "1",
           "METRAS_GATEWAY_URL": st.gateway, "METRAS_COOKIE_SECURE": "false", "NODE_ENV": "production"}
    build = subprocess.run(["npx", "next", "build"], cwd=FRONT, env=env, capture_output=True, text=True, timeout=600)
    assert build.returncode == 0, build.stdout[-3000:] + build.stderr[-3000:]
    port = _free_port()
    log = open(ROOT / "var" / "log" / "frontend.log", "w")
    proc = subprocess.Popen(["npx", "next", "start", "-H", "127.0.0.1", "-p", str(port)], cwd=FRONT, env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(base + "/login", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            pytest.fail("next start did not come up")
        yield base
    finally:
        proc.terminate()
        proc.wait(timeout=20)
        log.close()


CSRF = {"X-Metras-CSRF": "1"}


def test_pages_have_nonce_csp_and_security_headers(web):
    for path in ["/login", "/register", "/dashboard", "/analyze", "/compliance"]:
        r = httpx.get(web + path)
        assert r.status_code == 200, path
        csp = r.headers["content-security-policy"]
        nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
        assert "'strict-dynamic'" in csp and "unsafe-eval" not in csp and "frame-ancestors 'none'" in csp
        assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["referrer-policy"] == "no-referrer" and "no-store" in r.headers["cache-control"]
        assert "x-powered-by" not in r.headers
        scripts = re.findall(r"<script\b[^>]*>", r.text)
        assert scripts, path
        assert all(f'nonce="{nonce}"' in s for s in scripts), [s for s in scripts if nonce not in s][:3]
    # Arabic is the default language and the document is right-to-left
    html = httpx.get(web + "/login").text
    assert re.search(r'<html[^>]*lang="ar"[^>]*dir="rtl"', html) or re.search(r'<html[^>]*dir="rtl"[^>]*lang="ar"', html)
    html_en = httpx.get(web + "/login", cookies={"mtr_lang": "en"}).text
    assert 'dir="ltr"' in html_en


def test_bff_login_refresh_reuse_and_logout(st, web):
    u = st.new_user()
    c = httpx.Client(base_url=web)
    # CSRF: no custom header, or a foreign Origin, is refused before any credential check
    assert c.post("/api/session/login", json={"email": u["email"], "password": u["password"]}).status_code == 403
    assert c.post("/api/session/login", json={"email": u["email"], "password": u["password"]},
                  headers={**CSRF, "Origin": "https://evil.example"}).status_code == 403
    bad = c.post("/api/session/login", json={"email": u["email"], "password": u["password"] + "x"}, headers=CSRF)
    assert bad.status_code == 401 and bad.json()["error"]["code"] == "invalid_credentials"

    r = c.post("/api/session/login", json={"email": u["email"], "password": u["password"]}, headers=CSRF)
    assert r.status_code == 200, r.text
    body = r.json()["data"]
    assert "refresh_token" not in body and body["access_token"]
    set_cookie = r.headers["set-cookie"]
    assert "mtr_rt=" in set_cookie and "HttpOnly" in set_cookie and "SameSite=strict" in set_cookie.replace("Strict", "strict")
    first_cookie = c.cookies.get("mtr_rt")
    assert first_cookie

    acct = c.get("/gw/v1/account", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert acct.status_code == 200 and acct.json()["data"]["email"] == u["email"]

    r2 = c.post("/api/session/refresh", headers=CSRF)
    assert r2.status_code == 200 and "refresh_token" not in r2.json()["data"]
    assert c.cookies.get("mtr_rt") != first_cookie  # rotated

    # replaying the rotated-out cookie ends the whole sign-in family
    thief = httpx.Client(base_url=web, cookies={"mtr_rt": first_cookie})
    r3 = thief.post("/api/session/refresh", headers=CSRF)
    assert r3.status_code == 401 and r3.json()["error"]["code"] == "refresh_reuse_detected"
    assert c.post("/api/session/refresh", headers=CSRF).status_code == 401

    # a fresh sign-in, then logout revokes it and clears the cookie
    c2 = httpx.Client(base_url=web)
    assert c2.post("/api/session/login", json={"email": u["email"], "password": u["password"]}, headers=CSRF).status_code == 200
    cookie = c2.cookies.get("mtr_rt")
    out = c2.post("/api/session/logout", headers=CSRF)
    assert out.status_code == 200 and re.search(r"mtr_rt=;.*Max-Age=0", out.headers["set-cookie"], re.I)
    again = httpx.Client(base_url=web, cookies={"mtr_rt": cookie}).post("/api/session/refresh", headers=CSRF)
    assert again.status_code == 401


def test_analysis_through_the_web_rewrite(st, web):
    u = st.new_user()
    c = httpx.Client(base_url=web)
    tok = c.post("/api/session/login", json={"email": u["email"], "password": u["password"]}, headers=CSRF).json()["data"]["access_token"]
    org = c.get("/gw/v1/account", headers={"Authorization": f"Bearer {tok}"}).json()["data"]["memberships"][0]["org_id"]
    h = {"Authorization": f"Bearer {tok}", "X-Org-Id": org, **idem()}
    r = c.post("/gw/v1/analyze/text", json={"text": "عاجل: حسابك موقوف، أرسل رمز التحقق الآن", "context": "sms"}, headers=h)
    assert r.status_code == 202, r.text
    aid = r.json()["data"]["analysis_id"]
    for _ in range(100):
        a = c.get(f"/gw/v1/analyses/{aid}", headers=h).json()["data"]
        if a["status"] in ("SUCCEEDED", "PARTIAL", "FAILED"):
            break
        time.sleep(0.2)
    assert a["status"] in ("SUCCEEDED", "PARTIAL") and a["result"]["risk_level"] in ("medium", "high", "critical")
    # the rewrite only exposes /v1; internal routes stay unreachable from the browser origin
    assert c.get("/gw/internal/v1/audit").status_code == 404
    assert c.get("/gw/v1/../internal/v1/audit").status_code in (400, 404)
