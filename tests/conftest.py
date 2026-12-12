"""Shared fixtures: tests talk to the real local stack (scripts/stack.py up) through the gateway."""
from __future__ import annotations

import email
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
from email import policy
from pathlib import Path

import httpx
import pyotp
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "services" / "common"))
import stack  # noqa: E402


def rand_ip() -> str:
    return f"10.{secrets.randbelow(250)}.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"


def strong_password() -> str:
    return "Pw-" + secrets.token_urlsafe(18)


class Api:
    def __init__(self, base: str, ip: str | None = None):
        self.base = base
        self.ip = ip or rand_ip()
        self.client = httpx.Client(base_url=base, timeout=30, trust_env=False)
        self.token: str | None = None
        self.org: str | None = None

    def h(self, extra=None, auth=True, org=True):
        h = {"X-Forwarded-For": self.ip}
        if auth and self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if org and self.org:
            h["X-Org-Id"] = self.org
        h.update(extra or {})
        return h

    def req(self, method, path, *, json_body=None, headers=None, auth=True, org=True, **kw):
        return self.client.request(method, path, json=json_body, headers=self.h(headers, auth, org), **kw)

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.req("POST", path, json_body=body, **kw)

    def patch(self, path, body=None, **kw):
        return self.req("PATCH", path, json_body=body, **kw)

    def delete(self, path, body=None, **kw):
        return self.req("DELETE", path, json_body=body, **kw)


class Stack:
    def __init__(self):
        self.cfg = stack.load()
        self.gateway = f"http://127.0.0.1:{self.cfg['services']['gateway']['port']}"
        self.maildir = stack.VAR / "mail"

    def api(self, ip=None) -> Api:
        return Api(self.gateway, ip)

    def wait_mail(self, to_addr: str, after: float, template_hint: str | None = None, timeout=15) -> email.message.EmailMessage:
        deadline = time.time() + timeout
        while time.time() < deadline:
            for path in sorted(self.maildir.glob("*.eml"), reverse=True):
                if int(path.name.split("-")[0]) / 1e9 < after - 1:
                    continue
                msg = email.message_from_bytes(path.read_bytes(), policy=policy.default)
                if msg["To"] == to_addr and (template_hint is None or template_hint in msg.get_content()):
                    return msg
            time.sleep(0.2)
        raise AssertionError(f"no mail for {to_addr}")

    @staticmethod
    def token_from(msg) -> str:
        m = re.search(r"token=([A-Za-z0-9_\-]+)", msg.get_content())
        assert m, "no token link in mail"
        return m.group(1)

    def new_user(self, *, verified=True, mfa=False, region="gcc", locale="en"):
        api = self.api()
        addr = f"u{secrets.token_hex(6)}@example.test"
        pw = strong_password()
        t0 = time.time()
        r = api.post("/v1/auth/register", {"email": addr, "password": pw, "display_name": "Test User",
                                           "org_name": f"Org {secrets.token_hex(3)}", "region": region,
                                           "locale": locale}, auth=False, org=False)
        assert r.status_code == 201, r.text
        user = {"api": api, "email": addr, "password": pw}
        if not verified:
            return user
        token = self.token_from(self.wait_mail(addr, t0, "/verify?token="))
        r = api.post("/v1/auth/verify-email", {"token": token}, auth=False, org=False)
        assert r.status_code == 200, r.text
        r = api.post("/v1/auth/login", {"email": addr, "password": pw}, auth=False, org=False)
        assert r.status_code == 200, r.text
        data = r.json()["data"]
        api.token = data["access_token"]
        user["refresh"] = data["refresh_token"]
        acct = api.get("/v1/account", org=False).json()["data"]
        api.org = acct["memberships"][0]["org_id"]
        user["user_id"] = acct["id"]
        if mfa:
            self.enable_mfa(user)
        return user

    def enable_mfa(self, user):
        api = user["api"]
        r = api.post("/v1/auth/2fa/enable", {"password": user["password"]}, org=False)
        assert r.status_code == 200, r.text
        user["totp"] = pyotp.TOTP(r.json()["data"]["secret"])
        r = api.post("/v1/auth/2fa/verify", {"code": user["totp"].now()}, org=False)
        assert r.status_code == 200, r.text
        data = r.json()["data"]
        user["backup_codes"] = data["backup_codes"]
        api.token = data["access_token"]
        user["refresh"] = data["refresh_token"]
        return user

    def db(self, service: str):
        import psycopg
        from psycopg.rows import dict_row

        svc = self.cfg["services"][service]
        return psycopg.connect(stack.role_dsn(self.cfg, svc["app"], svc["app_password"]),
                               options=f"-c search_path={svc['schema']}", row_factory=dict_row, autocommit=True)


@pytest.fixture(scope="session")
def st() -> Stack:
    return Stack()


def next_totp(totp: pyotp.TOTP) -> str:
    """A code for the next 30 s step (wait for it), so replay protection does not reject a reused step."""
    now = time.time()
    time.sleep(30 - (now % 30) + 0.2)
    return totp.now()


def login_with_backup(st: Stack, user: dict) -> None:
    """Fresh login that completes the MFA challenge with one unused backup code (no 30 s TOTP wait)."""
    api = user["api"]
    r = api.post("/v1/auth/login", {"email": user["email"], "password": user["password"]}, auth=False, org=False)
    assert r.status_code == 200, r.text
    code = user["backup_codes"].pop()
    r = api.post("/v1/auth/2fa/verify", {"mfa_token": r.json()["data"]["mfa_token"], "backup_code": code},
                 auth=False, org=False)
    assert r.status_code == 200, r.text
    api.token = r.json()["data"]["access_token"]


def create_platform_user(st: Stack, roles: list[str]) -> dict:
    import os
    import subprocess
    env = stack.service_env(st.cfg, "identity")
    env["PYTHONPATH"] += os.pathsep + str(stack.ROOT / "services" / "identity")
    addr = f"ops{secrets.token_hex(5)}@example.test"
    out = subprocess.run([sys.executable, "-m", "identity_svc.cli", "create-admin", "--email", addr], env=env,
                         capture_output=True, text=True, check=True).stdout
    admin = {"api": st.api(), "email": addr, "password": out.strip().splitlines()[-1]}
    r = admin["api"].post("/v1/auth/login", {"email": addr, "password": admin["password"]}, auth=False, org=False)
    admin["api"].token = r.json()["data"]["access_token"]
    st.enable_mfa(admin)
    admin["id"] = admin["api"].get("/v1/account", org=False).json()["data"]["id"]
    if roles != ["platform_admin"]:
        r = admin["api"].post(f"/v1/admin/users/{admin['id']}/platform-roles", {"roles": roles, "reason": "test setup"},
                              org=False)
        assert r.status_code == 200, r.text
        login_with_backup(st, admin)
    return admin


@pytest.fixture(scope="session")
def platform_admin(st) -> dict:
    return create_platform_user(st, ["platform_admin"])


@pytest.fixture(scope="session")
def reviewer(st) -> dict:
    return create_platform_user(st, ["platform_admin", "intel_reviewer"])


@pytest.fixture(scope="session")
def reviewer2(st) -> dict:
    """A second reviewer, for changes that need four eyes."""
    return create_platform_user(st, ["intel_reviewer"])


def idem() -> dict:
    return {"Idempotency-Key": "k-" + secrets.token_hex(12)}


def wait_analysis(api: Api, analysis_id: str, timeout: float = 30, headers=None) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = api.get(f"/v1/analyses/{analysis_id}", headers=headers)
        assert r.status_code == 200, r.text
        data = r.json()["data"]
        if data["status"] in ("SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED"):
            return data
        time.sleep(0.3)
    raise AssertionError(f"analysis {analysis_id} not finished: {data['status']}")


# ---------------------------------------------------------------- web app for tests/e2e
# One production build of the Next.js app in front of the running test stack, shared by the e2e tests.
FRONT = ROOT / "frontend"
NODE_BIN = "/opt/node22/bin"


def _free_web_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def web(st):
    node = shutil.which("node") or (str(Path(NODE_BIN, "node")) if Path(NODE_BIN, "node").exists() else None)
    if not (FRONT / "node_modules").exists() or not node:
        pytest.skip("frontend dependencies or Node.js are not installed")
    # minimal environment: the web server gets no credentials or settings meant for other programs
    env = {"PATH": f"{Path(node).parent}:/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"), "NEXT_TELEMETRY_DISABLED": "1",
           "METRAS_GATEWAY_URL": st.gateway, "METRAS_COOKIE_SECURE": "false", "NODE_ENV": "production"}
    build = subprocess.run(["npx", "next", "build"], cwd=FRONT, env=env, capture_output=True, text=True, timeout=600)
    assert build.returncode == 0, build.stdout[-3000:] + build.stderr[-3000:]
    port = _free_web_port()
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


