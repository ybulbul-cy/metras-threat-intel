"""Smoke tests for a running compose deployment (NFR-04 TLS, NFR-06 ClamAV, NFR-15). Point METRAS_COMPOSE_DIR at the checkout
whose infra/compose stack is up; without it these tests are skipped. Every request goes through the TLS edge and
verifies its certificate against the CA that setup.py generated.

    METRAS_COMPOSE_DIR=/path/to/clone .venv/bin/python -m pytest -q tests/deploy/test_compose.py
"""
from __future__ import annotations

import email
import json
import os
import re
import secrets
import socket
import ssl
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
EDGE_CA = Path(DIR or ".", "infra/compose/.secrets/edge_ca.pem")


def compose(*args: str, check=True) -> str:
    cmd = ["docker", "compose", "--project-directory", f"{DIR}/infra/compose", "-f", f"{DIR}/infra/compose/compose.yaml",
           *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=check).stdout


@pytest.fixture(scope="module")
def env():
    values = dict(line.split("=", 1) for line in Path(DIR, "infra/compose/.env").read_text().split())
    base = f"https://127.0.0.1:{values['METRAS_HTTPS_PORT']}"
    return {"api": base, "web": base, "port": int(values["METRAS_HTTPS_PORT"]), "project": values["COMPOSE_PROJECT_NAME"]}


def client(env) -> httpx.Client:
    return httpx.Client(base_url=env["web"], timeout=15, trust_env=False, verify=ssl.create_default_context(cafile=EDGE_CA))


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


def test_all_services_healthy_and_only_the_tls_port_published(env):
    rows = [json.loads(line) for line in compose("ps", "--format", "json").splitlines() if line.strip()]
    state = {r["Service"]: r for r in rows}
    for name in APP + ["web", "db", "cache", "mailsink", "tls-edge"]:
        assert state[name]["State"] == "running", name
    for name in APP + ["web", "db", "cache", "tls-edge"]:
        assert "healthy" in state[name]["Status"], (name, state[name]["Status"])
    published = [p for r in rows for p in r.get("Publishers") or [] if p.get("PublishedPort")]
    assert [(p["TargetPort"], p["PublishedPort"]) for p in published] == [(8443, env["port"])]
    assert all(p["URL"] in ("127.0.0.1",) for p in published), published


def test_containers_are_hardened(env):
    for name in APP + ["web", "cache", "mailsink", "tls-edge", "scanner"]:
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
    for name in ["identity", "analysis", "db", "cache", "web", "gateway"]:
        cid = compose("ps", "-q", name).strip()
        nets = json.loads(subprocess.run(["docker", "inspect", cid], capture_output=True, text=True,
                                         check=True).stdout)[0]["NetworkSettings"]["Ports"]
        assert all(not v for v in (nets or {}).values()), name


def test_end_to_end_register_verify_login_analyze(env):
    c = client(env)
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
    c = client(env)
    r = c.get("/login")
    assert r.status_code == 200
    assert "secure" in "".join(r.headers.get_list("set-cookie")).lower() or not r.headers.get_list("set-cookie")
    csp = r.headers["content-security-policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert "frame-ancestors 'none'" in csp and f'nonce="{nonce}"' in r.text
    assert '<html lang="ar" dir="rtl"' in r.text
    assert c.post("/api/session/login", json={"email": "x@example.test", "password": "y" * 12}).status_code == 403
    r = c.post("/api/session/login", json={"email": "nobody@example.test", "password": "Wrong-" + secrets.token_hex(8)},
               headers={"X-Metras-CSRF": "1"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_credentials"


def tls_handshake(port: int, version: ssl.TLSVersion) -> str:
    ctx = ssl.create_default_context(cafile=EDGE_CA)
    ctx.minimum_version = ctx.maximum_version = version
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            return tls.version()


def test_edge_speaks_tls12_and_tls13_and_presents_a_verifiable_certificate(env):
    assert tls_handshake(env["port"], ssl.TLSVersion.TLSv1_3) == "TLSv1.3"
    assert tls_handshake(env["port"], ssl.TLSVersion.TLSv1_2) == "TLSv1.2"
    with pytest.raises(ssl.SSLCertVerificationError):   # a client without the deployment CA refuses the edge
        ctx = ssl.create_default_context()
        with socket.create_connection(("127.0.0.1", env["port"]), timeout=5) as raw:
            ctx.wrap_socket(raw, server_hostname="localhost").close()


def test_edge_refuses_tls10_and_tls11(env):
    for old in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            ctx.minimum_version = ctx.maximum_version = old
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            continue     # this client's OpenSSL cannot even offer it
        with socket.create_connection(("127.0.0.1", env["port"]), timeout=5) as raw:
            with pytest.raises((ssl.SSLError, ConnectionResetError)):
                ctx.wrap_socket(raw, server_hostname="localhost").close()


def test_plain_http_on_the_published_port_gets_no_content(env):
    r = httpx.get(f"http://127.0.0.1:{env['port']}/login", timeout=10, trust_env=False)
    assert r.status_code == 400 and "nonce" not in r.text and "METRAS" not in r.text


def test_edge_sends_hsts_hides_version_and_keeps_health_internal(env):
    c = client(env)
    r = c.get("/login")
    assert r.headers["strict-transport-security"].startswith("max-age=63072000")
    assert r.headers.get("server") == "nginx"   # no version
    assert c.get("/health/ready").status_code == 404
    assert c.get("/v1/account").status_code == 401   # API reachable through the edge, still needs a token


def test_client_supplied_forwarded_for_is_not_trusted(env):
    """The edge overwrites X-Forwarded-For with the peer address, so a spoofed value cannot pick the rate-limit key."""
    spoof = f"198.51.100.{secrets.randbelow(250) + 1}"
    assert client(env).get("/v1/account", headers={"X-Forwarded-For": spoof}).status_code == 401
    cli = ("valkey-cli -a \"$(sed -n 's/^requirepass //p' /run/secrets/cache_conf)\" --no-auth-warning "
           "--scan --pattern 'gw:ip:*'")
    keys = compose("exec", "-T", "cache", "sh", "-c", cli).split()
    assert keys, "the gateway counted the request"
    assert not [k for k in keys if spoof in k], keys


# ---------------------------------------------------------------- NFR-06 against the real ClamAV
# EICAR, built from parts so that no file in the repository matches it, is sent on stdin.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-" + b"TEST-FILE!$H+H*"
SCAN_PROBE = """
import json, os, sys
# The service's settings arrive as a mounted file; read only the scanner address from it.
spec = next(ln.split("=", 1)[1].strip() for ln in open(os.environ["MTR_ENV_FILE"], encoding="utf-8")
            if ln.startswith("MTR_EVIDENCE_SCAN="))
sys.path[:0] = ["/opt/metras/services/common", "/opt/metras/services/compliance"]
from compliance_svc.evidence import EvidenceError, Scanner
scanner = Scanner(spec, prod=True)
data = sys.stdin.buffer.read()
out = {"spec": spec}
try:
    out["clean"] = scanner.scan(b"%PDF-1.4\\nclean evidence\\n%%EOF\\n")
    out["eicar"] = scanner.scan(data)
except EvidenceError as exc:
    out["error"] = [exc.status, exc.code]
print(json.dumps(out))
"""


def test_compliance_scans_evidence_with_the_real_clamav(env):
    cmd = ["docker", "compose", "--project-directory", f"{DIR}/infra/compose", "-f", f"{DIR}/infra/compose/compose.yaml",
           "exec", "-T", "compliance", "python", "-c", SCAN_PROBE]
    out = json.loads(subprocess.run(cmd, input=EICAR, capture_output=True, check=True).stdout)
    assert out["spec"] == "clamd://scanner:3310"
    assert out["clean"].startswith("ClamAV 1.")
    assert out["error"] == [422, "malware_detected"] and "eicar" not in out


def test_scanner_is_only_reachable_from_the_app_network(env):
    cid = compose("ps", "-q", "scanner").strip()
    info = json.loads(subprocess.run(["docker", "inspect", cid], capture_output=True, text=True, check=True).stdout)[0]
    assert not info["HostConfig"]["PortBindings"]
    assert set(info["NetworkSettings"]["Networks"]) == {f"{env['project']}_app"}
