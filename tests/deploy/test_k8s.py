"""Reference Kubernetes deployment test (NFR-15, TC-22; NFR-04 TLS edge and NFR-06 ClamAV in the cluster). Run against a cluster where infra/terraform has created the
namespace and Secrets and infra/k8s/metras.yaml has been applied; without METRAS_K8S_CONTEXT these tests are skipped.

    METRAS_K8S_CONTEXT=kind-<name> .venv/bin/python -m pytest -q tests/deploy/test_k8s.py

The tests read live objects from the cluster, so they check what was actually admitted and started, not the file.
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
from contextlib import contextmanager
from email import policy
from pathlib import Path

import httpx
import pytest

CTX = os.environ.get("METRAS_K8S_CONTEXT")
NS = os.environ.get("METRAS_K8S_NAMESPACE", "metras")
KUBECTL = os.environ.get("KUBECTL", "kubectl")
# The CA that infra/compose/setup.py generated for the edge certificate (the Secret edge-tls carries its leaf).
EDGE_CA = os.environ.get("METRAS_EDGE_CA",
                         str(Path(__file__).resolve().parents[2] / "infra/compose/.secrets/edge_ca.pem"))
pytestmark = pytest.mark.skipif(not CTX, reason="METRAS_K8S_CONTEXT not set")


def kubectl(*args: str, check=True) -> str:
    cmd = [KUBECTL, "--context", CTX, "-n", NS, *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=120).stdout


def objects(kind: str) -> list[dict]:
    return json.loads(kubectl("get", kind, "-o", "json"))["items"]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def forward(service: str, port: int):
    local = free_port()
    proc = subprocess.Popen([KUBECTL, "--context", CTX, "-n", NS, "port-forward", "--address", "127.0.0.1",
                             f"svc/{service}", f"{local}:{port}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", local), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        yield f"http://127.0.0.1:{local}"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def latest_mail(to_addr: str, after: float, timeout=30) -> email.message.EmailMessage:
    code = ("import pathlib,sys\n"
            "fs=sorted(pathlib.Path('/var/lib/metras/mail').glob('*.eml'))\n"
            f"fs=[f for f in fs if int(f.name.split('-')[0])/1e9>={after - 1}]\n"
            "sys.stdout.write(''.join(f.read_bytes().decode('utf-8','replace')+'\\n===MSG===\\n' for f in fs))")
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = kubectl("exec", "deploy/mailsink", "--", "python", "-c", code, check=False)
        for raw in out.split("\n===MSG===\n"):
            if raw.strip():
                msg = email.message_from_string(raw, policy=policy.default)
                if msg["To"] == to_addr:
                    return msg
        time.sleep(1)
    raise AssertionError("verification mail did not arrive")


def test_every_workload_is_ready_and_provisioning_completed():
    for kind in ("deployments", "statefulsets"):
        for o in objects(kind):
            want, ready = o["spec"].get("replicas", 1), o["status"].get("readyReplicas", 0)
            assert ready == want, (kind, o["metadata"]["name"], ready, want)
    jobs = objects("jobs")
    assert jobs and all(j["status"].get("succeeded") == 1 for j in jobs), [j["status"] for j in jobs]


def test_namespace_enforces_the_restricted_pod_security_profile():
    ns = json.loads(subprocess.run([KUBECTL, "--context", CTX, "get", "namespace", NS, "-o", "json"],
                                   capture_output=True, text=True, check=True).stdout)
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"


def test_running_pods_are_hardened():
    pods = [p for p in objects("pods") if p["status"]["phase"] == "Running"]
    assert pods
    for p in pods:
        spec, name = p["spec"], p["metadata"]["name"]
        assert spec.get("automountServiceAccountToken") is False, name
        assert not spec.get("hostNetwork") and not spec.get("hostPID") and not spec.get("hostIPC"), name
        assert spec["securityContext"].get("runAsNonRoot") is True, name
        assert spec["securityContext"].get("seccompProfile", {}).get("type") == "RuntimeDefault", name
        for c in spec["containers"]:
            sc = c["securityContext"]
            assert sc.get("allowPrivilegeEscalation") is False, (name, c["name"])
            assert sc.get("readOnlyRootFilesystem") is True, (name, c["name"])
            assert sc.get("capabilities", {}).get("drop") == ["ALL"], (name, c["name"])
            assert not sc.get("privileged"), (name, c["name"])
            assert c.get("resources", {}).get("limits"), (name, c["name"])
        uid = kubectl("exec", name, "-c", spec["containers"][0]["name"], "--", "id", "-u", check=False).strip()
        if uid:
            assert uid != "0", name


def test_nothing_is_exposed_outside_the_cluster():
    for s in objects("services"):
        assert s["spec"]["type"] == "ClusterIP", s["metadata"]["name"]
    assert objects("ingresses") == []


def test_network_policies_default_deny_and_cover_every_workload():
    pols = objects("networkpolicies")
    deny = [p for p in pols if p["spec"].get("podSelector") == {} and set(p["spec"].get("policyTypes", []))
            >= {"Ingress", "Egress"}]
    assert deny, "a default-deny policy for the namespace"
    labels = {p["metadata"]["labels"]["app.kubernetes.io/name"] for p in objects("pods")}
    selected = {p["spec"]["podSelector"].get("matchLabels", {}).get("app.kubernetes.io/name") for p in pols}
    assert labels <= selected, labels - selected


def test_end_to_end_register_verify_login_analyze():
    with forward("gateway", 8000) as base:
        c = httpx.Client(base_url=base, timeout=15, trust_env=False)
        addr = f"k{secrets.token_hex(6)}@example.test"
        pw = "K8s-" + secrets.token_urlsafe(18)
        t0 = time.time()
        r = c.post("/v1/auth/register", json={"email": addr, "password": pw, "display_name": "Cluster",
                                              "org_name": f"Org {secrets.token_hex(3)}", "region": "gcc", "locale": "en"})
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
        assert c.get(f"/v1/analyses/{aid}").status_code == 401


def test_web_app_served_with_nonce_csp():
    with forward("web", 3000) as base:
        c = httpx.Client(base_url=base, timeout=15, trust_env=False)
        r = c.get("/login")
        assert r.status_code == 200
        csp = r.headers["content-security-policy"]
        nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
        assert "frame-ancestors 'none'" in csp and f'nonce="{nonce}"' in r.text
        r = c.post("/api/session/login", json={"email": "nobody@example.test", "password": "Wrong-" + secrets.token_hex(8)},
                   headers={"X-Metras-CSRF": "1"})
        assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_credentials"


# ---------------------------------------------------------------- NFR-04 TLS edge in the cluster
def test_tls_edge_serves_web_and_api_over_tls12_and_tls13_only():
    with forward("tls-edge", 8443) as base:
        port = int(base.rsplit(":", 1)[1])
        for version, name in ((ssl.TLSVersion.TLSv1_3, "TLSv1.3"), (ssl.TLSVersion.TLSv1_2, "TLSv1.2")):
            ctx = ssl.create_default_context(cafile=EDGE_CA)
            ctx.minimum_version = ctx.maximum_version = version
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                    assert tls.version() == name
        old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        old.check_hostname, old.verify_mode = False, ssl.CERT_NONE
        try:
            old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_1
            old.set_ciphers("ALL:@SECLEVEL=0")
            offered = True
        except (ValueError, ssl.SSLError):
            offered = False
        if offered:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with pytest.raises((ssl.SSLError, ConnectionResetError)):
                    old.wrap_socket(raw, server_hostname="localhost").close()
        c = httpx.Client(base_url=f"https://127.0.0.1:{port}", timeout=15, trust_env=False,
                         verify=ssl.create_default_context(cafile=EDGE_CA))
        r = c.get("/login")
        assert r.status_code == 200 and r.headers["strict-transport-security"].startswith("max-age=63072000")
        assert r.headers.get("server") == "nginx" and "secure" in r.headers.get("set-cookie", "secure").lower()
        assert c.get("/v1/account").status_code == 401
        assert c.get("/health/ready").status_code == 404
        plain = httpx.get(f"http://127.0.0.1:{port}/login", timeout=10, trust_env=False)
        assert plain.status_code == 400 and "nonce" not in plain.text


def test_gateway_counts_the_client_address_not_the_proxy_pod():
    spoof = f"203.0.113.{secrets.randbelow(200) + 20}"
    with forward("tls-edge", 8443) as base:
        port = int(base.rsplit(":", 1)[1])
        c = httpx.Client(base_url=f"https://127.0.0.1:{port}", timeout=15, trust_env=False,
                         verify=ssl.create_default_context(cafile=EDGE_CA))
        assert c.get("/v1/account", headers={"X-Forwarded-For": spoof}).status_code == 401
    pod = kubectl("get", "pods", "-l", "app.kubernetes.io/name=cache", "-o", "jsonpath={.items[0].metadata.name}")
    cli = ("valkey-cli -a \"$(sed -n 's/^requirepass //p' /run/secrets/cache/cache.conf)\" --no-auth-warning "
           "--scan --pattern 'gw:ip:*'")
    keys = kubectl("exec", pod, "--", "sh", "-c", cli, check=False).split()
    assert keys, "the gateway rate limiter recorded the request"
    assert not [k for k in keys if spoof in k], keys
    edge_ips = {p["status"].get("podIP") for p in objects("pods")
                if p["metadata"]["labels"].get("app.kubernetes.io/name") in ("tls-edge", "web")}
    assert not [k for k in keys if k.split(":")[2] in edge_ips], (keys, edge_ips)


# ---------------------------------------------------------------- NFR-06 ClamAV in the cluster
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


def test_compliance_scans_evidence_with_the_real_clamav():
    cmd = [KUBECTL, "--context", CTX, "-n", NS, "exec", "-i", "deploy/compliance", "--", "python", "-c", SCAN_PROBE]
    out = json.loads(subprocess.run(cmd, input=EICAR, capture_output=True, check=True, timeout=120).stdout)
    assert out["spec"] == "clamd://scanner:3310" and out["clean"].startswith("ClamAV 1.")
    assert out["error"] == [422, "malware_detected"] and "eicar" not in out
