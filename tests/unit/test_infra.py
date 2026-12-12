"""Static checks on the deployment files: Kubernetes manifests, compose file, Dockerfiles and Terraform.

These run offline. Applying the manifests to a real cluster is a separate step (docs/TEST_REPORT.md)."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
K8S = ROOT / "infra" / "k8s" / "metras.yaml"


def docs():
    return [d for d in yaml.safe_load_all(K8S.read_text()) if d]


def pod_specs():
    for d in docs():
        if d["kind"] in ("Deployment", "StatefulSet"):
            yield d, d["spec"]["template"]["spec"]
        elif d["kind"] == "Job":
            yield d, d["spec"]["template"]["spec"]


def test_rendered_manifests_match_the_generator():
    assert subprocess.run([sys.executable, str(ROOT / "infra/k8s/render.py"), "--check"]).returncode == 0


def test_no_secret_objects_or_secret_values_in_manifests():
    text = K8S.read_text()
    assert all(d["kind"] != "Secret" for d in docs())
    assert not re.search(r"(?i)password\"?\s*[:=]\s*\"[^\"/]{6,}", text)
    for d, spec in pod_specs():
        for c in spec["containers"]:
            for e in c.get("env", []):
                assert "valueFrom" in e or not re.search(r"(?i)pass|secret|token|key", e["name"]) or \
                    e["value"].startswith("/run/secrets/"), (d["metadata"]["name"], e)


def test_every_workload_is_restricted_and_bounded():
    seen = 0
    for d, spec in pod_specs():
        name = d["metadata"]["name"]
        assert spec["automountServiceAccountToken"] is False, name
        assert spec["serviceAccountName"] == d["metadata"].get("name", "").split("-v")[0] or spec["serviceAccountName"]
        assert not spec.get("hostNetwork") and not spec.get("hostPID") and not spec.get("hostIPC"), name
        assert all("hostPath" not in v for v in spec.get("volumes", [])), name
        assert spec["securityContext"]["runAsNonRoot"] is True, name
        for c in spec["containers"]:
            sc = c["securityContext"]
            assert sc["runAsNonRoot"] and sc["runAsUser"] > 0, name
            assert sc["allowPrivilegeEscalation"] is False and sc["readOnlyRootFilesystem"] is True, name
            assert sc["capabilities"]["drop"] == ["ALL"] and "add" not in sc["capabilities"], name
            assert sc["seccompProfile"]["type"] == "RuntimeDefault", name
            assert c["resources"]["limits"]["memory"] and c["resources"]["requests"]["cpu"], name
            assert ":" in c["image"] and not c["image"].endswith(":latest"), name
            if d["kind"] != "Job":
                assert "readinessProbe" in c, name
        seen += 1
    assert seen >= 13


def test_namespace_enforces_restricted_pod_security():
    ns = next(d for d in docs() if d["kind"] == "Namespace")
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"


def test_network_policies_default_deny_and_cover_every_pod():
    policies = [d for d in docs() if d["kind"] == "NetworkPolicy"]
    deny = next(p for p in policies if p["metadata"]["name"] == "default-deny")
    assert deny["spec"]["podSelector"] == {} and set(deny["spec"]["policyTypes"]) == {"Ingress", "Egress"}
    selected = {p["spec"]["podSelector"].get("matchLabels", {}).get("app.kubernetes.io/name") for p in policies}
    for d, spec in pod_specs():
        label = d["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/name"]
        assert label in selected, f"no NetworkPolicy for {label}"
    db = next(p for p in policies if p["metadata"]["name"] == "db-traffic")
    sources = db["spec"]["ingress"][0]["from"]
    assert {"podSelector": {"matchLabels": {"metras/tier": "app"}}} in sources
    assert db["spec"]["egress"] == []
    # only the three services that call out get internet egress, and never to private ranges
    internet = {p["metadata"]["name"] for p in policies for rule in p["spec"].get("egress", [])
                for to in rule.get("to", []) if to.get("ipBlock", {}).get("cidr") == "0.0.0.0/0"}
    assert internet == {"url-intel-traffic", "threat-intel-traffic", "integrations-traffic"}
    for p in policies:
        for rule in p["spec"].get("egress", []):
            for to in rule.get("to", []):
                if "ipBlock" in to:
                    assert "10.0.0.0/8" in to["ipBlock"]["except"] and "169.254.0.0/16" in to["ipBlock"]["except"]


def test_secrets_are_referenced_not_embedded():
    refs = {v["secret"]["secretName"] for _, spec in pod_specs() for v in spec.get("volumes", []) if "secret" in v}
    assert {"identity-env", "gateway-env", "deploy-cfg", "db-auth", "cache-conf", "mail-tls"} <= refs
    tf = (ROOT / "infra/terraform/main.tf").read_text()
    for name in refs - {f"{n}-env" for n in ["identity", "ml", "url-intel", "threat-intel", "analysis", "compliance",
                                              "integrations", "gateway"]}:
        assert f'name      = "{name}"' in tf, f"terraform does not create {name}"
    assert '"${each.value}-env"' in tf


def test_compose_publishes_only_the_tls_edge_on_loopback():
    compose = yaml.safe_load((ROOT / "infra/compose/compose.yaml").read_text())
    published = {n: s["ports"] for n, s in compose["services"].items() if s.get("ports")}
    assert published == {"tls-edge": ["127.0.0.1:${METRAS_HTTPS_PORT:?}:8443"]}
    assert compose["services"]["web"]["environment"]["METRAS_COOKIE_SECURE"] == "true"
    assert compose["networks"]["data"]["internal"] is True and compose["networks"]["app"]["internal"] is True
    for name, svc in compose["services"].items():
        if name == "db":
            continue
        assert svc.get("read_only") is True, name
        assert svc.get("cap_drop") == ["ALL"], name
        assert "no-new-privileges:true" in svc.get("security_opt", []), name
    for name in ["db", "cache"]:
        assert set(compose["services"][name]["networks"]) == {"data"}, name
    text = (ROOT / "infra/compose/compose.yaml").read_text()
    assert not re.search(r"(?i)(password|secret)\s*:\s*[\"']?[A-Za-z0-9+/_-]{12,}", text)


def test_tls_edge_allows_only_tls12_and_13_with_aead_ciphers_and_hsts():
    conf = (ROOT / "infra/compose/edge/nginx.conf").read_text()
    assert re.search(r"^\s*ssl_protocols TLSv1\.2 TLSv1\.3;", conf, re.M)
    ciphers = re.search(r"ssl_ciphers ([^;]+);", conf).group(1).split(":")
    assert ciphers and all(c.startswith("ECDHE-") and ("GCM" in c or "CHACHA20" in c) for c in ciphers)
    assert "Strict-Transport-Security" in conf and "server_tokens off" in conf
    assert not re.search(r"^\s*listen\s+(?!8443 ssl)", conf, re.M), "every listener is TLS"
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in conf
    edge = yaml.safe_load((ROOT / "infra/compose/compose.yaml").read_text())["services"]["tls-edge"]
    assert re.fullmatch(r"[1-9]\d{3,}:[1-9]\d{3,}", edge["user"])


def test_images_run_as_numeric_non_root_users():
    for f in ["backend.Dockerfile", "web.Dockerfile"]:
        users = re.findall(r"^USER\s+(\S+)", (ROOT / "infra/docker" / f).read_text(), re.M)
        assert users and all(re.fullmatch(r"[1-9]\d{3,}:[1-9]\d{3,}", u) for u in users), (f, users)


def test_terraform_holds_no_credentials():
    for f in (ROOT / "infra/terraform").glob("*.tf"):
        text = f.read_text()
        assert not re.search(r"(?i)(access_key|secret_key|client_secret|token)\s*=\s*\"", text), f.name
        assert "password =" not in text.replace("password  = file(", "")
    versions = (ROOT / "infra/terraform/versions.tf").read_text()
    assert re.search(r'version\s*=\s*"~> \d+\.\d+"', versions)
    ignored = (ROOT / "infra/terraform/.gitignore").read_text()
    assert "*.tfstate" in ignored and "*.tfvars" in ignored


@pytest.mark.parametrize("path", ["infra/compose/.gitignore", ".gitignore"])
def test_generated_secrets_are_git_ignored(path):
    text = (ROOT / path).read_text()
    assert (".secrets/" in text and ".env" in text) or ".env*" in text


def test_cluster_gateway_trusts_the_pod_range_instead_of_the_compose_edge_network():
    sys.path.insert(0, str(ROOT / "infra/k8s"))
    import render
    text = "MTR_ENV=prod\nMTR_TRUSTED_PROXIES=[\"10.211.4.0/24\"]\nMTR_DB_SCHEMA=x\n"
    out = render.cluster_env(text, "10.244.0.0/16")
    assert out.count("MTR_TRUSTED_PROXIES=") == 1 and 'MTR_TRUSTED_PROXIES=["10.244.0.0/16"]' in out
    assert "MTR_ENV=prod" in out and "MTR_DB_SCHEMA=x" in out and "10.211.4.0" not in out
    with pytest.raises(ValueError):
        render.cluster_env(text, "not-a-range")
    tf = (ROOT / "infra/terraform/main.tf").read_text()
    assert 'MTR_TRUSTED_PROXIES=${jsonencode([var.pod_cidr])}' in tf
