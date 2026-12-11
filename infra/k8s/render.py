#!/usr/bin/env python3
"""Render the reference Kubernetes manifests (infra/k8s/metras.yaml) from one description, so every workload
gets the same hardening. The output is committed; tests/unit/test_infra.py fails if it drifts from this script.

Secrets are only *referenced* here. Create them from the files `infra/compose/setup.py` generates (the in-cluster
host names match), or with the Terraform sandbox in infra/terraform:

    python infra/compose/setup.py
    python infra/k8s/render.py --secrets | kubectl apply -f -      # prints Secret objects to stdout only
    kubectl apply -f infra/k8s/metras.yaml
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
NS = "metras"
APP_UID, CACHE_UID, WEB_UID, DB_UID = 10473, 10474, 10475, 70
BACKEND_IMAGE = "metras-backend:1.0.0"
WEB_IMAGE = "metras-web:1.0.0"

# service -> (k8s name, needs internet egress, callers allowed in besides the gateway)
SERVICES = {
    "identity": ("identity", False, ["analysis", "compliance", "integrations", "threat-intel", "url-intel", "ml"]),
    "ml": ("ml", False, ["analysis"]),
    "url_intel": ("url-intel", True, ["analysis", "threat-intel"]),
    "threat_intel": ("threat-intel", True, ["analysis", "url-intel", "integrations"]),
    "analysis": ("analysis", False, ["integrations", "identity"]),
    "compliance": ("compliance", False, ["integrations", "identity"]),
    "integrations": ("integrations", True, ["analysis", "compliance", "threat-intel", "identity", "url-intel"]),
    "gateway": ("gateway", False, []),
}
RESOURCES = {"requests": {"cpu": "100m", "memory": "192Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}}
PRIVATE_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"]


def labels(name: str, tier: str) -> dict:
    return {"app.kubernetes.io/name": name, "app.kubernetes.io/part-of": "metras", "metras/tier": tier}


def container_security(uid: int) -> dict:
    return {"runAsNonRoot": True, "runAsUser": uid, "runAsGroup": uid, "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"}}


def pod_security(uid: int) -> dict:
    return {"runAsNonRoot": True, "runAsUser": uid, "runAsGroup": uid, "fsGroup": uid,
            "seccompProfile": {"type": "RuntimeDefault"}}


def service_account(name: str) -> dict:
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": NS},
            "automountServiceAccountToken": False}


def probe(path: str, period: int) -> dict:
    return {"httpGet": {"path": path, "port": "http"}, "periodSeconds": period, "timeoutSeconds": 3,
            "failureThreshold": 3}


def backend(svc: str) -> list[dict]:
    name, _, _ = SERVICES[svc]
    lab = labels(name, "app")
    volumes = [{"name": "service-env", "secret": {"secretName": f"{name}-env", "defaultMode": 0o400}},
               {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}},
               {"name": "state", "emptyDir": {"sizeLimit": "1Gi"}}]
    mounts = [{"name": "service-env", "mountPath": "/run/secrets/service_env", "subPath": "service_env",
               "readOnly": True},
              {"name": "tmp", "mountPath": "/tmp"}, {"name": "state", "mountPath": "/var/lib/metras"}]
    if svc == "identity":
        volumes.append({"name": "mail-ca", "secret": {"secretName": "mail-tls",
                                                      "items": [{"key": "ca.pem", "path": "mail_ca"}],
                                                      "defaultMode": 0o400}})
        mounts.append({"name": "mail-ca", "mountPath": "/run/secrets/mail_ca", "subPath": "mail_ca", "readOnly": True})
    if svc == "compliance":
        # Evidence files outlive pods: a claim, not an emptyDir.
        volumes[2] = {"name": "state", "persistentVolumeClaim": {"claimName": "compliance-evidence"}}
    deploy = {
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS, "labels": lab},
        "spec": {
            "replicas": 2 if svc in ("gateway", "analysis") else 1,
            "revisionHistoryLimit": 3,
            "selector": {"matchLabels": {"app.kubernetes.io/name": name}},
            "template": {
                "metadata": {"labels": lab},
                "spec": {
                    "serviceAccountName": name, "automountServiceAccountToken": False,
                    "securityContext": pod_security(APP_UID),
                    "containers": [{
                        "name": name, "image": BACKEND_IMAGE, "imagePullPolicy": "IfNotPresent", "args": [svc],
                        "env": [{"name": "MTR_ENV_FILE", "value": "/run/secrets/service_env"}],
                        "ports": [{"name": "http", "containerPort": 8000}],
                        "readinessProbe": probe("/health/ready", 5), "livenessProbe": probe("/health/live", 10),
                        "startupProbe": {**probe("/health/live", 2), "failureThreshold": 60},
                        "resources": RESOURCES, "securityContext": container_security(APP_UID),
                        "volumeMounts": mounts,
                    }],
                    "volumes": volumes,
                },
            },
        },
    }
    service = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": NS, "labels": lab},
               "spec": {"selector": {"app.kubernetes.io/name": name},
                        "ports": [{"name": "http", "port": 8000, "targetPort": "http"}]}}
    return [service_account(name), deploy, service]


def ingress_from(names: list[str]) -> list[dict]:
    return [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": n}}} for n in names]


def network_policies() -> list[dict]:
    def np(name, selector, ingress=None, egress=None):
        spec = {"podSelector": selector, "policyTypes": []}
        if ingress is not None:
            spec["policyTypes"].append("Ingress")
            spec["ingress"] = ingress
        if egress is not None:
            spec["policyTypes"].append("Egress")
            spec["egress"] = egress
        return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                "metadata": {"name": name, "namespace": NS}, "spec": spec}

    dns = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                   "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
           "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}
    app_8000 = {"to": [{"podSelector": {"matchLabels": {"metras/tier": "app"}}}], "ports": [{"port": 8000}]}
    data = {"to": ingress_from(["db", "cache"]), "ports": [{"port": 5432}, {"port": 6379}]}
    internet = {"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": PRIVATE_CIDRS}}], "ports": [{"port": 443}]}
    out = [np("default-deny", {}, ingress=[], egress=[])]
    for svc, (name, needs_internet, callers) in SERVICES.items():
        sources = ["web"] if name == "gateway" else ["gateway", *callers]
        ingress = [{"from": ingress_from(sources), "ports": [{"port": 8000}]}]
        if name == "gateway":
            ingress.append({"from": [{"namespaceSelector": {"matchLabels": {"metras/ingress": "true"}}}],
                            "ports": [{"port": 8000}]})
        egress = [dns, app_8000, data]
        if name == "identity":
            egress.append({"to": ingress_from(["mailsink"]), "ports": [{"port": 2525}]})
        if needs_internet:
            egress.append(internet)
        out.append(np(f"{name}-traffic", {"matchLabels": {"app.kubernetes.io/name": name}}, ingress, egress))
    app_pods = [{"podSelector": {"matchLabels": {"metras/tier": "app"}}}]
    out.append(np("db-traffic", {"matchLabels": {"app.kubernetes.io/name": "db"}},
                  [{"from": app_pods + ingress_from(["provision"]), "ports": [{"port": 5432}]}], []))
    out.append(np("cache-traffic", {"matchLabels": {"app.kubernetes.io/name": "cache"}},
                  [{"from": app_pods, "ports": [{"port": 6379}]}], []))
    out.append(np("mailsink-traffic", {"matchLabels": {"app.kubernetes.io/name": "mailsink"}},
                  [{"from": ingress_from(["identity"]), "ports": [{"port": 2525}]}], [dns]))
    out.append(np("provision-traffic", {"matchLabels": {"app.kubernetes.io/name": "provision"}},
                  [], [dns, {"to": ingress_from(["db"]), "ports": [{"port": 5432}]}]))
    out.append(np("web-traffic", {"matchLabels": {"app.kubernetes.io/name": "web"}},
                  [{"from": [{"namespaceSelector": {"matchLabels": {"metras/ingress": "true"}}}],
                    "ports": [{"port": 3000}]}],
                  [dns, {"to": ingress_from(["gateway"]), "ports": [{"port": 8000}]}]))
    return out


def stateful(name: str, image: str, uid: int, port: int, args: list[str], env: list[dict], secret_mounts: list,
             data_path: str, storage: str) -> list[dict]:
    lab = labels(name, "data")
    return [service_account(name), {
        "apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": {"name": name, "namespace": NS, "labels": lab},
        "spec": {
            "serviceName": name, "replicas": 1, "selector": {"matchLabels": {"app.kubernetes.io/name": name}},
            "template": {"metadata": {"labels": lab}, "spec": {
                "serviceAccountName": name, "automountServiceAccountToken": False,
                "securityContext": pod_security(uid),
                "containers": [{
                    "name": name, "image": image, "args": args, "env": env,
                    "ports": [{"name": "tcp", "containerPort": port}],
                    "readinessProbe": {"tcpSocket": {"port": port}, "periodSeconds": 5},
                    "livenessProbe": {"tcpSocket": {"port": port}, "periodSeconds": 10},
                    "resources": {"requests": {"cpu": "250m", "memory": "256Mi"},
                                  "limits": {"cpu": "2", "memory": "1Gi"}},
                    "securityContext": container_security(uid),
                    "volumeMounts": [{"name": "data", "mountPath": data_path},
                                     {"name": "run", "mountPath": "/var/run/postgresql"},
                                     {"name": "tmp", "mountPath": "/tmp"},
                                     *[{k: v for k, v in m.items() if k != "secret"} for m in secret_mounts]]}],
                "volumes": [{"name": "run", "emptyDir": {"medium": "Memory"}},
                            {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}},
                            *[{"name": m["name"], "secret": {"secretName": m["secret"], "defaultMode": 0o400}}
                              for m in secret_mounts]]}},
            "volumeClaimTemplates": [{"metadata": {"name": "data"}, "spec": {
                "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": storage}}}}],
        }}, {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": NS, "labels": lab},
             "spec": {"selector": {"app.kubernetes.io/name": name}, "ports": [{"name": "tcp", "port": port}]}}]


def manifests() -> list[dict]:
    docs: list[dict] = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": NS, "labels": {"pod-security.kubernetes.io/enforce": "restricted",
                               "pod-security.kubernetes.io/enforce-version": "latest"}}}]
    docs += network_policies()
    for svc in SERVICES:
        docs += backend(svc)
    docs.append({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                 "metadata": {"name": "compliance-evidence", "namespace": NS},
                 "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "5Gi"}}}})
    docs += stateful("db", "postgres:16-alpine", DB_UID, 5432, [],
                     [{"name": "POSTGRES_USER_FILE", "value": "/run/secrets/db/superuser"},
                      {"name": "POSTGRES_PASSWORD_FILE", "value": "/run/secrets/db/password"},
                      {"name": "PGDATA", "value": "/var/lib/postgresql/data/pgdata"},
                      {"name": "POSTGRES_INITDB_ARGS", "value": "--auth-host=scram-sha-256 --auth-local=scram-sha-256"}],
                     [{"name": "db-auth", "secret": "db-auth", "mountPath": "/run/secrets/db", "readOnly": True}],
                     "/var/lib/postgresql/data", "10Gi")
    docs += stateful("cache", "valkey/valkey:8.1-alpine", CACHE_UID, 6379, ["/run/secrets/cache/cache.conf"], [],
                     [{"name": "cache-conf", "secret": "cache-conf", "mountPath": "/run/secrets/cache", "readOnly": True}],
                     "/data", "1Gi")
    for d in docs:  # valkey takes its config path as the program, not the postgres runtime dir
        if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "cache":
            c = d["spec"]["template"]["spec"]["containers"][0]
            c["command"] = ["valkey-server"]
            c["volumeMounts"] = [m for m in c["volumeMounts"] if m["name"] != "run"]
            d["spec"]["template"]["spec"]["volumes"] = [v for v in d["spec"]["template"]["spec"]["volumes"]
                                                        if v["name"] != "run"]
    # mail sink (sandbox only; a real relay replaces it in production)
    lab = labels("mailsink", "support")
    docs += [service_account("mailsink"), {
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "mailsink", "namespace": NS, "labels": lab},
        "spec": {"replicas": 1, "selector": {"matchLabels": {"app.kubernetes.io/name": "mailsink"}},
                 "template": {"metadata": {"labels": lab}, "spec": {
                     "serviceAccountName": "mailsink", "automountServiceAccountToken": False,
                     "securityContext": pod_security(APP_UID),
                     "containers": [{"name": "mailsink", "image": BACKEND_IMAGE, "args": ["mailsink"],
                                     "env": [{"name": "MTR_SMTP_TLS_CERT", "value": "/run/secrets/tls/cert.pem"},
                                             {"name": "MTR_SMTP_TLS_KEY", "value": "/run/secrets/tls/key.pem"}],
                                     "ports": [{"name": "smtp", "containerPort": 2525}],
                                     "readinessProbe": {"tcpSocket": {"port": 2525}, "periodSeconds": 5},
                                     "resources": {"requests": {"cpu": "20m", "memory": "64Mi"},
                                                   "limits": {"cpu": "200m", "memory": "128Mi"}},
                                     "securityContext": container_security(APP_UID),
                                     "volumeMounts": [{"name": "tls", "mountPath": "/run/secrets/tls", "readOnly": True},
                                                      {"name": "mail", "mountPath": "/var/lib/metras"},
                                                      {"name": "tmp", "mountPath": "/tmp"}]}],
                     "volumes": [{"name": "tls", "secret": {"secretName": "mail-tls", "defaultMode": 0o400,
                                                            "items": [{"key": "cert.pem", "path": "cert.pem"},
                                                                      {"key": "key.pem", "path": "key.pem"}]}},
                                 {"name": "mail", "emptyDir": {"sizeLimit": "256Mi"}},
                                 {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}}]}}}},
             {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "mailsink", "namespace": NS, "labels": lab},
              "spec": {"selector": {"app.kubernetes.io/name": "mailsink"}, "ports": [{"name": "smtp", "port": 2525}]}}]
    # provisioning job: roles, schemas, migrations
    lab = labels("provision", "job")
    docs += [service_account("provision"), {
        "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "provision-v1-0-0", "namespace": NS, "labels": lab},
        "spec": {"backoffLimit": 6, "ttlSecondsAfterFinished": 86400, "template": {"metadata": {"labels": lab}, "spec": {
            "restartPolicy": "OnFailure", "serviceAccountName": "provision", "automountServiceAccountToken": False,
            "securityContext": pod_security(APP_UID),
            "containers": [{"name": "provision", "image": BACKEND_IMAGE, "args": ["provision"],
                            "env": [{"name": "MTR_CFG_FILE", "value": "/run/secrets/deploy/cfg.json"},
                                    {"name": "MTR_PG_HOST", "value": "db"}],
                            "resources": {"requests": {"cpu": "50m", "memory": "128Mi"},
                                          "limits": {"cpu": "500m", "memory": "256Mi"}},
                            "securityContext": container_security(APP_UID),
                            "volumeMounts": [{"name": "deploy", "mountPath": "/run/secrets/deploy", "readOnly": True},
                                             {"name": "tmp", "mountPath": "/tmp"}]}],
            "volumes": [{"name": "deploy", "secret": {"secretName": "deploy-cfg", "defaultMode": 0o400}},
                        {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}}]}}}}]
    # web
    lab = labels("web", "edge")
    docs += [service_account("web"), {
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": NS, "labels": lab},
        "spec": {"replicas": 2, "selector": {"matchLabels": {"app.kubernetes.io/name": "web"}},
                 "template": {"metadata": {"labels": lab}, "spec": {
                     "serviceAccountName": "web", "automountServiceAccountToken": False,
                     "securityContext": pod_security(WEB_UID),
                     "containers": [{"name": "web", "image": WEB_IMAGE, "imagePullPolicy": "IfNotPresent",
                                     "env": [{"name": "METRAS_GATEWAY_URL", "value": "http://gateway:8000"},
                                             {"name": "METRAS_COOKIE_SECURE", "value": "true"},
                                             {"name": "METRAS_TRUST_PROXY", "value": "1"}],
                                     "ports": [{"name": "http", "containerPort": 3000}],
                                     "readinessProbe": {"httpGet": {"path": "/login", "port": "http"}, "periodSeconds": 5},
                                     "livenessProbe": {"httpGet": {"path": "/login", "port": "http"}, "periodSeconds": 10},
                                     "resources": RESOURCES, "securityContext": container_security(WEB_UID),
                                     "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"},
                                                      {"name": "cache", "mountPath": "/app/.next/cache"}]}],
                     "volumes": [{"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}},
                                 {"name": "cache", "emptyDir": {"sizeLimit": "128Mi"}}]}}}},
             {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "web", "namespace": NS, "labels": lab},
              "spec": {"selector": {"app.kubernetes.io/name": "web"}, "ports": [{"name": "http", "port": 3000,
                                                                                  "targetPort": "http"}]}}]
    return docs


def to_yaml(docs: list[dict]) -> str:
    # JSON is valid YAML; one document per object keeps the file diff-friendly without a YAML dependency.
    head = "# Generated by infra/k8s/render.py; do not edit by hand.\n"
    return head + "".join(f"---\n{json.dumps(d, indent=2, sort_keys=True)}\n" for d in docs)


def secrets_from_compose() -> list[dict]:
    out = HERE.parent / "compose" / ".secrets"
    if not (out / "cfg.json").exists():
        raise SystemExit("run infra/compose/setup.py first")
    def b(path: Path) -> str:
        return base64.b64encode(path.read_bytes()).decode()
    def secret(name, data):
        return {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                "metadata": {"name": name, "namespace": NS}, "data": data}
    docs = [secret(f"{SERVICES[s][0]}-env", {"service_env": b(out / f"{s}.env")}) for s in SERVICES]
    docs.append(secret("deploy-cfg", {"cfg.json": b(out / "cfg.json")}))
    docs.append(secret("db-auth", {"superuser": b(out / "db_superuser"), "password": b(out / "db_password")}))
    docs.append(secret("cache-conf", {"cache.conf": b(out / "cache.conf")}))
    docs.append(secret("mail-tls", {"ca.pem": b(out / "mail_ca.pem"), "cert.pem": b(out / "mail_cert.pem"),
                                    "key.pem": b(out / "mail_key.pem")}))
    return docs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--secrets", action="store_true", help="print Secret objects to stdout (never to a file)")
    args = ap.parse_args()
    if args.secrets:
        sys.stdout.write("".join(f"---\n{json.dumps(d)}\n" for d in secrets_from_compose()))
        return
    text = to_yaml(manifests())
    target = HERE / "metras.yaml"
    if args.check:
        sys.exit(0 if target.exists() and target.read_text() == text else 1)
    target.write_text(text)
    print(f"wrote {target.relative_to(HERE.parents[1])}: {len(manifests())} objects")


if __name__ == "__main__":
    main()
