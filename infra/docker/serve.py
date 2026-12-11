"""Container entry point: run one METRAS service (or the mail sink / provisioning job) inside the image."""
from __future__ import annotations

import os
import sys

ROOT = "/opt/metras"
APPS = {
    "identity": ("services/identity", "identity_svc.main:app"),
    "ml": ("services/ml", "ml_svc.main:app"),
    "url_intel": ("services/url_intel", "url_intel_svc.main:app"),
    "threat_intel": ("services/threat_intel", "threat_intel_svc.main:app"),
    "analysis": ("services/analysis", "analysis_svc.main:app"),
    "compliance": ("services/compliance", "compliance_svc.main:app"),
    "integrations": ("services/integrations", "integrations_svc.main:app"),
    "gateway": ("services/gateway", "gateway_svc.main:app"),
}


def load_env_file() -> None:
    """Secrets arrive as a mounted file (KEY=VALUE lines), not as container environment, so `docker inspect`
    and the orchestrator's object store never show them."""
    path = os.environ.pop("MTR_ENV_FILE", None)
    if not path:
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line and not line.startswith("#"):
                key, _, value = line.partition("=")
                os.environ[key] = value


def main() -> None:
    load_env_file()
    if len(sys.argv) != 2:
        raise SystemExit("usage: serve.py <service>|provision|mailsink")
    what = sys.argv[1]
    common = os.path.join(ROOT, "services", "common")
    if what == "provision":
        os.execvp(sys.executable, [sys.executable, os.path.join(ROOT, "infra/docker/provision.py")])
    if what == "mailsink":
        os.makedirs("/var/lib/metras/mail", mode=0o700, exist_ok=True)
        os.execvp(sys.executable, [sys.executable, os.path.join(ROOT, "scripts/smtp_sandbox.py"),
                                   os.environ.get("MTR_SMTP_LISTEN_PORT", "2525"), "/var/lib/metras/mail",
                                   os.environ.get("MTR_SMTP_LISTEN_HOST", "0.0.0.0")])
    if what not in APPS:
        raise SystemExit(f"unknown service {what!r}")
    directory, app = APPS[what]
    os.environ["PYTHONPATH"] = os.pathsep.join([common, os.path.join(ROOT, directory)])
    os.execvp(sys.executable, [sys.executable, "-m", "uvicorn", app, "--host", "0.0.0.0", "--port", "8000",
                               "--workers", os.environ.get("MTR_WORKERS", "1"), "--no-server-header",
                               "--log-level", "warning", "--no-proxy-headers"])


if __name__ == "__main__":
    main()
