#!/usr/bin/env python3
"""Generate everything the compose deployment needs, with no defaults: random PostgreSQL superuser, database,
per-service schema/owner/app roles and passwords, Valkey password, signing and data keys, a random compose
project name and random loopback ports. Output goes to infra/compose/.secrets/ (0700, files 0600, git-ignored)
and infra/compose/.env (0600, git-ignored). Running it again keeps existing secrets unless --rotate is given.

    python infra/compose/setup.py
    docker compose --project-directory infra/compose up -d --build
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "services" / "common")]

import stack  # noqa: E402

OUT = HERE / ".secrets"
APP_UID, CACHE_UID = 10473, 10474  # numeric, nameless accounts used inside the images


def hand_to(path: Path, uid: int) -> None:
    """Compose bind-mounts secret files with their host owner, so give each file to the one UID that reads it."""
    if os.geteuid() == 0:
        os.chown(path, uid, uid)
        os.chmod(path, 0o400)
APP_SERVICES = [n for n in stack.SERVICES]


def write_private(path: Path, text: str) -> None:
    if path.exists():
        os.chmod(path, 0o600)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, 0o600)


def deployment_cfg() -> dict:
    cfg = stack.generate()
    cfg.pop("os_user", None)
    cfg["pg"]["port"] = 5432            # internal network only, never published
    cfg["redis"]["port"] = 6379
    cfg["smtp"]["port"] = 2525
    cfg["project"] = f"mtr{secrets.token_hex(4)}"
    cfg["published"] = {"web": stack.free_port(), "gateway": stack.free_port()}
    return cfg


def mail_tls(out: Path) -> None:
    """A private CA and a certificate for the in-cluster mail sink, so identity keeps STARTTLS on (prod rule)."""
    if (out / "mail_ca.pem").exists():
        return
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"metras-mail-ca-{secrets.token_hex(4)}")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mailsink")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("mailsink")]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    write_private(out / "mail_ca.pem", ca.public_bytes(pem).decode())
    write_private(out / "mail_cert.pem", cert.public_bytes(pem).decode())
    write_private(out / "mail_key.pem", key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()).decode())


def service_env(cfg: dict, name: str) -> dict:
    env = stack.service_env(cfg, name, mode="prod")
    for key in ("PATH", "HOME", "PYTHONPATH", "MTR_STATE_DIR", "LANG", "PYTHONDONTWRITEBYTECODE"):
        env.pop(key, None)
    env["MTR_SERVICE_URLS"] = json.dumps({n: f"http://{n.replace('_', '-')}:8000" for n in cfg["services"]
                                          if n != "gateway"})
    if "MTR_DB_DSN" in env:
        svc = cfg["services"][name]
        env["MTR_DB_DSN"] = (f"host=db port=5432 dbname={cfg['pg']['db']} user={svc['app']} "
                             f"password={svc['app_password']} sslmode=disable")
    env["MTR_REDIS_URL"] = f"redis://:{cfg['redis']['password']}@cache:6379/0"
    if name == "identity":
        env.update({"MTR_SMTP_HOST": "mailsink", "MTR_SMTP_PORT": "2525", "MTR_SMTP_STARTTLS": "true",
                    "MTR_SMTP_CA_FILE": "/run/secrets/mail_ca",
                    "MTR_PUBLIC_BASE_URL": f"http://127.0.0.1:{cfg['published']['web']}"})
    return env


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rotate", action="store_true", help="replace every generated secret")
    args = ap.parse_args()
    OUT.mkdir(mode=0o700, exist_ok=True)
    os.chmod(OUT, 0o700)
    cfg_path = OUT / "cfg.json"
    if cfg_path.exists() and not args.rotate:
        cfg = json.loads(cfg_path.read_text())
    else:
        cfg = deployment_cfg()
        write_private(cfg_path, json.dumps(cfg, indent=2))
    mail_tls(OUT)
    for name in APP_SERVICES:
        env = service_env(cfg, name)
        write_private(OUT / f"{name}.env", "".join(f"{k}={v}\n" for k, v in sorted(env.items())))
    write_private(OUT / "no_ca", "")  # placeholder for the optional build-time CA secret
    write_private(OUT / "db_superuser", cfg["pg"]["superuser"])
    write_private(OUT / "db_password", cfg["pg"]["password"])
    write_private(OUT / "cache.conf",
                  f"port 6379\nbind 0.0.0.0\nprotected-mode yes\nrequirepass {cfg['redis']['password']}\n"
                  "save \"\"\nappendonly no\ndir /tmp\nmaxmemory 256mb\nmaxmemory-policy noeviction\n"
                  "rename-command CONFIG \"\"\nrename-command DEBUG \"\"\nrename-command FLUSHALL \"\"\n"
                  "rename-command FLUSHDB \"\"\n")
    write_private(HERE / ".env", f"COMPOSE_PROJECT_NAME={cfg['project']}\n"
                                 f"METRAS_WEB_PORT={cfg['published']['web']}\n"
                                 f"METRAS_GATEWAY_PORT={cfg['published']['gateway']}\n")
    for f in OUT.iterdir():
        if f.name.endswith((".env", ".pem")) or f.name == "cfg.json":
            hand_to(f, APP_UID)
        elif f.name == "cache.conf":
            hand_to(f, CACHE_UID)
    if os.geteuid() != 0:
        print("note: not root, so secret files keep your UID; with rootless Docker map it to the image UIDs")
    print(f"secrets in {OUT.relative_to(ROOT)}; project {cfg['project']}; "
          f"web on 127.0.0.1:{cfg['published']['web']}, API on 127.0.0.1:{cfg['published']['gateway']}")


if __name__ == "__main__":
    main()
