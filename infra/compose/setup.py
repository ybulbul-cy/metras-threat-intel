#!/usr/bin/env python3
"""Generate everything the compose deployment needs, with no defaults: random PostgreSQL superuser, database,
per-service schema/owner/app roles and passwords, Valkey password, signing and data keys, a random compose
project name, a random loopback port for the TLS edge, and private CAs with certificates for the TLS edge and
the internal mail sink. Output goes to infra/compose/.secrets/ (0700, files 0600, git-ignored)
and infra/compose/.env (0600, git-ignored). Running it again keeps existing secrets unless --rotate is given.

    python infra/compose/setup.py [--hostname metras.example.org ...]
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
APP_UID, CACHE_UID, EDGE_UID = 10473, 10474, 10476  # numeric, nameless accounts used inside the images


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
    cfg["published"] = {"https": stack.free_port()}
    cfg["edge_subnet"] = f"10.{secrets.choice(range(200, 250))}.{secrets.randbelow(256)}.0/24"
    return cfg


def issue_tls(out: Path, prefix: str, ca_label: str, names: list[str], days: int = 365) -> None:
    """A private CA and one server certificate for `names` (DNS names or IP addresses), written as
    <prefix>_ca.pem, <prefix>_cert.pem (leaf then CA) and <prefix>_key.pem. Kept on later runs unless --rotate."""
    if (out / f"{prefix}_ca.pem").exists():
        return
    import ipaddress
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def san(n: str) -> x509.GeneralName:
        try:
            return x509.IPAddress(ipaddress.ip_address(n))
        except ValueError:
            return x509.DNSName(n)

    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{ca_label}-{secrets.token_hex(4)}")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + timedelta(days=days))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([san(n) for n in names]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    write_private(out / f"{prefix}_ca.pem", ca.public_bytes(pem).decode())
    write_private(out / f"{prefix}_cert.pem", cert.public_bytes(pem).decode() + ca.public_bytes(pem).decode())
    write_private(out / f"{prefix}_key.pem", key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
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
                    "MTR_PUBLIC_BASE_URL": f"https://{cfg['public_host']}:{cfg['published']['https']}"})
    if name == "compliance":
        env["MTR_EVIDENCE_SCAN"] = "clamd://scanner:3310"   # every evidence upload is scanned before it is stored
    if name == "gateway":
        # Only the TLS edge and the web app sit on the edge network; X-Forwarded-For is trusted from them alone.
        env["MTR_TRUSTED_PROXIES"] = json.dumps([cfg["edge_subnet"]])
    return env


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rotate", action="store_true", help="replace every generated secret")
    ap.add_argument("--hostname", action="append", default=[],
                    help="DNS name the TLS edge certificate should also cover (repeatable); the first one becomes "
                         "the public address in mail links. localhost and 127.0.0.1 are always included.")
    args = ap.parse_args()
    if os.geteuid() != 0:
        # Each secret file is bind-mounted with its host owner and mode 0400, so it must belong to the one container
        # user that reads it; only root can hand files to those UIDs.
        raise SystemExit("run setup.py as root (for example with sudo): it gives each secret file to the container user "
                         "that reads it")
    OUT.mkdir(mode=0o700, exist_ok=True)
    os.chmod(OUT, 0o700)
    cfg_path = OUT / "cfg.json"
    if cfg_path.exists() and not args.rotate:
        cfg = json.loads(cfg_path.read_text())
    else:
        cfg = deployment_cfg()
        write_private(cfg_path, json.dumps(cfg, indent=2))
    if "edge_subnet" not in cfg:
        sys.exit("cfg.json predates the TLS edge; run again with --rotate")
    names = list(dict.fromkeys([*args.hostname, "127.0.0.1", "localhost"]))
    if args.rotate or cfg.get("edge_names") != names:
        for f in OUT.glob("edge_*.pem"):
            f.unlink()
    if args.rotate:
        for f in OUT.glob("mail_*.pem"):
            f.unlink()
    if cfg.get("edge_names") != names:
        cfg["edge_names"], cfg["public_host"] = names, names[0]
        write_private(cfg_path, json.dumps(cfg, indent=2))
    issue_tls(OUT, "mail", "metras-mail-ca", ["mailsink"])
    issue_tls(OUT, "edge", "metras-edge-ca", names, days=397)
    edge_ca = OUT / "edge_ca.pem"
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
                                 f"METRAS_HTTPS_PORT={cfg['published']['https']}\n"
                                 f"METRAS_EDGE_SUBNET={cfg['edge_subnet']}\n")
    for f in OUT.iterdir():
        if (f.name.endswith((".env", ".pem")) or f.name == "cfg.json") and not f.name.startswith("edge_"):
            hand_to(f, APP_UID)
        elif f.name == "cache.conf":
            hand_to(f, CACHE_UID)
    for f in (OUT / "edge_cert.pem", OUT / "edge_key.pem"):
        hand_to(f, EDGE_UID)
    if os.geteuid() != 0:
        print("note: not root, so secret files keep your UID; with rootless Docker map it to the image UIDs")
    print(f"secrets in {OUT.relative_to(ROOT)}; project {cfg['project']}; "
          f"HTTPS on 127.0.0.1:{cfg['published']['https']} (web at /, API at /v1/); "
          f"trust the edge CA in {edge_ca.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
