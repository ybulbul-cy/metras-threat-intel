#!/usr/bin/env python3
"""Local METRAS stack with generated, unpredictable names and secrets.

    python scripts/stack.py up        # first run generates var/secrets.json (0600), then starts everything
    python scripts/stack.py down
    python scripts/stack.py status

Nothing here has a default: the PostgreSQL superuser, database, schemas, roles, passwords, Redis password,
ports, signing keys and data keys are all generated randomly on first run and never committed (var/ is
git-ignored). PostgreSQL and Redis run as a dedicated system account with a random name when started as root.
"""
from __future__ import annotations

import base64
import json
import os
import pwd
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parent.parent
VAR = Path(os.environ.get("MTR_STACK_DIR", ROOT / "var"))
SECRETS = VAR / "secrets.json"
PIDS = VAR / "pids.json"
PY = sys.executable
sys.path.insert(0, str(ROOT / "services" / "common"))

# service -> (directory, ASGI app, migrations?)
SERVICES = {
    "identity": ("services/identity", "identity_svc.main:app", True),
    "ml": ("services/ml", "ml_svc.main:app", True),
    "url_intel": ("services/url_intel", "url_intel_svc.main:app", True),
    "threat_intel": ("services/threat_intel", "threat_intel_svc.main:app", True),
    "analysis": ("services/analysis", "analysis_svc.main:app", True),
    "compliance": ("services/compliance", "compliance_svc.main:app", True),
    "integrations": ("services/integrations", "integrations_svc.main:app", True),
    "gateway": ("services/gateway", "gateway_svc.main:app", False),
}


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _ephemeral_start() -> int:
    try:
        return int(Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


def free_port() -> int:
    """A random listening port below the kernel's ephemeral range, so outgoing connections cannot take it."""
    high = max(_ephemeral_start() - 1, 15000)
    while True:
        port = 10000 + secrets.randbelow(high - 10000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue


def present(name: str) -> bool:
    directory, app, _ = SERVICES[name]
    module = app.split(":")[0].replace(".", "/") + ".py"
    return (ROOT / directory / module).exists()


def generate() -> dict:
    from mtr_common.internal import new_keypair

    hx = lambda n=4: secrets.token_hex(n)  # noqa: E731
    cfg = {
        "os_user": f"svc{hx(3)}",
        "pg": {"superuser": f"su_{hx(5)}", "password": secrets.token_urlsafe(30), "db": f"mtr_{hx(5)}",
               "port": free_port()},
        "redis": {"port": free_port(), "password": secrets.token_urlsafe(30)},
        "smtp": {"port": free_port(), "from": f"no-reply-{hx(3)}@metras.invalid"},
        "jwt_private_key": b64(secrets.token_bytes(32)),
        "token_pepper": b64(secrets.token_bytes(32)),
        "webhook_key": b64(secrets.token_bytes(32)),
        "link_signing_key": b64(secrets.token_bytes(32)),
        "services": {},
    }
    for name in SERVICES:
        priv, pub = new_keypair()
        tag = name.replace("_", "")[:4]
        cfg["services"][name] = {
            "port": free_port(), "schema": f"{tag}_{hx(4)}",
            "owner": f"{tag}_o_{hx(4)}", "owner_password": secrets.token_urlsafe(30),
            "app": f"{tag}_a_{hx(4)}", "app_password": secrets.token_urlsafe(30),
            "private_key": priv, "public_key": pub, "data_key": b64(secrets.token_bytes(32)),
        }
    return cfg


def load() -> dict:
    return json.loads(SECRETS.read_text())


def _bindable(port: int) -> bool:
    # SO_REUSEADDR matches how uvicorn binds, so a port left in TIME_WAIT by a crashed process is still ours.
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def save_cfg(cfg: dict) -> None:
    tmp = SECRETS.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(cfg, fh, indent=1)
    os.replace(tmp, SECRETS)


def ensure_fixture_cfg(cfg: dict) -> dict:
    """Test-only adapter fixtures: random ports and a random bearer key, created on first test run."""
    if "fixtures" not in cfg:
        cfg["fixtures"] = {"port": free_port(), "canary_port": free_port(), "key": secrets.token_urlsafe(32)}
        save_cfg(cfg)
    if "clamd" not in cfg:
        cfg["clamd"] = {"port": free_port()}
        save_cfg(cfg)
    return cfg


def fix_ports(cfg: dict, running: dict) -> tuple[dict, set]:
    """Moves a stopped component off a port that is now taken or inside the ephemeral range."""
    eph = _ephemeral_start()
    changed = False
    moved = set()
    slots = [("redis", cfg["redis"]), ("smtp", cfg["smtp"])] + list(cfg["services"].items())
    if "clamd" in cfg:
        slots.append(("clamd", cfg["clamd"]))
    if "fixtures" in cfg:
        slots.append(("fixtures", cfg["fixtures"]))
        if not ("fixtures" in running and alive(running["fixtures"])) and not _bindable(cfg["fixtures"]["canary_port"]):
            cfg["fixtures"]["canary_port"] = free_port()
            changed = True
            moved.add("fixtures")
    for name, slot in slots:
        if name in running and alive(running[name]):
            continue
        if slot["port"] >= eph or not _bindable(slot["port"]):
            slot["port"] = free_port()
            changed = True
            moved.add(name)
    if changed:
        save_cfg(cfg)
    return cfg, moved


def stop_one(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.time() + 10
    while time.time() < deadline and alive(pid):
        time.sleep(0.1)
    if alive(pid):
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass


def ensure_secrets() -> dict:
    VAR.mkdir(mode=0o711, exist_ok=True)
    os.chmod(VAR, 0o711)
    if not SECRETS.exists():
        fd = os.open(SECRETS, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(generate(), fh, indent=1)
    os.chmod(SECRETS, 0o600)
    return load()


# --------------------------------------------------------------------------- privileged helpers

def is_root() -> bool:
    return os.geteuid() == 0


def ensure_os_user(name: str) -> None:
    if not is_root():
        return
    try:
        pwd.getpwnam(name)
    except KeyError:
        subprocess.run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", name], check=True)


def as_user(cfg: dict, cmd: list[str]) -> list[str]:
    return ["runuser", "-u", cfg["os_user"], "--", *cmd] if is_root() else cmd


def data_root(cfg: dict) -> Path:
    """Where PostgreSQL/Redis keep data. As root, a private directory the service account can reach."""
    if os.environ.get("MTR_STACK_DATA"):
        root = Path(os.environ["MTR_STACK_DATA"])
    elif is_root():
        root = Path("/var/lib") / cfg["os_user"]
    else:
        root = VAR
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    own(cfg, root)
    return root


def own(cfg: dict, path: Path) -> None:
    if is_root():
        pw = pwd.getpwnam(cfg["os_user"])
        os.chown(path, pw.pw_uid, pw.pw_gid)


def pg_bin(tool: str) -> str:
    for d in ("/usr/lib/postgresql/16/bin", "/usr/lib/postgresql/17/bin", "/usr/local/pgsql/bin"):
        if Path(d, tool).exists():
            return str(Path(d, tool))
    found = shutil.which(tool)
    if not found:
        raise SystemExit(f"{tool} not found")
    return found


# --------------------------------------------------------------------------- postgres

def pg_up(cfg: dict) -> None:
    pg = cfg["pg"]
    data = data_root(cfg) / "pg"
    sock = data_root(cfg) / "pgsock"
    for d in (data, sock):
        d.mkdir(mode=0o700, exist_ok=True)
        own(cfg, d)
    if not (data / "PG_VERSION").exists():
        pwfile = sock / ".pw"
        fd = os.open(pwfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(pg["password"])
        own(cfg, pwfile)
        try:
            subprocess.run(as_user(cfg, [pg_bin("initdb"), "-D", str(data), "-U", pg["superuser"],
                                         "--auth=scram-sha-256", f"--pwfile={pwfile}", "-E", "UTF8",
                                         "--locale=C.UTF-8"]), check=True, stdout=subprocess.DEVNULL)
        finally:
            pwfile.unlink(missing_ok=True)
        with open(data / "postgresql.conf", "a") as fh:
            fh.write(f"\nlisten_addresses = '127.0.0.1'\nport = {pg['port']}\nunix_socket_directories = '{sock}'\n"
                     "password_encryption = 'scram-sha-256'\nmax_connections = 300\nlog_connections = off\n"
                     "shared_buffers = 256MB\n")
        (data / "pg_hba.conf").write_text("local all all scram-sha-256\nhost all all 127.0.0.1/32 scram-sha-256\n")
        own(cfg, data / "pg_hba.conf")
    if subprocess.run(as_user(cfg, [pg_bin("pg_ctl"), "-D", str(data), "status"]),
                      stdout=subprocess.DEVNULL).returncode != 0:
        subprocess.run(as_user(cfg, [pg_bin("pg_ctl"), "-D", str(data), "-l", str(data / "server.log"), "-w",
                                     "start"]), check=True, stdout=subprocess.DEVNULL)


def super_dsn(cfg: dict, db: str | None = None) -> str:
    pg = cfg["pg"]
    return psycopg.conninfo.make_conninfo(host=os.environ.get("MTR_PG_HOST", "127.0.0.1"), port=pg["port"], user=pg["superuser"],
                                          password=pg["password"], dbname=db or "postgres")


def role_dsn(cfg: dict, user: str, password: str) -> str:
    pg = cfg["pg"]
    return psycopg.conninfo.make_conninfo(host=os.environ.get("MTR_PG_HOST", "127.0.0.1"), port=pg["port"], user=user, password=password,
                                          dbname=pg["db"])


def provision(cfg: dict) -> None:
    pg = cfg["pg"]
    with psycopg.connect(super_dsn(cfg), autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname=%s", (pg["db"],)).fetchone():
            conn.execute(sql.SQL("CREATE DATABASE {} ENCODING 'UTF8' TEMPLATE template0").format(sql.Identifier(pg["db"])))
        conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(pg["db"])))
        for svc in cfg["services"].values():
            for role, pw, limit in ((svc["owner"], svc["owner_password"], 5), (svc["app"], svc["app_password"], 60)):
                exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)).fetchone()
                verb = "ALTER" if exists else "CREATE"
                conn.execute(sql.SQL(verb + " ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION "
                                     "NOBYPASSRLS CONNECTION LIMIT {} PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(limit), sql.Literal(pw)))
                conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(pg["db"]),
                                                                                  sql.Identifier(role)))
    with psycopg.connect(super_dsn(cfg, pg["db"]), autocommit=True) as conn:
        conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        for svc in cfg["services"].values():
            conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {} AUTHORIZATION {}").format(
                sql.Identifier(svc["schema"]), sql.Identifier(svc["owner"])))
            conn.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(sql.Identifier(svc["schema"])))
            conn.execute(sql.SQL("ALTER ROLE {} SET search_path = {}").format(sql.Identifier(svc["app"]),
                                                                               sql.Identifier(svc["schema"])))


def migrate(cfg: dict) -> None:
    from mtr_common import migrate as m

    for name, (directory, _, has_migrations) in SERVICES.items():
        if not has_migrations or not present(name):
            continue
        svc = cfg["services"][name]
        applied = m.run(role_dsn(cfg, svc["owner"], svc["owner_password"]), svc["schema"], svc["app"],
                        ROOT / directory / "migrations")
        if applied:
            print(f"  migrated {name}: {', '.join(applied)}")


# --------------------------------------------------------------------------- processes

def pids() -> dict:
    return json.loads(PIDS.read_text()) if PIDS.exists() else {}


def save_pids(data: dict) -> None:
    fd = os.open(PIDS, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def spawn(name: str, cmd: list[str], env: dict, running: dict) -> None:
    if name in running and alive(running[name]):
        return
    logdir = VAR / "log"
    logdir.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(logdir / f"{name}.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    proc = subprocess.Popen(cmd, env=env, stdout=fd, stderr=subprocess.STDOUT, cwd=str(ROOT), start_new_session=True)
    os.close(fd)
    running[name] = proc.pid


def redis_url(cfg: dict) -> str:
    return f"redis://:{cfg['redis']['password']}@127.0.0.1:{cfg['redis']['port']}/0"


def service_env(cfg: dict, name: str, mode: str = "test") -> dict:
    svc = cfg["services"][name]
    urls = {n: f"http://127.0.0.1:{s['port']}" for n, s in cfg["services"].items() if n != "gateway"}
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "HOME": str(VAR),
        "PYTHONPATH": os.pathsep.join([str(ROOT / "services" / "common"), str(ROOT / SERVICES[name][0])]),
        "PYTHONDONTWRITEBYTECODE": "1",
        "MTR_ENV": mode, "MTR_SERVICE_URLS": json.dumps(urls),
        "MTR_INTERNAL_PRIVATE_KEY": svc["private_key"],
        "MTR_INTERNAL_PUBLIC_KEYS": json.dumps({n: s["public_key"] for n, s in cfg["services"].items()}),
        "MTR_REDIS_URL": redis_url(cfg), "MTR_DATA_KEY": svc["data_key"],
        "MTR_DB_SCHEMA": svc["schema"],
        "MTR_STATE_DIR": str(VAR / "state" / name),
    }
    if SERVICES[name][2]:
        env["MTR_DB_DSN"] = role_dsn(cfg, svc["app"], svc["app_password"])
    if name == "identity":
        env.update({"MTR_TOKEN_PEPPER": cfg["token_pepper"], "MTR_JWT_PRIVATE_KEY": cfg["jwt_private_key"],
                    "MTR_PUBLIC_BASE_URL": f"http://127.0.0.1:{cfg['services']['gateway']['port']}",
                    "MTR_SMTP_HOST": "127.0.0.1", "MTR_SMTP_PORT": str(cfg["smtp"]["port"]),
                    "MTR_SMTP_FROM": cfg["smtp"]["from"], "MTR_SMTP_STARTTLS": "false"})
    if name in ("url_intel", "integrations", "threat_intel") and mode == "test":
        # Local test receivers live on this loopback address only; refused in prod by ServiceSettings.
        env["MTR_EGRESS_ALLOW_CIDRS"] = "127.0.0.77/32"
        env["MTR_EGRESS_ALLOW_HTTP"] = "true"
    if name == "gateway" and mode == "test":
        # Tests act as a load balancer on loopback and send X-Forwarded-For to simulate distinct clients.
        env["MTR_TRUSTED_PROXIES"] = json.dumps(["127.0.0.1/32"])
    if name == "url_intel" and mode == "test" and "fixtures" in cfg:
        endpoint = f"http://127.0.0.77:{cfg['fixtures']['port']}"
        env["MTR_URL_ADAPTERS"] = json.dumps({k: {"endpoint": endpoint, "key": cfg["fixtures"]["key"], "timeout": 3,
                                                  "licence": "fixture-only synthetic test data"}
                                              for k in ("dns", "rdap", "cert", "reputation")})
    if name == "integrations":
        env["MTR_WEBHOOK_KEY"] = cfg["webhook_key"]
        if mode == "test":
            # Fast retries so the retry/DLQ tests finish in seconds; production keeps the 30 s base.
            env.update({"MTR_WEBHOOK_RETRY_BASE_S": "0.3", "MTR_WEBHOOK_MAX_ATTEMPTS": "4", "MTR_WEBHOOK_POLL_S": "0.2"})
    if name == "compliance":
        env["MTR_LINK_SIGNING_KEY"] = cfg["link_signing_key"]
        if mode == "test" and "clamd" in cfg:
            # Test stand-in for clamd (scripts/clamd_fixture.py); deployments point this at the real ClamAV.
            env["MTR_EVIDENCE_SCAN"] = f"clamd://127.0.0.1:{cfg['clamd']['port']}"
    if name == "analysis" and mode == "test":
        # Short lease and retention interval so crash-recovery and retention tests finish quickly;
        # the crash hook is honoured only when MTR_ENV=test.
        env.update({"MTR_TEST_HOOKS": "true", "MTR_JOB_LEASE_SECONDS": "4", "MTR_RETENTION_INTERVAL_S": "2"})
    if name == "ml" and mode == "test":
        env["MTR_ALLOW_EXPERIMENTAL_MODEL"] = "true"
    return env


def wait_ready(cfg: dict, names: list[str], timeout: float = 60) -> None:
    import httpx

    deadline = time.time() + timeout
    pending = set(names)
    while pending and time.time() < deadline:
        for name in list(pending):
            try:
                r = httpx.get(f"http://127.0.0.1:{cfg['services'][name]['port']}/health/ready", timeout=2, trust_env=False)
                if r.status_code == 200:
                    pending.discard(name)
            except httpx.HTTPError:
                pass
        time.sleep(0.3)
    if pending:
        raise SystemExit(f"not ready: {sorted(pending)} (see var/log/)")


def up(mode: str = "test") -> None:
    cfg = ensure_secrets()
    ensure_os_user(cfg["os_user"])
    pg_up(cfg)
    provision(cfg)
    migrate(cfg)
    running = pids()
    if mode == "test":
        cfg = ensure_fixture_cfg(cfg)
    cfg, moved = fix_ports(cfg, running)
    if moved:
        # Every service is started with the others' addresses; a moved port makes those stale, so restart them.
        for name in [n for n in SERVICES if n in running and alive(running[n])]:
            stop_one(running.pop(name))
    rdir = data_root(cfg) / "redis"
    rdir.mkdir(mode=0o700, exist_ok=True)
    own(cfg, rdir)
    conf = rdir / "redis.conf"
    conf.write_text(f"bind 127.0.0.1\nport {cfg['redis']['port']}\nrequirepass {cfg['redis']['password']}\n"
                    "protected-mode yes\nsave \"\"\nappendonly no\ndir " + str(rdir) + "\n"
                    "rename-command CONFIG \"\"\nrename-command DEBUG \"\"\nrename-command FLUSHALL \"\"\n"
                    "maxmemory 256mb\nmaxmemory-policy noeviction\n")
    os.chmod(conf, 0o600)
    own(cfg, conf)
    spawn("redis", as_user(cfg, [shutil.which("redis-server") or "redis-server", str(conf)]), dict(os.environ), running)
    maildir = VAR / "mail"
    maildir.mkdir(mode=0o700, exist_ok=True)
    spawn("smtp", [PY, str(ROOT / "scripts" / "smtp_sandbox.py"), str(cfg["smtp"]["port"]), str(maildir)],
          dict(os.environ), running)
    if mode == "test":
        fdir = VAR / "state" / "fixtures"
        fdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fenv = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
                "MTR_FIXTURE_KEY": cfg["fixtures"]["key"]}
        spawn("fixtures", [PY, str(ROOT / "scripts" / "adapter_fixtures.py"), str(cfg["fixtures"]["port"]),
                           str(cfg["fixtures"]["canary_port"]), str(fdir)], fenv, running)
        cdir = VAR / "state" / "clamd"
        cdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        spawn("clamd", [PY, str(ROOT / "scripts" / "clamd_fixture.py"), str(cfg["clamd"]["port"]), str(cdir)],
              {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}, running)
    started = []
    for name, (directory, app, _) in SERVICES.items():
        if not present(name):
            continue
        state = VAR / "state" / name
        (VAR / "state").mkdir(mode=0o700, exist_ok=True)
        os.chmod(VAR / "state", 0o700)
        state.mkdir(mode=0o700, exist_ok=True)
        spawn(name, [PY, "-m", "uvicorn", app, "--host", "127.0.0.1", "--port", str(cfg["services"][name]["port"]),
                     "--workers", "1", "--no-server-header", "--log-level", "warning"],
              service_env(cfg, name, mode), running)
        started.append(name)
    save_pids(running)
    time.sleep(0.5)
    wait_ready(cfg, started)
    print(f"stack up: {', '.join(started)}; gateway on 127.0.0.1:{cfg['services']['gateway']['port']}")


def down() -> None:
    running = pids()
    for name, pid in running.items():
        if alive(pid):
            try:
                os.killpg(pid, signal.SIGTERM)
            except OSError:
                pass
    deadline = time.time() + 10
    while time.time() < deadline and any(alive(p) for p in running.values()):
        time.sleep(0.2)
    for pid in running.values():
        if alive(pid):
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass
    save_pids({})
    if SECRETS.exists():
        cfg = load()
        pgdata = data_root(cfg) / "pg"
        if (pgdata / "PG_VERSION").exists():
            subprocess.run(as_user(cfg, [pg_bin("pg_ctl"), "-D", str(pgdata), "-m", "fast", "stop"]),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("stack down")


def status() -> None:
    for name, pid in pids().items():
        print(f"{name:14} pid {pid:>7} {'running' if alive(pid) else 'stopped'}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    {"up": lambda: up(sys.argv[2] if len(sys.argv) > 2 else "test"), "down": down, "status": status}[cmd]()
