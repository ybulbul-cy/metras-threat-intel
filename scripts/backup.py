#!/usr/bin/env python3
"""Encrypted backup and isolated restore drill for METRAS (NFR-12, TC-20).

  backup.py backup             write an encrypted backup under var/backups/
  backup.py drill [FILE]       restore FILE (default: newest backup) into a separate, throw-away
                               PostgreSQL cluster, verify it row by row against the manifest, and
                               report RPO/RTO as JSON under docs/backup/

A backup is one tar archive (custom-format pg_dump, the compliance evidence store and a manifest
with per-table row counts and SHA-256 digests) sealed with AES-256-GCM in 1 MiB chunks. The key is
32 random bytes kept in var/backup.key (mode 0600), separate from the database credentials and the
evidence data key. Each chunk's nonce is a random 8-byte prefix plus a counter, and its AAD binds
the header, the chunk index and a final-chunk flag, so truncation, reordering and tampering fail.

The manifest is taken inside the same REPEATABLE READ snapshot that pg_dump exports from, so the
counts and digests describe exactly the data in the dump.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import sql

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stack  # noqa: E402

MAGIC = b"MTRBAK01"
CHUNK = 1 << 20
KEY_FILE = stack.VAR / "backup.key"
BACKUPS = stack.VAR / "backups"
REPORTS = stack.ROOT / "docs" / "backup"


# --------------------------------------------------------------------------- key and envelope

def load_key(create: bool = False) -> bytes:
    if not KEY_FILE.exists():
        if not create:
            raise SystemExit("no backup key; run a backup first")
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(secrets.token_bytes(32))
    if KEY_FILE.stat().st_mode & 0o077:
        raise SystemExit(f"{KEY_FILE} must not be readable by group or others")
    key = KEY_FILE.read_bytes()
    if len(key) != 32:
        raise SystemExit("backup key must be 32 bytes")
    return key


def seal(src: Path, dst: Path, key: bytes) -> None:
    prefix = secrets.token_bytes(8)
    header = MAGIC + prefix
    aead = AESGCM(key)
    size = src.stat().st_size
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out, src.open("rb") as inp:
        out.write(header)
        index, done = 0, 0
        while True:
            block = inp.read(CHUNK)
            done += len(block)
            final = done >= size
            nonce = prefix + struct.pack(">I", index)
            aad = header + struct.pack(">I?", index, final)
            ct = aead.encrypt(nonce, block, aad)
            out.write(struct.pack(">I", len(ct)) + ct)
            index += 1
            if final:
                break


def unseal(src: Path, dst: Path, key: bytes) -> None:
    aead = AESGCM(key)
    with src.open("rb") as inp, dst.open("wb") as out:
        header = inp.read(len(MAGIC) + 8)
        if header[:len(MAGIC)] != MAGIC:
            raise ValueError("not a METRAS backup")
        prefix = header[len(MAGIC):]
        index = 0
        while True:
            raw = inp.read(4)
            if len(raw) != 4:
                raise ValueError("backup is truncated")
            (n,) = struct.unpack(">I", raw)
            if n > CHUNK + 16:
                raise ValueError("chunk too large")
            ct = inp.read(n)
            nonce = prefix + struct.pack(">I", index)
            final = inp.peek(1)[:1] == b"" if hasattr(inp, "peek") else False
            out.write(aead.decrypt(nonce, ct, header + struct.pack(">I?", index, final)))
            index += 1
            if final:
                return


# --------------------------------------------------------------------------- database helpers

def tables(conn) -> list[tuple[str, str]]:
    return [(r[0], r[1]) for r in conn.execute(
        """SELECT table_schema, table_name FROM information_schema.tables
           WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema')
           ORDER BY 1, 2""").fetchall()]


def digest_tables(conn) -> dict:
    out = {}
    for schema, table in tables(conn):
        h = hashlib.sha256()
        n = 0
        q = sql.SQL("SELECT t::text FROM {}.{} t ORDER BY 1").format(sql.Identifier(schema), sql.Identifier(table))
        with conn.cursor(name=f"d_{secrets.token_hex(4)}") as cur:
            cur.itersize = 5000
            cur.execute(q)
            for (row,) in cur:
                h.update(row.encode())
                h.update(b"\n")
                n += 1
        out[f"{schema}.{table}"] = {"rows": n, "sha256": h.hexdigest()}
    return out


def pgpass(tmp: Path, host: str, port: int, user: str, password: str) -> Path:
    p = tmp / "pgpass"
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    esc = lambda s: str(s).replace("\\", "\\\\").replace(":", "\\:")  # noqa: E731
    with os.fdopen(fd, "w") as fh:
        fh.write(f"{esc(host)}:{port}:*:{esc(user)}:{esc(password)}\n")
    return p


def evidence_dir() -> Path:
    return stack.VAR / "state" / "compliance" / "evidence"


def file_digests(root: Path) -> dict:
    out = {}
    if root.exists():
        for p in sorted(root.rglob("*")):
            if p.is_file():
                out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


# --------------------------------------------------------------------------- backup

def backup() -> Path:
    cfg = stack.load()
    pg = cfg["pg"]
    key = load_key(create=True)
    BACKUPS.mkdir(mode=0o700, exist_ok=True)
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="mtrbk-") as td:
        tmp = Path(td)
        host = os.environ.get("MTR_PG_HOST", "127.0.0.1")
        passfile = pgpass(tmp, host, pg["port"], pg["superuser"], pg["password"])
        with psycopg.connect(stack.super_dsn(cfg, pg["db"])) as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            snap = conn.execute("SELECT pg_export_snapshot(), now(), pg_current_wal_lsn()::text").fetchone()
            dump = tmp / "db.dump"
            subprocess.run([stack.pg_bin("pg_dump"), "-Fc", "-Z", "6", f"--snapshot={snap[0]}",
                            "-h", host, "-p", str(pg["port"]), "-U", pg["superuser"], "-d", pg["db"],
                            "-f", str(dump)], check=True, env={"PGPASSFILE": str(passfile),
                                                                "PATH": os.environ.get("PATH", "/usr/bin")})
            digests = digest_tables(conn)
            conn.rollback()
        evid = evidence_dir()
        manifest = {"format": 1, "created_at": datetime.now(timezone.utc).isoformat(),
                    "snapshot_at": snap[1].isoformat(), "wal_lsn": snap[2], "database": "metras",
                    "tables": digests, "evidence": file_digests(evid),
                    "db_dump_sha256": hashlib.sha256(dump.read_bytes()).hexdigest()}
        tar = tmp / "payload.tar"
        with tarfile.open(tar, "w") as tf:
            tf.add(dump, "db.dump")
            if evid.exists():
                tf.add(evid, "evidence")
            data = json.dumps(manifest, indent=1, sort_keys=True).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        dst = BACKUPS / f"metras-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}.mtrbak"
        seal(tar, dst, key)
    print(json.dumps({"backup": str(dst.relative_to(stack.ROOT)), "bytes": dst.stat().st_size,
                      "tables": len(digests), "rows": sum(t["rows"] for t in digests.values()),
                      "evidence_files": len(manifest["evidence"]), "seconds": round(time.time() - started, 2)}))
    return dst


# --------------------------------------------------------------------------- restore drill

def drill(path: Path | None = None, report: bool = True) -> dict:
    cfg = stack.load()
    key = load_key()
    if path is None:
        found = sorted(BACKUPS.glob("*.mtrbak"))
        if not found:
            raise SystemExit("no backups")
        path = found[-1]
    t0 = time.time()
    base = Path(tempfile.mkdtemp(prefix="mtrdrill-"))
    os.chmod(base, 0o700)
    stack.own(cfg, base)
    data, sock = base / "pg", base / "sock"
    port = stack.free_port()
    superuser = "rs" + secrets.token_hex(6)
    password = secrets.token_urlsafe(24)
    started_cluster = False
    try:
        work = base / "work"
        work.mkdir(mode=0o700)
        tar = work / "payload.tar"
        unseal(path, tar, key)
        with tarfile.open(tar) as tf:
            tf.extractall(work, filter="data")
        manifest = json.loads((work / "manifest.json").read_text())
        dump = work / "db.dump"
        if hashlib.sha256(dump.read_bytes()).hexdigest() != manifest["db_dump_sha256"]:
            raise SystemExit("dump digest mismatch")
        t_decrypted = time.time()

        for d in (data, sock):
            d.mkdir(mode=0o700)
            stack.own(cfg, d)
        pw = sock / ".pw"
        fd = os.open(pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(password)
        stack.own(cfg, pw)
        subprocess.run(stack.as_user(cfg, [stack.pg_bin("initdb"), "-D", str(data), "-U", superuser,
                                           "--auth=scram-sha-256", f"--pwfile={pw}", "-E", "UTF8",
                                           "--locale=C.UTF-8"]), check=True, stdout=subprocess.DEVNULL)
        pw.unlink()
        with open(data / "postgresql.conf", "a") as fh:
            fh.write(f"\nlisten_addresses = '127.0.0.1'\nport = {port}\nunix_socket_directories = '{sock}'\n")
        (data / "pg_hba.conf").write_text("host all all 127.0.0.1/32 scram-sha-256\n")
        stack.own(cfg, data / "pg_hba.conf")
        subprocess.run(stack.as_user(cfg, [stack.pg_bin("pg_ctl"), "-D", str(data), "-l", str(base / "pg.log"),
                                           "-w", "start"]), check=True, stdout=subprocess.DEVNULL)
        started_cluster = True
        dsn = psycopg.conninfo.make_conninfo(host="127.0.0.1", port=port, user=superuser, password=password,
                                             dbname="postgres")
        dbname = cfg["pg"]["db"]
        with psycopg.connect(dsn, autocommit=True) as conn:
            # Roles are cluster objects and not in a database dump; recreate them, without the
            # production passwords, so ownership and grants restore as they were.
            for svc in cfg["services"].values():
                for role in (svc["owner"], svc["app"]):
                    conn.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(role)))
            conn.execute(sql.SQL("CREATE DATABASE {} ENCODING 'UTF8' TEMPLATE template0").format(
                sql.Identifier(dbname)))
        passfile = pgpass(work, "127.0.0.1", port, superuser, password)
        subprocess.run([stack.pg_bin("pg_restore"), "--exit-on-error", "-j", "2", "-h", "127.0.0.1",
                        "-p", str(port), "-U", superuser, "-d", dbname, str(dump)], check=True,
                       env={"PGPASSFILE": str(passfile), "PATH": os.environ.get("PATH", "/usr/bin")})
        t_restored = time.time()

        restored_dsn = psycopg.conninfo.make_conninfo(dsn, dbname=dbname)
        with psycopg.connect(restored_dsn) as conn:
            got = digest_tables(conn)
        with psycopg.connect(restored_dsn, autocommit=True) as conn:
            # Search runs on PostgreSQL indexes (no Elasticsearch); rebuilding them proves they can be
            # regenerated from the restored rows alone.
            for schema in sorted({k.split(".")[0] for k in got}):
                conn.execute(sql.SQL("REINDEX SCHEMA {}").format(sql.Identifier(schema)))
            invalid = conn.execute("SELECT count(*) FROM pg_index WHERE NOT indisvalid").fetchone()[0]
            owners = dict(conn.execute("""SELECT n.nspname, r.rolname FROM pg_namespace n JOIN pg_roles r
                              ON r.oid = n.nspowner WHERE n.nspname = ANY(%s)""",
                                       ([s["schema"] for s in cfg["services"].values()],)).fetchall())
        mismatched = sorted(k for k in manifest["tables"] if got.get(k) != manifest["tables"][k])
        missing = sorted(set(manifest["tables"]) - set(got))
        extra = sorted(set(got) - set(manifest["tables"]))
        owner_ok = all(owners.get(s["schema"]) == s["owner"] for s in cfg["services"].values())
        evid_got = file_digests(work / "evidence")
        evid_ok = evid_got == manifest["evidence"]
        t_verified = time.time()
    finally:
        if started_cluster:
            subprocess.run(stack.as_user(cfg, [stack.pg_bin("pg_ctl"), "-D", str(data), "-m", "immediate",
                                               "stop"]), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(base, ignore_errors=True)

    snapshot_at = datetime.fromisoformat(manifest["snapshot_at"])
    result = {
        "backup_file": path.name, "backup_bytes": path.stat().st_size,
        "snapshot_at": manifest["snapshot_at"],
        "tables": len(manifest["tables"]), "rows": sum(t["rows"] for t in manifest["tables"].values()),
        "tables_mismatched": mismatched, "tables_missing": missing, "tables_extra": extra,
        "invalid_indexes_after_reindex": invalid, "schema_owners_restored": owner_ok,
        "evidence_files": len(manifest["evidence"]), "evidence_verified": evid_ok,
        "timings_s": {"decrypt_and_unpack": round(t_decrypted - t0, 2),
                      "cluster_and_restore": round(t_restored - t_decrypted, 2),
                      "verify_and_reindex": round(t_verified - t_restored, 2),
                      "rto_total": round(t_verified - t0, 2)},
        "rpo_at_drill_s": round((datetime.now(timezone.utc) - snapshot_at).total_seconds(), 1),
        "environment": {"cpus": os.cpu_count(), "postgres": subprocess.run(
            [stack.pg_bin("pg_restore"), "--version"], capture_output=True, text=True).stdout.strip()},
    }
    result["verdict"] = {"data_consistent": not (mismatched or missing or extra) and evid_ok and owner_ok
                         and invalid == 0, "rto_le_4h": result["timings_s"]["rto_total"] <= 4 * 3600}
    if report:
        REPORTS.mkdir(parents=True, exist_ok=True)
        (REPORTS / "restore-drill-latest.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "backup":
        backup()
    elif len(sys.argv) >= 2 and sys.argv[1] == "drill":
        drill(Path(sys.argv[2]) if len(sys.argv) > 2 else None)
    else:
        raise SystemExit(__doc__)
