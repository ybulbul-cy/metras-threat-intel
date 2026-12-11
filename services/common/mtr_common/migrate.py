"""Per-service SQL migrations, run with the service's migration role (owner of its schema).

`:app_role` in a migration is replaced by the quoted runtime role, which only ever gets DML.
Checksums of applied migrations are verified on every run.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import psycopg
from psycopg import sql

from .audit import AUDIT_DDL
from .config import check_identifier
from .outbox import OUTBOX_DDL

SHARED = {"000_audit.sql": AUDIT_DDL, "000_outbox.sql": OUTBOX_DDL}


def _render(text: str, app_role: str) -> str:
    return text.replace(":app_role", sql.Identifier(app_role).as_string(None))


def run(dsn: str, schema: str, app_role: str, migrations_dir: Path, *, shared=("000_audit.sql", "000_outbox.sql")) -> list[str]:
    schema = check_identifier(schema)
    app_role = check_identifier(app_role)
    applied_now = []
    with psycopg.connect(dsn, autocommit=False, options=f"-c search_path={schema}") as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS schema_migrations (
            version text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())""")
        conn.commit()
        done = {r[0]: r[1] for r in conn.execute("SELECT version, checksum FROM schema_migrations")}
        items = [(name, SHARED[name]) for name in shared]
        items += [(p.name, p.read_text(encoding="utf-8")) for p in sorted(migrations_dir.glob("*.sql"))]
        for name, text in items:
            checksum = hashlib.sha256(text.encode()).hexdigest()
            if name in done:
                if done[name] != checksum:
                    raise RuntimeError(f"migration {name} changed after it was applied")
                continue
            with conn.transaction():
                conn.execute(_render(text, app_role))
                conn.execute("INSERT INTO schema_migrations (version, checksum) VALUES (%s,%s)", (name, checksum))
            applied_now.append(name)
        conn.execute(_render(f"GRANT USAGE ON SCHEMA {schema} TO :app_role", app_role))
        conn.commit()
    return applied_now


if __name__ == "__main__":
    dsn, schema, role, directory = sys.argv[1:5]
    print(run(dsn, schema, role, Path(directory)))
