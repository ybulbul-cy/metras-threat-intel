"""One-shot job: wait for PostgreSQL, create the database, roles and schemas, then apply every migration.

Reads the generated deployment config from MTR_CFG_FILE (a compose/k8s secret); nothing has a default."""
from __future__ import annotations

import json
import os
import sys
import time

ROOT = "/opt/metras"
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "services", "common")]

import psycopg  # noqa: E402

import stack  # noqa: E402


def main() -> None:
    with open(os.environ["MTR_CFG_FILE"], encoding="utf-8") as fh:
        cfg = json.load(fh)
    deadline = time.time() + 120
    while True:
        try:
            with psycopg.connect(stack.super_dsn(cfg), connect_timeout=3):
                break
        except psycopg.OperationalError:
            if time.time() > deadline:
                raise SystemExit("PostgreSQL did not become reachable")
            time.sleep(1)
    stack.provision(cfg)
    stack.migrate(cfg)
    print("provisioned and migrated", flush=True)


if __name__ == "__main__":
    main()
