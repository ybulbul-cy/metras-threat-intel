"""Operator CLI for threat_intel (runs with the service's own DB role).

  python -m threat_intel_svc.cli ingest-file --feed CODE --checkpoint CP --file items.jsonl
  python -m threat_intel_svc.cli stats

The same licence, checkpoint, dedup and DLQ rules as the HTTP API apply; every run is audited.
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from mtr_common import audit, db
from mtr_common.config import ServiceSettings

from .ingest import MAX_BATCH, FeedError, ingest_batch


def _init():
    s = ServiceSettings("threat_intel")
    db.init_pool(s.db_dsn, s.db_schema, max_size=2)


def ingest_file(feed_code: str, checkpoint: str, path: str) -> dict:
    items = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if line.strip():
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    items.append({"raw": line[:500], "line": n})
    if len(items) > MAX_BATCH:
        raise SystemExit(f"split the file: at most {MAX_BATCH} items per checkpoint")
    actor = f"cli:{getpass.getuser()}"
    with db.tx() as conn:
        feed = db.one(conn, "SELECT id, licence_status FROM feeds WHERE code=%s", (feed_code,))
        if not feed:
            raise SystemExit("unknown feed")
        if feed["licence_status"] != "verified":
            audit.record(conn, actor=actor, action="feed.ingest", resource_type="feed", resource_id=str(feed["id"]),
                         result="denied", meta={"reason": "licence_" + feed["licence_status"], "via": "cli"})
    if feed["licence_status"] != "verified":
        raise SystemExit("refused: feed licence is not verified")
    with db.tx() as conn:
        result = ingest_batch(conn, str(feed["id"]), checkpoint, items, actor)
        audit.record(conn, actor=actor, action="feed.ingest", resource_type="feed", resource_id=str(feed["id"]),
                     meta={k: result[k] for k in ("inserted", "updated", "duplicates", "dead_lettered", "replayed")}
                     | {"via": "cli"})
    return result


def stats() -> dict:
    with db.tx() as conn:
        rows = db.all_rows(conn, "SELECT status, type, count(*) AS n FROM iocs GROUP BY status, type ORDER BY 1, 2")
    return {"iocs": [{"status": r["status"], "type": r["type"], "count": r["n"]} for r in rows]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="threat_intel_svc.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("ingest-file")
    i.add_argument("--feed", required=True)
    i.add_argument("--checkpoint", required=True)
    i.add_argument("--file", required=True)
    sub.add_parser("stats")
    args = ap.parse_args(argv)
    _init()
    try:
        out = ingest_file(args.feed, args.checkpoint, args.file) if args.cmd == "ingest-file" else stats()
    except FeedError as exc:
        print(json.dumps({"error": exc.code, "message": exc.message}))
        return 2
    print(json.dumps(out, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
