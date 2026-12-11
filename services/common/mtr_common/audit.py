"""Append-only, hash-chained audit trail kept in each service's own schema.

The application role has INSERT/SELECT only and a trigger rejects UPDATE/DELETE, so the running
application cannot rewrite history. Metadata holds identifiers and counts, never raw content.
"""
from __future__ import annotations

import hashlib
import json
import uuid

from psycopg import Connection

_ALLOWED_META = (str, int, float, bool, type(None))


def _clean(meta: dict | None) -> dict:
    out = {}
    for k, v in (meta or {}).items():
        if isinstance(v, _ALLOWED_META):
            out[str(k)[:64]] = v if not isinstance(v, str) else v[:200]
        elif isinstance(v, (list, tuple)):
            out[str(k)[:64]] = [x for x in v if isinstance(x, (str, int))][:20]
    return out


def record(conn: Connection, *, actor: str, action: str, resource_type: str, resource_id: str | None,
           result: str = "success", org_id: str | None = None, request_id: str | None = None,
           meta: dict | None = None) -> str:
    event_id = str(uuid.uuid4())
    meta_json = json.dumps(_clean(meta), sort_keys=True, ensure_ascii=False)
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(hashtext('audit_chain'))")
        cur.execute("SELECT row_hash FROM audit_events ORDER BY seq DESC LIMIT 1")
        prev = cur.fetchone()
        prev_hash = bytes(prev["row_hash"]) if prev else b"\x00" * 32
        cur.execute("SELECT now() AS t")
        occurred = cur.fetchone()["t"]
        material = "|".join([event_id, occurred.isoformat(), actor, action, resource_type, resource_id or "",
                             result, org_id or "", request_id or "", meta_json]).encode()
        row_hash = hashlib.sha256(prev_hash + material).digest()
        cur.execute(
            """INSERT INTO audit_events (event_id, occurred_at, actor, action, resource_type, resource_id,
                   result, org_id, request_id, meta, prev_hash, row_hash)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s)""",
            (event_id, occurred, actor, action, resource_type, resource_id, result, org_id, request_id,
             meta_json, prev_hash, row_hash))
    return event_id


def verify_chain(conn: Connection) -> tuple[bool, int]:
    prev_hash = b"\x00" * 32
    count = 0
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM audit_events ORDER BY seq")
        for row in cur:
            meta_json = json.dumps(row["meta"], sort_keys=True, ensure_ascii=False)
            material = "|".join([str(row["event_id"]), row["occurred_at"].isoformat(), row["actor"], row["action"],
                                 row["resource_type"], row["resource_id"] or "", row["result"],
                                 str(row["org_id"]) if row["org_id"] else "", row["request_id"] or "",
                                 meta_json]).encode()
            if bytes(row["prev_hash"]) != prev_hash or hashlib.sha256(prev_hash + material).digest() != bytes(row["row_hash"]):
                return False, count
            prev_hash = bytes(row["row_hash"])
            count += 1
    return True, count


AUDIT_DDL = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq bigserial PRIMARY KEY,
    event_id uuid NOT NULL UNIQUE,
    occurred_at timestamptz NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id text,
    result text NOT NULL CHECK (result IN ('success','denied','failure')),
    org_id uuid,
    request_id text,
    meta jsonb NOT NULL DEFAULT '{}'::jsonb,
    prev_hash bytea NOT NULL,
    row_hash bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_org_time ON audit_events (org_id, occurred_at);
CREATE OR REPLACE FUNCTION audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('mtr.retention_maintenance', true) = 'on' AND TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'audit_events is append-only';
END $$;
DROP TRIGGER IF EXISTS audit_events_no_change ON audit_events;
CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();
GRANT SELECT, INSERT ON audit_events TO :app_role;
GRANT USAGE ON SEQUENCE audit_events_seq_seq TO :app_role;
"""
