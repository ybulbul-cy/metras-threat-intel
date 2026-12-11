"""Transactional outbox: events are written in the same transaction as the state change and
delivered at least once; consumers de-duplicate by event_id."""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid

from . import db

log = logging.getLogger("mtr.outbox")

OUTBOX_DDL = """
CREATE TABLE IF NOT EXISTS outbox_events (
    id uuid PRIMARY KEY,
    topic text NOT NULL,
    org_id uuid,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    attempts int NOT NULL DEFAULT 0,
    dispatched_at timestamptz,
    last_error text
);
CREATE INDEX IF NOT EXISTS outbox_pending ON outbox_events (next_attempt_at) WHERE dispatched_at IS NULL;
GRANT SELECT, INSERT, UPDATE ON outbox_events TO :app_role;
CREATE TABLE IF NOT EXISTS processed_events (
    event_id uuid PRIMARY KEY,
    processed_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON processed_events TO :app_role;
"""


def emit(conn, topic: str, org_id: str | None, payload: dict) -> str:
    event_id = str(uuid.uuid4())
    db.execute(conn, "INSERT INTO outbox_events (id, topic, org_id, payload) VALUES (%s,%s,%s,%s::jsonb)",
               (event_id, topic, org_id, json.dumps(payload, default=str)))
    return event_id


def first_time(conn, event_id: str) -> bool:
    """Consumer idempotency: True only the first time an event id is seen (inside the caller's tx)."""
    return db.execute(conn, "INSERT INTO processed_events (event_id) VALUES (%s) ON CONFLICT DO NOTHING",
                      (event_id,)) == 1


class OutboxDispatcher:
    def __init__(self, source: str, client, *, interval: float = 0.4, max_attempts: int = 20):
        self.source = source
        self.client = client
        self.interval = interval
        self.max_attempts = max_attempts
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name=f"outbox-{source}", daemon=True)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self._stop.set()

    def pending(self) -> int:
        with db.tx() as conn:
            return db.one(conn, "SELECT count(*) AS n FROM outbox_events WHERE dispatched_at IS NULL")["n"]

    def run_once(self) -> int:
        sent = 0
        with db.tx() as conn:
            rows = db.all_rows(conn, """SELECT * FROM outbox_events WHERE dispatched_at IS NULL
                AND next_attempt_at <= now() AND attempts < %s ORDER BY created_at LIMIT 50
                FOR UPDATE SKIP LOCKED""", (self.max_attempts,))
            for row in rows:
                try:
                    resp = self.client.call("integrations", "POST", "/internal/v1/events", {
                        "event_id": str(row["id"]), "topic": row["topic"], "source": self.source,
                        "org_id": str(row["org_id"]) if row["org_id"] else None, "payload": row["payload"],
                        "occurred_at": row["created_at"].isoformat()})
                    if resp.status_code < 300:
                        db.execute(conn, "UPDATE outbox_events SET dispatched_at=now(), attempts=attempts+1 WHERE id=%s",
                                   (row["id"],))
                        sent += 1
                        continue
                    err = f"http {resp.status_code}"
                except Exception as exc:  # noqa: BLE001
                    err = type(exc).__name__
                delay = min(300, 2 ** min(row["attempts"], 8))
                db.execute(conn, """UPDATE outbox_events SET attempts=attempts+1, last_error=%s,
                    next_attempt_at=now() + make_interval(secs => %s) WHERE id=%s""", (err, delay, row["id"]))
        return sent

    def _run(self):
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:  # noqa: BLE001
                log.exception("outbox dispatch failed")
            self._stop.wait(self.interval)
