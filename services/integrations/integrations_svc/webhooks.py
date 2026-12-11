"""Outbound webhooks: endpoint checks, fan-out from the event log, signed delivery with bounded retries and a DLQ.

Every attempt re-checks the destination through the SSRF-safe egress client (the address that was checked is the
one connected to; redirects are never followed), so a hostname that later resolves to a private address is refused.
"""
from __future__ import annotations

import json
import logging
import secrets
import threading
import uuid
from datetime import datetime, timezone

from mtr_common import db, webhook_sig
from mtr_common.crypto import Sealer
from mtr_common.egress import EgressDenied, EgressPolicy, resolve, safe_request, validate_url

from . import notify

log = logging.getLogger("integrations.webhooks")

TOPICS = ("analysis.completed", "analysis.failed", "assessment.completed", "ioc.verified", "webhook.test")
MAX_ENDPOINTS_PER_ORG = 10
MAX_REDELIVERIES = 5


def body_bytes(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def check_destination(url: str, policy: EgressPolicy) -> None:
    """Raise EgressDenied when the URL is not a safe public destination (checked now and again at delivery)."""
    _, _, host, port = validate_url(url, policy)
    resolve(host, port, policy)


def new_secret() -> str:
    return "whsec_" + secrets.token_urlsafe(32)


class Deliverer:
    def __init__(self, sealer: Sealer, policy: EgressPolicy, *, max_attempts: int, retry_base: float,
                 poll: float, lease: float = 60.0):
        self.sealer = sealer
        self.policy = policy
        self.max_attempts = max_attempts
        self.retry_base = retry_base
        self.poll = poll
        self.lease = lease
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name="webhook-deliverer", daemon=True)

    # ------------------------------------------------------------ fan-out (inside the event-intake transaction)
    def fan_out(self, conn, event) -> int:
        if event.topic not in TOPICS:
            return 0
        org = str(event.org_id) if event.org_id else None
        # Organisation events go to that organisation's endpoints only; platform events (org None, e.g.
        # ioc.verified) go to every subscribed endpoint.
        endpoints = db.all_rows(conn, """SELECT id, org_id FROM webhook_endpoints WHERE status='active'
                AND %s = ANY(topics) AND (%s::uuid IS NULL OR org_id=%s::uuid)""", (event.topic, org, org))
        n = 0
        for ep in endpoints:
            body = {"id": str(event.event_id), "topic": event.topic, "occurred_at": event.occurred_at.isoformat(),
                    "org_id": org, "data": event.payload}
            n += db.execute(conn, """INSERT INTO webhook_deliveries (id, endpoint_id, org_id, event_id, topic, body)
                    VALUES (%s,%s,%s,%s,%s,%s::jsonb) ON CONFLICT (endpoint_id, event_id) DO NOTHING""",
                            (str(uuid.uuid4()), ep["id"], ep["org_id"], str(event.event_id), event.topic,
                             json.dumps(body)))
        return n

    # ------------------------------------------------------------ delivery
    def claim(self) -> list[dict]:
        with db.tx() as conn:
            return db.all_rows(conn, """UPDATE webhook_deliveries d SET next_attempt_at = now() + make_interval(secs => %s)
                WHERE d.id IN (SELECT d2.id FROM webhook_deliveries d2 JOIN webhook_endpoints e ON e.id=d2.endpoint_id
                    WHERE d2.status='pending' AND d2.next_attempt_at <= now() AND e.status='active'
                    ORDER BY d2.next_attempt_at LIMIT 20 FOR UPDATE OF d2 SKIP LOCKED)
                RETURNING d.*""", (self.lease,))

    def attempt(self, row: dict) -> str:
        with db.tx() as conn:
            ep = db.one(conn, "SELECT * FROM webhook_endpoints WHERE id=%s", (row["endpoint_id"],))
        if not ep or ep["status"] != "active":
            return "skipped"
        secret = self.sealer.open(bytes(ep["secret_sealed"]), str(ep["id"]).encode()).decode()
        raw = body_bytes(row["body"])
        hdrs = webhook_sig.headers(secret, str(row["event_id"]), raw)
        hdrs.update({"Content-Type": "application/json", "X-Metras-Delivery": str(row["id"]),
                     "X-Metras-Topic": row["topic"]})
        code, error, fatal = None, None, False
        try:
            resp = safe_request("POST", ep["url"], self.policy, headers=hdrs, content=raw)
            code = resp.status_code
            if 200 <= code < 300:
                return self._finish(row, delivered=True, code=code)
            error = f"http_{code}"
        except EgressDenied as exc:
            error, fatal = f"egress_refused:{exc.reason}", True
        except Exception as exc:  # noqa: BLE001 - network failures are retried
            error = type(exc).__name__
        return self._finish(row, delivered=False, code=code, error=error, fatal=fatal)

    def _finish(self, row: dict, *, delivered: bool, code=None, error=None, fatal=False) -> str:
        with db.tx() as conn:
            if delivered:
                db.execute(conn, """UPDATE webhook_deliveries SET status='delivered', attempts=attempts+1,
                        last_status_code=%s, last_error=NULL, delivered_at=now() WHERE id=%s""", (code, row["id"]))
                return "delivered"
            attempts = row["attempts"] + 1
            if fatal or attempts >= self.max_attempts:
                db.execute(conn, """UPDATE webhook_deliveries SET status='dlq', attempts=%s, last_status_code=%s,
                        last_error=%s, dead_at=now() WHERE id=%s""", (attempts, code, (error or "")[:200], row["id"]))
                notify.create(conn, str(row["org_id"]), event_id=str(row["id"]), topic="webhook.dlq",
                              severity="warning", data={"delivery_id": str(row["id"]),
                                                        "endpoint_id": str(row["endpoint_id"]),
                                                        "event_topic": row["topic"], "reason": (error or "")[:80]})
                return "dlq"
            delay = min(3600.0, self.retry_base * (2 ** (attempts - 1)))
            db.execute(conn, """UPDATE webhook_deliveries SET attempts=%s, last_status_code=%s, last_error=%s,
                    next_attempt_at=now() + make_interval(secs => %s) WHERE id=%s""",
                       (attempts, code, (error or "")[:200], delay, row["id"]))
            return "retry"

    def run_once(self) -> dict:
        out: dict[str, int] = {}
        for row in self.claim():
            result = self.attempt(row)
            out[result] = out.get(result, 0) + 1
        return out

    def start(self):
        self.thread.start()
        return self

    def _run(self):
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:  # noqa: BLE001
                log.exception("webhook delivery loop failed")
            self._stop.wait(self.poll)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
