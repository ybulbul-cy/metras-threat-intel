"""Webhook signatures (published scheme, v1). Used by the sender and by receivers that want to verify.

    X-Metras-Event-Id:   the event's uuid (stable across retries)
    X-Metras-Timestamp:  unix seconds when this attempt was signed
    X-Metras-Signature:  v1=<hex HMAC-SHA256(secret, "<timestamp>.<event_id>." + raw_body)>

A receiver must: recompute the HMAC over the raw body with a constant-time compare, reject timestamps outside
its tolerance, and reject an event id it has already accepted (replay). Verifier below does all three.
"""
from __future__ import annotations

import hashlib
import hmac
import threading
import time
from collections import OrderedDict

SCHEME = "v1"


class SignatureError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def sign(secret: str, timestamp: int, event_id: str, body: bytes) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.{event_id}.".encode() + body, hashlib.sha256).hexdigest()
    return f"{SCHEME}={mac}"


def headers(secret: str, event_id: str, body: bytes, *, now: int | None = None) -> dict:
    ts = int(now if now is not None else time.time())
    return {"X-Metras-Event-Id": event_id, "X-Metras-Timestamp": str(ts),
            "X-Metras-Signature": sign(secret, ts, event_id, body)}


class Verifier:
    """Receiver-side check: signature, freshness and replay. Keeps the last `capacity` accepted event ids."""

    def __init__(self, secret: str, *, tolerance: int = 300, capacity: int = 10_000):
        self.secret = secret
        self.tolerance = tolerance
        self.capacity = capacity
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def verify(self, hdrs: dict, body: bytes, *, now: float | None = None) -> str:
        h = {k.lower(): v for k, v in hdrs.items()}
        event_id, ts_text, sig = h.get("x-metras-event-id"), h.get("x-metras-timestamp"), h.get("x-metras-signature")
        if not (event_id and ts_text and sig):
            raise SignatureError("missing_headers")
        try:
            ts = int(ts_text)
        except ValueError:
            raise SignatureError("bad_timestamp")
        current = time.time() if now is None else now
        if abs(current - ts) > self.tolerance:
            raise SignatureError("stale_timestamp")
        expected = sign(self.secret, ts, event_id, body)
        if not hmac.compare_digest(expected.encode(), sig.encode()):
            raise SignatureError("bad_signature")
        with self._lock:
            if event_id in self._seen:
                raise SignatureError("replayed_event")
            self._seen[event_id] = current
            while len(self._seen) > self.capacity:
                self._seen.popitem(last=False)
        return event_id
