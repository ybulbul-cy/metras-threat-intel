"""Shared IoC write logic: upsert with provenance, licensed feed batches with checkpoint, dedup and DLQ."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from mtr_common import db, outbox

from .normalize import InvalidIoc, normalize

LEVEL_SCORE = {"low": 0.2, "medium": 0.45, "high": 0.7, "critical": 0.9}
MAX_BATCH = 1000


class FeedError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def public_view(row: dict) -> dict:
    return {"id": str(row["id"]), "type": row["type"], "value": row["normalized_value"],
            "attributes": row["attributes"], "region": row["region"], "level": row["level"],
            "score": float(row["score"]), "confidence": float(row["confidence"]), "status": row["status"],
            "tags": list(row["tags"]), "first_seen": row["first_seen"].isoformat(),
            "last_seen": row["last_seen"].isoformat(), "version": row["version"]}


def emit_verified(conn, row: dict) -> None:
    outbox.emit(conn, "ioc.verified", None, {"ioc_id": str(row["id"]), "type": row["type"],
                                             "value": row["normalized_value"], "region": row["region"],
                                             "level": row["level"]})


def _parse_time(value) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            raise InvalidIoc("invalid_observed_at", "observed_at must be an ISO-8601 time")
    if dt.tzinfo is None:
        raise InvalidIoc("invalid_observed_at", "observed_at needs a time zone")
    if dt > datetime.now(timezone.utc):
        raise InvalidIoc("invalid_observed_at", "observed_at is in the future")
    return dt


def _validate_item(item, feed: dict) -> dict:
    if not isinstance(item, dict):
        raise InvalidIoc("invalid_item", "Item must be an object")
    ext = item.get("external_id")
    if not isinstance(ext, str) or not 1 <= len(ext) <= 200:
        raise InvalidIoc("invalid_external_id", "external_id is required (1-200 chars)")
    level = item.get("level")
    if level not in LEVEL_SCORE:
        raise InvalidIoc("invalid_level", "level must be low, medium, high or critical")
    region = item.get("region") or feed["default_region"]
    if not isinstance(region, str) or not (region in ("MENA", "GLOBAL") or (len(region) == 2 and region.isupper())):
        raise InvalidIoc("invalid_region", "region must be an ISO country code, MENA or GLOBAL")
    conf = item.get("confidence", float(feed["default_confidence"]))
    if not isinstance(conf, (int, float)) or not 0 <= conf <= 1:
        raise InvalidIoc("invalid_confidence", "confidence must be between 0 and 1")
    tags = item.get("tags") or []
    if not isinstance(tags, list) or len(tags) > 10 or not all(isinstance(t, str) and 1 <= len(t) <= 40 for t in tags):
        raise InvalidIoc("invalid_tags", "tags must be up to 10 short strings")
    value, attrs = normalize(str(item.get("type")), item.get("value"), hash_algorithm=item.get("hash_algorithm"))
    return {"external_id": ext, "type": item["type"], "value": value, "attributes": attrs, "level": level,
            "region": region, "confidence": float(conf), "tags": sorted(set(tags)),
            "observed_at": _parse_time(item.get("observed_at"))}


def upsert_ioc(conn, *, kind: str, value: str, attributes: dict, region: str, level: str, confidence: float,
               tags: list[str], observed_at: datetime, initial_status: str) -> tuple[dict, bool]:
    """Insert a new IoC or touch an existing one. Returns (row, created). Trust state is never raised here."""
    row = db.one(conn, "SELECT * FROM iocs WHERE type=%s AND normalized_value=%s FOR UPDATE", (kind, value))
    if row:
        row = db.one(conn, """UPDATE iocs SET first_seen=least(first_seen,%s), last_seen=greatest(last_seen,%s),
                tags=(SELECT array(SELECT DISTINCT unnest(tags || %s::text[]) ORDER BY 1)), updated_at=now()
                WHERE id=%s RETURNING *""", (observed_at, observed_at, tags, row["id"]))
        return row, False
    row = db.one(conn, """INSERT INTO iocs (id, type, normalized_value, attributes, region, level, score, confidence,
            status, tags, first_seen, last_seen) VALUES (%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                 (str(uuid.uuid4()), kind, value, json.dumps(attributes), region, level, LEVEL_SCORE[level],
                  confidence, initial_status, tags, observed_at, observed_at))
    return row, True


def add_source(conn, ioc_id, *, kind: str, source_id: str, external_id: str, observed_at: datetime, licence: str,
               confidence: float, region: str) -> bool:
    n = db.execute(conn, """INSERT INTO ioc_sources (id, ioc_id, source_kind, source_id, external_id, observed_at,
            licence, confidence) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                   (str(uuid.uuid4()), ioc_id, kind, source_id, external_id, observed_at, licence, confidence))
    if n:
        db.execute(conn, """INSERT INTO observations (id, ioc_id, source_kind, source_id, observed_at, region)
                VALUES (%s,%s,%s,%s,%s,%s)""", (str(uuid.uuid4()), ioc_id, kind, source_id, observed_at, region))
    return n == 1


def _dlq_json(item: dict) -> str:
    text = json.dumps(item, default=str)
    return text if len(text) <= 20000 else json.dumps({"truncated": True, "size": len(text)})


def ingest_batch(conn, feed_id: str, checkpoint: str, items: list, actor: str) -> dict:
    """Ingest one batch atomically. Caller has already checked the licence. Raises FeedError."""
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH:
        raise FeedError(422, "invalid_batch", f"items must hold 1 to {MAX_BATCH} entries")
    if not isinstance(checkpoint, str) or not 1 <= len(checkpoint) <= 100:
        raise FeedError(422, "invalid_checkpoint", "checkpoint is required")
    feed = db.one(conn, "SELECT * FROM feeds WHERE id=%s FOR UPDATE", (feed_id,))
    if feed["licence_status"] != "verified":
        raise FeedError(403, "feed_not_licensed", "This feed has no verified licence")
    if feed["status"] != "active":
        raise FeedError(409, "feed_disabled", "This feed is disabled")
    if feed["checkpoint"] is not None:
        if checkpoint == feed["checkpoint"]:
            last = db.one(conn, """SELECT * FROM feed_runs WHERE feed_id=%s AND checkpoint_after=%s
                    ORDER BY created_at DESC LIMIT 1""", (feed_id, checkpoint))
            return {"run_id": str(last["id"]) if last else None, "replayed": True, "checkpoint": checkpoint,
                    "inserted": 0, "updated": 0, "duplicates": len(items), "dead_lettered": 0,
                    "items_total": len(items)}
        if checkpoint < feed["checkpoint"]:
            raise FeedError(409, "stale_checkpoint", "checkpoint must sort after the last accepted one")
    run_id = str(uuid.uuid4())
    initial = "PENDING" if feed["review_required"] else "VERIFIED"
    licence = feed["licence"]
    seen: set[tuple[str, str]] = set()
    stats = {"inserted": 0, "updated": 0, "duplicates": 0, "dead_lettered": 0}
    dlq: list[tuple[dict, str]] = []
    for raw in items:
        try:
            it = _validate_item(raw, feed)
        except InvalidIoc as exc:
            dlq.append((raw if isinstance(raw, dict) else {"raw": str(raw)[:500]}, exc.code))
            continue
        key = (it["type"], it["value"])
        if key in seen:
            stats["duplicates"] += 1
            continue
        seen.add(key)
        row, created = upsert_ioc(conn, kind=it["type"], value=it["value"], attributes=it["attributes"],
                                  region=it["region"], level=it["level"], confidence=it["confidence"], tags=it["tags"],
                                  observed_at=it["observed_at"], initial_status=initial)
        new_source = add_source(conn, row["id"], kind="feed", source_id=feed["code"], external_id=it["external_id"],
                                observed_at=it["observed_at"], licence=licence, confidence=it["confidence"],
                                region=it["region"])
        if created:
            stats["inserted"] += 1
            if initial == "VERIFIED":
                db.execute(conn, """INSERT INTO review_events (id, ioc_id, reviewer, decision, reason, from_status,
                        to_status, version) VALUES (%s,%s,%s,'auto_verify',%s,'NEW','VERIFIED',1)""",
                           (str(uuid.uuid4()), row["id"], f"feed:{feed['code']}",
                            "Licensed feed configured by a platform admin without per-item review"))
                emit_verified(conn, row)
        elif new_source:
            stats["updated"] += 1
        else:
            stats["duplicates"] += 1
    db.execute(conn, """INSERT INTO feed_runs (id, feed_id, checkpoint_before, checkpoint_after, items_total, inserted,
            updated, duplicates, dead_lettered, started_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
               (run_id, feed_id, feed["checkpoint"], checkpoint, len(items), stats["inserted"], stats["updated"],
                stats["duplicates"], len(dlq), actor))
    for item, code in dlq:
        db.execute(conn, """INSERT INTO feed_dlq (id, feed_id, run_id, item, error_code) VALUES (%s,%s,%s,%s::jsonb,%s)""",
                   (str(uuid.uuid4()), feed_id, run_id, _dlq_json(item), code))
    stats["dead_lettered"] = len(dlq)
    db.execute(conn, "UPDATE feeds SET checkpoint=%s, updated_at=now() WHERE id=%s", (checkpoint, feed_id))
    return {"run_id": run_id, "replayed": False, "checkpoint": checkpoint, "items_total": len(items), **stats}
