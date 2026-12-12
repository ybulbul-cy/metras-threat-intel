"""Threat intelligence: member reports (always PENDING), licensed feeds with checkpoint/dedup/provenance/DLQ,
reviewer decisions with optimistic locking, search over VERIFIED IoCs only, summaries from verified data only.

Search backend: PostgreSQL (indexes in 001_threat_intel.sql). The SRS names Elasticsearch; it could not be
installed here, so ES is NOT EXECUTED and PostgreSQL is the documented fallback (see docs/ARCHITECTURE.md).
"""
from __future__ import annotations

import base64
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import Query, Request
from pydantic import BaseModel, Field, field_validator

from mtr_common import audit, db, outbox
from mtr_common.api import create_app, ok
from mtr_common.authz import READ_ROLES, WRITE_ROLES
from mtr_common.config import env_bool
from mtr_common.errors import ApiError, conflict, not_found, unprocessable
from mtr_common.runtime import Runtime, decode_cursor, encode_cursor, jsonable, page_params

from .ingest import (LEVEL_SCORE, FeedError, add_source, emit_verified, ingest_batch, public_view, upsert_ioc)
from .normalize import TYPES, InvalidIoc, normalize

rt = Runtime("threat_intel")
app = create_app("threat_intel", body_limits={"/v1/admin/feeds/": 2_000_000})
audit.mount_internal(app, rt)
REGION = r"^([A-Z]{2}|MENA|GLOBAL)$"
REPORT_LICENCE = "member report under platform terms"


@app.on_event("startup")
def _start():
    if env_bool("MTR_RUN_WORKERS", True) and rt.internal:
        outbox.OutboxDispatcher("threat_intel", rt.internal).start()


def _bad(exc: InvalidIoc):
    return unprocessable(exc.code, exc.message)


def _cursor(row: dict) -> str:
    raw = json.dumps([row["last_seen"].isoformat(), str(row["id"])]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode(cursor: str | None):
    if not cursor:
        return None
    try:
        ts, rid = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
        return datetime.fromisoformat(ts), str(uuid.UUID(rid))
    except Exception:  # noqa: BLE001
        raise unprocessable("invalid_cursor", "Cursor is not valid")


def _sources_public(conn, ioc_ids: list) -> dict:
    """Provenance for shared views: feed code and licence, never which organisation reported it."""
    if not ioc_ids:
        return {}
    rows = db.all_rows(conn, """SELECT ioc_id, source_kind, source_id, observed_at, licence, confidence
            FROM ioc_sources WHERE ioc_id = ANY(%s) ORDER BY observed_at DESC""", (ioc_ids,))
    out: dict = {}
    for r in rows:
        out.setdefault(str(r["ioc_id"]), []).append({
            "kind": r["source_kind"], "source": r["source_id"] if r["source_kind"] == "feed" else "member_report",
            "observed_at": r["observed_at"].isoformat(), "licence": r["licence"],
            "confidence": float(r["confidence"])})
    return out


# ---------------------------------------------------------------- FR-15 member reports
class ReportIn(BaseModel):
    type: Literal["ip", "domain", "url", "hash", "email"]
    value: str = Field(min_length=1, max_length=2100)
    hash_algorithm: Literal["md5", "sha1", "sha256", "sha512"] | None = None
    region: str = Field(pattern=REGION)
    level: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(default=0.5, ge=0, le=1)
    observed_at: datetime | None = None
    tags: list[str] = Field(default_factory=list, max_length=10)
    note: str | None = Field(default=None, max_length=500)

    @field_validator("tags")
    @classmethod
    def _tags(cls, v):
        if not all(1 <= len(t) <= 40 for t in v):
            raise ValueError("tags must be 1-40 characters")
        return sorted(set(v))

    @field_validator("observed_at")
    @classmethod
    def _past(cls, v):
        if v is not None and (v.tzinfo is None or v > datetime.now(timezone.utc)):
            raise ValueError("observed_at needs a time zone and cannot be in the future")
        return v


def _report_status(ioc_status: str) -> str:
    return {"PENDING": "pending", "VERIFIED": "verified"}.get(ioc_status, "not_accepted")


@app.post("/v1/intelligence/iocs")
def report_ioc(request: Request, body: ReportIn):
    p = rt.auth.require(request, scope="intel:write", roles=WRITE_ROLES)
    try:
        value, attrs = normalize(body.type, body.value, hash_algorithm=body.hash_algorithm)
    except InvalidIoc as exc:
        raise _bad(exc)
    observed = body.observed_at or datetime.now(timezone.utc)
    report_id = str(uuid.uuid4())
    with db.tx() as conn:
        row, created = upsert_ioc(conn, kind=body.type, value=value, attributes=attrs, region=body.region,
                                  level=body.level, confidence=body.confidence, tags=body.tags, observed_at=observed,
                                  initial_status="PENDING")
        if db.one(conn, "SELECT 1 FROM ioc_reports WHERE org_id=%s AND ioc_id=%s", (p.org_id, row["id"])):
            raise conflict("already_reported", "Your organisation has already reported this indicator")
        if row["status"] in ("REJECTED", "ARCHIVED"):
            # New evidence reopens the indicator for review; it is still not shared until a reviewer verifies it.
            new = db.one(conn, """UPDATE iocs SET status='PENDING', version=version+1, updated_at=now() WHERE id=%s
                    RETURNING *""", (row["id"],))
            db.execute(conn, """INSERT INTO review_events (id, ioc_id, reviewer, decision, reason, from_status, to_status,
                    version) VALUES (%s,%s,'system','reopen','A new member report arrived',%s,'PENDING',%s)""",
                       (str(uuid.uuid4()), row["id"], row["status"], new["version"]))
            row = new
        db.execute(conn, "INSERT INTO ioc_reports (id, org_id, reporter, ioc_id, note) VALUES (%s,%s,%s,%s,%s)",
                   (report_id, p.org_id, p.actor, row["id"], body.note))
        add_source(conn, row["id"], kind="report", source_id=str(p.org_id), external_id=report_id,
                   observed_at=observed, licence=REPORT_LICENCE, confidence=body.confidence, region=body.region)
        audit.record(conn, actor=p.actor, action="ioc.report", resource_type="ioc", resource_id=str(row["id"]),
                     org_id=p.org_id, request_id=request.state.request_id,
                     meta={"type": body.type, "report_id": report_id, "new_indicator": created})
        status = _report_status(row["status"])
    return ok(request, {"report_id": report_id, "status": status, "type": body.type, "value": value,
                        "normalization": attrs,
                        "message": "Reports are shared only after an independent reviewer verifies them"}, 201)


@app.get("/v1/intelligence/reports")
def my_reports(request: Request, limit: int | None = None):
    p = rt.auth.require(request, scope="intel:read", roles=READ_ROLES)
    n = page_params(limit)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT r.id, r.note, r.created_at, r.reporter, i.type, i.normalized_value, i.status
                FROM ioc_reports r JOIN iocs i ON i.id = r.ioc_id WHERE r.org_id=%s
                ORDER BY r.created_at DESC, r.id DESC LIMIT %s""", (p.org_id, n))
    return ok(request, {"items": [{"report_id": str(r["id"]), "type": r["type"], "value": r["normalized_value"],
                                   "status": _report_status(r["status"]), "note": r["note"],
                                   "created_at": r["created_at"].isoformat()} for r in rows]})


# ---------------------------------------------------------------- FR-18 search (VERIFIED only)
def _search(request: Request, type_: str | None, region: str | None, level: str | None, q: str | None,
            limit: int | None, cursor: str | None):
    rt.auth.require(request, scope="intel:read", roles=READ_ROLES)
    n = page_params(limit)
    where, params = ["status = 'VERIFIED'"], []
    if type_:
        where.append("type = %s")
        params.append(type_)
    if region:
        where.append("region = %s")
        params.append(region)
    if level:
        where.append("level = %s")
        params.append(level)
    if q:
        term = q.strip()
        if type_:
            try:
                term = normalize(type_, term)[0]
            except InvalidIoc:
                term = term.lower()
        else:
            term = term.lower()
        where.append("normalized_value LIKE %s ESCAPE '\\'")
        params.append(term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    cur = _decode(cursor)
    if cur:
        where.append("(last_seen, id) < (%s, %s)")
        params += list(cur)
    with db.tx() as conn:
        rows = db.all_rows(conn, f"""SELECT * FROM iocs WHERE {' AND '.join(where)}
                ORDER BY last_seen DESC, id DESC LIMIT %s""", tuple(params + [n + 1]))
        more = len(rows) > n
        rows = rows[:n]
        srcs = _sources_public(conn, [r["id"] for r in rows])
    items = [public_view(r) | {"sources": srcs.get(str(r["id"]), [])} for r in rows]
    return ok(request, {"items": items, "next_cursor": _cursor(rows[-1]) if more and rows else None,
                        "as_of": datetime.now(timezone.utc).isoformat(), "search_backend": "postgresql"})


@app.get("/v1/intelligence/iocs")
def list_iocs(request: Request, type: Literal["ip", "domain", "url", "hash", "email"] | None = None,
              region: str | None = Query(default=None, pattern=REGION),
              level: Literal["low", "medium", "high", "critical"] | None = None, limit: int | None = None,
              cursor: str | None = Query(default=None, max_length=200)):
    return _search(request, type, region, level, None, limit, cursor)


@app.get("/v1/intelligence/iocs/search")
def search_iocs(request: Request, q: str = Query(min_length=2, max_length=300),
                type: Literal["ip", "domain", "url", "hash", "email"] | None = None,
                region: str | None = Query(default=None, pattern=REGION),
                level: Literal["low", "medium", "high", "critical"] | None = None, limit: int | None = None,
                cursor: str | None = Query(default=None, max_length=200)):
    return _search(request, type, region, level, q, limit, cursor)


def _reviewer(request: Request):
    return rt.auth.require(request, org=False, allow_api_key=False, platform_role="intel_reviewer")


@app.get("/v1/intelligence/review-queue")
def review_queue(request: Request, limit: int | None = None,
                 cursor: str | None = Query(default=None, max_length=200)):
    """Pending IoCs, oldest first, in pages: next_cursor continues after the last item, so no report is ever
    out of a reviewer's reach however long the queue grows."""
    _reviewer(request)
    n = page_params(limit)
    where, params = ["status='PENDING'"], []
    cur = decode_cursor(cursor)
    if cur:
        try:
            where.append("(created_at, id) > (%s, %s)")
            params += [cur[0], str(uuid.UUID(str(cur[1])))]
        except ValueError:
            raise unprocessable("invalid_cursor", "Cursor is not valid")
    with db.tx() as conn:
        rows = db.all_rows(conn, f"SELECT * FROM iocs WHERE {' AND '.join(where)} ORDER BY created_at, id LIMIT %s",
                           tuple(params + [n + 1]))
        more = len(rows) > n
        rows = rows[:n]
        ids = [r["id"] for r in rows]
        reports = db.all_rows(conn, """SELECT ioc_id, org_id, note, created_at FROM ioc_reports WHERE ioc_id = ANY(%s)
                ORDER BY created_at""", (ids,)) if ids else []
        srcs = _sources_public(conn, ids)
    by_ioc: dict = {}
    for r in reports:
        by_ioc.setdefault(str(r["ioc_id"]), []).append({"org_id": str(r["org_id"]), "note": r["note"],
                                                        "created_at": r["created_at"].isoformat()})
    return ok(request, {"items": [public_view(r) | {"sources": srcs.get(str(r["id"]), []),
                                                    "reports": by_ioc.get(str(r["id"]), [])} for r in rows],
                        "next_cursor": encode_cursor(rows[-1]["created_at"], rows[-1]["id"]) if more and rows else None})


@app.get("/v1/intelligence/iocs/{ioc_id}")
def get_ioc(request: Request, ioc_id: uuid.UUID):
    p = rt.auth.require(request, scope="intel:read", roles=READ_ROLES, org=False)
    with db.tx() as conn:
        row = db.one(conn, "SELECT * FROM iocs WHERE id=%s", (str(ioc_id),))
        if not row or (row["status"] != "VERIFIED" and not p.has_platform_role("intel_reviewer")):
            raise not_found("Indicator not found")
        srcs = _sources_public(conn, [row["id"]])
        camps = db.all_rows(conn, """SELECT c.id, c.name FROM campaigns c JOIN campaign_iocs ci ON ci.campaign_id=c.id
                WHERE ci.ioc_id=%s""", (row["id"],))
    return ok(request, public_view(row) | {"sources": srcs.get(str(row["id"]), []),
                                           "campaigns": [jsonable(c) for c in camps]})


# ---------------------------------------------------------------- FR-17 review
class ReviewIn(BaseModel):
    decision: Literal["verify", "reject", "archive"]
    reason: str = Field(min_length=3, max_length=500)
    expected_version: int = Field(ge=1)
    level: Literal["low", "medium", "high", "critical"] | None = None


TRANSITIONS = {("PENDING", "verify"): "VERIFIED", ("PENDING", "reject"): "REJECTED",
               ("PENDING", "archive"): "ARCHIVED", ("VERIFIED", "archive"): "ARCHIVED"}


@app.patch("/v1/intelligence/iocs/{ioc_id}/review")
def review_ioc(request: Request, ioc_id: uuid.UUID, body: ReviewIn):
    p = _reviewer(request)
    with db.tx() as conn:
        row = db.one(conn, "SELECT * FROM iocs WHERE id=%s", (str(ioc_id),))
        if not row:
            raise not_found("Indicator not found")
        own = db.one(conn, "SELECT 1 FROM ioc_reports WHERE ioc_id=%s AND reporter=%s", (row["id"], p.actor))
        if own:
            audit.record(conn, actor=p.actor, action="ioc.review", resource_type="ioc", resource_id=str(row["id"]),
                         result="denied", request_id=request.state.request_id, meta={"reason": "self_review"})
    if own:  # raised after commit so the denial stays in the audit log
        raise ApiError(403, "self_review_forbidden", "Someone other than the reporter must review this indicator")
    with db.tx() as conn:
        row = db.one(conn, "SELECT * FROM iocs WHERE id=%s FOR UPDATE", (str(ioc_id),))
        if row["version"] != body.expected_version:
            raise conflict("version_conflict", "The indicator changed since you loaded it",
                           {"current_version": row["version"], "current_status": row["status"]})
        target = TRANSITIONS.get((row["status"], body.decision))
        if not target:
            raise conflict("invalid_transition", f"Cannot {body.decision} an indicator that is {row['status']}")
        level = body.level or row["level"]
        new = db.one(conn, """UPDATE iocs SET status=%s, level=%s, score=%s, version=version+1, updated_at=now()
                WHERE id=%s RETURNING *""", (target, level, LEVEL_SCORE[level], row["id"]))
        db.execute(conn, """INSERT INTO review_events (id, ioc_id, reviewer, decision, reason, from_status, to_status,
                version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                   (str(uuid.uuid4()), row["id"], p.actor, body.decision, body.reason, row["status"], target,
                    new["version"]))
        if target == "VERIFIED":
            emit_verified(conn, new)
        audit.record(conn, actor=p.actor, action="ioc.review", resource_type="ioc", resource_id=str(row["id"]),
                     request_id=request.state.request_id,
                     meta={"decision": body.decision, "from": row["status"], "to": target, "version": new["version"]})
    return ok(request, public_view(new))


@app.get("/v1/intelligence/iocs/{ioc_id}/history")
def ioc_history(request: Request, ioc_id: uuid.UUID):
    _reviewer(request)
    with db.tx() as conn:
        if not db.one(conn, "SELECT 1 FROM iocs WHERE id=%s", (str(ioc_id),)):
            raise not_found("Indicator not found")
        rows = db.all_rows(conn, "SELECT * FROM review_events WHERE ioc_id=%s ORDER BY created_at, version",
                           (str(ioc_id),))
    return ok(request, {"items": [jsonable(r) for r in rows]})


# ---------------------------------------------------------------- campaigns (reviewer-made, with evidence)
class CampaignIn(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    evidence: str = Field(min_length=10, max_length=1000)
    ioc_ids: list[uuid.UUID] = Field(min_length=2, max_length=200)


@app.post("/v1/intelligence/campaigns")
def create_campaign(request: Request, body: CampaignIn):
    p = _reviewer(request)
    ids = sorted({str(i) for i in body.ioc_ids})
    cid = str(uuid.uuid4())
    with db.tx() as conn:
        found = db.all_rows(conn, "SELECT id FROM iocs WHERE id = ANY(%s) AND status='VERIFIED'", (ids,))
        if len(found) != len(ids):
            raise unprocessable("unverified_indicators", "A campaign may only group verified indicators")
        db.execute(conn, "INSERT INTO campaigns (id, name, evidence, created_by) VALUES (%s,%s,%s,%s)",
                   (cid, body.name, body.evidence, p.actor))
        for i in ids:
            db.execute(conn, "INSERT INTO campaign_iocs (campaign_id, ioc_id) VALUES (%s,%s)", (cid, i))
        audit.record(conn, actor=p.actor, action="campaign.create", resource_type="campaign", resource_id=cid,
                     request_id=request.state.request_id, meta={"indicators": len(ids)})
    return ok(request, {"id": cid, "name": body.name, "indicators": len(ids)}, 201)


# ---------------------------------------------------------------- FR-19 summaries (verified data only)
@app.get("/v1/intelligence/threats/recent")
def recent_threats(request: Request, days: int = Query(default=7, ge=1, le=90),
                   region: str | None = Query(default=None, pattern=REGION)):
    rt.auth.require(request, scope="intel:read", roles=READ_ROLES)
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    where, params = "status='VERIFIED' AND last_seen >= %s", [since]
    if region:
        where += " AND region=%s"
        params.append(region)
    with db.tx() as conn:
        by_type = db.all_rows(conn, f"SELECT type, count(*) AS n FROM iocs WHERE {where} GROUP BY type ORDER BY type",
                              tuple(params))
        by_level = db.all_rows(conn, f"SELECT level, count(*) AS n FROM iocs WHERE {where} GROUP BY level",
                               tuple(params))
        latest = db.all_rows(conn, f"SELECT * FROM iocs WHERE {where} ORDER BY last_seen DESC, id DESC LIMIT 10",
                             tuple(params))
        cwhere = "i.status='VERIFIED' AND i.last_seen >= %s" + (" AND i.region=%s" if region else "")
        camps = db.all_rows(conn, f"""SELECT c.id, c.name, c.evidence, count(*) AS indicators FROM campaigns c
                JOIN campaign_iocs ci ON ci.campaign_id=c.id JOIN iocs i ON i.id=ci.ioc_id WHERE {cwhere}
                GROUP BY c.id, c.name, c.evidence ORDER BY count(*) DESC, max(i.last_seen) DESC, c.id LIMIT 5""", tuple(params))
    return ok(request, {
        "as_of": now.isoformat(), "window": {"from": since.isoformat(), "to": now.isoformat(), "days": days},
        "region": region, "basis": "verified_indicators_only",
        "total": sum(r["n"] for r in by_type), "by_type": {r["type"]: r["n"] for r in by_type},
        "by_level": {lvl: next((r["n"] for r in by_level if r["level"] == lvl), 0) for lvl in LEVEL_SCORE},
        "latest": [public_view(r) for r in latest],
        "campaigns": [{"id": str(c["id"]), "name": c["name"], "evidence": c["evidence"],
                       "indicators": c["indicators"]} for c in camps]})


@app.get("/v1/dashboard/threats/by-region")
def threats_by_region(request: Request, days: int = Query(default=30, ge=1, le=365)):
    rt.auth.require(request, scope="intel:read", roles=READ_ROLES)
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT o.region, count(DISTINCT o.ioc_id) AS indicators, count(*) AS observations
                FROM observations o JOIN iocs i ON i.id = o.ioc_id
                WHERE i.status='VERIFIED' AND o.observed_at >= %s GROUP BY o.region ORDER BY o.region""", (since,))
    return ok(request, {"as_of": now.isoformat(), "window": {"from": since.isoformat(), "to": now.isoformat()},
                        "basis": "verified_indicators_only", "metric": "distinct verified indicators observed",
                        "items": [{"region": r["region"], "indicators": r["indicators"],
                                   "observations": r["observations"]} for r in rows]})


# ---------------------------------------------------------------- FR-16 licensed feeds (platform admin)
def _admin(request: Request):
    return rt.auth.require(request, org=False, allow_api_key=False, platform_role="platform_admin")


class FeedIn(BaseModel):
    code: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,40}$")
    name: str = Field(min_length=3, max_length=120)
    default_region: str = Field(default="GLOBAL", pattern=REGION)
    default_confidence: float = Field(default=0.5, ge=0, le=1)
    review_required: bool = True


class LicenceIn(BaseModel):
    status: Literal["verified", "revoked"]
    licence: str | None = Field(default=None, min_length=3, max_length=300)
    licence_url: str | None = Field(default=None, max_length=500)
    note: str = Field(min_length=5, max_length=500)

    @field_validator("licence_url")
    @classmethod
    def _https(cls, v):
        if v is not None and not v.startswith("https://"):
            raise ValueError("licence_url must be an https link")
        return v


class IngestIn(BaseModel):
    checkpoint: str = Field(min_length=1, max_length=100)
    items: list[dict] = Field(min_length=1, max_length=1000)


def _feed_view(r: dict) -> dict:
    return jsonable(r)


@app.post("/v1/admin/feeds")
def create_feed(request: Request, body: FeedIn):
    p = _admin(request)
    fid = str(uuid.uuid4())
    with db.tx() as conn:
        if db.one(conn, "SELECT 1 FROM feeds WHERE code=%s", (body.code,)):
            raise conflict("feed_exists", "A feed with this code already exists")
        row = db.one(conn, """INSERT INTO feeds (id, code, name, licence_status, default_region, default_confidence,
                review_required, created_by) VALUES (%s,%s,%s,'unverified',%s,%s,%s,%s) RETURNING *""",
                     (fid, body.code, body.name, body.default_region, body.default_confidence, body.review_required,
                      p.actor))
        audit.record(conn, actor=p.actor, action="feed.create", resource_type="feed", resource_id=fid,
                     request_id=request.state.request_id, meta={"code": body.code})
    return ok(request, _feed_view(row), 201)


@app.get("/v1/admin/feeds")
def list_feeds(request: Request):
    _admin(request)
    with db.tx() as conn:
        rows = db.all_rows(conn, "SELECT * FROM feeds ORDER BY created_at DESC LIMIT 200")
    return ok(request, {"items": [_feed_view(r) for r in rows]})


def _feed(conn, feed_id: uuid.UUID, lock=False) -> dict:
    row = db.one(conn, f"SELECT * FROM feeds WHERE id=%s{' FOR UPDATE' if lock else ''}", (str(feed_id),))
    if not row:
        raise not_found("Feed not found")
    return row


@app.post("/v1/admin/feeds/{feed_id}/licence")
def set_licence(request: Request, feed_id: uuid.UUID, body: LicenceIn):
    p = _admin(request)
    if body.status == "verified" and not body.licence:
        raise unprocessable("licence_required", "Name the licence that allows sharing this feed")
    with db.tx() as conn:
        feed = _feed(conn, feed_id, lock=True)
        row = db.one(conn, """UPDATE feeds SET licence_status=%s, licence=coalesce(%s, licence),
                licence_url=coalesce(%s, licence_url), licence_checked_by=%s, licence_checked_at=now(), updated_at=now()
                WHERE id=%s RETURNING *""", (body.status, body.licence, body.licence_url, p.actor, feed["id"]))
        audit.record(conn, actor=p.actor, action="feed.licence", resource_type="feed", resource_id=str(feed["id"]),
                     request_id=request.state.request_id,
                     meta={"from": feed["licence_status"], "to": body.status, "note": body.note})
    return ok(request, _feed_view(row))


@app.post("/v1/admin/feeds/{feed_id}/ingest")
def ingest(request: Request, feed_id: uuid.UUID, body: IngestIn):
    p = _admin(request)
    denied: FeedError | None = None
    with db.tx() as conn:
        feed = _feed(conn, feed_id)
        if feed["licence_status"] != "verified":
            denied = FeedError(403, "feed_not_licensed", "This feed has no verified licence; nothing was imported")
            audit.record(conn, actor=p.actor, action="feed.ingest", resource_type="feed", resource_id=str(feed["id"]),
                         result="denied", request_id=request.state.request_id,
                         meta={"reason": "licence_" + feed["licence_status"], "items": len(body.items)})
    if denied:  # raised after commit so that the refusal stays in the audit log
        raise ApiError(denied.status, denied.code, denied.message)
    try:
        with db.tx() as conn:
            result = ingest_batch(conn, str(feed_id), body.checkpoint, body.items, p.actor)
            audit.record(conn, actor=p.actor, action="feed.ingest", resource_type="feed", resource_id=str(feed_id),
                         request_id=request.state.request_id,
                         meta={k: result[k] for k in ("inserted", "updated", "duplicates", "dead_lettered", "replayed")})
    except FeedError as exc:
        raise ApiError(exc.status, exc.code, exc.message)
    return ok(request, result, 200 if result["replayed"] else 201)


@app.get("/v1/admin/feeds/{feed_id}/runs")
def feed_runs(request: Request, feed_id: uuid.UUID):
    _admin(request)
    with db.tx() as conn:
        _feed(conn, feed_id)
        rows = db.all_rows(conn, "SELECT * FROM feed_runs WHERE feed_id=%s ORDER BY created_at DESC LIMIT 100",
                           (str(feed_id),))
    return ok(request, {"items": [jsonable(r) for r in rows]})


@app.get("/v1/admin/feeds/{feed_id}/dlq")
def feed_dlq(request: Request, feed_id: uuid.UUID):
    _admin(request)
    with db.tx() as conn:
        _feed(conn, feed_id)
        rows = db.all_rows(conn, """SELECT * FROM feed_dlq WHERE feed_id=%s AND status='open'
                ORDER BY created_at DESC LIMIT 100""", (str(feed_id),))
    return ok(request, {"items": [jsonable(r) for r in rows]})


# ---------------------------------------------------------------- internal
class MatchValue(BaseModel):
    type: Literal["ip", "domain", "url", "hash", "email"]
    value: str = Field(min_length=1, max_length=2100)


class MatchIn(BaseModel):
    values: list[MatchValue] = Field(min_length=1, max_length=50)


@app.post("/internal/v1/iocs/match")
def match(request: Request, body: MatchIn, _=rt.internal_only("url_intel", "analysis")):
    keys = []
    for v in body.values:
        try:
            keys.append((v.type, normalize(v.type, v.value)[0]))
        except InvalidIoc:
            continue
    if not keys:
        return ok(request, {"matches": []})
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT * FROM iocs WHERE status='VERIFIED'
                AND (type, normalized_value) IN (SELECT * FROM unnest(%s::text[], %s::text[]))""",
                           ([k[0] for k in keys], [k[1] for k in keys]))
    return ok(request, {"matches": [{"ioc_id": str(r["id"]), "type": r["type"], "value": r["normalized_value"],
                                     "level": r["level"], "confidence": float(r["confidence"]),
                                     "region": r["region"]} for r in rows]})


@app.post("/internal/v1/purge-org")
def purge_org(request: Request, body: dict, _=rt.internal_only("identity")):
    org = str(uuid.UUID(str(body.get("org_id"))))
    with db.tx() as conn:
        ids = [r["ioc_id"] for r in db.all_rows(conn, "SELECT ioc_id FROM ioc_reports WHERE org_id=%s", (org,))]
        n = db.execute(conn, "DELETE FROM ioc_reports WHERE org_id=%s", (org,))
        db.execute(conn, "DELETE FROM ioc_sources WHERE source_kind='report' AND source_id=%s", (org,))
        db.execute(conn, "DELETE FROM observations WHERE source_kind='report' AND source_id=%s", (org,))
        orphans = db.all_rows(conn, """SELECT * FROM iocs i WHERE i.id = ANY(%s) AND i.status='PENDING'
                AND NOT EXISTS (SELECT 1 FROM ioc_sources s WHERE s.ioc_id=i.id) FOR UPDATE""", (ids,)) if ids else []
        for row in orphans:
            new = db.one(conn, "UPDATE iocs SET status='ARCHIVED', version=version+1, updated_at=now() WHERE id=%s "
                               "RETURNING version", (row["id"],))
            db.execute(conn, """INSERT INTO review_events (id, ioc_id, reviewer, decision, reason, from_status, to_status,
                    version) VALUES (%s,%s,'system','purge_archive','Only source was a deleted organisation',
                    'PENDING','ARCHIVED',%s)""", (str(uuid.uuid4()), row["id"], new["version"]))
    return ok(request, {"deleted_reports": n, "archived_pending": len(orphans)})


@app.get("/internal/v1/stats")
def stats(request: Request, _=rt.internal_only("integrations")):
    with db.tx() as conn:
        rows = db.all_rows(conn, "SELECT status, count(*) AS n FROM iocs GROUP BY status")
    return ok(request, {r["status"]: r["n"] for r in rows} | {"as_of": datetime.now(timezone.utc).isoformat()})


__all__ = ["app", "TYPES"]


@app.get("/internal/v1/org-stats")
def org_stats(request: Request, org_id: uuid.UUID, since: datetime, _=rt.internal_only("integrations")):
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT i.status, count(*)::int AS n FROM ioc_reports r JOIN iocs i ON i.id=r.ioc_id
                WHERE r.org_id=%s AND r.created_at >= %s GROUP BY i.status""", (str(org_id), since))
    by = {r["status"]: r["n"] for r in rows}
    return ok(request, {"reports": {"total": sum(by.values()), "by_current_status": by}})
