"""URL intelligence: local normalisation and look-alike analysis, licensed enrichment adapters, reviewed
reference domains (four-eyes), per-organisation reputation cache. The submitted URL is never fetched."""
from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Literal

import redis
from fastapi import Query, Request
from pydantic import BaseModel, Field, field_validator

from mtr_common import audit, db
from mtr_common.api import create_app, ok
from mtr_common.authz import READ_ROLES
from mtr_common.config import ConfigError, env
from mtr_common.egress import EgressPolicy
from mtr_common.errors import ApiError, conflict, not_found, unprocessable
from mtr_common.runtime import Runtime, decode_cursor, jsonable, page_params, paged

from . import lookalike, psl, scoring
from .adapters import AdapterSet, source
from .local import UrlRejected, parse

rt = Runtime("url_intel")
app = create_app("url_intel")
audit.mount_internal(app, rt)
CACHE_HOURS = 24


def _adapter_config() -> dict:
    raw = env("MTR_URL_ADAPTERS", "") or ""
    if not raw:
        return {}
    try:
        cfg = json.loads(raw)
    except json.JSONDecodeError:
        raise ConfigError("MTR_URL_ADAPTERS is not valid JSON")
    for kind, item in cfg.items():
        if not isinstance(item, dict) or not str(item.get("endpoint", "")).startswith(("https://", "http://")):
            raise ConfigError(f"adapter {kind} needs an endpoint")
        if rt.settings.is_prod and not str(item["endpoint"]).startswith("https://"):
            raise ConfigError("adapters must use https in prod")
    return cfg


_redis = redis.Redis.from_url(rt.settings.redis_url, socket_timeout=1, socket_connect_timeout=1)


def _cooldown_get(kind: str):
    try:
        ttl = _redis.ttl(f"uin:cooldown:{kind}")
        return ttl if ttl and ttl > 0 else None
    except redis.RedisError:
        return None


def _cooldown_set(kind: str, seconds: int) -> None:
    try:
        _redis.set(f"uin:cooldown:{kind}", "1", ex=seconds)
    except redis.RedisError:
        pass


POLICY = EgressPolicy(rt.settings.egress_allow_cidrs, rt.settings.egress_allow_http)
ADAPTERS = AdapterSet(_adapter_config(), POLICY, _cooldown_get, _cooldown_set)


class _RefCache:
    lock = threading.Lock()
    rows: list[dict] = []
    loaded = 0.0


def references(force: bool = False) -> list[dict]:
    with _RefCache.lock:
        if force or time.monotonic() - _RefCache.loaded > 30:
            with db.tx() as conn:
                _RefCache.rows = db.all_rows(conn, """SELECT official_domain, label_unicode, entity, region
                        FROM reference_domains WHERE status='active'""")
            _RefCache.loaded = time.monotonic()
        return list(_RefCache.rows)


@app.on_event("startup")
def _startup():
    lst = psl.load()  # refuses to start if the pinned list was altered
    rt.log.info("public suffix list loaded", extra={"psl_version": lst.version})


# ---------------------------------------------------------------- analysis
class AnalyzeIn(BaseModel):
    url: str = Field(max_length=4096)
    org_id: uuid.UUID


def _ioc_source(p) -> dict:
    values = [{"type": "domain", "value": p.registrable_ascii}]
    if p.host_ascii != p.registrable_ascii:
        values.append({"type": "domain", "value": p.host_ascii})
    try:
        res = rt.internal.json("threat_intel", "POST", "/internal/v1/iocs/match", {"values": values})
    except ApiError:
        return source("ioc", "unavailable", reason="ioc_service_unavailable")
    except Exception:  # noqa: BLE001 - connection errors before an HTTP status exists
        return source("ioc", "unavailable", reason="ioc_service_unavailable")
    return source("ioc", "available", data={"matches": res.get("matches", [])[:10]})


def analyze(url: str, org_id: str) -> dict:
    p = parse(url)
    matches = {"official": None, "matches": []}
    if p.registrable_ascii:
        matches = lookalike.compare(p.host_unicode, p.registrable_ascii, p.registrable_unicode, references())
    if p.network_allowed:
        sources = ADAPTERS.lookup(p.host_ascii, p.registrable_ascii) + [_ioc_source(p)]
    else:
        sources = [source(k, "not_applicable", reason=p.network_block_reason)
                   for k in ("dns", "rdap", "cert", "reputation", "ioc")]
    signals = p.signals + scoring.lookalike_signals(matches) + scoring.source_signals(sources)
    score = scoring.combine(signals)
    unavailable = [s for s in sources if s["status"] == "unavailable"]
    status = "PARTIAL" if unavailable else "SUCCEEDED"
    result = {
        "status": status, "version": scoring.VERSION, "psl_version": psl.load().version,
        "display_url": p.display_url, "host": p.host_ascii, "host_unicode": p.host_unicode,
        "registrable_domain": p.registrable_ascii, "registrable_domain_unicode": p.registrable_unicode,
        "public_suffix": p.public_suffix,
        "network": {"performed": p.network_allowed,
                    "reason": None if p.network_allowed else p.network_block_reason,
                    "submitted_url_fetched": False},
        "signals": signals, "sources": sources, "score": score, "risk_level": scoring.level(score),
        "assessment": "indicators_only", "note": scoring.NOTE,
        "partial_reasons": [f"{s['name']}:{s.get('reason', 'unavailable')}" for s in unavailable],
    }
    if p.network_allowed and p.registrable_ascii:
        now = datetime.now(timezone.utc)
        with db.tx() as conn:
            db.execute(conn, """INSERT INTO domain_reputation (org_id, domain, sources, score, risk_level, version,
                    checked_at, expires_at) VALUES (%s,%s,%s::jsonb,%s,%s,%s,%s,%s)
                    ON CONFLICT (org_id, domain) DO UPDATE SET sources=EXCLUDED.sources, score=EXCLUDED.score,
                    risk_level=EXCLUDED.risk_level, version=EXCLUDED.version, checked_at=EXCLUDED.checked_at,
                    expires_at=EXCLUDED.expires_at""",
                       (org_id, p.registrable_ascii, json.dumps(sources), score, result["risk_level"], scoring.VERSION,
                        now, now + timedelta(hours=CACHE_HOURS)))
    rt.log.info("url analysed", extra={"domain": p.registrable_ascii or "-", "status": status,
                                       "risk_level": result["risk_level"]})
    return result


@app.post("/internal/v1/analyze")
def internal_analyze(request: Request, body: AnalyzeIn, _=rt.internal_only("analysis")):
    try:
        return ok(request, analyze(body.url, str(body.org_id)))
    except UrlRejected as exc:
        raise unprocessable(exc.code, exc.message)


@app.post("/internal/v1/purge-org")
def purge_org(request: Request, body: dict, _=rt.internal_only("identity", "analysis")):
    org = str(uuid.UUID(str(body.get("org_id"))))
    with db.tx() as conn:
        n = db.execute(conn, "DELETE FROM domain_reputation WHERE org_id=%s", (org,))
    return ok(request, {"deleted": n})


@app.get("/v1/analyze/url/reputation")
def reputation(request: Request, url: str | None = Query(default=None, max_length=2048),
               domain: str | None = Query(default=None, max_length=253)):
    p = rt.auth.require(request, scope="analysis:read", roles=READ_ROLES)
    if bool(url) == bool(domain):
        raise unprocessable("invalid_request", "Give exactly one of url or domain")
    try:
        parsed = parse(url if url else f"https://{domain}/")
    except UrlRejected as exc:
        raise unprocessable(exc.code, exc.message)
    if not parsed.registrable_ascii:
        return ok(request, {"domain": parsed.host_ascii, "verdict": "unknown", "cache": "not_applicable",
                            "sources": [], "note": scoring.NOTE})
    with db.tx() as conn:
        row = db.one(conn, """SELECT * FROM domain_reputation WHERE org_id=%s AND domain=%s AND expires_at > now()""",
                     (p.org_id, parsed.registrable_ascii))
    if not row:
        return ok(request, {"domain": parsed.registrable_ascii, "domain_unicode": parsed.registrable_unicode,
                            "verdict": "unknown", "cache": "miss", "sources": [], "note": scoring.NOTE})
    rep = next((s for s in row["sources"] if s["name"] == "reputation"), None)
    verdict = rep["data"]["verdict"] if rep and rep["status"] == "available" else "unknown"
    return ok(request, {"domain": row["domain"], "domain_unicode": parsed.registrable_unicode, "verdict": verdict,
                        "cache": "hit", "score": float(row["score"]) if row["score"] is not None else None,
                        "risk_level": row["risk_level"], "version": row["version"],
                        "checked_at": row["checked_at"].isoformat(), "expires_at": row["expires_at"].isoformat(),
                        "sources": [{k: s.get(k) for k in ("name", "status", "checked_at", "reason", "licence",
                                                          "fixture") if s.get(k) is not None} for s in row["sources"]],
                        "note": scoring.NOTE})


@app.get("/v1/analyze/url/sources")
def sources_info(request: Request):
    rt.auth.require(request, scope="analysis:read", roles=READ_ROLES)
    return ok(request, {"adapters": ADAPTERS.describe(), "psl_version": psl.load().version,
                        "score_version": scoring.VERSION})


# ---------------------------------------------------------------- reference domains (four-eyes)
class RefIn(BaseModel):
    official_domain: str = Field(min_length=4, max_length=253)
    entity: str = Field(min_length=2, max_length=120)
    region: str = Field(pattern=r"^([A-Z]{2}|GLOBAL)$")
    source_url: str | None = Field(default=None, max_length=500)
    source_note: str = Field(min_length=5, max_length=500)
    verified_at: date

    @field_validator("source_url")
    @classmethod
    def _https(cls, v):
        if v is not None and not v.startswith("https://"):
            raise ValueError("source_url must be an https link")
        return v

    @field_validator("verified_at")
    @classmethod
    def _not_future(cls, v):
        if v > date.today():
            raise ValueError("verified_at cannot be in the future")
        return v


class RefPatch(BaseModel):
    entity: str | None = Field(default=None, min_length=2, max_length=120)
    region: str | None = Field(default=None, pattern=r"^([A-Z]{2}|GLOBAL)$")
    source_url: str | None = Field(default=None, max_length=500)
    source_note: str = Field(min_length=5, max_length=500)
    verified_at: date


class ReviewIn(BaseModel):
    decision: Literal["approve", "reject"]
    note: str | None = Field(default=None, max_length=500)


class RetireIn(BaseModel):
    source_note: str = Field(min_length=5, max_length=500)


def _canonical_domain(value: str) -> tuple[str, str]:
    try:
        parsed = parse(f"https://{value.strip()}/")
    except UrlRejected as exc:
        raise unprocessable("invalid_domain", exc.message)
    if parsed.ip is not None or not parsed.registrable_ascii or parsed.registrable_ascii != parsed.host_ascii:
        raise unprocessable("invalid_domain", "Give a registrable domain such as name.example, without subdomains")
    return parsed.registrable_ascii, parsed.registrable_unicode.split(".")[0]


def _revision_view(r: dict) -> dict:
    return jsonable(r)


@app.get("/v1/reference-domains")
def list_refs(request: Request, status: Literal["pending", "active", "rejected", "retired"] | None = None,
              limit: int | None = None, cursor: str | None = None):
    p = rt.auth.require(request, scope="intel:read", roles=READ_ROLES, org=False)
    n = page_params(limit)
    if status in ("pending", "rejected") and not p.has_platform_role("intel_reviewer"):
        raise ApiError(403, "platform_role_required", "Only reviewers can see unreviewed entries")
    where, params = ["status = %s"], [status or "active"]
    cur = decode_cursor(cursor)
    if cur:
        where.append("(created_at, id) < (%s, %s)")
        params += list(cur)
    with db.tx() as conn:
        rows = db.all_rows(conn, f"""SELECT * FROM reference_domains WHERE {' AND '.join(where)}
                ORDER BY created_at DESC, id DESC LIMIT %s""", tuple(params + [n + 1]))
    page = paged(rows, n)
    page["items"] = [jsonable(r) for r in page["items"]]
    return ok(request, page)


def _reviewer(request: Request):
    return rt.auth.require(request, org=False, allow_api_key=False, platform_role="intel_reviewer")


@app.post("/v1/reference-domains")
def propose_ref(request: Request, body: RefIn):
    p = _reviewer(request)
    domain, label_u = _canonical_domain(body.official_domain)
    did, rid = str(uuid.uuid4()), str(uuid.uuid4())
    payload = body.model_dump(mode="json") | {"official_domain": domain, "label_unicode": label_u}
    with db.tx() as conn:
        if db.one(conn, "SELECT 1 FROM reference_domains WHERE official_domain=%s AND status IN ('active','pending')",
                  (domain,)):
            raise conflict("reference_exists", "This domain is already listed or awaiting review")
        db.execute(conn, """INSERT INTO reference_domains (id, official_domain, label_unicode, entity, region, source_url,
                source_note, verified_at, status, revision) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'pending',0)""",
                   (did, domain, label_u, body.entity, body.region, body.source_url, body.source_note, body.verified_at))
        db.execute(conn, """INSERT INTO reference_domain_revisions (id, domain_id, revision, action, payload, status,
                proposed_by) VALUES (%s,%s,1,'create',%s::jsonb,'pending',%s)""",
                   (rid, did, json.dumps(payload, ensure_ascii=False), p.actor))
        audit.record(conn, actor=p.actor, action="reference_domain.propose", resource_type="reference_domain",
                     resource_id=did, request_id=request.state.request_id, meta={"domain": domain, "revision": 1})
    return ok(request, {"id": did, "revision_id": rid, "status": "pending", "official_domain": domain}, 201)


def _propose_change(request: Request, domain_id: uuid.UUID, action: str, payload: dict) -> dict:
    p = _reviewer(request)
    with db.tx() as conn:
        row = db.one(conn, "SELECT * FROM reference_domains WHERE id=%s FOR UPDATE", (str(domain_id),))
        if not row:
            raise not_found("Reference domain not found")
        if row["status"] != "active":
            raise conflict("not_active", "Only active entries can be changed")
        if db.one(conn, "SELECT 1 FROM reference_domain_revisions WHERE domain_id=%s AND status='pending'", (row["id"],)):
            raise conflict("revision_pending", "A change for this entry is already awaiting review")
        last = db.one(conn, "SELECT max(revision) AS r FROM reference_domain_revisions WHERE domain_id=%s",
                      (row["id"],))["r"]
        rid = str(uuid.uuid4())
        db.execute(conn, """INSERT INTO reference_domain_revisions (id, domain_id, revision, action, payload, status,
                proposed_by) VALUES (%s,%s,%s,%s,%s::jsonb,'pending',%s)""",
                   (rid, row["id"], last + 1, action, json.dumps(payload, ensure_ascii=False), p.actor))
        audit.record(conn, actor=p.actor, action=f"reference_domain.propose_{action}", resource_type="reference_domain",
                     resource_id=str(row["id"]), request_id=request.state.request_id, meta={"revision": last + 1})
    return {"id": str(domain_id), "revision_id": rid, "revision": last + 1, "status": "pending"}


@app.patch("/v1/reference-domains/{domain_id}")
def change_ref(request: Request, domain_id: uuid.UUID, body: RefPatch):
    payload = {k: v for k, v in body.model_dump(mode="json").items() if v is not None}
    return ok(request, _propose_change(request, domain_id, "update", payload), 202)


@app.post("/v1/reference-domains/{domain_id}/retire")
def retire_ref(request: Request, domain_id: uuid.UUID, body: RetireIn):
    return ok(request, _propose_change(request, domain_id, "retire", body.model_dump()), 202)


@app.get("/v1/reference-domains/review-queue")
def review_queue(request: Request):
    _reviewer(request)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT r.*, d.official_domain FROM reference_domain_revisions r
                JOIN reference_domains d ON d.id = r.domain_id WHERE r.status='pending' ORDER BY r.proposed_at LIMIT 100""")
    return ok(request, {"items": [_revision_view(r) for r in rows]})


@app.post("/v1/reference-domains/revisions/{revision_id}/review")
def review_revision(request: Request, revision_id: uuid.UUID, body: ReviewIn):
    p = _reviewer(request)
    with db.tx() as conn:
        rev = db.one(conn, "SELECT * FROM reference_domain_revisions WHERE id=%s FOR UPDATE", (str(revision_id),))
        if not rev:
            raise not_found("Revision not found")
        if rev["status"] != "pending":
            raise conflict("already_reviewed", "This revision was already reviewed")
        if rev["proposed_by"] == p.actor:
            self_review = True
            audit.record(conn, actor=p.actor, action="reference_domain.review", resource_type="reference_domain",
                         resource_id=str(rev["domain_id"]), result="denied", request_id=request.state.request_id,
                         meta={"reason": "self_review"})
        else:
            self_review = False
    if self_review:  # raised after the commit so that the denial stays in the audit log
        raise ApiError(403, "self_review_forbidden", "A second reviewer must approve this change")
    with db.tx() as conn:
        rev = db.one(conn, "SELECT * FROM reference_domain_revisions WHERE id=%s FOR UPDATE", (str(revision_id),))
        if rev["status"] != "pending":
            raise conflict("already_reviewed", "This revision was already reviewed")
        row = db.one(conn, "SELECT * FROM reference_domains WHERE id=%s FOR UPDATE", (rev["domain_id"],))
        new_status = "approved" if body.decision == "approve" else "rejected"
        db.execute(conn, """UPDATE reference_domain_revisions SET status=%s, reviewed_by=%s, reviewed_at=now(),
                review_note=%s WHERE id=%s""", (new_status, p.actor, body.note, rev["id"]))
        pl = rev["payload"]
        if rev["action"] == "create":
            if body.decision == "approve":
                if db.one(conn, "SELECT 1 FROM reference_domains WHERE official_domain=%s AND status='active'",
                          (row["official_domain"],)):
                    raise conflict("reference_exists", "This domain is already active")
                db.execute(conn, "UPDATE reference_domains SET status='active', revision=%s, updated_at=now() WHERE id=%s",
                           (rev["revision"], row["id"]))
            else:
                db.execute(conn, "UPDATE reference_domains SET status='rejected', updated_at=now() WHERE id=%s",
                           (row["id"],))
        elif body.decision == "approve" and rev["action"] == "update":
            db.execute(conn, """UPDATE reference_domains SET entity=coalesce(%s, entity), region=coalesce(%s, region),
                    source_url=coalesce(%s, source_url), source_note=%s, verified_at=%s, revision=%s, updated_at=now()
                    WHERE id=%s""", (pl.get("entity"), pl.get("region"), pl.get("source_url"), pl["source_note"],
                                     pl["verified_at"], rev["revision"], row["id"]))
        elif body.decision == "approve" and rev["action"] == "retire":
            db.execute(conn, "UPDATE reference_domains SET status='retired', revision=%s, updated_at=now() WHERE id=%s",
                       (rev["revision"], row["id"]))
        audit.record(conn, actor=p.actor, action="reference_domain.review", resource_type="reference_domain",
                     resource_id=str(row["id"]), request_id=request.state.request_id,
                     meta={"revision": rev["revision"], "action": rev["action"], "decision": body.decision})
    references(force=True)
    return ok(request, {"revision_id": str(revision_id), "status": new_status})


@app.get("/v1/reference-domains/{domain_id}/history")
def ref_history(request: Request, domain_id: uuid.UUID):
    _reviewer(request)
    with db.tx() as conn:
        if not db.one(conn, "SELECT 1 FROM reference_domains WHERE id=%s", (str(domain_id),)):
            raise not_found("Reference domain not found")
        rows = db.all_rows(conn, "SELECT * FROM reference_domain_revisions WHERE domain_id=%s ORDER BY revision",
                           (str(domain_id),))
    return ok(request, {"items": [_revision_view(r) for r in rows]})
