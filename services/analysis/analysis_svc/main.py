"""Analysis service: text/URL submissions, idempotent jobs, DB-backed worker, results, history, retention."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from mtr_common import audit, db, outbox
from mtr_common.api import create_app, no_content, ok
from mtr_common.authz import OWNER_ROLES, READ_ROLES, WRITE_ROLES, Principal
from mtr_common.config import env, env_bool, env_int
from mtr_common.crypto import Sealer, keyed_hash
from mtr_common.errors import ApiError, conflict, not_found, too_many, unprocessable
from mtr_common.ratelimit import RateLimiter
from mtr_common.runtime import Runtime, decode_cursor, iso, jsonable, page_params, paged

rt = Runtime("analysis", pool_size=16)
DATA_KEY = env("MTR_DATA_KEY", required=True)
sealer = Sealer(DATA_KEY)
HASH_KEY = keyed_hash(DATA_KEY.encode(), "analysis-input-hash")
limiter = RateLimiter(rt.settings.redis_url, "ana")
LEASE_SECONDS = env_int("MTR_JOB_LEASE_SECONDS", 60)
WORKER_INTERVAL = env_int("MTR_WORKER_INTERVAL_MS", 300) / 1000
RETENTION_INTERVAL = env_int("MTR_RETENTION_INTERVAL_S", 300)
RESULT_RETENTION_DAYS = 90
ORG_RATE_PER_MIN = env_int("MTR_ANALYSIS_ORG_RATE_PER_MIN", 300)
STATE_DIR = Path(env("MTR_STATE_DIR", "/nonexistent"))
# Test-only fault injection (TC-07). Refused outside the test environment.
TEST_HOOKS = rt.settings.environment == "test" and env_bool("MTR_TEST_HOOKS", False)
TERMINAL = {"SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED"}
CONTEXTS = Literal["sms", "whatsapp", "email", "other"]
DIALECTS = Literal["msa", "gulf", "levant", "egypt", "maghreb", "iraqi", "sudan", "other"]

app = create_app("analysis", ready_checks=[limiter.ping])
audit.mount_internal(app, rt)


def _queue_stats() -> dict:
    with db.tx() as conn:
        return db.one(conn, """SELECT count(*) AS depth,
                 COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0) AS oldest
                 FROM jobs WHERE status IN ('queued','running')""")


# Queue gauges for the alert rules in infra/monitoring/alerts.yml (counts only, no tenant labels).
app.state.metrics.gauges["mtr_analysis_queue_depth"] = lambda: _queue_stats()["depth"]
app.state.metrics.gauges["mtr_analysis_queue_oldest_seconds"] = lambda: _queue_stats()["oldest"]


def now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- validation
def check_text(text: str, where: str = "text") -> str:
    stripped = text.strip()
    if not 10 <= len(stripped) <= 5000:
        raise unprocessable("invalid_length", "Text must be between 10 and 5000 characters", {"field": where})
    if any((ord(c) < 32 and c not in "\n\r\t") or ord(c) == 0x7F for c in text):
        raise unprocessable("invalid_text", "Text contains control characters", {"field": where})
    return text


def check_url(url: str) -> str:
    if len(url) > 2048:
        raise unprocessable("invalid_url", "URL is longer than 2048 characters")
    if any(ord(c) < 33 or ord(c) == 0x7F for c in url):
        raise unprocessable("invalid_url", "URL contains spaces or control characters")
    try:
        parts = urlsplit(url)
    except ValueError:
        raise unprocessable("invalid_url", "URL cannot be parsed")
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise unprocessable("invalid_url", "Only http and https URLs with a host are accepted")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise unprocessable("invalid_url", "URLs with embedded credentials are refused")
    return url


class TextIn(BaseModel):
    text: str = Field(max_length=20000)
    context: CONTEXTS = "other"
    dialect: DIALECTS | None = None
    language: Literal["ar", "en", "mixed"] | None = None


class BulkItem(TextIn):
    client_ref: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_.:-]{1,64}$")


class BulkIn(BaseModel):
    items: list[BulkItem] = Field(min_length=1, max_length=50)


class UrlIn(BaseModel):
    url: str = Field(max_length=4096)


# ---------------------------------------------------------------- helpers
def limit_org(org_id: str) -> None:
    try:
        allowed, retry = limiter.hit(f"org:{org_id}", ORG_RATE_PER_MIN, 60)
    except Exception:  # noqa: BLE001 - fail closed
        raise ApiError(503, "unavailable", "Rate limiter unavailable")
    if not allowed:
        raise too_many(retry)


_org_cache: dict[str, tuple[float, dict]] = {}


def org_info(org_id: str, request_id: str | None) -> dict:
    hit = _org_cache.get(org_id)
    if hit and time.time() - hit[0] < 60:
        return hit[1]
    data = rt.internal.json("identity", "GET", f"/internal/v1/orgs/{org_id}", request_id=request_id)
    _org_cache[org_id] = (time.time(), data)
    return data


def idem_key(request: Request) -> str:
    key = request.headers.get("Idempotency-Key")
    if not key:
        raise ApiError(400, "idempotency_key_required", "Idempotency-Key header is required for analysis jobs")
    if not 8 <= len(key) <= 200 or any(ord(c) < 33 or ord(c) > 126 for c in key):
        raise ApiError(400, "invalid_idempotency_key", "Idempotency-Key must be 8-200 visible ASCII characters")
    return key


def request_hash(kind: str, payload) -> bytes:
    return hashlib.sha256(json.dumps([kind, payload], sort_keys=True, ensure_ascii=False).encode()).digest()


def seal_input(org_id: str, sub_id: str, value: str) -> bytes:
    return sealer.seal(value.encode(), aad=f"{org_id}|{sub_id}".encode())


def open_input(org_id: str, sub_id: str, blob) -> str:
    return sealer.open(bytes(blob), aad=f"{org_id}|{sub_id}".encode()).decode()


def accepted(request: Request, data: dict, replay: bool = False) -> JSONResponse:
    return ok(request, data, status=202, headers={"Idempotent-Replayed": "true"} if replay else None)


def _replay(conn, org_id: str, kh: bytes, rh: bytes):
    row = db.one(conn, "SELECT request_hash, response FROM idempotency_keys WHERE org_id=%s AND key_hash=%s", (org_id, kh))
    if row is None:
        return None
    if bytes(row["request_hash"]) != rh:
        raise conflict("idempotency_mismatch", "This Idempotency-Key was used with a different request body")
    return row["response"]


def submit(request: Request, p: Principal, kind: str, items: list[dict]) -> JSONResponse:
    """items: [{value, meta, client_ref}] in request order. Quota is charged once per (org, Idempotency-Key)."""
    key = idem_key(request)
    org = p.org_id
    kh = keyed_hash(HASH_KEY, f"{org}|{key}")
    rh = request_hash(kind, [{"v": i["value"], "m": i["meta"], "r": i.get("client_ref")} for i in items])
    with db.tx() as conn:
        replay = _replay(conn, org, kh, rh)
    if replay is not None:
        return accepted(request, replay, replay=True)
    limit_org(org)
    info = org_info(org, request.state.request_id)
    if info.get("status") != "active":
        raise ApiError(403, "organization_inactive", "The organization is not active")
    usage = rt.internal.json("integrations", "POST", "/internal/v1/usage/consume", {
        "org_id": org, "key_id": p.key_id, "key_quota_per_day": p.quota_per_day if p.kind == "api_key" else None,
        "units": len(items), "kind": "url" if kind == "url" else ("text_bulk" if len(items) > 1 or kind == "bulk" else "text"),
        "idempotency_key": kh.hex()}, request_id=request.state.request_id)
    if not usage["allowed"]:
        raise ApiError(429, "quota_exceeded", "Daily analysis quota reached",
                       {"limit": usage["limit"], "quota": usage["quota"]}, headers={"Retry-After": str(usage["retry_after"])})
    created = now()
    raw_until = created + timedelta(days=int(info.get("retention_days") or 30))
    res_until = created + timedelta(days=RESULT_RETENTION_DAYS)
    batch_id = str(uuid.uuid4()) if kind == "bulk" else None
    out_items = []
    rows = []
    for idx, item in enumerate(items):
        sub_id, job_id = str(uuid.uuid4()), str(uuid.uuid4())
        rows.append((sub_id, job_id, idx, item))
        out_items.append({"index": idx, "client_ref": item.get("client_ref"), "analysis_id": sub_id, "job_id": job_id,
                          "status": "QUEUED"})
    response = ({"batch_id": batch_id, "count": len(items), "items": out_items} if kind == "bulk"
                else {"analysis_id": out_items[0]["analysis_id"], "job_id": out_items[0]["job_id"], "status": "QUEUED"})
    with db.tx() as conn:
        n = db.execute(conn, """INSERT INTO idempotency_keys (org_id, key_hash, request_hash, response)
                VALUES (%s,%s,%s,%s::jsonb) ON CONFLICT DO NOTHING""", (org, kh, rh, json.dumps(response)))
        if n == 0:  # a concurrent request with the same key won
            replay = _replay(conn, org, kh, rh)
            return accepted(request, replay, replay=True)
        if batch_id:
            db.execute(conn, "INSERT INTO batches (id, org_id, actor, item_count) VALUES (%s,%s,%s,%s)",
                       (batch_id, org, p.actor, len(items)))
        for sub_id, job_id, idx, item in rows:
            db.execute(conn, """INSERT INTO submissions (id, org_id, actor, kind, status, input_hash, input_sealed,
                    input_meta, batch_id, item_index, client_ref, retention_until, result_retention_until, created_at,
                    updated_at) VALUES (%s,%s,%s,%s,'QUEUED',%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s)""",
                       (sub_id, org, p.actor, "url" if kind == "url" else "text",
                        keyed_hash(HASH_KEY, item["value"]), seal_input(org, sub_id, item["value"]),
                        json.dumps(item["meta"]), batch_id, idx if batch_id else None, item.get("client_ref"),
                        raw_until, res_until, created, created))
            db.execute(conn, "INSERT INTO jobs (id, submission_id, org_id, status) VALUES (%s,%s,%s,'queued')",
                       (job_id, sub_id, org))
        audit.record(conn, actor=p.actor, action=f"analysis.submit.{kind}", resource_type="analysis",
                     resource_id=batch_id or rows[0][0], org_id=org, request_id=request.state.request_id,
                     meta={"items": len(items)})
    return accepted(request, response)


# ---------------------------------------------------------------- submit endpoints
@app.post("/v1/analyze/text")
def analyze_text(request: Request, body: TextIn):
    p = rt.auth.require(request, scope="analysis:write", roles=WRITE_ROLES)
    text = check_text(body.text)
    meta = {"context": body.context, "dialect": body.dialect, "language": body.language, "length": len(text)}
    return submit(request, p, "text", [{"value": text, "meta": meta}])


@app.post("/v1/analyze/text/bulk")
def analyze_bulk(request: Request, body: BulkIn):
    p = rt.auth.require(request, scope="analysis:write", roles=WRITE_ROLES)
    items = []
    errors = []
    for i, it in enumerate(body.items):
        try:
            text = check_text(it.text, f"items[{i}].text")
        except ApiError as exc:
            errors.append({"index": i, "code": exc.code, "message": exc.message})
            continue
        items.append({"value": text, "client_ref": it.client_ref,
                      "meta": {"context": it.context, "dialect": it.dialect, "language": it.language, "length": len(text)}})
    refs = [it.client_ref for it in body.items if it.client_ref]
    if len(refs) != len(set(refs)):
        errors.append({"index": None, "code": "duplicate_client_ref", "message": "client_ref values must be unique"})
    if errors:
        # All-or-nothing: no partial batch is created.
        raise unprocessable("invalid_items", "One or more items are invalid; nothing was created", {"items": errors})
    return submit(request, p, "bulk", items)


@app.post("/v1/analyze/url")
def analyze_url(request: Request, body: UrlIn):
    p = rt.auth.require(request, scope="analysis:write", roles=WRITE_ROLES)
    url = check_url(body.url.strip())
    return submit(request, p, "url", [{"value": url, "meta": {"length": len(url)}}])


# ---------------------------------------------------------------- read endpoints
def _result(conn, sub: dict) -> dict | None:
    if sub["kind"] == "text":
        r = db.one(conn, "SELECT * FROM text_results WHERE submission_id=%s", (sub["id"],))
        if r:
            r = jsonable(r, drop=("org_id", "submission_id"))
            r["risk_score"] = float(r["risk_score"])
            r["confidence"] = None if r["confidence"] is None else float(r["confidence"])
        return r
    r = db.one(conn, "SELECT * FROM url_results WHERE submission_id=%s", (sub["id"],))
    if r:
        r = jsonable(r, drop=("org_id", "submission_id"))
        r["score"] = None if r["score"] is None else float(r["score"])
    return r


def _view(conn, sub: dict, include_input: bool = True) -> dict:
    job = db.one(conn, "SELECT id, status, attempts, max_attempts, last_error FROM jobs WHERE submission_id=%s", (sub["id"],))
    value = None
    if include_input and sub["input_sealed"] is not None and sub["kind"] == "text":
        value = open_input(str(sub["org_id"]), str(sub["id"]), sub["input_sealed"])
    result = _result(conn, sub) if sub["deleted_at"] is None else None
    return {
        "id": str(sub["id"]), "kind": sub["kind"], "status": sub["status"], "batch_id": sub["batch_id"] and str(sub["batch_id"]),
        "item_index": sub["item_index"], "client_ref": sub["client_ref"], "created_at": iso(sub["created_at"]),
        "updated_at": iso(sub["updated_at"]), "error_code": sub["error_code"],
        "input": {**sub["input_meta"], "text": value, "retained_until": iso(sub["retention_until"]),
                  "deleted": sub["input_sealed"] is None},
        "result": result, "result_retained_until": iso(sub["result_retention_until"]), "deleted": sub["deleted_at"] is not None,
        "job": jsonable(job) if job else None,
    }


def _get_sub(conn, org_id: str, sub_id: uuid.UUID) -> dict:
    sub = db.one(conn, "SELECT * FROM submissions WHERE id=%s AND org_id=%s", (str(sub_id), org_id))
    if not sub or sub["deleted_at"] is not None:
        raise not_found()  # foreign or deleted: same answer, no existence leak
    return sub


@app.get("/v1/analyses/{analysis_id}")
def get_analysis(request: Request, analysis_id: uuid.UUID):
    p = rt.auth.require(request, scope="analysis:read", roles=READ_ROLES)
    with db.tx() as conn:
        return ok(request, _view(conn, _get_sub(conn, p.org_id, analysis_id)))


@app.get("/v1/analyses")
def list_analyses(request: Request, limit: int | None = Query(None), cursor: str | None = None,
                  kind: Literal["text", "url"] | None = None,
                  status: Literal["QUEUED", "RUNNING", "SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED"] | None = None,
                  risk_level: Literal["low", "medium", "high", "critical"] | None = None,
                  batch_id: uuid.UUID | None = None, since: datetime | None = Query(None, alias="from"),
                  until: datetime | None = Query(None, alias="to")):
    p = rt.auth.require(request, scope="analysis:read", roles=READ_ROLES)
    n = page_params(limit)
    after = decode_cursor(cursor)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT s.* FROM submissions s
                LEFT JOIN text_results t ON t.submission_id=s.id LEFT JOIN url_results u ON u.submission_id=s.id
                WHERE s.org_id=%(org)s AND s.deleted_at IS NULL
                AND (%(kind)s::text IS NULL OR s.kind=%(kind)s) AND (%(status)s::text IS NULL OR s.status=%(status)s)
                AND (%(level)s::text IS NULL OR coalesce(t.risk_level,u.risk_level)=%(level)s)
                AND (%(batch)s::uuid IS NULL OR s.batch_id=%(batch)s::uuid)
                AND (%(since)s::timestamptz IS NULL OR s.created_at >= %(since)s)
                AND (%(until)s::timestamptz IS NULL OR s.created_at < %(until)s)
                AND (%(ac)s::timestamptz IS NULL OR (s.created_at, s.id) < (%(ac)s::timestamptz, %(ai)s::uuid))
                ORDER BY s.created_at DESC, s.id DESC LIMIT %(n)s""",
                           {"org": p.org_id, "kind": kind, "status": status, "level": risk_level,
                            "batch": batch_id and str(batch_id), "since": since, "until": until,
                            "ac": after and after[0], "ai": after and after[1], "n": n + 1})
        page = paged(rows, n)
        page["items"] = [_view(conn, s, include_input=False) for s in page["items"]]
    return ok(request, page)


@app.delete("/v1/analyses/{analysis_id}")
def delete_analysis(request: Request, analysis_id: uuid.UUID):
    p = rt.auth.require(request, scope="analysis:write", roles=WRITE_ROLES)
    with db.tx() as conn:
        sub = _get_sub(conn, p.org_id, analysis_id)
        db.execute(conn, "UPDATE jobs SET status='cancelled', updated_at=now() WHERE submission_id=%s AND status='queued'",
                   (sub["id"],))
        db.execute(conn, "DELETE FROM text_results WHERE submission_id=%s", (sub["id"],))
        db.execute(conn, "DELETE FROM url_results WHERE submission_id=%s", (sub["id"],))
        db.execute(conn, """UPDATE submissions SET input_sealed=NULL, input_deleted_at=coalesce(input_deleted_at, now()),
                deleted_at=now(), status=CASE WHEN status IN ('QUEUED') THEN 'CANCELLED' ELSE status END,
                updated_at=now() WHERE id=%s""", (sub["id"],))
        audit.record(conn, actor=p.actor, action="analysis.delete", resource_type="analysis", resource_id=str(sub["id"]),
                     org_id=p.org_id, request_id=request.state.request_id)
    return no_content()


@app.get("/v1/jobs/{job_id}")
def get_job(request: Request, job_id: uuid.UUID):
    p = rt.auth.require(request, scope="analysis:read", roles=READ_ROLES)
    with db.tx() as conn:
        job = db.one(conn, """SELECT j.id, j.submission_id, j.status, j.attempts, j.max_attempts, j.last_error,
                j.created_at, j.updated_at, s.status AS analysis_status FROM jobs j JOIN submissions s ON s.id=j.submission_id
                WHERE j.id=%s AND j.org_id=%s AND s.deleted_at IS NULL""", (str(job_id), p.org_id))
    if not job:
        raise not_found()
    return ok(request, jsonable(job))


@app.post("/v1/jobs/{job_id}/cancel")
def cancel_job(request: Request, job_id: uuid.UUID):
    p = rt.auth.require(request, scope="analysis:write", roles=WRITE_ROLES)
    with db.tx() as conn:
        job = db.one(conn, "SELECT * FROM jobs WHERE id=%s AND org_id=%s FOR UPDATE", (str(job_id), p.org_id))
        if not job:
            raise not_found()
        if job["status"] != "queued":
            raise conflict("not_cancellable", "Only queued jobs can be cancelled", {"status": job["status"]})
        db.execute(conn, "UPDATE jobs SET status='cancelled', updated_at=now() WHERE id=%s", (job["id"],))
        db.execute(conn, "UPDATE submissions SET status='CANCELLED', updated_at=now() WHERE id=%s", (job["submission_id"],))
        audit.record(conn, actor=p.actor, action="job.cancel", resource_type="job", resource_id=str(job_id),
                     org_id=p.org_id, request_id=request.state.request_id)
    return ok(request, {"id": str(job_id), "status": "cancelled"})


@app.get("/v1/privacy/export")
def privacy_export(request: Request, limit: int | None = Query(None), cursor: str | None = None):
    p = rt.auth.require(request, roles=OWNER_ROLES, allow_api_key=False, require_mfa=True)
    n = page_params(limit)
    after = decode_cursor(cursor)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT * FROM submissions WHERE org_id=%s AND deleted_at IS NULL
                AND (%s::timestamptz IS NULL OR (created_at, id) < (%s::timestamptz, %s::uuid))
                ORDER BY created_at DESC, id DESC LIMIT %s""",
                           (p.org_id, after and after[0], after and after[0], after and after[1], n + 1))
        page = paged(rows, n)
        page["items"] = [_view(conn, s) for s in page["items"]]
        audit.record(conn, actor=p.actor, action="privacy.export", resource_type="organization", resource_id=p.org_id,
                     org_id=p.org_id, request_id=request.state.request_id, meta={"items": len(page["items"])})
    return ok(request, page)


# ---------------------------------------------------------------- internal
@app.get("/internal/v1/analyses/{analysis_id}/feedback-context")
def feedback_context(request: Request, analysis_id: uuid.UUID, org_id: uuid.UUID, include_text: bool = False,
                     _=rt.internal_only("ml")):
    with db.tx() as conn:
        sub = _get_sub(conn, str(org_id), analysis_id)
        if sub["kind"] != "text":
            raise unprocessable("not_text", "Feedback applies to text analyses")
        res = db.one(conn, "SELECT label, model_version FROM text_results WHERE submission_id=%s", (sub["id"],))
    text = open_input(str(org_id), str(sub["id"]), sub["input_sealed"]) if include_text and sub["input_sealed"] is not None else None
    return ok(request, {"exists": True, "label": res and res["label"], "model_version": res and res["model_version"],
                        "text": text})


@app.get("/internal/v1/stats")
def stats(request: Request, org_id: uuid.UUID, since: datetime = Query(alias="from"), until: datetime = Query(alias="to"),
          _=rt.internal_only("integrations")):
    with db.tx() as conn:
        by_status = db.all_rows(conn, """SELECT kind, status, count(*)::int AS n FROM submissions WHERE org_id=%s
                AND created_at >= %s AND created_at < %s AND deleted_at IS NULL GROUP BY kind, status ORDER BY kind, status""",
                                (str(org_id), since, until))
        by_level = db.all_rows(conn, """SELECT s.kind, coalesce(t.risk_level, u.risk_level) AS risk_level, count(*)::int AS n
                FROM submissions s LEFT JOIN text_results t ON t.submission_id=s.id LEFT JOIN url_results u ON u.submission_id=s.id
                WHERE s.org_id=%s AND s.created_at >= %s AND s.created_at < %s AND s.deleted_at IS NULL
                AND s.status IN ('SUCCEEDED','PARTIAL') GROUP BY 1, 2 ORDER BY 1, 2""", (str(org_id), since, until))
        by_label = db.all_rows(conn, """SELECT t.label, count(*)::int AS n FROM text_results t JOIN submissions s
                ON s.id=t.submission_id WHERE s.org_id=%s AND s.created_at >= %s AND s.created_at < %s AND s.deleted_at IS NULL
                GROUP BY 1 ORDER BY 1""", (str(org_id), since, until))
    return ok(request, {"by_status": by_status, "by_level": by_level, "by_label": by_label})


@app.post("/internal/v1/retention/run")
def retention_now(request: Request, _=rt.internal_only("integrations")):
    return ok(request, run_retention())


# ---------------------------------------------------------------- worker
def claim() -> dict | None:
    with db.tx() as conn:
        return db.one(conn, """UPDATE jobs SET status='running', attempts=attempts+1, updated_at=now(),
                lease_until=now() + make_interval(secs => %s)
                WHERE id = (SELECT id FROM jobs WHERE ((status='queued' AND next_run <= now())
                            OR (status='running' AND lease_until < now()))
                            ORDER BY next_run FOR UPDATE SKIP LOCKED LIMIT 1)
                RETURNING *""", (LEASE_SECONDS,))


def _finish_job(job_id, status="done", error=None) -> None:
    with db.tx() as conn:
        db.execute(conn, "UPDATE jobs SET status=%s, last_error=%s, lease_until=NULL, updated_at=now() WHERE id=%s",
                   (status, error, job_id))


def _crash_hook(sub_id: str) -> None:
    if not TEST_HOOKS:
        return
    marker = STATE_DIR / "crash_after_save"
    if marker.exists():
        marker.unlink()
        rt.log.warning("test hook: exiting after saving result", extra={"analysis_id": sub_id})
        os._exit(17)


def process(job: dict) -> None:
    with db.tx() as conn:
        sub = db.one(conn, "SELECT * FROM submissions WHERE id=%s FOR UPDATE", (job["submission_id"],))
        if sub is None or sub["status"] in TERMINAL or sub["deleted_at"] is not None:
            # Already saved by an earlier attempt (e.g. crash after commit): nothing to redo, no second result.
            db.execute(conn, "UPDATE jobs SET status=CASE WHEN status='running' THEN 'done' ELSE status END, "
                             "lease_until=NULL, updated_at=now() WHERE id=%s", (job["id"],))
            return
        if job["attempts"] > job["max_attempts"]:
            db.execute(conn, "UPDATE submissions SET status='FAILED', error_code='attempts_exhausted', updated_at=now() WHERE id=%s",
                       (sub["id"],))
            db.execute(conn, "UPDATE jobs SET status='failed', last_error='attempts_exhausted', lease_until=NULL WHERE id=%s",
                       (job["id"],))
            return
        db.execute(conn, "UPDATE submissions SET status='RUNNING', updated_at=now() WHERE id=%s", (sub["id"],))
    org, sid = str(sub["org_id"]), str(sub["id"])
    try:
        if sub["input_sealed"] is None:
            raise ApiError(410, "input_deleted", "input no longer retained")
        value = open_input(org, sid, sub["input_sealed"])
        if sub["kind"] == "text":
            res = rt.internal.json("ml", "POST", "/internal/v1/infer/text",
                                   {"text": value, "context": sub["input_meta"].get("context", "other")})
        else:
            res = rt.internal.json("url_intel", "POST", "/internal/v1/analyze", {"url": value, "org_id": org})
    except ApiError as exc:
        retryable = exc.status >= 500 or exc.status == 429
        with db.tx() as conn:
            if retryable and job["attempts"] < job["max_attempts"]:
                delay = min(60, 2 ** job["attempts"])
                db.execute(conn, """UPDATE jobs SET status='queued', last_error=%s, lease_until=NULL, updated_at=now(),
                        next_run=now() + make_interval(secs => %s) WHERE id=%s""", (exc.code, delay, job["id"]))
                db.execute(conn, "UPDATE submissions SET status='QUEUED', updated_at=now() WHERE id=%s", (sid,))
            else:
                db.execute(conn, "UPDATE jobs SET status='failed', last_error=%s, lease_until=NULL, updated_at=now() WHERE id=%s",
                           (exc.code, job["id"]))
                db.execute(conn, "UPDATE submissions SET status='FAILED', error_code=%s, updated_at=now() WHERE id=%s",
                           (exc.code, sid))
                outbox.emit(conn, "analysis.failed", org, {"analysis_id": sid, "kind": sub["kind"], "error": exc.code})
        return
    with db.tx() as conn:
        if sub["kind"] == "text":
            n = db.execute(conn, """INSERT INTO text_results (submission_id, org_id, label, labels, risk_score, risk_level,
                    confidence, model_version, rules_version, scoring_version, pattern_scores, other_scores, signals,
                    explanations, partial_reasons) VALUES (%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,
                    %s::jsonb,%s::jsonb,%s::jsonb) ON CONFLICT (submission_id) DO NOTHING""",
                           (sid, org, res["label"], json.dumps(res["probabilities"]), res["risk_score"], res["risk_level"],
                            res["confidence"], res["model_version"], res["rules_version"], res["scoring_version"],
                            json.dumps(res["pattern_scores"]), json.dumps(res["other_scores"]), json.dumps(res["signals"]),
                            json.dumps(res["explanations"], ensure_ascii=False), json.dumps(res["partial_reasons"])))
            level, label = res["risk_level"], res["label"]
        else:
            details = {k: res.get(k) for k in ("host", "host_unicode", "registrable_domain_unicode", "public_suffix",
                                                 "psl_version", "network", "assessment", "note")}
            n = db.execute(conn, """INSERT INTO url_results (submission_id, org_id, normalized_domain, display_url, signals,
                    source_status, score, risk_level, version, partial_reasons, details)
                    VALUES (%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s,%s,%s,%s::jsonb,%s::jsonb)
                    ON CONFLICT (submission_id) DO NOTHING""",
                           (sid, org, res.get("registrable_domain"), res.get("display_url"),
                            json.dumps(res["signals"], ensure_ascii=False), json.dumps(res["sources"]), res.get("score"),
                            res.get("risk_level"), res["version"], json.dumps(res.get("partial_reasons", [])),
                            json.dumps(details, ensure_ascii=False)))
            level, label = res.get("risk_level"), None
        db.execute(conn, "UPDATE submissions SET status=%s, updated_at=now() WHERE id=%s", (res["status"], sid))
        if n == 1:
            outbox.emit(conn, "analysis.completed", org, {"analysis_id": sid, "kind": sub["kind"], "status": res["status"],
                                                          "risk_level": level, "label": label,
                                                          "batch_id": sub["batch_id"] and str(sub["batch_id"])})
    _crash_hook(sid)
    _finish_job(job["id"])


def run_retention() -> dict:
    with db.tx() as conn:
        raw = db.execute(conn, """UPDATE submissions SET input_sealed=NULL, input_deleted_at=now(), updated_at=now()
                WHERE input_sealed IS NOT NULL AND retention_until < now()""")
        expired = db.all_rows(conn, """SELECT id FROM submissions WHERE deleted_at IS NULL AND result_retention_until < now()
                FOR UPDATE SKIP LOCKED""")
        ids = [r["id"] for r in expired]
        if ids:
            db.execute(conn, "DELETE FROM text_results WHERE submission_id = ANY(%s)", (ids,))
            db.execute(conn, "DELETE FROM url_results WHERE submission_id = ANY(%s)", (ids,))
            db.execute(conn, "UPDATE submissions SET deleted_at=now(), input_sealed=NULL WHERE id = ANY(%s)", (ids,))
        idem = db.execute(conn, "DELETE FROM idempotency_keys WHERE created_at < now() - interval '7 days'")
        if raw or ids or idem:
            audit.record(conn, actor="system:retention", action="retention.run", resource_type="submissions",
                         resource_id=None, meta={"raw_inputs_deleted": raw, "results_deleted": len(ids), "idempotency_keys": idem})
    return {"raw_inputs_deleted": raw, "results_deleted": len(ids), "idempotency_keys_deleted": idem}


class Worker:
    def __init__(self, retention: bool = False):
        self._stop = threading.Event()
        self.retention = retention

    def start(self):
        threading.Thread(target=self._jobs, name="analysis-worker", daemon=True).start()
        if self.retention:
            threading.Thread(target=self._retention, name="analysis-retention", daemon=True).start()

    def _jobs(self):
        while not self._stop.is_set():
            try:
                job = claim()
                if job:
                    process(job)
                    continue
            except Exception:  # noqa: BLE001
                rt.log.exception("worker iteration failed")
            self._stop.wait(WORKER_INTERVAL)

    def _retention(self):
        while not self._stop.wait(RETENTION_INTERVAL):
            try:
                run_retention()
            except Exception:  # noqa: BLE001
                rt.log.exception("retention failed")


@app.on_event("startup")
def _start():
    if env_bool("MTR_RUN_WORKERS", True):
        for i in range(env_int("MTR_WORKER_THREADS", 2)):
            Worker(retention=i == 0).start()
        if rt.internal:
            outbox.OutboxDispatcher("analysis", rt.internal).start()


# ---------------------------------------------------------------- dashboard stats + org purge (internal)
@app.get("/internal/v1/org-stats")
def org_stats(request: Request, org_id: uuid.UUID, since: datetime, _=rt.internal_only("integrations")):
    org = str(org_id)
    with db.tx() as conn:
        by_status = db.all_rows(conn, """SELECT kind, status, count(*)::int AS n FROM submissions
                WHERE org_id=%s AND created_at >= %s AND deleted_at IS NULL GROUP BY kind, status""", (org, since))
        text_levels = db.all_rows(conn, """SELECT t.risk_level AS level, count(*)::int AS n FROM text_results t
                JOIN submissions s ON s.id=t.submission_id WHERE t.org_id=%s AND s.created_at >= %s
                AND s.deleted_at IS NULL GROUP BY t.risk_level""", (org, since))
        text_labels = db.all_rows(conn, """SELECT coalesce(t.label, 'unlabelled') AS label, count(*)::int AS n
                FROM text_results t JOIN submissions s ON s.id=t.submission_id WHERE t.org_id=%s
                AND s.created_at >= %s AND s.deleted_at IS NULL GROUP BY 1""", (org, since))
        url_levels = db.all_rows(conn, """SELECT coalesce(u.risk_level, 'unknown') AS level, count(*)::int AS n
                FROM url_results u JOIN submissions s ON s.id=u.submission_id WHERE u.org_id=%s
                AND s.created_at >= %s AND s.deleted_at IS NULL GROUP BY 1""", (org, since))
    out = {"text": {"total": 0, "by_status": {}, "by_risk_level": {r["level"]: r["n"] for r in text_levels},
                    "by_label": {r["label"]: r["n"] for r in text_labels}},
           "url": {"total": 0, "by_status": {}, "by_risk_level": {r["level"]: r["n"] for r in url_levels}}}
    for r in by_status:
        out[r["kind"]]["total"] += r["n"]
        out[r["kind"]]["by_status"][r["status"]] = r["n"]
    return ok(request, out)


@app.post("/internal/v1/purge-org")
def purge_org(request: Request, body: dict, _=rt.internal_only("identity")):
    org = str(uuid.UUID(str(body.get("org_id"))))
    with db.tx() as conn:
        n = db.execute(conn, "DELETE FROM submissions WHERE org_id=%s", (org,))  # results + jobs cascade
        db.execute(conn, "DELETE FROM batches WHERE org_id=%s", (org,))
        db.execute(conn, "DELETE FROM idempotency_keys WHERE org_id=%s", (org,))
    return ok(request, {"deleted_submissions": n})
