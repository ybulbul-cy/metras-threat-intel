"""Compliance self-assessment: versioned catalogues (pinned by hash), assessments DRAFT→IN_PROGRESS→COMPLETED,
private encrypted evidence with temporary signed links, immutable report versions.

This is a self-assessment tool. It never claims certification or government approval.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from fastapi import Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from pydantic import BaseModel, Field

from mtr_common import audit, db, outbox
from mtr_common.api import create_app, ok
from mtr_common.authz import READ_ROLES, WRITE_ROLES
from mtr_common.config import ConfigError, env, env_bool
from mtr_common.errors import ApiError, conflict, not_found, unprocessable
from mtr_common.runtime import Runtime, jsonable, page_params

from .catalogue import CatalogueError, canonical, validate
from .evidence import MAX_BYTES, EvidenceError, Links, Scanner, Store, check_content, clean_filename

rt = Runtime("compliance")
app = create_app("compliance", body_limits={"/v1/compliance/assessments/": MAX_BYTES + 65536})
audit.mount_internal(app, rt)
STATE = Path(env("MTR_STATE_DIR") or "var/state/compliance")
if not rt.settings.data_key_b64 or not env("MTR_LINK_SIGNING_KEY"):
    raise ConfigError("compliance needs MTR_DATA_KEY and MTR_LINK_SIGNING_KEY")
STORE = Store(STATE / "evidence", rt.settings.data_key_b64)
LINKS = Links(env("MTR_LINK_SIGNING_KEY"))
try:
    SCANNER = Scanner(env("MTR_EVIDENCE_SCAN"), prod=rt.settings.is_prod)
except ValueError as exc:
    raise ConfigError(str(exc))
STATUS_VALUE = {"compliant": 1.0, "partial": 0.5, "non_compliant": 0.0}
DISCLAIMER_EN = ("Self-assessment based on the answers and evidence your organisation supplied. It is not a "
                 "certification, audit opinion or approval by any authority.")
DISCLAIMER_AR = ("تقييم ذاتي مبني على الإجابات والأدلة التي قدمتها مؤسستك، وليس شهادة أو رأي تدقيق أو اعتماداً من "
                 "أي جهة رسمية.")


@app.on_event("startup")
def _start():
    if env_bool("MTR_RUN_WORKERS", True) and rt.internal:
        outbox.OutboxDispatcher("compliance", rt.internal).start()


def _err(exc):
    return ApiError(exc.status, exc.code, exc.message) if isinstance(exc, EvidenceError) else \
        unprocessable(exc.code, exc.message)


# ---------------------------------------------------------------- catalogue admin (FR-20 mechanics)
class FrameworkIn(BaseModel):
    code: str = Field(pattern=r"^[A-Z0-9][A-Z0-9-]{1,40}$")
    version: str = Field(pattern=r"^[0-9A-Za-z.-]{1,30}$")
    title_ar: str = Field(min_length=3, max_length=200)
    title_en: str = Field(min_length=3, max_length=200)
    published_at: str
    source_url: str | None = Field(default=None, max_length=500, pattern=r"^https://")
    licence: str = Field(min_length=3, max_length=300)
    is_demo: bool = False
    content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    controls: list[dict] = Field(min_length=1, max_length=500)


class LicenceIn(BaseModel):
    status: Literal["verified", "revoked"]
    note: str = Field(min_length=5, max_length=500)


def _admin(request: Request):
    return rt.auth.require(request, org=False, allow_api_key=False, platform_role="platform_admin")


def _fw_view(r: dict) -> dict:
    return jsonable(r)


@app.post("/v1/admin/frameworks")
def import_framework(request: Request, body: FrameworkIn):
    p = _admin(request)
    try:
        checked = validate(body.model_dump(), prod=rt.settings.is_prod)
    except CatalogueError as exc:
        raise _err(exc)
    fid = str(uuid.uuid4())
    with db.tx() as conn:
        existing = db.one(conn, "SELECT id, content_hash FROM frameworks WHERE code=%s AND version=%s",
                          (body.code, body.version))
        if existing:
            if existing["content_hash"] == checked["content_hash"]:
                raise conflict("framework_exists", "This version is already imported",
                               {"framework_id": str(existing["id"])})
            raise conflict("version_text_changed", "A different text was already imported under this version; "
                                                   "import it as a new version instead")
        row = db.one(conn, """INSERT INTO frameworks (id, code, version, title_ar, title_en, published_at, source_url,
                licence, licence_status, content_hash, is_demo, imported_by) VALUES
                (%s,%s,%s,%s,%s,%s,%s,%s,'unverified',%s,%s,%s) RETURNING *""",
                     (fid, body.code, body.version, body.title_ar, body.title_en, checked["published_at"],
                      body.source_url, body.licence, checked["content_hash"], body.is_demo, p.actor))
        for pos, c in enumerate(checked["controls"]):
            db.execute(conn, """INSERT INTO controls (id, framework_id, control_code, domain, question_ar, question_en,
                    guidance_ar, guidance_en, weight, position) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                       (str(uuid.uuid4()), fid, c["control_code"], c["domain"], c["question_ar"], c["question_en"],
                        c["guidance_ar"], c["guidance_en"], c["weight"], pos))
        audit.record(conn, actor=p.actor, action="framework.import", resource_type="framework", resource_id=fid,
                     request_id=request.state.request_id,
                     meta={"code": body.code, "version": body.version, "hash": checked["content_hash"],
                           "controls": len(checked["controls"]), "demo": body.is_demo})
    return ok(request, _fw_view(row) | {"controls": len(checked["controls"])}, 201)


@app.get("/v1/admin/frameworks")
def admin_frameworks(request: Request):
    _admin(request)
    with db.tx() as conn:
        rows = db.all_rows(conn, "SELECT * FROM frameworks ORDER BY code, created_at")
    return ok(request, {"items": [_fw_view(r) for r in rows]})


@app.post("/v1/admin/frameworks/{framework_id}/licence")
def framework_licence(request: Request, framework_id: uuid.UUID, body: LicenceIn):
    p = _admin(request)
    with db.tx() as conn:
        fw = db.one(conn, "SELECT * FROM frameworks WHERE id=%s FOR UPDATE", (str(framework_id),))
        if not fw:
            raise not_found("Framework not found")
        row = db.one(conn, """UPDATE frameworks SET licence_status=%s, licence_checked_by=%s, licence_checked_at=now()
                WHERE id=%s RETURNING *""", (body.status, p.actor, fw["id"]))
        audit.record(conn, actor=p.actor, action="framework.licence", resource_type="framework",
                     resource_id=str(fw["id"]), request_id=request.state.request_id,
                     meta={"from": fw["licence_status"], "to": body.status, "note": body.note})
    return ok(request, _fw_view(row))


@app.post("/v1/admin/frameworks/{framework_id}/retire")
def retire_framework(request: Request, framework_id: uuid.UUID):
    p = _admin(request)
    with db.tx() as conn:
        row = db.one(conn, "UPDATE frameworks SET status='retired' WHERE id=%s RETURNING *", (str(framework_id),))
        if not row:
            raise not_found("Framework not found")
        audit.record(conn, actor=p.actor, action="framework.retire", resource_type="framework",
                     resource_id=str(row["id"]), request_id=request.state.request_id)
    return ok(request, _fw_view(row))


# ---------------------------------------------------------------- catalogue for organisations
def _public_fw(r: dict) -> dict:
    return {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in r.items()
            if k in ("id", "code", "version", "title_ar", "title_en", "published_at", "source_url", "licence",
                     "content_hash", "is_demo")} | {"id": str(r["id"])}


@app.get("/v1/compliance/frameworks")
def list_frameworks(request: Request):
    rt.auth.require(request, scope="compliance:read", roles=READ_ROLES)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT * FROM frameworks WHERE status='active' AND licence_status='verified'
                ORDER BY code, published_at DESC""")
    return ok(request, {"items": [_public_fw(r) for r in rows]})


def _controls(conn, framework_id) -> list[dict]:
    return db.all_rows(conn, "SELECT * FROM controls WHERE framework_id=%s ORDER BY position", (framework_id,))


def _control_view(c: dict) -> dict:
    return {"control_code": c["control_code"], "domain": c["domain"], "question_ar": c["question_ar"],
            "question_en": c["question_en"], "guidance_ar": c["guidance_ar"], "guidance_en": c["guidance_en"],
            "weight": float(c["weight"])}


@app.get("/v1/compliance/frameworks/{framework_id}")
def get_framework(request: Request, framework_id: uuid.UUID):
    rt.auth.require(request, scope="compliance:read", roles=READ_ROLES)
    with db.tx() as conn:
        fw = db.one(conn, "SELECT * FROM frameworks WHERE id=%s AND licence_status='verified'", (str(framework_id),))
        if not fw:
            raise not_found("Framework not found")
        ctrls = _controls(conn, fw["id"])
    return ok(request, _public_fw(fw) | {"status": fw["status"], "controls": [_control_view(c) for c in ctrls]})


# ---------------------------------------------------------------- assessments (FR-21)
class AssessmentIn(BaseModel):
    framework_id: uuid.UUID
    title: str = Field(min_length=3, max_length=120)


class AnswerIn(BaseModel):
    control_code: str = Field(min_length=1, max_length=31)
    status: Literal["compliant", "partial", "non_compliant", "not_applicable"]
    comment: str | None = Field(default=None, max_length=2000)
    evidence_ids: list[uuid.UUID] = Field(default_factory=list, max_length=10)


class AnswersIn(BaseModel):
    answers: list[AnswerIn] = Field(min_length=1, max_length=200)
    expected_version: int | None = Field(default=None, ge=1)


class CompleteIn(BaseModel):
    expected_version: int = Field(ge=1)


def _assessment(conn, aid, org_id, lock=False) -> dict:
    row = db.one(conn, f"SELECT * FROM assessments WHERE id=%s AND org_id=%s{' FOR UPDATE' if lock else ''}",
                 (str(aid), org_id))
    if not row:
        raise not_found("Assessment not found")  # also for other tenants: no existence leak
    return row


def _frozen_framework(conn, a: dict) -> dict:
    fw = db.one(conn, "SELECT * FROM frameworks WHERE id=%s", (a["framework_id"],))
    if fw["content_hash"] != a["framework_hash"]:
        raise ApiError(500, "framework_integrity", "The pinned framework no longer matches its hash")
    return fw


@app.post("/v1/compliance/assessments")
def start_assessment(request: Request, body: AssessmentIn):
    p = rt.auth.require(request, scope="compliance:write", roles=WRITE_ROLES)
    aid = str(uuid.uuid4())
    with db.tx() as conn:
        fw = db.one(conn, "SELECT * FROM frameworks WHERE id=%s", (str(body.framework_id),))
        if not fw:
            raise not_found("Framework not found")
        if fw["licence_status"] != "verified":
            raise conflict("framework_not_verified", "This catalogue's source and licence have not been verified")
        if fw["status"] != "active":
            raise conflict("framework_retired", "This catalogue version is retired; choose the current version")
        row = db.one(conn, """INSERT INTO assessments (id, org_id, framework_id, framework_hash, title, state, created_by)
                VALUES (%s,%s,%s,%s,%s,'DRAFT',%s) RETURNING *""",
                     (aid, p.org_id, fw["id"], fw["content_hash"], body.title, p.actor))
        total = db.one(conn, "SELECT count(*) AS n FROM controls WHERE framework_id=%s", (fw["id"],))["n"]
        audit.record(conn, actor=p.actor, action="assessment.create", resource_type="assessment", resource_id=aid,
                     org_id=p.org_id, request_id=request.state.request_id,
                     meta={"framework": f"{fw['code']}@{fw['version']}"})
    return ok(request, _assessment_view(row, fw, 0, total), 201)


def _assessment_view(a: dict, fw: dict, answered: int, total: int) -> dict:
    return {"id": str(a["id"]), "title": a["title"], "state": a["state"], "version": a["version"],
            "framework": {"id": str(fw["id"]), "code": fw["code"], "version": fw["version"],
                          "content_hash": a["framework_hash"], "is_demo": fw["is_demo"],
                          "current_status": fw["status"], "licence_status": fw["licence_status"]},
            "progress": {"answered": answered, "total": total,
                         "percent": round(100 * answered / total, 1) if total else 0.0},
            "created_at": a["created_at"].isoformat(), "updated_at": a["updated_at"].isoformat(),
            "completed_at": a["completed_at"].isoformat() if a["completed_at"] else None}


@app.get("/v1/compliance/assessments")
def list_assessments(request: Request, limit: int | None = None):
    p = rt.auth.require(request, scope="compliance:read", roles=READ_ROLES)
    n = page_params(limit)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT a.*, f.code, f.version AS fw_version,
                (SELECT count(*) FROM answers x WHERE x.assessment_id=a.id) AS answered,
                (SELECT count(*) FROM controls c WHERE c.framework_id=a.framework_id) AS total
                FROM assessments a JOIN frameworks f ON f.id=a.framework_id WHERE a.org_id=%s
                ORDER BY a.created_at DESC, a.id DESC LIMIT %s""", (p.org_id, n))
    return ok(request, {"items": [{"id": str(r["id"]), "title": r["title"], "state": r["state"],
                                   "framework": f"{r['code']}@{r['fw_version']}", "answered": r["answered"],
                                   "total": r["total"], "updated_at": r["updated_at"].isoformat()} for r in rows]})


@app.get("/v1/compliance/assessments/{aid}")
def get_assessment(request: Request, aid: uuid.UUID):
    p = rt.auth.require(request, scope="compliance:read", roles=READ_ROLES)
    with db.tx() as conn:
        a = _assessment(conn, aid, p.org_id)
        fw = _frozen_framework(conn, a)
        ctrls = _controls(conn, fw["id"])
        ans = {r["control_id"]: r for r in db.all_rows(conn, "SELECT * FROM answers WHERE assessment_id=%s", (a["id"],))}
        ev = db.all_rows(conn, """SELECT id, filename, content_type, size_bytes, sha256, created_at FROM evidence_objects
                WHERE assessment_id=%s AND deleted_at IS NULL ORDER BY created_at""", (a["id"],))
    items = []
    for c in ctrls:
        x = ans.get(c["id"])
        items.append(_control_view(c) | {"answer": None if not x else {
            "status": x["status"], "comment": x["comment"], "evidence_ids": [str(e) for e in x["evidence_ids"]],
            "answered_by": x["answered_by"], "answered_at": x["answered_at"].isoformat()}})
    return ok(request, _assessment_view(a, fw, len(ans), len(ctrls)) | {
        "controls": items, "evidence": [jsonable(e) for e in ev]})


@app.post("/v1/compliance/assessments/{aid}/answers")
def save_answers(request: Request, aid: uuid.UUID, body: AnswersIn):
    p = rt.auth.require(request, scope="compliance:write", roles=WRITE_ROLES)
    with db.tx() as conn:
        a = _assessment(conn, aid, p.org_id, lock=True)
        if a["state"] == "COMPLETED":
            raise conflict("assessment_completed", "A completed assessment cannot be changed; start a new one")
        if body.expected_version is not None and body.expected_version != a["version"]:
            raise conflict("version_conflict", "The assessment changed since you loaded it",
                           {"current_version": a["version"]})
        fw = _frozen_framework(conn, a)
        by_code = {c["control_code"]: c for c in _controls(conn, fw["id"])}
        codes = [x.control_code for x in body.answers]
        if len(set(codes)) != len(codes):
            raise unprocessable("duplicate_control", "Each control may appear once per save")
        unknown = [c for c in codes if c not in by_code]
        if unknown:
            raise unprocessable("unknown_control", "These controls are not in the pinned framework version",
                                {"controls": unknown[:20]})
        ev_ids = sorted({str(e) for x in body.answers for e in x.evidence_ids})
        if ev_ids:
            found = db.all_rows(conn, """SELECT id FROM evidence_objects WHERE id = ANY(%s) AND org_id=%s
                    AND assessment_id=%s AND deleted_at IS NULL""", (ev_ids, p.org_id, a["id"]))
            if len(found) != len(ev_ids):
                raise unprocessable("unknown_evidence", "Evidence must be uploaded to this assessment first")
        for x in body.answers:
            db.execute(conn, """INSERT INTO answers (assessment_id, control_id, status, comment, evidence_ids, answered_by)
                    VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (assessment_id, control_id) DO UPDATE SET status=EXCLUDED.status,
                    comment=EXCLUDED.comment, evidence_ids=EXCLUDED.evidence_ids, answered_by=EXCLUDED.answered_by,
                    answered_at=now()""",
                       (a["id"], by_code[x.control_code]["id"], x.status, x.comment,
                        [str(e) for e in x.evidence_ids], p.actor))
        a = db.one(conn, """UPDATE assessments SET state='IN_PROGRESS', version=version+1, updated_at=now() WHERE id=%s
                RETURNING *""", (a["id"],))
        answered = db.one(conn, "SELECT count(*) AS n FROM answers WHERE assessment_id=%s", (a["id"],))["n"]
        audit.record(conn, actor=p.actor, action="assessment.answers", resource_type="assessment",
                     resource_id=str(a["id"]), org_id=p.org_id, request_id=request.state.request_id,
                     meta={"saved": len(codes), "version": a["version"]})
    return ok(request, _assessment_view(a, fw, answered, len(by_code)))


# ---------------------------------------------------------------- evidence (FR-22)
@app.post("/v1/compliance/assessments/{aid}/evidence")
async def upload_evidence(request: Request, aid: uuid.UUID, filename: str = Query(min_length=1, max_length=200)):
    p = await run_in_threadpool(rt.auth.require, request, scope="compliance:write", roles=WRITE_ROLES)
    data = await request.body()
    try:
        name = clean_filename(filename)
        ctype = check_content(request.headers.get("content-type", ""), data)
    except EvidenceError as exc:
        raise _err(exc)
    try:
        engine = await run_in_threadpool(SCANNER.scan, data)
    except EvidenceError as exc:
        if exc.code == "malware_detected":
            await run_in_threadpool(_record_refusal, request, p, aid, name, ctype, data)
        raise _err(exc)
    return await run_in_threadpool(_store_evidence, request, p, aid, name, ctype, data, engine)


def _record_refusal(request: Request, p, aid, name: str, ctype: str, data: bytes):
    with db.tx() as conn:
        audit.record(conn, actor=p.actor, action="evidence.malware_refused", resource_type="assessment",
                     resource_id=str(aid), org_id=p.org_id, request_id=request.state.request_id,
                     meta={"filename": name, "type": ctype, "size": len(data),
                           "sha256": hashlib.sha256(data).hexdigest()})


def _store_evidence(request: Request, p, aid, name: str, ctype: str, data: bytes, engine: str = "off"):
    eid, key = str(uuid.uuid4()), uuid.uuid4().hex
    digest = hashlib.sha256(data).hexdigest()
    with db.tx() as conn:
        a = _assessment(conn, aid, p.org_id, lock=True)
        if a["state"] == "COMPLETED":
            raise conflict("assessment_completed", "A completed assessment cannot be changed")
        STORE.put(key, eid, data)
        try:
            db.execute(conn, """INSERT INTO evidence_objects (id, org_id, assessment_id, filename, content_type,
                    size_bytes, sha256, storage_key, uploaded_by, scan_status, scan_engine, scanned_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now())""",
                       (eid, p.org_id, a["id"], name, ctype, len(data), digest, key, p.actor,
                        "clean" if SCANNER.enabled else "off", engine[:120] if SCANNER.enabled else None))
            audit.record(conn, actor=p.actor, action="evidence.upload", resource_type="evidence", resource_id=eid,
                         org_id=p.org_id, request_id=request.state.request_id,
                         meta={"assessment": str(a["id"]), "size": len(data), "type": ctype})
        except Exception:
            STORE.delete(key)
            raise
    return ok(request, {"id": eid, "filename": name, "content_type": ctype, "size_bytes": len(data),
                        "sha256": digest, "scan": {"status": "clean" if SCANNER.enabled else "off",
                                                    "engine": engine if SCANNER.enabled else None}}, 201)


class LinkIn(BaseModel):
    ttl_seconds: int = Field(default=300, ge=5, le=900)


@app.post("/v1/compliance/evidence/{eid}/link")
def evidence_link(request: Request, eid: uuid.UUID, body: LinkIn):
    p = rt.auth.require(request, scope="compliance:read", roles=READ_ROLES)
    with db.tx() as conn:
        ev = db.one(conn, "SELECT * FROM evidence_objects WHERE id=%s AND org_id=%s AND deleted_at IS NULL",
                    (str(eid), p.org_id))
        if not ev:
            raise not_found("Evidence not found")
        url, exp = LINKS.make(str(ev["id"]), str(p.org_id), body.ttl_seconds)
        audit.record(conn, actor=p.actor, action="evidence.link", resource_type="evidence", resource_id=str(ev["id"]),
                     org_id=p.org_id, request_id=request.state.request_id, meta={"ttl": body.ttl_seconds})
    return ok(request, {"url": url, "expires_at": datetime.fromtimestamp(exp, timezone.utc).isoformat()})


@app.get("/v1/compliance/evidence/{eid}/download")
def download_evidence(request: Request, eid: uuid.UUID, exp: int = Query(...), sig: str = Query(max_length=100)):
    p = rt.auth.require(request, scope="compliance:read", roles=READ_ROLES)
    try:
        LINKS.check(str(eid), str(p.org_id), exp, sig)
    except EvidenceError as exc:
        raise _err(exc)
    with db.tx() as conn:
        ev = db.one(conn, "SELECT * FROM evidence_objects WHERE id=%s AND org_id=%s AND deleted_at IS NULL",
                    (str(eid), p.org_id))
        if not ev:
            raise not_found("Evidence not found")
        if SCANNER.enabled and ev["scan_status"] != "clean":
            raise ApiError(409, "evidence_not_scanned", "This file has not passed the malware scan")
        audit.record(conn, actor=p.actor, action="evidence.download", resource_type="evidence",
                     resource_id=str(ev["id"]), org_id=p.org_id, request_id=request.state.request_id)
    data = STORE.get(ev["storage_key"], str(ev["id"]))
    if hashlib.sha256(data).hexdigest() != ev["sha256"]:
        raise ApiError(500, "evidence_integrity", "Stored evidence does not match its checksum")
    ascii_name = ev["filename"].encode("ascii", "replace").decode().replace("?", "_").replace('"', "_")
    return Response(data, media_type=ev["content_type"], headers={
        "Content-Disposition": f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(ev['filename'])}",
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox"})


@app.delete("/v1/compliance/evidence/{eid}")
def delete_evidence(request: Request, eid: uuid.UUID):
    p = rt.auth.require(request, scope="compliance:write", roles=WRITE_ROLES)
    with db.tx() as conn:
        ev = db.one(conn, "SELECT * FROM evidence_objects WHERE id=%s AND org_id=%s AND deleted_at IS NULL FOR UPDATE",
                    (str(eid), p.org_id))
        if not ev:
            raise not_found("Evidence not found")
        a = _assessment(conn, ev["assessment_id"], p.org_id, lock=True)
        if a["state"] == "COMPLETED":
            raise conflict("assessment_completed", "Evidence of a completed assessment is kept with its report")
        if db.one(conn, "SELECT 1 FROM answers WHERE assessment_id=%s AND %s = ANY(evidence_ids)", (a["id"], ev["id"])):
            raise conflict("evidence_in_use", "Remove the evidence from its answer first")
        db.execute(conn, "UPDATE evidence_objects SET deleted_at=now() WHERE id=%s", (ev["id"],))
        audit.record(conn, actor=p.actor, action="evidence.delete", resource_type="evidence", resource_id=str(ev["id"]),
                     org_id=p.org_id, request_id=request.state.request_id)
    STORE.delete(ev["storage_key"])
    return ok(request, {"id": str(eid), "deleted": True})


# ---------------------------------------------------------------- reports (immutable versions)
def _build_report(conn, a: dict, fw: dict, final: bool) -> dict:
    ctrls = _controls(conn, fw["id"])
    ans = {r["control_id"]: r for r in db.all_rows(conn, "SELECT * FROM answers WHERE assessment_id=%s", (a["id"],))}
    ev = {str(e["id"]): e for e in db.all_rows(conn, """SELECT id, filename, sha256 FROM evidence_objects
            WHERE assessment_id=%s AND deleted_at IS NULL""", (a["id"],))}
    domains: dict = {}
    got = possible = 0.0
    gaps, lines = [], []
    for c in ctrls:
        d = domains.setdefault(c["domain"], {"domain": c["domain"], "total": 0, "answered": 0, "got": 0.0, "max": 0.0})
        d["total"] += 1
        x = ans.get(c["id"])
        if not x:
            lines.append({"control_code": c["control_code"], "status": "unanswered"})
            continue
        d["answered"] += 1
        w = float(c["weight"])
        if x["status"] in STATUS_VALUE:
            d["got"] += w * STATUS_VALUE[x["status"]]
            d["max"] += w
            got += w * STATUS_VALUE[x["status"]]
            possible += w
        if x["status"] in ("partial", "non_compliant"):
            gaps.append({"control_code": c["control_code"], "status": x["status"], "weight": w,
                         "question_en": c["question_en"], "question_ar": c["question_ar"],
                         "recommendation_en": c["guidance_en"], "recommendation_ar": c["guidance_ar"]})
        lines.append({"control_code": c["control_code"], "status": x["status"], "comment": x["comment"],
                      "answered_at": x["answered_at"].isoformat(),
                      "evidence": [{"id": str(e), "filename": ev[str(e)]["filename"], "sha256": ev[str(e)]["sha256"]}
                                   for e in x["evidence_ids"] if str(e) in ev]})
    gaps.sort(key=lambda g: (-g["weight"], g["control_code"]))
    latest = max((x["answered_at"] for x in ans.values()), default=None)
    return {
        "assessment_id": str(a["id"]), "title": a["title"], "state": "COMPLETED" if final else a["state"],
        "final": final, "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_as_of": latest.isoformat() if latest else None,
        "framework": {"code": fw["code"], "version": fw["version"], "content_hash": a["framework_hash"],
                      "published_at": fw["published_at"].isoformat(), "source_url": fw["source_url"],
                      "licence": fw["licence"], "licence_status": fw["licence_status"], "is_demo": fw["is_demo"]},
        "totals": {"controls": len(ctrls), "answered": len(ans), "unanswered": len(ctrls) - len(ans)},
        "score_percent": round(100 * got / possible, 1) if possible else None,
        "score_method": "weighted: compliant=1, partial=0.5, non_compliant=0; not_applicable and unanswered excluded",
        "by_domain": [{"domain": d["domain"], "answered": d["answered"], "total": d["total"],
                       "score_percent": round(100 * d["got"] / d["max"], 1) if d["max"] else None}
                      for d in domains.values()],
        "gaps": gaps, "answers": lines, "disclaimer_en": DISCLAIMER_EN, "disclaimer_ar": DISCLAIMER_AR,
    }


def _store_report(conn, a: dict, fw: dict, actor: str, final: bool) -> dict:
    content = _build_report(conn, a, fw, final)
    n = db.one(conn, "SELECT coalesce(max(version),0)+1 AS n FROM report_versions WHERE assessment_id=%s",
               (a["id"],))["n"]
    content["report_version"] = n
    digest = hashlib.sha256(canonical(content)).hexdigest()
    rid = str(uuid.uuid4())
    db.execute(conn, """INSERT INTO report_versions (id, assessment_id, org_id, version, final, content, content_hash,
            generated_by) VALUES (%s,%s,%s,%s,%s,%s::jsonb,%s,%s)""",
               (rid, a["id"], a["org_id"], n, final, json.dumps(content, ensure_ascii=False), digest, actor))
    return {"report_id": rid, "version": n, "final": final, "content_hash": digest}


@app.post("/v1/compliance/assessments/{aid}/generate-report")
def generate_report(request: Request, aid: uuid.UUID):
    p = rt.auth.require(request, scope="compliance:write", roles=WRITE_ROLES)
    with db.tx() as conn:
        a = _assessment(conn, aid, p.org_id, lock=True)
        if not db.one(conn, "SELECT 1 FROM answers WHERE assessment_id=%s LIMIT 1", (a["id"],)):
            raise conflict("no_answers", "Answer at least one control before generating a report")
        fw = _frozen_framework(conn, a)
        out = _store_report(conn, a, fw, p.actor, final=a["state"] == "COMPLETED")
        audit.record(conn, actor=p.actor, action="report.generate", resource_type="assessment",
                     resource_id=str(a["id"]), org_id=p.org_id, request_id=request.state.request_id,
                     meta={"version": out["version"], "hash": out["content_hash"]})
    return ok(request, out, 201)


@app.post("/v1/compliance/assessments/{aid}/complete")
def complete(request: Request, aid: uuid.UUID, body: CompleteIn):
    p = rt.auth.require(request, scope="compliance:write", roles=WRITE_ROLES)
    with db.tx() as conn:
        a = _assessment(conn, aid, p.org_id, lock=True)
        if a["state"] == "COMPLETED":
            raise conflict("assessment_completed", "Already completed")
        if a["version"] != body.expected_version:
            raise conflict("version_conflict", "The assessment changed since you loaded it",
                           {"current_version": a["version"]})
        fw = _frozen_framework(conn, a)
        missing = db.one(conn, """SELECT count(*) AS n FROM controls c WHERE c.framework_id=%s AND NOT EXISTS
                (SELECT 1 FROM answers x WHERE x.assessment_id=%s AND x.control_id=c.id)""", (fw["id"], a["id"]))["n"]
        if missing:
            raise conflict("assessment_incomplete", "Answer every control before completing", {"unanswered": missing})
        a = db.one(conn, """UPDATE assessments SET state='COMPLETED', version=version+1, completed_at=now(),
                completed_by=%s, updated_at=now() WHERE id=%s RETURNING *""", (p.actor, a["id"]))
        out = _store_report(conn, a, fw, p.actor, final=True)
        outbox.emit(conn, "assessment.completed", str(p.org_id), {"assessment_id": str(a["id"]),
                                                                  "framework": f"{fw['code']}@{fw['version']}",
                                                                  "report_version": out["version"]})
        audit.record(conn, actor=p.actor, action="assessment.complete", resource_type="assessment",
                     resource_id=str(a["id"]), org_id=p.org_id, request_id=request.state.request_id,
                     meta={"report_version": out["version"], "hash": out["content_hash"]})
    return ok(request, {"state": "COMPLETED", "version": a["version"], "report": out})


@app.get("/v1/compliance/assessments/{aid}/reports")
def list_reports(request: Request, aid: uuid.UUID):
    p = rt.auth.require(request, scope="compliance:read", roles=READ_ROLES)
    with db.tx() as conn:
        _assessment(conn, aid, p.org_id)
        rows = db.all_rows(conn, """SELECT id, version, final, content_hash, generated_by, created_at FROM report_versions
                WHERE assessment_id=%s AND org_id=%s ORDER BY version""", (str(aid), p.org_id))
    return ok(request, {"items": [jsonable(r) for r in rows]})


@app.get("/v1/compliance/assessments/{aid}/reports/{version}")
def get_report(request: Request, aid: uuid.UUID, version: int):
    p = rt.auth.require(request, scope="compliance:read", roles=READ_ROLES)
    with db.tx() as conn:
        _assessment(conn, aid, p.org_id)
        r = db.one(conn, "SELECT * FROM report_versions WHERE assessment_id=%s AND org_id=%s AND version=%s",
                   (str(aid), p.org_id, version))
    if not r:
        raise not_found("Report version not found")
    intact = hashlib.sha256(canonical(r["content"])).hexdigest() == r["content_hash"]
    return ok(request, {"version": r["version"], "final": r["final"], "content_hash": r["content_hash"],
                        "hash_verified": intact, "created_at": r["created_at"].isoformat(), "content": r["content"]})


# ---------------------------------------------------------------- internal
@app.post("/internal/v1/purge-org")
def purge_org(request: Request, body: dict, _=rt.internal_only("identity")):
    org = str(uuid.UUID(str(body.get("org_id"))))
    with db.tx() as conn:
        db.execute(conn, "SELECT set_config('metras.purge_org', %s, true)", (org,))
        keys = [r["storage_key"] for r in db.all_rows(conn, "SELECT storage_key FROM evidence_objects WHERE org_id=%s",
                                                       (org,))]
        ids = [r["id"] for r in db.all_rows(conn, "SELECT id FROM assessments WHERE org_id=%s", (org,))]
        db.execute(conn, "DELETE FROM answers WHERE assessment_id = ANY(%s)", (ids,))
        db.execute(conn, "DELETE FROM report_versions WHERE org_id=%s", (org,))
        db.execute(conn, "DELETE FROM evidence_objects WHERE org_id=%s", (org,))
        n = db.execute(conn, "DELETE FROM assessments WHERE org_id=%s", (org,))
    for k in keys:
        STORE.delete(k)
    return ok(request, {"deleted_assessments": n, "deleted_evidence": len(keys)})


@app.get("/internal/v1/org-stats")
def org_stats(request: Request, org_id: uuid.UUID, since: datetime, _=rt.internal_only("integrations")):
    org = str(org_id)
    with db.tx() as conn:
        states = db.all_rows(conn, """SELECT state, count(*)::int AS n FROM assessments WHERE org_id=%s
                AND created_at >= %s GROUP BY state""", (org, since))
        latest = db.one(conn, """SELECT r.assessment_id, r.version, r.content->>'score_percent' AS score,
                r.created_at FROM report_versions r WHERE r.org_id=%s AND r.final ORDER BY r.created_at DESC LIMIT 1""",
                        (org,))
    by = {r["state"]: r["n"] for r in states}
    return ok(request, {"assessments": {"total": sum(by.values()), "by_state": by},
                        "latest_final_report": None if not latest else {
                            "assessment_id": str(latest["assessment_id"]), "version": latest["version"],
                            "score_percent": float(latest["score"]) if latest["score"] is not None else None,
                            "created_at": latest["created_at"].isoformat()}})
