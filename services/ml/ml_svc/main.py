"""ML service: explainable rules + baseline model inference, model registry and gate, consented feedback."""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Literal

from fastapi import Query, Request
from pydantic import BaseModel, Field

from mtr_common import audit, db
from mtr_common.api import create_app, ok
from mtr_common.authz import READ_ROLES, WRITE_ROLES
from mtr_common.config import ConfigError, env, env_bool
from mtr_common.crypto import Sealer
from mtr_common.errors import conflict, not_found, unprocessable
from mtr_common.runtime import Runtime, decode_cursor, jsonable, page_params, paged

from . import model as model_mod
from . import rules
from .model import LABELS

ROOT = Path(__file__).resolve().parents[3]
rt = Runtime("ml")
sealer = Sealer(env("MTR_DATA_KEY", required=True))
MODEL_DIR = Path(env("MTR_MODEL_DIR", str(ROOT / "ml" / "artifacts")))
RESULTS_DIR = Path(env("MTR_MODEL_RESULTS_DIR", str(ROOT / "ml" / "evaluate" / "results")))
CARDS_DIR = Path(env("MTR_MODEL_CARDS_DIR", str(ROOT / "ml" / "model_cards")))
MODEL_VERSION = env("MTR_MODEL_VERSION", "baseline-syn-v1")
ALLOW_EXPERIMENTAL = env_bool("MTR_ALLOW_EXPERIMENTAL_MODEL", False)
if ALLOW_EXPERIMENTAL and rt.settings.is_prod:
    raise ConfigError("experimental models cannot be enabled in prod")

# Versioned scoring formula (SRS 3.3). Weights may only change with a new version, tuned on validation data.
SCORING = {"version": "score-2026.12.1", "model_weight": 0.7, "rules_weight": 0.3,
           "levels": [["low", 0.30], ["medium", 0.60], ["high", 0.85], ["critical", 1.01]]}

app = create_app("ml")
audit.mount_internal(app, rt)


class State:
    model: model_mod.Model | None = None
    model_status: str = "unavailable"
    load_error: str | None = None


def level(score: float) -> str:
    for name, upper in SCORING["levels"]:
        if score < upper:
            return name
    return "critical"


def _load_model() -> None:
    meta_path = MODEL_DIR / f"{MODEL_VERSION}.json"
    try:
        State.model = model_mod.load(meta_path)
    except (OSError, ValueError, KeyError, model_mod.ArtifactError) as exc:
        State.model, State.load_error = None, type(exc).__name__
        rt.log.warning("model not loaded", extra={"version": MODEL_VERSION, "error": State.load_error})
        return
    test = json.loads((RESULTS_DIR / f"{MODEL_VERSION}.test.json").read_text())
    if test.get("model_weights_sha256") != State.model.meta["weights_sha256"]:
        # Metrics that were computed on other weights do not describe this artifact.
        State.model, State.load_error = None, "metrics_do_not_match_artifact"
        return
    card_path = CARDS_DIR / f"{MODEL_VERSION}.md"
    card = card_path.read_text() if card_path.exists() else None
    metrics = {"test": {k: test[k] for k in ("examples", "split_sha256")} | {
        "macro_f1": test["model_only"]["macro_f1"], "per_class": test["model_only"]["per_class"],
        "per_dialect": test["model_only"]["per_dialect"], "ece_10bin": test["model_only"]["ece_10bin"],
        "confusion_matrix": test["model_only"]["confusion_matrix"], "rules_only_macro_f1": test["rules_only"]["macro_f1"]}}
    status = "accepted" if test["gate"]["accepted"] else "experimental"
    with db.tx() as conn:
        db.execute(conn, """INSERT INTO model_registry (version, artifact_hash, dataset_version, licensed_real_world,
                metrics, gate, status, model_card) VALUES (%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s,%s)
                ON CONFLICT (version) DO UPDATE SET metrics=EXCLUDED.metrics, gate=EXCLUDED.gate,
                model_card=EXCLUDED.model_card WHERE model_registry.artifact_hash=EXCLUDED.artifact_hash""",
                   (MODEL_VERSION, State.model.meta["weights_sha256"], State.model.meta["dataset_version"],
                    bool(State.model.meta["licensed_real_world"]), json.dumps(metrics), json.dumps(test["gate"]),
                    status, card))
        row = db.one(conn, "SELECT artifact_hash, status FROM model_registry WHERE version=%s", (MODEL_VERSION,))
    if row["artifact_hash"] != State.model.meta["weights_sha256"]:
        State.model, State.load_error = None, "registry_hash_mismatch"
        return
    State.model_status = row["status"]


@app.on_event("startup")
def _startup():
    _load_model()


# ---------------------------------------------------------------- inference (internal)
class InferIn(BaseModel):
    text: str = Field(min_length=1, max_length=5000)
    context: Literal["sms", "whatsapp", "email", "other"] = "other"
    dialect: str | None = None
    language: str | None = None


def infer(text: str) -> dict:
    r = rules.analyze(text)
    partial: list[str] = []
    experimental = None
    model_version = None
    if State.model is not None and State.model_status == "accepted":
        m = State.model.predict(text)
        score = SCORING["model_weight"] * m["risk"] + SCORING["rules_weight"] * r["score"]
        label, probs, confidence, model_version = m["label"], m["probabilities"], max(m["probabilities"].values()), m["version"]
    else:
        partial.append("model_unavailable" if State.model is None else "model_not_accepted")
        score, label, probs, confidence = r["score"], rules.classify(r), None, None
        if State.model is not None and ALLOW_EXPERIMENTAL:
            m = State.model.predict(text)
            experimental = {"version": m["version"], "status": State.model_status, "label": m["label"],
                            "probabilities": m["probabilities"], "used_in_score": False}
    score = round(min(1.0, max(0.0, score)), 4)
    return {
        "status": "PARTIAL" if partial else "SUCCEEDED", "partial_reasons": partial,
        "risk_score": score, "risk_level": level(score), "label": label, "probabilities": probs,
        "confidence": None if confidence is None else round(confidence, 4),
        "model_version": model_version, "rules_version": r["version"], "scoring_version": SCORING["version"],
        "pattern_scores": r["pattern_scores"], "other_scores": r["other_scores"], "signals": r["signals"],
        "explanations": r["explanations"], "experimental_model": experimental,
        "disclaimer": {"ar": "الدرجة مؤشر خطر وليست حكماً نهائياً أو احتمالاً مؤكداً.",
                       "en": "The score is a risk indicator, not a verdict or a confirmed probability."},
    }


@app.post("/internal/v1/infer/text")
def internal_infer(request: Request, body: InferIn, _=rt.internal_only("analysis")):
    return ok(request, infer(body.text))


# ---------------------------------------------------------------- model registry (public read, admin)
def _public_model(row: dict) -> dict:
    out = jsonable(row, drop=("model_card",))
    out["model_card_available"] = bool(row.get("model_card"))
    return out


@app.get("/v1/intelligence/model/performance")
def model_performance(request: Request):
    rt.auth.require(request, scope="analysis:read", roles=READ_ROLES)
    with db.tx() as conn:
        rows = db.all_rows(conn, "SELECT * FROM model_registry ORDER BY registered_at DESC")
    return ok(request, {"active_model": MODEL_VERSION if State.model is not None else None,
                        "active_model_status": State.model_status, "used_in_scores": State.model_status == "accepted",
                        "rules_version": rules.RULES_VERSION, "scoring": SCORING,
                        "models": [_public_model(r) for r in rows]})


@app.get("/v1/intelligence/model/card")
def model_card(request: Request, version: str = Query(MODEL_VERSION, max_length=64)):
    rt.auth.require(request, scope="analysis:read", roles=READ_ROLES)
    with db.tx() as conn:
        row = db.one(conn, "SELECT version, status, model_card FROM model_registry WHERE version=%s", (version,))
    if not row or not row["model_card"]:
        raise not_found()
    return ok(request, {"version": row["version"], "status": row["status"], "markdown": row["model_card"]})


@app.get("/v1/admin/models")
def admin_models(request: Request):
    rt.auth.require(request, org=False, allow_api_key=False, platform_role="platform_admin")
    with db.tx() as conn:
        rows = db.all_rows(conn, "SELECT * FROM model_registry ORDER BY registered_at DESC")
    return ok(request, [_public_model(r) for r in rows])


class PromoteIn(BaseModel):
    reason: str = Field(min_length=5, max_length=300)


@app.post("/v1/admin/models/{version}/promote")
def admin_promote(request: Request, version: str, body: PromoteIn):
    p = rt.auth.require(request, org=False, allow_api_key=False, platform_role="platform_admin")
    with db.tx() as conn:
        row = db.one(conn, "SELECT * FROM model_registry WHERE version=%s FOR UPDATE", (version[:64],))
        if not row:
            raise not_found()
        if not row["gate"].get("accepted"):
            audit.record(conn, actor=p.actor, action="model.promote", resource_type="model", resource_id=version,
                         result="denied", request_id=request.state.request_id, meta={"reason": "gate_not_passed"})
        else:
            db.execute(conn, "UPDATE model_registry SET status='accepted', promoted_at=now(), promoted_by=%s WHERE version=%s",
                       (p.actor, version))
            audit.record(conn, actor=p.actor, action="model.promote", resource_type="model", resource_id=version,
                         request_id=request.state.request_id)
    if not row["gate"].get("accepted"):
        raise conflict("gate_not_passed", "The model did not pass the evaluation gate and cannot be promoted",
                       {"checks": row["gate"].get("checks")})
    return ok(request, {"version": version, "status": "accepted"})


# ---------------------------------------------------------------- feedback
class FeedbackIn(BaseModel):
    analysis_id: uuid.UUID
    label: Literal["legitimate", "suspicious", "phishing", "scam"]
    consent: bool
    comment: str | None = Field(default=None, max_length=500)


@app.post("/v1/feedback")
def create_feedback(request: Request, body: FeedbackIn):
    p = rt.auth.require(request, scope="analysis:write", roles=WRITE_ROLES)
    if body.comment and any(ord(c) < 32 and c not in "\n\t" for c in body.comment):
        raise unprocessable("invalid_text", "Comment cannot contain control characters")
    # The analysis service owns the text; it returns it only for the caller's own organization,
    # and only when consent was given.
    ctx = rt.internal.json("analysis", "GET", f"/internal/v1/analyses/{body.analysis_id}/feedback-context",
                           params={"org_id": p.org_id, "include_text": "true" if body.consent else "false"},
                           request_id=request.state.request_id)
    sealed = sealer.seal(ctx["text"].encode(), aad=p.org_id.encode()) if body.consent and ctx.get("text") else None
    fid = str(uuid.uuid4())
    with db.tx() as conn:
        n = db.execute(conn, """INSERT INTO feedback (id, org_id, analysis_id, submitted_by, label, predicted_label,
                model_version, consent, text_sealed, comment) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (org_id, analysis_id, submitted_by) DO NOTHING""",
                       (fid, p.org_id, str(body.analysis_id), p.actor, body.label, ctx.get("label"),
                        ctx.get("model_version"), body.consent, sealed, body.comment))
        if n == 0:
            raise conflict("feedback_exists", "Feedback for this analysis was already submitted")
        audit.record(conn, actor=p.actor, action="feedback.create", resource_type="feedback", resource_id=fid,
                     org_id=p.org_id, request_id=request.state.request_id, meta={"consent": body.consent})
    return ok(request, {"id": fid, "status": "pending_review", "consent": body.consent,
                        "text_retained_for_training": sealed is not None}, status=201)


def _feedback_out(row: dict) -> dict:
    return jsonable(row, drop=("text_sealed",)) | {"has_text": row.get("text_sealed") is not None}


@app.get("/v1/feedback")
def list_feedback(request: Request, limit: int | None = Query(None), cursor: str | None = None):
    p = rt.auth.require(request, scope="analysis:read", roles=READ_ROLES)
    n = page_params(limit)
    after = decode_cursor(cursor)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT * FROM feedback WHERE org_id=%s
                AND (%s::timestamptz IS NULL OR (created_at, id) < (%s::timestamptz, %s::uuid))
                ORDER BY created_at DESC, id DESC LIMIT %s""",
                           (p.org_id, after and after[0], after and after[0], after and after[1], n + 1))
    page = paged(rows, n)
    page["items"] = [_feedback_out(r) for r in page["items"]]
    return ok(request, page)


@app.get("/v1/feedback/review-queue")
def review_queue(request: Request, limit: int | None = Query(None),
                 cursor: str | None = Query(default=None, max_length=200)):
    """Pending feedback, oldest first, in pages (next_cursor), so every item stays reachable."""
    rt.auth.require(request, org=False, allow_api_key=False, platform_role="intel_reviewer")
    n = page_params(limit)
    where, params = ["status='pending_review'"], []
    cur = decode_cursor(cursor)
    if cur:
        try:
            params += [cur[0], str(uuid.UUID(str(cur[1])))]
        except ValueError:
            raise unprocessable("invalid_cursor", "Cursor is not valid")
        where.append("(created_at, id) > (%s, %s)")
    with db.tx() as conn:
        rows = db.all_rows(conn, f"""SELECT id, org_id, analysis_id, label, predicted_label, model_version, consent,
                status, created_at FROM feedback WHERE {' AND '.join(where)} ORDER BY created_at, id LIMIT %s""",
                           tuple(params + [n + 1]))
    page = paged(rows, n)
    # Reviewers see labels and metadata only; text never leaves the service through the API.
    return ok(request, {"items": [jsonable(r) for r in page["items"]], "next_cursor": page["next_cursor"]})


class ReviewIn(BaseModel):
    decision: Literal["approved", "rejected"]
    reason: str = Field(min_length=5, max_length=300)


@app.patch("/v1/feedback/{feedback_id}/review")
def review_feedback(request: Request, feedback_id: uuid.UUID, body: ReviewIn):
    p = rt.auth.require(request, org=False, allow_api_key=False, platform_role="intel_reviewer")
    with db.tx() as conn:
        row = db.one(conn, "SELECT id, status FROM feedback WHERE id=%s FOR UPDATE", (str(feedback_id),))
        if not row:
            raise not_found()
        if row["status"] != "pending_review":
            raise conflict("already_reviewed", "This feedback was already reviewed")
        db.execute(conn, """UPDATE feedback SET status=%s, reviewed_by=%s, review_reason=%s, reviewed_at=now()
                WHERE id=%s""", (body.decision, p.actor, body.reason, str(feedback_id)))
        audit.record(conn, actor=p.actor, action="feedback.review", resource_type="feedback",
                     resource_id=str(feedback_id), request_id=request.state.request_id, meta={"decision": body.decision})
    return ok(request, {"id": str(feedback_id), "status": body.decision})


@app.post("/internal/v1/feedback/purge-org")
def purge_org(request: Request, body: dict, _=rt.internal_only("identity", "analysis")):
    org = str(uuid.UUID(str(body.get("org_id"))))
    with db.tx() as conn:
        n = db.execute(conn, "UPDATE feedback SET text_sealed=NULL, consent=false WHERE org_id=%s AND text_sealed IS NOT NULL", (org,))
    return ok(request, {"purged": n})

