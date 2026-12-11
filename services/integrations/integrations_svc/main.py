"""Integrations service: plans, atomic usage quotas, event intake (webhooks, notifications and dashboards build on it)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import Query, Request
from pydantic import BaseModel, Field

from mtr_common import audit, db, outbox
from mtr_common.api import create_app, no_content, ok
from mtr_common.authz import OWNER_ROLES, READ_ROLES
from mtr_common.config import ConfigError, env, env_bool, env_int
from mtr_common.crypto import Sealer, keyed_hash
from mtr_common.egress import EgressDenied, EgressPolicy
from mtr_common.errors import ApiError, conflict, not_found, unprocessable
from mtr_common.runtime import Runtime, decode_cursor, jsonable, page_params, paged

from . import notify, webhooks

rt = Runtime("integrations")
HASH_KEY = keyed_hash(env("MTR_DATA_KEY", required=True).encode(), "usage-idempotency")
DEFAULT_PLAN = "community"
app = create_app("integrations")


def _delivery_count(status: str) -> int:
    with db.tx() as conn:
        return db.one(conn, "SELECT count(*) AS n FROM webhook_deliveries WHERE status=%s", (status,))["n"]


app.state.metrics.gauges["mtr_webhook_deliveries_pending"] = lambda: _delivery_count("pending")
app.state.metrics.gauges["mtr_webhook_deliveries_dlq"] = lambda: _delivery_count("dlq")
if not env("MTR_WEBHOOK_KEY"):
    raise ConfigError("integrations needs MTR_WEBHOOK_KEY")
SEALER = Sealer(env("MTR_WEBHOOK_KEY"))
POLICY = EgressPolicy(rt.settings.egress_allow_cidrs, rt.settings.egress_allow_http, timeout=5.0, max_bytes=65536)
DELIVERER = webhooks.Deliverer(SEALER, POLICY, max_attempts=env_int("MTR_WEBHOOK_MAX_ATTEMPTS", 6),
                               retry_base=float(env("MTR_WEBHOOK_RETRY_BASE_S", "30") or 30),
                               poll=float(env("MTR_WEBHOOK_POLL_S", "1") or 1))

PRODUCERS = ("identity", "analysis", "ml", "url_intel", "threat_intel", "compliance")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def seconds_to_midnight(now: datetime) -> int:
    nxt = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return max(1, int((nxt - now).total_seconds()))


# ---------------------------------------------------------------- usage (internal)
class ConsumeIn(BaseModel):
    org_id: uuid.UUID
    key_id: uuid.UUID | None = None
    key_quota_per_day: int | None = Field(default=None, ge=1, le=10_000_000)
    units: int = Field(ge=1, le=50)
    kind: Literal["text", "text_bulk", "url"]
    idempotency_key: str = Field(min_length=8, max_length=200)


def _lock_counter(conn, scope: str, scope_id: str, day) -> int:
    db.execute(conn, "INSERT INTO usage_counters (scope, scope_id, day) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
               (scope, scope_id, day))
    return db.one(conn, "SELECT used FROM usage_counters WHERE scope=%s AND scope_id=%s AND day=%s FOR UPDATE",
                  (scope, scope_id, day))["used"]


def plan_for(conn, org_id: str) -> dict:
    row = db.one(conn, """SELECT p.* FROM org_plans o JOIN plans p ON p.code=o.plan_code WHERE o.org_id=%s""", (org_id,))
    return row or db.one(conn, "SELECT * FROM plans WHERE code=%s", (DEFAULT_PLAN,))


@app.post("/internal/v1/usage/consume")
def consume(request: Request, body: ConsumeIn, _=rt.internal_only("analysis")):
    """Counts units once per idempotency key; all-or-nothing against the org and the API key daily quotas."""
    now = utcnow()
    day = now.date()
    org = str(body.org_id)
    ih = keyed_hash(HASH_KEY, f"{org}|{body.idempotency_key}")
    with db.tx() as conn:
        plan = plan_for(conn, org)
        org_used = _lock_counter(conn, "org", org, day)
        key_used = _lock_counter(conn, "key", str(body.key_id), day) if body.key_id else 0
        # Checked after the counter lock, so a concurrent duplicate sees the first one's committed event.
        if db.one(conn, "SELECT 1 FROM usage_events WHERE idempotency_hash=%s", (ih,)):
            return ok(request, {"allowed": True, "duplicate": True, "remaining": max(0, plan["daily_quota"] - org_used)})
        limits = [("org", plan["daily_quota"], org_used)]
        if body.key_id and body.key_quota_per_day:
            limits.append(("api_key", body.key_quota_per_day, key_used))
        for name, quota, used in limits:
            if used + body.units > quota:
                retry = seconds_to_midnight(now)
                notify.quota_exhausted(conn, org, day, name, quota)
                return ok(request, {"allowed": False, "limit": name, "quota": quota, "used": used,
                                    "retry_after": retry})
        db.execute(conn, """INSERT INTO usage_events (id, org_id, key_id, kind, units, idempotency_hash, day)
                VALUES (%s,%s,%s,%s,%s,%s,%s)""", (str(uuid.uuid4()), org, body.key_id and str(body.key_id),
                                                    body.kind, body.units, ih, day))
        db.execute(conn, "UPDATE usage_counters SET used=used+%s WHERE scope='org' AND scope_id=%s AND day=%s",
                   (body.units, org, day))
        if body.key_id:
            db.execute(conn, "UPDATE usage_counters SET used=used+%s WHERE scope='key' AND scope_id=%s AND day=%s",
                       (body.units, str(body.key_id), day))
    return ok(request, {"allowed": True, "duplicate": False, "remaining": plan["daily_quota"] - org_used - body.units})


# ---------------------------------------------------------------- events (internal)
class EventIn(BaseModel):
    event_id: uuid.UUID
    topic: str = Field(pattern=r"^[a-z_]+\.[a-z_.]+$", max_length=80)
    source: str = Field(max_length=40)
    org_id: uuid.UUID | None = None
    payload: dict
    occurred_at: datetime


EVENT_HANDLERS: list = [DELIVERER.fan_out, notify.from_event]


@app.on_event("startup")
def _start():
    if env_bool("MTR_RUN_WORKERS", True):
        DELIVERER.start()


@app.post("/internal/v1/events")
def intake(request: Request, body: EventIn, caller: str = rt.internal_only(*PRODUCERS)):
    if body.source != caller:
        raise ApiError(403, "forbidden", "Event source must match the signed caller")
    with db.tx() as conn:
        if not outbox.first_time(conn, str(body.event_id)):
            return ok(request, {"duplicate": True})
        db.execute(conn, """INSERT INTO event_log (event_id, topic, source, org_id, payload, occurred_at)
                VALUES (%s,%s,%s,%s,%s::jsonb,%s)""", (str(body.event_id), body.topic, body.source,
                                                      body.org_id and str(body.org_id), json.dumps(body.payload),
                                                      body.occurred_at))
        for handler in EVENT_HANDLERS:
            handler(conn, body)
    return ok(request, {"duplicate": False})


# ---------------------------------------------------------------- plans (no real payment)
@app.get("/v1/plans")
def list_plans(request: Request):
    p = rt.auth.require(request, scope="dashboard:read", roles=READ_ROLES)
    with db.tx() as conn:
        plans = db.all_rows(conn, "SELECT code, name, daily_quota, monthly_price_cents FROM plans ORDER BY daily_quota")
        current = plan_for(conn, p.org_id)
    return ok(request, {"plans": [jsonable(x) for x in plans], "current": current["code"],
                        "payments": "not_enabled"})


class PlanIn(BaseModel):
    code: str = Field(pattern=r"^[a-z][a-z0-9-]{2,31}$")
    name: str = Field(min_length=2, max_length=60)
    daily_quota: int = Field(ge=1, le=10_000_000)


@app.post("/v1/plans")
def create_plan(request: Request, body: PlanIn):
    p = rt.auth.require(request, org=False, allow_api_key=False, platform_role="platform_admin")
    with db.tx() as conn:
        n = db.execute(conn, "INSERT INTO plans (code, name, daily_quota) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                       (body.code, body.name, body.daily_quota))
        if not n:
            raise ApiError(409, "plan_exists", "A plan with this code exists")
        audit.record(conn, actor=p.actor, action="plan.create", resource_type="plan", resource_id=body.code,
                     request_id=request.state.request_id, meta={"daily_quota": body.daily_quota})
    return ok(request, body.model_dump(), status=201)


class AssignIn(BaseModel):
    plan_code: str = Field(pattern=r"^[a-z][a-z0-9-]{2,31}$")


@app.put("/v1/plans/assignments/{org_id}")
def assign_plan(request: Request, org_id: uuid.UUID, body: AssignIn):
    p = rt.auth.require(request, org=False, allow_api_key=False, platform_role="platform_admin")
    rt.internal.json("identity", "GET", f"/internal/v1/orgs/{org_id}", request_id=request.state.request_id)
    with db.tx() as conn:
        if not db.one(conn, "SELECT 1 FROM plans WHERE code=%s", (body.plan_code,)):
            raise not_found("Plan not found")
        db.execute(conn, """INSERT INTO org_plans (org_id, plan_code, assigned_by) VALUES (%s,%s,%s)
                ON CONFLICT (org_id) DO UPDATE SET plan_code=EXCLUDED.plan_code, assigned_by=EXCLUDED.assigned_by,
                assigned_at=now()""", (str(org_id), body.plan_code, p.actor))
        audit.record(conn, actor=p.actor, action="plan.assign", resource_type="organization", resource_id=str(org_id),
                     org_id=str(org_id), request_id=request.state.request_id, meta={"plan": body.plan_code})
    return ok(request, {"org_id": str(org_id), "plan_code": body.plan_code})


@app.get("/v1/dashboard/usage")
def usage(request: Request, days: int = 7):
    p = rt.auth.require(request, scope="dashboard:read", roles=READ_ROLES)
    days = max(1, min(days, 90))
    since = (utcnow() - timedelta(days=days - 1)).date()
    with db.tx() as conn:
        plan = plan_for(conn, p.org_id)
        rows = db.all_rows(conn, """SELECT day, used FROM usage_counters WHERE scope='org' AND scope_id=%s
                AND day >= %s ORDER BY day""", (p.org_id, since))
        by_kind = db.all_rows(conn, """SELECT kind, sum(units)::int AS units FROM usage_events WHERE org_id=%s
                AND day >= %s GROUP BY kind ORDER BY kind""", (p.org_id, since))
    today = utcnow().date()
    used_today = next((r["used"] for r in rows if r["day"] == today), 0)
    return ok(request, {"org_id": p.org_id, "period": {"from": since.isoformat(), "to": today.isoformat(), "timezone": "UTC"},
                        "plan": plan["code"], "daily_quota": plan["daily_quota"], "used_today": used_today,
                        "daily": [{"day": r["day"].isoformat(), "used": r["used"]} for r in rows],
                        "by_kind": by_kind, "generated_at": utcnow().isoformat()})



# ---------------------------------------------------------------- webhooks (FR-28)
def _owner(request: Request):
    return rt.auth.require(request, roles=OWNER_ROLES, allow_api_key=False, require_mfa=True)


def _endpoint_out(row: dict) -> dict:
    return jsonable(row, drop=("secret_sealed",))


class WebhookIn(BaseModel):
    url: str = Field(min_length=8, max_length=2048)
    topics: list[str] = Field(min_length=1, max_length=len(webhooks.TOPICS))
    description: str | None = Field(default=None, max_length=200)


def _check_topics(topics: list[str]) -> list[str]:
    bad = [t for t in topics if t not in webhooks.TOPICS]
    if bad or len(set(topics)) != len(topics):
        raise unprocessable("invalid_topics", "Unknown or repeated topic", {"allowed": list(webhooks.TOPICS)})
    return sorted(topics)


def _check_url(url: str, request: Request, actor: str, org: str) -> None:
    try:
        webhooks.check_destination(url, POLICY)
    except EgressDenied as exc:
        with db.tx() as conn:
            audit.record(conn, actor=actor, action="webhook.destination_refused", resource_type="webhook",
                         resource_id=None, result="denied", org_id=org, request_id=request.state.request_id,
                         meta={"reason": exc.reason})
        raise unprocessable("unsafe_destination", "The webhook URL is not an allowed public destination",
                            {"reason": exc.reason})


@app.get("/v1/webhooks")
def list_webhooks(request: Request):
    p = _owner(request)
    with db.tx() as conn:
        rows = db.all_rows(conn, "SELECT * FROM webhook_endpoints WHERE org_id=%s ORDER BY created_at", (p.org_id,))
    return ok(request, {"items": [_endpoint_out(r) for r in rows], "topics": list(webhooks.TOPICS)})


@app.post("/v1/webhooks")
def create_webhook(request: Request, body: WebhookIn):
    p = _owner(request)
    topics = _check_topics(body.topics)
    _check_url(body.url, request, p.actor, p.org_id)
    secret = webhooks.new_secret()
    wid = str(uuid.uuid4())
    with db.tx() as conn:
        db.execute(conn, "SELECT pg_advisory_xact_lock(hashtext('webhooks:' || %s))", (p.org_id,))
        n = db.one(conn, "SELECT count(*) AS n FROM webhook_endpoints WHERE org_id=%s", (p.org_id,))["n"]
        if n >= webhooks.MAX_ENDPOINTS_PER_ORG:
            raise conflict("endpoint_limit", "This organization already has the maximum number of webhooks")
        db.execute(conn, """INSERT INTO webhook_endpoints (id, org_id, url, description, topics, secret_sealed,
                secret_hint, created_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                   (wid, p.org_id, body.url, body.description, topics, SEALER.seal(secret.encode(), wid.encode()),
                    secret[-4:], p.actor))
        audit.record(conn, actor=p.actor, action="webhook.create", resource_type="webhook", resource_id=wid,
                     org_id=p.org_id, request_id=request.state.request_id, meta={"topics": topics})
        row = db.one(conn, "SELECT * FROM webhook_endpoints WHERE id=%s", (wid,))
    out = _endpoint_out(row)
    out["secret"] = secret  # shown once
    return ok(request, out, status=201)


def _load_endpoint(conn, wid, org, lock=False) -> dict:
    row = db.one(conn, "SELECT * FROM webhook_endpoints WHERE id=%s AND org_id=%s" + (" FOR UPDATE" if lock else ""),
                 (str(wid), org))
    if not row:
        raise not_found("Webhook not found")
    return row


class WebhookPatch(BaseModel):
    url: str | None = Field(default=None, min_length=8, max_length=2048)
    topics: list[str] | None = Field(default=None, min_length=1, max_length=len(webhooks.TOPICS))
    description: str | None = Field(default=None, max_length=200)
    status: Literal["active", "disabled"] | None = None
    expected_version: int = Field(ge=1)


@app.patch("/v1/webhooks/{wid}")
def patch_webhook(request: Request, wid: uuid.UUID, body: WebhookPatch):
    p = _owner(request)
    topics = _check_topics(body.topics) if body.topics is not None else None
    if body.url is not None:
        _check_url(body.url, request, p.actor, p.org_id)
    with db.tx() as conn:
        row = _load_endpoint(conn, wid, p.org_id, lock=True)
        if row["version"] != body.expected_version:
            raise conflict("version_conflict", "Webhook changed since you loaded it", {"current_version": row["version"]})
        db.execute(conn, """UPDATE webhook_endpoints SET url=COALESCE(%s,url), topics=COALESCE(%s,topics),
                description=COALESCE(%s,description), status=COALESCE(%s,status), version=version+1, updated_at=now()
                WHERE id=%s""", (body.url, topics, body.description, body.status, str(wid)))
        audit.record(conn, actor=p.actor, action="webhook.update", resource_type="webhook", resource_id=str(wid),
                     org_id=p.org_id, request_id=request.state.request_id,
                     meta={"fields": [k for k, v in body.model_dump().items() if v is not None and k != "expected_version"]})
        row = db.one(conn, "SELECT * FROM webhook_endpoints WHERE id=%s", (str(wid),))
    return ok(request, _endpoint_out(row))


@app.delete("/v1/webhooks/{wid}")
def delete_webhook(request: Request, wid: uuid.UUID):
    p = _owner(request)
    with db.tx() as conn:
        _load_endpoint(conn, wid, p.org_id, lock=True)
        db.execute(conn, "DELETE FROM webhook_endpoints WHERE id=%s", (str(wid),))
        audit.record(conn, actor=p.actor, action="webhook.delete", resource_type="webhook", resource_id=str(wid),
                     org_id=p.org_id, request_id=request.state.request_id)
    return no_content()


@app.post("/v1/webhooks/{wid}/rotate-secret")
def rotate_secret(request: Request, wid: uuid.UUID):
    p = _owner(request)
    secret = webhooks.new_secret()
    with db.tx() as conn:
        _load_endpoint(conn, wid, p.org_id, lock=True)
        db.execute(conn, """UPDATE webhook_endpoints SET secret_sealed=%s, secret_hint=%s, version=version+1,
                updated_at=now() WHERE id=%s""", (SEALER.seal(secret.encode(), str(wid).encode()), secret[-4:], str(wid)))
        audit.record(conn, actor=p.actor, action="webhook.rotate_secret", resource_type="webhook",
                     resource_id=str(wid), org_id=p.org_id, request_id=request.state.request_id)
        row = db.one(conn, "SELECT * FROM webhook_endpoints WHERE id=%s", (str(wid),))
    out = _endpoint_out(row)
    out["secret"] = secret
    return ok(request, out)


@app.post("/v1/webhooks/{wid}/test")
def test_webhook(request: Request, wid: uuid.UUID):
    p = _owner(request)
    eid, did = str(uuid.uuid4()), str(uuid.uuid4())
    with db.tx() as conn:
        _load_endpoint(conn, wid, p.org_id)
        body = {"id": eid, "topic": "webhook.test", "occurred_at": utcnow().isoformat(), "org_id": p.org_id,
                "data": {"message": "METRAS webhook test"}}
        db.execute(conn, """INSERT INTO webhook_deliveries (id, endpoint_id, org_id, event_id, topic, body)
                VALUES (%s,%s,%s,%s,'webhook.test',%s::jsonb)""", (did, str(wid), p.org_id, eid, json.dumps(body)))
        audit.record(conn, actor=p.actor, action="webhook.test", resource_type="webhook", resource_id=str(wid),
                     org_id=p.org_id, request_id=request.state.request_id)
    return ok(request, {"delivery_id": did, "event_id": eid}, status=202)


@app.get("/v1/webhooks/{wid}/deliveries")
def list_deliveries(request: Request, wid: uuid.UUID, status: Literal["pending", "delivered", "dlq"] | None = None,
                    limit: int | None = None, cursor: str | None = None):
    p = _owner(request)
    lim = page_params(limit)
    cur = decode_cursor(cursor)
    with db.tx() as conn:
        _load_endpoint(conn, wid, p.org_id)
        rows = db.all_rows(conn, """SELECT id, event_id, topic, status, attempts, last_status_code, last_error,
                next_attempt_at, delivered_at, dead_at, redeliveries, created_at FROM webhook_deliveries
                WHERE endpoint_id=%s AND (%s::text IS NULL OR status=%s::text)
                  AND (%s::timestamptz IS NULL OR (created_at, id) < (%s::timestamptz, %s::uuid))
                ORDER BY created_at DESC, id DESC LIMIT %s""",
                           (str(wid), status, status, cur and cur[0], cur and cur[0], cur and cur[1], lim + 1))
    page = paged(rows, lim)
    page["items"] = [jsonable(r) for r in page["items"]]
    return ok(request, page)


@app.post("/v1/webhooks/{wid}/deliveries/{did}/redeliver")
def redeliver(request: Request, wid: uuid.UUID, did: uuid.UUID):
    p = _owner(request)
    with db.tx() as conn:
        _load_endpoint(conn, wid, p.org_id)
        row = db.one(conn, "SELECT * FROM webhook_deliveries WHERE id=%s AND endpoint_id=%s FOR UPDATE",
                     (str(did), str(wid)))
        if not row:
            raise not_found("Delivery not found")
        if row["status"] != "dlq":
            raise conflict("not_in_dlq", "Only deliveries in the dead-letter queue can be redelivered")
        if row["redeliveries"] >= webhooks.MAX_REDELIVERIES:
            raise conflict("redelivery_limit", "This delivery has been redelivered too many times")
        db.execute(conn, """UPDATE webhook_deliveries SET status='pending', attempts=0, next_attempt_at=now(),
                dead_at=NULL, redeliveries=redeliveries+1 WHERE id=%s""", (str(did),))
        audit.record(conn, actor=p.actor, action="webhook.redeliver", resource_type="webhook_delivery",
                     resource_id=str(did), org_id=p.org_id, request_id=request.state.request_id)
    return ok(request, {"id": str(did), "status": "pending"}, status=202)


# ---------------------------------------------------------------- notifications (FR-29)
@app.get("/v1/notifications")
def list_notifications(request: Request, unread: bool = False, limit: int | None = None, cursor: str | None = None):
    p = rt.auth.require(request, scope="dashboard:read", roles=READ_ROLES)
    lim = page_params(limit)
    cur = decode_cursor(cursor)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT n.id, n.topic, n.severity, n.title_en, n.title_ar, n.data, n.created_at,
                r.read_at FROM notifications n
                LEFT JOIN notification_reads r ON r.notification_id=n.id AND r.actor=%s
                WHERE n.org_id=%s AND (NOT %s OR r.read_at IS NULL)
                  AND (%s::timestamptz IS NULL OR (n.created_at, n.id) < (%s::timestamptz, %s::uuid))
                ORDER BY n.created_at DESC, n.id DESC LIMIT %s""",
                           (p.actor, p.org_id, unread, cur and cur[0], cur and cur[0], cur and cur[1], lim + 1))
        unread_n = db.one(conn, """SELECT count(*)::int AS n FROM notifications n WHERE n.org_id=%s AND NOT EXISTS
                (SELECT 1 FROM notification_reads r WHERE r.notification_id=n.id AND r.actor=%s)""",
                          (p.org_id, p.actor))["n"]
    page = paged(rows, lim)
    page["items"] = [jsonable(r) for r in page["items"]]
    page["unread"] = unread_n
    return ok(request, page)


@app.post("/v1/notifications/{nid}/read")
def read_notification(request: Request, nid: uuid.UUID):
    p = rt.auth.require(request, scope="dashboard:read", roles=READ_ROLES)
    with db.tx() as conn:
        if not db.one(conn, "SELECT 1 FROM notifications WHERE id=%s AND org_id=%s", (str(nid), p.org_id)):
            raise not_found("Notification not found")
        db.execute(conn, """INSERT INTO notification_reads (notification_id, actor) VALUES (%s,%s)
                ON CONFLICT DO NOTHING""", (str(nid), p.actor))
    return ok(request, {"id": str(nid), "read": True})


@app.post("/v1/notifications/read-all")
def read_all(request: Request):
    p = rt.auth.require(request, scope="dashboard:read", roles=READ_ROLES)
    with db.tx() as conn:
        n = db.execute(conn, """INSERT INTO notification_reads (notification_id, actor)
                SELECT id, %s FROM notifications WHERE org_id=%s ON CONFLICT DO NOTHING""", (p.actor, p.org_id))
    return ok(request, {"marked": n})


# ---------------------------------------------------------------- dashboard overview (FR-23)
@app.get("/v1/dashboard/overview")
def overview(request: Request, days: int = Query(7, ge=1, le=90)):
    """Counts for the caller's organization over the last `days` days (UTC). Every figure comes from a stored row;
    a section whose service does not answer is reported as unavailable, never filled in."""
    p = rt.auth.require(request, scope="dashboard:read", roles=READ_ROLES)
    now = utcnow()
    since = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    params = {"org_id": p.org_id, "since": since.isoformat()}
    sections, unavailable = {}, []
    for name, service in (("analyses", "analysis"), ("intelligence", "threat_intel"), ("compliance", "compliance")):
        try:
            sections[name] = rt.internal.json(service, "GET", "/internal/v1/org-stats", params=params,
                                              request_id=request.state.request_id)
        except ApiError:
            sections[name] = None
            unavailable.append(name)
    with db.tx() as conn:
        plan = plan_for(conn, p.org_id)
        used = db.one(conn, """SELECT coalesce(sum(units),0)::int AS n FROM usage_events WHERE org_id=%s
                AND day >= %s""", (p.org_id, since.date()))["n"]
        hooks = db.all_rows(conn, """SELECT status, count(*)::int AS n FROM webhook_deliveries WHERE org_id=%s
                AND created_at >= %s GROUP BY status""", (p.org_id, since))
        unread = db.one(conn, """SELECT count(*)::int AS n FROM notifications n WHERE n.org_id=%s AND NOT EXISTS
                (SELECT 1 FROM notification_reads r WHERE r.notification_id=n.id AND r.actor=%s)""",
                        (p.org_id, p.actor))["n"]
    sections["usage"] = {"plan": plan["code"], "daily_quota": plan["daily_quota"], "units_in_period": used}
    sections["webhooks"] = {"deliveries_by_status": {r["status"]: r["n"] for r in hooks}}
    sections["notifications"] = {"unread": unread}
    return ok(request, {"org_id": p.org_id, "period": {"from": since.isoformat(), "to": now.isoformat(),
                                                       "days": days, "timezone": "UTC"},
                        "as_of": now.isoformat(), "sections": sections, "unavailable": unavailable})


# ---------------------------------------------------------------- audit aggregation (FR-30)
AUDITED = ("identity", "analysis", "ml", "url_intel", "threat_intel", "compliance")


def _collect_audit(request: Request, org_id: str | None, since, until, action, result, limit: int, verify: bool):
    params = {"org_id": org_id, "since": since and since.isoformat(), "until": until and until.isoformat(),
              "action": action, "result": result, "limit": limit, "verify": "true" if verify else None}
    events, chains, unavailable = [], {}, []
    for service in AUDITED:
        try:
            data = rt.internal.json(service, "GET", "/internal/v1/audit", params=params,
                                    request_id=request.state.request_id)
        except ApiError:
            unavailable.append(service)
            continue
        events += [dict(e, service=service) for e in data["events"]]
        if verify:
            chains[service] = data["chain"]
    with db.tx() as conn:
        own = audit.query(conn, org_id=org_id, since=since, until=until, action=action, result=result, limit=limit)
        if verify:
            good, n = audit.verify_chain(conn)
            chains["integrations"] = {"ok": good, "verified_rows": n}
    events += [dict(e, service="integrations") for e in own]
    events.sort(key=lambda e: e["occurred_at"], reverse=True)
    return {"events": events[:limit], "chains": chains if verify else None, "unavailable": unavailable,
            "as_of": utcnow().isoformat()}


@app.get("/v1/admin/audit")
def admin_audit(request: Request, org_id: uuid.UUID | None = None, since: datetime | None = None,
                until: datetime | None = None, action: str | None = Query(None, max_length=80),
                result: str | None = Query(None, pattern="^(success|denied|failure)$"),
                limit: int = Query(100, ge=1, le=500), verify: bool = False):
    p = rt.auth.require(request, org=False, allow_api_key=False, platform_role="platform_admin")
    out = _collect_audit(request, org_id and str(org_id), since, until, action, result, limit, verify)
    with db.tx() as conn:
        audit.record(conn, actor=p.actor, action="audit.read", resource_type="audit", resource_id=None,
                     org_id=org_id and str(org_id), request_id=request.state.request_id,
                     meta={"returned": len(out["events"]), "verify": verify})
    return ok(request, out)


@app.get("/v1/audit")
def org_audit(request: Request, since: datetime | None = None, until: datetime | None = None,
              action: str | None = Query(None, max_length=80),
              result: str | None = Query(None, pattern="^(success|denied|failure)$"),
              limit: int = Query(100, ge=1, le=500)):
    p = rt.auth.require(request, roles=OWNER_ROLES, allow_api_key=False)
    out = _collect_audit(request, p.org_id, since, until, action, result, limit, False)
    return ok(request, out)


# ---------------------------------------------------------------- org purge (FR-31)
@app.post("/internal/v1/purge-org")
def purge_org(request: Request, body: dict, _=rt.internal_only("identity")):
    org = str(uuid.UUID(str(body.get("org_id"))))
    with db.tx() as conn:
        hooks = db.execute(conn, "DELETE FROM webhook_endpoints WHERE org_id=%s", (org,))  # deliveries cascade
        db.execute(conn, "DELETE FROM webhook_deliveries WHERE org_id=%s", (org,))
        notes = db.execute(conn, "DELETE FROM notifications WHERE org_id=%s", (org,))
        db.execute(conn, "DELETE FROM usage_events WHERE org_id=%s", (org,))
        db.execute(conn, "DELETE FROM usage_counters WHERE scope='org' AND scope_id=%s", (org,))
        db.execute(conn, "DELETE FROM org_plans WHERE org_id=%s", (org,))
        db.execute(conn, "DELETE FROM event_log WHERE org_id=%s", (org,))
    return ok(request, {"webhooks": hooks, "notifications": notes})
