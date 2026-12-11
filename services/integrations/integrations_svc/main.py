"""Integrations service: plans, atomic usage quotas, event intake (webhooks, notifications and dashboards build on it)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import Request
from pydantic import BaseModel, Field

from mtr_common import audit, db, outbox
from mtr_common.api import create_app, ok
from mtr_common.authz import OWNER_ROLES, READ_ROLES
from mtr_common.config import env
from mtr_common.crypto import keyed_hash
from mtr_common.errors import ApiError, not_found
from mtr_common.runtime import Runtime, jsonable

rt = Runtime("integrations")
HASH_KEY = keyed_hash(env("MTR_DATA_KEY", required=True).encode(), "usage-idempotency")
DEFAULT_PLAN = "community"
app = create_app("integrations")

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


EVENT_HANDLERS: list = []  # webhooks / notifications register here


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


_ = OWNER_ROLES
