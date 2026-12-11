"""Process bootstrap shared by the service apps."""
from __future__ import annotations

import base64
import json
from datetime import date, datetime
from decimal import Decimal

from fastapi import Depends, Request

from . import db, logs
from .config import ServiceSettings
from .errors import ApiError
from .internal import InternalClient, InternalVerifier
from .authz import Authorizer

DEFAULT_LIMIT = 20
MAX_LIMIT = 100


class Runtime:
    def __init__(self, service: str, *, pool_size: int = 12):
        self.service = service
        self.settings = ServiceSettings(service)
        self.log = logs.setup(service)
        if self.settings.db_dsn:
            db.init_pool(self.settings.db_dsn, self.settings.db_schema, max_size=pool_size)
        self.internal = (InternalClient(service, self.settings.internal_private_key, self.settings.service_urls)
                         if self.settings.internal_private_key else None)
        self.verifier = InternalVerifier(self.settings.internal_public_keys)
        self.auth = Authorizer(self._introspect)

    def _introspect(self, kind: str, credential: str, org_id: str | None, request_id: str | None) -> dict:
        return self.internal.json("identity", "POST", "/internal/v1/introspect",
                                  {"kind": kind, "credential": credential, "org_id": org_id},
                                  request_id=request_id)

    def internal_only(self, *allowed: str):
        allowed_set = set(allowed)

        async def dependency(request: Request) -> str:
            return await self.verifier.verify(request, allowed_set)

        return Depends(dependency)


def page_params(limit: int | None) -> int:
    if limit is None:
        return DEFAULT_LIMIT
    if limit < 1 or limit > MAX_LIMIT:
        raise ApiError(422, "validation_error", f"limit must be between 1 and {MAX_LIMIT}")
    return limit


def encode_cursor(created_at: datetime, row_id) -> str:
    raw = json.dumps([created_at.isoformat(), str(row_id)]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str | None):
    if not cursor:
        return None
    try:
        created, row_id = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
        return datetime.fromisoformat(created), row_id
    except Exception:  # noqa: BLE001
        raise ApiError(422, "validation_error", "invalid cursor")


def paged(rows: list[dict], limit: int, key=lambda r: (r["created_at"], r["id"])) -> dict:
    has_more = len(rows) > limit
    items = rows[:limit]
    next_cursor = encode_cursor(*key(items[-1])) if has_more and items else None
    return {"items": items, "next_cursor": next_cursor, "limit": limit}


def iso(value):
    return value.isoformat().replace("+00:00", "Z") if isinstance(value, datetime) else value


def jsonable(row: dict | None, *, drop: tuple = ()) -> dict | None:
    if row is None:
        return None
    out = {}
    for k, v in row.items():
        if k in drop:
            continue
        if isinstance(v, datetime):
            out[k] = iso(v)
        elif isinstance(v, date):
            out[k] = v.isoformat()
        elif isinstance(v, Decimal):
            out[k] = float(v)
        elif isinstance(v, (bytes, memoryview)):
            continue
        elif hasattr(v, "hex") and type(v).__name__ == "UUID":
            out[k] = str(v)
        else:
            out[k] = v
    return out
