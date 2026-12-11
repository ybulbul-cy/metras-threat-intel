"""Authentication and authorization for every service.

Credentials are introspected server-side by the identity service on each request. The client never
chooses its tenant without a verified membership: X-Org-Id is checked against memberships, and an
API key is bound to exactly one organization.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from fastapi import Request

from .errors import ApiError, forbidden, unauthorized

READ_ROLES = frozenset({"owner", "analyst", "viewer"})
WRITE_ROLES = frozenset({"owner", "analyst"})
OWNER_ROLES = frozenset({"owner"})
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@dataclass
class Principal:
    kind: str
    user_id: str | None = None
    key_id: str | None = None
    session_id: str | None = None
    org_id: str | None = None
    role: str | None = None
    scopes: list[str] = field(default_factory=list)
    mfa: bool = False
    platform_roles: list[str] = field(default_factory=list)
    quota_per_day: int | None = None

    @property
    def actor(self) -> str:
        return f"user:{self.user_id}" if self.kind == "user" else f"api_key:{self.key_id}"

    def has_platform_role(self, role: str) -> bool:
        return role in self.platform_roles


def credential_from(request: Request) -> tuple[str, str]:
    auth = request.headers.get("Authorization", "")
    api_key = request.headers.get("X-API-Key", "")
    if auth and api_key:
        raise unauthorized("Send one credential only")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token:
            return "bearer", token
    if api_key:
        return "api_key", api_key.strip()
    raise unauthorized()


def org_header(request: Request) -> str | None:
    org = request.headers.get("X-Org-Id")
    if org is None:
        return None
    org = org.strip().lower()
    if not _UUID.match(org):
        raise ApiError(400, "bad_request", "X-Org-Id must be a UUID")
    return org


class Authorizer:
    """Calls identity's introspection endpoint. Used by every service except identity itself."""

    def __init__(self, introspect):
        # introspect(kind, credential, org_id, request_id) -> dict (raises ApiError)
        self._introspect = introspect

    def require(self, request: Request, *, scope: str | None = None, roles=READ_ROLES, org: bool = True,
                allow_api_key: bool = True, require_mfa: bool = False,
                platform_role: str | None = None) -> Principal:
        kind, credential = credential_from(request)
        if kind == "api_key" and not allow_api_key:
            raise forbidden("API keys cannot perform this operation", "api_key_not_allowed")
        org_id = org_header(request) if (org and kind == "bearer") else None
        if org and kind == "bearer" and not org_id:
            raise ApiError(400, "org_required", "X-Org-Id header is required")
        data = self._introspect(kind, credential, org_id, getattr(request.state, "request_id", None))
        p = Principal(**data)
        check(p, scope=scope, roles=roles, org=org, require_mfa=require_mfa, platform_role=platform_role)
        request.state.principal = p
        return p


def check(p: Principal, *, scope=None, roles=READ_ROLES, org=True, require_mfa=False, platform_role=None) -> None:
    if platform_role:
        if p.kind != "user" or not p.has_platform_role(platform_role):
            raise forbidden("Platform role required", "platform_role_required")
        if not p.mfa:
            raise forbidden("Multi-factor authentication required for this role", "mfa_required")
        return
    if p.kind == "api_key":
        if scope and scope not in p.scopes:
            raise forbidden("API key scope does not allow this operation", "insufficient_scope")
        return
    if org:
        if not p.org_id or p.role not in roles:
            raise forbidden("Your role does not allow this operation", "insufficient_role")
        if require_mfa and not p.mfa:
            raise forbidden("Multi-factor authentication required for this operation", "mfa_required")
