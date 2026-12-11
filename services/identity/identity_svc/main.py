"""Identity service: users, organizations, memberships, sessions, MFA, API keys, platform admin."""
from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

import jwt
from fastapi import Body, Query, Request
from pydantic import BaseModel, Field

from mtr_common import audit, db
from mtr_common.api import create_app, no_content, ok
from mtr_common.authz import OWNER_ROLES, READ_ROLES, Principal, check, credential_from
from mtr_common.config import env, env_b64key, env_bool
from mtr_common.crypto import Sealer, constant_eq
from mtr_common.errors import ApiError, conflict, forbidden, not_found, too_many, unauthorized, unprocessable
from mtr_common.ratelimit import RateLimiter
from mtr_common.runtime import Runtime, decode_cursor, jsonable, page_params, paged

from . import mailer
from .security import (TokenTool, backup_code, hash_password, needs_rehash, new_totp_secret, normalize_backup,
                       normalize_email, password_problems, totp_step_if_valid, verify_password)

rt = Runtime("identity")
pepper = env_b64key("MTR_TOKEN_PEPPER")
tokens = TokenTool(pepper, env("MTR_JWT_PRIVATE_KEY", required=True))
sealer = Sealer(env("MTR_DATA_KEY", required=True))
limiter = RateLimiter(rt.settings.redis_url, "idn")
PUBLIC_URL = env("MTR_PUBLIC_BASE_URL", required=True).rstrip("/")
ALL_SERVICES = ("analysis", "ml", "url_intel", "threat_intel", "compliance", "integrations", "gateway")

app = create_app("identity", ready_checks=[limiter.ping])

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
API_SCOPES = {"analysis:read", "analysis:write", "intel:read", "intel:write", "compliance:read",
              "compliance:write", "dashboard:read"}
REFRESH_TTL = timedelta(days=14)
FAMILY_TTL = timedelta(days=30)
LOCK_AFTER = 10
LOCK_FOR = timedelta(minutes=15)


@app.on_event("startup")
def _start_workers():
    if env_bool("MTR_RUN_WORKERS", True):
        mailer.MailWorker(sealer).start()


def now() -> datetime:
    return datetime.now(timezone.utc)


def rid(request: Request) -> str:
    return request.state.request_id


def client_ip(request: Request) -> str:
    return request.headers.get("X-Mtr-Client-Ip") or (request.client.host if request.client else "unknown")


def limit(key: str, n: int, window: int) -> None:
    try:
        allowed, retry = limiter.hit(key, n, window)
    except Exception:  # noqa: BLE001 - identity limits fail closed
        raise ApiError(503, "unavailable", "Rate limiter unavailable")
    if not allowed:
        raise too_many(retry)


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def plain(value: str | None) -> str | None:
    """Names and reasons are single-line plain text; control characters are refused."""
    if value is not None and _CONTROL.search(value):
        raise unprocessable("invalid_text", "Text fields cannot contain control characters")
    return value.strip() if value is not None else None


def valid_email(email: str) -> str:
    email = normalize_email(email)
    if not EMAIL_RE.match(email):
        raise unprocessable("invalid_email", "Email address is not valid")
    return email


# --------------------------------------------------------------------------- introspection

def introspect_core(conn, kind: str, credential: str, org_id: str | None) -> dict:
    if kind == "bearer":
        try:
            claims = tokens.decode_access(credential)
        except jwt.PyJWTError:
            raise unauthorized("Invalid or expired access token", "invalid_token")
        row = db.one(conn, """SELECT u.id, u.status, u.platform_roles,
                (SELECT count(*) FROM sessions s WHERE s.family_id=%s AND s.user_id=u.id AND s.revoked_at IS NULL
                   AND s.family_expires_at > now()) AS live
              FROM users u WHERE u.id=%s""", (claims["sid"], claims["sub"]))
        if not row or row["status"] != "active" or row["live"] == 0:
            raise unauthorized("Session is no longer valid", "invalid_token")
        out = {"kind": "user", "user_id": str(row["id"]), "session_id": claims["sid"], "mfa": bool(claims.get("mfa")),
               "platform_roles": list(row["platform_roles"])}
        if org_id:
            m = db.one(conn, """SELECT m.role, o.status FROM memberships m JOIN organizations o ON o.id=m.org_id
                                WHERE m.org_id=%s AND m.user_id=%s""", (org_id, row["id"]))
            if not m:
                raise not_found()
            if m["status"] != "active":
                raise forbidden("Organization is not active", "org_inactive")
            out.update(org_id=org_id, role=m["role"])
        return out
    if kind == "api_key":
        parts = credential.split("_")
        if len(parts) < 3 or parts[0] != "mtk":
            raise unauthorized("Invalid API key", "invalid_api_key")
        prefix = parts[1]
        key = db.one(conn, """SELECT k.*, o.status AS org_status FROM api_keys k JOIN organizations o ON o.id=k.org_id
                              WHERE k.prefix=%s""", (prefix,))
        if not key or not constant_eq(bytes(key["key_hash"]), tokens.digest(credential)):
            raise unauthorized("Invalid API key", "invalid_api_key")
        if key["revoked_at"] is not None or key["expires_at"] <= now():
            raise unauthorized("API key revoked or expired", "invalid_api_key")
        if key["org_status"] != "active":
            raise forbidden("Organization is not active", "org_inactive")
        db.execute(conn, """UPDATE api_keys SET last_used_at=now() WHERE id=%s
                            AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds')""", (key["id"],))
        return {"kind": "api_key", "key_id": str(key["id"]), "org_id": str(key["org_id"]), "scopes": list(key["scopes"]),
                "quota_per_day": key["quota_per_day"]}
    raise unauthorized()


def principal(request: Request, *, org_id: str | None = None, roles=READ_ROLES, require_mfa=False,
              platform_role: str | None = None, allow_unverified_org=False) -> Principal:
    kind, credential = credential_from(request)
    if kind == "api_key":
        raise forbidden("API keys cannot manage identity", "api_key_not_allowed")
    with db.tx() as conn:
        data = introspect_core(conn, kind, credential, org_id)
    p = Principal(**data)
    check(p, roles=roles, org=org_id is not None, require_mfa=require_mfa, platform_role=platform_role)
    return p


class IntrospectIn(BaseModel):
    kind: Literal["bearer", "api_key"]
    credential: str = Field(min_length=10, max_length=4096)
    org_id: str | None = Field(default=None, pattern=r"^[0-9a-f-]{36}$")


@app.post("/internal/v1/introspect")
def internal_introspect(request: Request, body: IntrospectIn, _=rt.internal_only(*ALL_SERVICES)):
    with db.tx() as conn:
        return ok(request, introspect_core(conn, body.kind, body.credential, body.org_id))


@app.get("/internal/v1/orgs/{org_id}")
def internal_org(request: Request, org_id: uuid.UUID, _=rt.internal_only(*ALL_SERVICES)):
    with db.tx() as conn:
        org = db.one(conn, "SELECT id, status, region, plan_id, retention_days FROM organizations WHERE id=%s", (org_id,))
    if not org:
        raise not_found()
    return ok(request, jsonable(org))


audit.mount_internal(app, rt)


# --------------------------------------------------------------------------- sessions

def issue_session(conn, user_id, mfa: bool, family_id=None, family_expires=None) -> dict:
    session_id = str(uuid.uuid4())
    family_id = family_id or str(uuid.uuid4())
    family_expires = family_expires or (now() + FAMILY_TTL)
    refresh, digest = tokens.opaque("mrt_")
    expires = min(now() + REFRESH_TTL, family_expires)
    db.execute(conn, """INSERT INTO sessions (id, user_id, family_id, token_hash, mfa, expires_at, family_expires_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s)""", (session_id, user_id, family_id, digest, mfa, expires, family_expires))
    access = tokens.access_token(str(user_id), str(family_id), mfa)
    return {"session_id": session_id, "access_token": access, "refresh_token": refresh, "token_type": "Bearer",
            "expires_in": 600, "mfa": mfa, "_family": family_id}


def session_out(s: dict) -> dict:
    return {k: v for k, v in s.items() if not k.startswith("_")}


def revoke_family(conn, family_id, reason: str) -> int:
    return db.execute(conn, """UPDATE sessions SET revoked_at=now(), revoke_reason=%s
                               WHERE family_id=%s AND revoked_at IS NULL""", (reason, family_id))


def revoke_all(conn, user_id, reason: str) -> int:
    return db.execute(conn, "UPDATE sessions SET revoked_at=now(), revoke_reason=%s WHERE user_id=%s AND revoked_at IS NULL",
                      (reason, user_id))


# --------------------------------------------------------------------------- registration

class RegisterIn(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    display_name: str = Field(min_length=1, max_length=80)
    org_name: str = Field(min_length=2, max_length=120)
    region: Literal["gcc", "levant", "egypt", "maghreb", "other"]
    locale: Literal["ar", "en"] = "ar"


def new_slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:30] or "org"
    if len(base) < 3:
        base = f"org-{base}"
    return f"{base}-{secrets.token_hex(3)}"


def create_org(conn, name: str, region: str, owner_id, status: str) -> str:
    name = plain(name)
    org_id = str(uuid.uuid4())
    db.execute(conn, "INSERT INTO organizations (id, slug, name, status, region) VALUES (%s,%s,%s,%s,%s)",
               (org_id, new_slug(name), name.strip(), status, region))
    db.execute(conn, "INSERT INTO memberships (org_id, user_id, role) VALUES (%s,%s,'owner')", (org_id, owner_id))
    return org_id


def queue_email_token(conn, user_id, email, locale, purpose: str, ttl: timedelta, path: str) -> None:
    raw, digest = tokens.opaque("met_" if purpose == "verify" else "mpr_")
    db.execute(conn, """INSERT INTO email_tokens (id, user_id, purpose, token_hash, expires_at)
                        VALUES (%s,%s,%s,%s,%s)""", (str(uuid.uuid4()), user_id, purpose, digest, now() + ttl))
    mailer.enqueue(conn, sealer, email, purpose, locale, {"link": f"{PUBLIC_URL}/{locale}/{path}?token={raw}"})


@app.post("/v1/auth/register")
def register(request: Request, body: RegisterIn):
    limit(f"register_ip:{client_ip(request)}", 10, 3600)
    email = valid_email(body.email)
    plain(body.display_name), plain(body.org_name)
    problems = password_problems(body.password, email)
    if problems:
        raise unprocessable("weak_password", "Password does not meet the policy", {"problems": problems})
    pw_hash = hash_password(body.password)
    with db.tx() as conn:
        existing = db.one(conn, "SELECT id, locale FROM users WHERE email_norm=%s", (email.lower(),))
        if existing:
            mailer.enqueue(conn, sealer, email, "account_exists", existing["locale"], {})
            audit.record(conn, actor="anonymous", action="auth.register", resource_type="user",
                         resource_id=str(existing["id"]), result="denied", request_id=rid(request),
                         meta={"reason": "exists"})
        else:
            user_id = str(uuid.uuid4())
            db.execute(conn, """INSERT INTO users (id, email, email_norm, password_hash, status, display_name, locale)
                                VALUES (%s,%s,%s,%s,'pending_verification',%s,%s)""",
                       (user_id, email, email.lower(), pw_hash, body.display_name.strip(), body.locale))
            org_id = create_org(conn, body.org_name, body.region, user_id, "pending")
            queue_email_token(conn, user_id, email, body.locale, "verify", timedelta(hours=24), "verify")
            audit.record(conn, actor=f"user:{user_id}", action="auth.register", resource_type="organization",
                         resource_id=org_id, org_id=org_id, request_id=rid(request))
    # Identical response either way, so the endpoint does not reveal which emails exist.
    return ok(request, {"status": "verification_sent"}, 201)


class TokenIn(BaseModel):
    token: str = Field(min_length=20, max_length=200)


@app.post("/v1/auth/verify-email")
def verify_email(request: Request, body: TokenIn):
    limit(f"verify_ip:{client_ip(request)}", 30, 3600)
    with db.tx() as conn:
        row = db.one(conn, """SELECT * FROM email_tokens WHERE token_hash=%s AND purpose='verify'
                              AND used_at IS NULL AND expires_at > now() FOR UPDATE""", (tokens.digest(body.token),))
        if not row:
            raise unprocessable("invalid_token", "Verification link is invalid or expired")
        db.execute(conn, "UPDATE email_tokens SET used_at=now() WHERE id=%s", (row["id"],))
        db.execute(conn, """UPDATE users SET status='active', verified_at=now()
                            WHERE id=%s AND status='pending_verification'""", (row["user_id"],))
        db.execute(conn, """UPDATE organizations SET status='active', updated_at=now() WHERE status='pending'
                            AND id IN (SELECT org_id FROM memberships WHERE user_id=%s AND role='owner')""", (row["user_id"],))
        audit.record(conn, actor=f"user:{row['user_id']}", action="auth.verify_email", resource_type="user",
                     resource_id=str(row["user_id"]), request_id=rid(request))
    return ok(request, {"status": "verified"})


# --------------------------------------------------------------------------- login & MFA

class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


@app.post("/v1/auth/login")
def login(request: Request, body: LoginIn):
    email = normalize_email(body.email).lower()
    limit(f"login_ip:{client_ip(request)}", 60, 900)
    limit(f"login_acct:{tokens.digest(email).hex()[:32]}", 12, 900)
    failure: ApiError | None = None
    result: dict | None = None
    # Failed attempts are committed before the error is raised, so the lockout counter really counts.
    with db.tx() as conn:
        user = db.one(conn, "SELECT * FROM users WHERE email_norm=%s FOR UPDATE", (email,))
        good = verify_password(user["password_hash"] if user else None, body.password)
        if user and user["locked_until"] and user["locked_until"] > now():
            failure = too_many(int((user["locked_until"] - now()).total_seconds()) + 1,
                               "Too many failed sign-ins; try again later", "account_locked")
        elif not user or not good:
            if user:
                failed = user["failed_logins"] + 1
                db.execute(conn, "UPDATE users SET failed_logins=%s, locked_until=%s WHERE id=%s",
                           (0 if failed >= LOCK_AFTER else failed, now() + LOCK_FOR if failed >= LOCK_AFTER else None,
                            user["id"]))
                audit.record(conn, actor=f"user:{user['id']}", action="auth.login", resource_type="user",
                             resource_id=str(user["id"]), result="denied", request_id=rid(request),
                             meta={"reason": "bad_password", "locked": failed >= LOCK_AFTER})
            failure = unauthorized("Email or password is incorrect", "invalid_credentials")
        elif user["status"] == "pending_verification":
            failure = forbidden("Verify your email before signing in", "email_not_verified")
        elif user["status"] != "active":
            failure = forbidden("Account is disabled", "account_disabled")
        else:
            updates, params = "failed_logins=0, locked_until=NULL", (user["id"],)
            if needs_rehash(user["password_hash"]):
                updates, params = updates + ", password_hash=%s", (hash_password(body.password), user["id"])
            db.execute(conn, f"UPDATE users SET {updates} WHERE id=%s", params)
            if user["mfa_enabled"]:
                raw, digest = tokens.opaque("mmc_")
                db.execute(conn, "INSERT INTO mfa_challenges (id, user_id, token_hash, expires_at) VALUES (%s,%s,%s,%s)",
                           (str(uuid.uuid4()), user["id"], digest, now() + timedelta(minutes=5)))
                audit.record(conn, actor=f"user:{user['id']}", action="auth.login", resource_type="user",
                             resource_id=str(user["id"]), request_id=rid(request), meta={"stage": "mfa_challenge"})
                result = {"mfa_required": True, "mfa_token": raw, "expires_in": 300}
            else:
                session = issue_session(conn, user["id"], mfa=False)
                audit.record(conn, actor=f"user:{user['id']}", action="auth.login", resource_type="session",
                             resource_id=session["session_id"], request_id=rid(request))
                result = {"mfa_required": False, **session_out(session)}
    if failure:
        raise failure
    return ok(request, result)


class MfaVerifyIn(BaseModel):
    mfa_token: str | None = Field(default=None, min_length=20, max_length=200)
    code: str | None = Field(default=None, max_length=12)
    backup_code: str | None = Field(default=None, max_length=20)


def _check_second_factor(conn, user_id, code: str | None, backup: str | None) -> str:
    cred = db.one(conn, "SELECT * FROM mfa_credentials WHERE user_id=%s FOR UPDATE", (user_id,))
    if not cred:
        return ""
    if code:
        secret = sealer.open(bytes(cred["secret_enc"]), aad=str(user_id).encode()).decode()
        step = totp_step_if_valid(secret, code, cred["last_used_step"])
        if step is not None:
            db.execute(conn, "UPDATE mfa_credentials SET last_used_step=%s WHERE user_id=%s", (step, user_id))
            return "totp"
    if backup and cred["confirmed_at"]:
        norm = normalize_backup(backup)
        if norm and db.execute(conn, """UPDATE backup_codes SET used_at=now() WHERE user_id=%s AND code_hash=%s
                                        AND used_at IS NULL""", (user_id, tokens.digest(norm))) == 1:
            return "backup_code"
    return ""


@app.post("/v1/auth/2fa/verify")
def mfa_verify(request: Request, body: MfaVerifyIn):
    if body.mfa_token:
        limit(f"mfa_ip:{client_ip(request)}", 30, 900)
        with db.tx() as conn:
            ch = db.one(conn, """SELECT * FROM mfa_challenges WHERE token_hash=%s AND used_at IS NULL
                                 AND expires_at > now() FOR UPDATE""", (tokens.digest(body.mfa_token),))
            if not ch or ch["attempts"] >= 5:
                raise unauthorized("MFA challenge is invalid or expired", "invalid_mfa_challenge")
            db.execute(conn, "UPDATE mfa_challenges SET attempts=attempts+1 WHERE id=%s", (ch["id"],))
            method = _check_second_factor(conn, ch["user_id"], body.code, body.backup_code)
        if not method:
            raise unauthorized("Code is not valid", "invalid_mfa_code")
        with db.tx() as conn:
            db.execute(conn, "UPDATE mfa_challenges SET used_at=now() WHERE id=%s AND used_at IS NULL", (ch["id"],))
            user = db.one(conn, "SELECT status FROM users WHERE id=%s", (ch["user_id"],))
            if not user or user["status"] != "active":
                raise forbidden("Account is disabled", "account_disabled")
            session = issue_session(conn, ch["user_id"], mfa=True)
            audit.record(conn, actor=f"user:{ch['user_id']}", action="auth.mfa_verify", resource_type="session",
                         resource_id=session["session_id"], request_id=rid(request), meta={"method": method})
        return ok(request, session_out(session))
    # Enrollment confirmation for a signed-in user.
    p = principal(request)
    if not body.code:
        raise unprocessable("code_required", "Enter the 6-digit code from your authenticator app")
    with db.tx() as conn:
        cred = db.one(conn, "SELECT * FROM mfa_credentials WHERE user_id=%s FOR UPDATE", (p.user_id,))
        if not cred or cred["confirmed_at"] is not None:
            raise conflict("mfa_not_pending", "No pending MFA enrollment")
        secret = sealer.open(bytes(cred["secret_enc"]), aad=p.user_id.encode()).decode()
        step = totp_step_if_valid(secret, body.code, cred["last_used_step"])
        if step is None:
            raise unauthorized("Code is not valid", "invalid_mfa_code")
        db.execute(conn, "UPDATE mfa_credentials SET confirmed_at=now(), last_used_step=%s WHERE user_id=%s",
                   (step, p.user_id))
        db.execute(conn, "UPDATE users SET mfa_enabled=true WHERE id=%s", (p.user_id,))
        db.execute(conn, "DELETE FROM backup_codes WHERE user_id=%s", (p.user_id,))
        codes = [backup_code() for _ in range(10)]
        for c in codes:
            db.execute(conn, "INSERT INTO backup_codes (id, user_id, code_hash) VALUES (%s,%s,%s)",
                       (str(uuid.uuid4()), p.user_id, tokens.digest(c)))
        revoke_all(conn, p.user_id, "mfa_enabled")
        session = issue_session(conn, p.user_id, mfa=True)
        audit.record(conn, actor=p.actor, action="auth.mfa_enable", resource_type="user", resource_id=p.user_id,
                     request_id=rid(request))
    return ok(request, {"backup_codes": codes, **session_out(session)})


class PasswordIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)


@app.post("/v1/auth/2fa/enable")
def mfa_enable(request: Request, body: PasswordIn):
    p = principal(request)
    limit(f"stepup:{p.user_id}", 10, 900)
    with db.tx() as conn:
        user = db.one(conn, "SELECT * FROM users WHERE id=%s FOR UPDATE", (p.user_id,))
        if not verify_password(user["password_hash"], body.password):
            raise unauthorized("Password is incorrect", "step_up_failed")
        if user["mfa_enabled"]:
            raise conflict("mfa_already_enabled", "MFA is already enabled")
        secret = new_totp_secret()
        blob = sealer.seal(secret.encode(), aad=p.user_id.encode())
        db.execute(conn, """INSERT INTO mfa_credentials (user_id, secret_enc) VALUES (%s,%s)
                            ON CONFLICT (user_id) DO UPDATE SET secret_enc=EXCLUDED.secret_enc, confirmed_at=NULL,
                            last_used_step=0, created_at=now()""", (p.user_id, blob))
        audit.record(conn, actor=p.actor, action="auth.mfa_enroll_start", resource_type="user", resource_id=p.user_id,
                     request_id=rid(request))
    uri = f"otpauth://totp/METRAS:{user['email']}?secret={secret}&issuer=METRAS&digits=6&period=30"
    return ok(request, {"secret": secret, "otpauth_uri": uri})


class MfaDisableIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=20)


@app.post("/v1/auth/2fa/disable")
def mfa_disable(request: Request, body: MfaDisableIn):
    p = principal(request)
    limit(f"stepup:{p.user_id}", 10, 900)
    with db.tx() as conn:
        user = db.one(conn, "SELECT * FROM users WHERE id=%s FOR UPDATE", (p.user_id,))
        if not user["mfa_enabled"]:
            raise conflict("mfa_not_enabled", "MFA is not enabled")
        method = _check_second_factor(conn, p.user_id, body.code, body.code)
        if not verify_password(user["password_hash"], body.password) or not method:
            raise unauthorized("Password or code is incorrect", "step_up_failed")
        db.execute(conn, "DELETE FROM mfa_credentials WHERE user_id=%s", (p.user_id,))
        db.execute(conn, "DELETE FROM backup_codes WHERE user_id=%s", (p.user_id,))
        db.execute(conn, "UPDATE users SET mfa_enabled=false WHERE id=%s", (p.user_id,))
        revoke_all(conn, p.user_id, "mfa_disabled")
        audit.record(conn, actor=p.actor, action="auth.mfa_disable", resource_type="user", resource_id=p.user_id,
                     request_id=rid(request))
    return no_content()


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=200)


@app.post("/v1/auth/refresh")
def refresh(request: Request, body: RefreshIn):
    limit(f"refresh_ip:{client_ip(request)}", 120, 900)
    with db.tx() as conn:
        s = db.one(conn, "SELECT * FROM sessions WHERE token_hash=%s FOR UPDATE", (tokens.digest(body.refresh_token),))
        if not s:
            raise unauthorized("Refresh token is not valid", "invalid_refresh")
        if s["revoked_at"] is not None:
            # A rotated or revoked token was presented again: assume theft and end the whole family.
            n = revoke_family(conn, s["family_id"], "reuse_detected")
            audit.record(conn, actor=f"user:{s['user_id']}", action="auth.refresh_reuse", resource_type="session_family",
                         resource_id=str(s["family_id"]), result="denied", request_id=rid(request), meta={"revoked": n})
            raise_after = unauthorized("Refresh token reuse detected; all sessions in this sign-in were ended",
                                       "refresh_reuse_detected")
        elif s["expires_at"] <= now() or s["family_expires_at"] <= now():
            raise unauthorized("Refresh token expired", "invalid_refresh")
        else:
            raise_after = None
            user = db.one(conn, "SELECT status FROM users WHERE id=%s", (s["user_id"],))
            if user["status"] != "active":
                raise unauthorized("Account is disabled", "account_disabled")
            new = issue_session(conn, s["user_id"], s["mfa"], s["family_id"], s["family_expires_at"])
            db.execute(conn, "UPDATE sessions SET revoked_at=now(), revoke_reason='rotated', replaced_by=%s WHERE id=%s",
                       (new["session_id"], s["id"]))
    if raise_after:
        raise raise_after
    return ok(request, session_out(new))


class LogoutIn(BaseModel):
    refresh_token: str | None = Field(default=None, min_length=20, max_length=200)


@app.post("/v1/auth/logout")
def logout(request: Request, body: LogoutIn = Body(default_factory=LogoutIn)):
    family = None
    with db.tx() as conn:
        if body.refresh_token:
            s = db.one(conn, "SELECT family_id, user_id FROM sessions WHERE token_hash=%s",
                       (tokens.digest(body.refresh_token),))
            if s:
                family, user_id = s["family_id"], s["user_id"]
        if family is None:
            p = principal(request)
            family, user_id = p.session_id, p.user_id
        revoke_family(conn, family, "logout")
        audit.record(conn, actor=f"user:{user_id}", action="auth.logout", resource_type="session_family",
                     resource_id=str(family), request_id=rid(request))
    return no_content()


class ResetIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)


@app.post("/v1/auth/password/reset")
def password_reset(request: Request, body: ResetIn):
    limit(f"reset_ip:{client_ip(request)}", 10, 3600)
    email = normalize_email(body.email).lower()
    with db.tx() as conn:
        user = db.one(conn, "SELECT id, email, locale, status FROM users WHERE email_norm=%s", (email,))
        if user and user["status"] == "active":
            queue_email_token(conn, user["id"], user["email"], user["locale"], "reset", timedelta(hours=1), "reset")
            audit.record(conn, actor="anonymous", action="auth.password_reset_request", resource_type="user",
                         resource_id=str(user["id"]), request_id=rid(request))
    return ok(request, {"status": "if_registered_email_sent"}, 202)


class ResetConfirmIn(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=1, max_length=256)


@app.post("/v1/auth/password/reset/confirm")
def password_reset_confirm(request: Request, body: ResetConfirmIn):
    limit(f"reset_ip:{client_ip(request)}", 20, 3600)
    with db.tx() as conn:
        row = db.one(conn, """SELECT t.*, u.email FROM email_tokens t JOIN users u ON u.id=t.user_id
                              WHERE t.token_hash=%s AND t.purpose='reset' AND t.used_at IS NULL AND t.expires_at > now()
                              FOR UPDATE OF t""", (tokens.digest(body.token),))
        if not row:
            raise unprocessable("invalid_token", "Reset link is invalid or expired")
        problems = password_problems(body.new_password, row["email"])
        if problems:
            raise unprocessable("weak_password", "Password does not meet the policy", {"problems": problems})
        db.execute(conn, "UPDATE email_tokens SET used_at=now() WHERE id=%s", (row["id"],))
        db.execute(conn, """UPDATE users SET password_hash=%s, password_changed_at=now(), failed_logins=0,
                            locked_until=NULL WHERE id=%s""", (hash_password(body.new_password), row["user_id"]))
        revoke_all(conn, row["user_id"], "password_reset")
        audit.record(conn, actor=f"user:{row['user_id']}", action="auth.password_reset", resource_type="user",
                     resource_id=str(row["user_id"]), request_id=rid(request))
    return ok(request, {"status": "password_changed"})


# --------------------------------------------------------------------------- account & privacy

def _account(conn, user_id) -> dict:
    user = db.one(conn, """SELECT id, email, display_name, locale, status, mfa_enabled, platform_roles, created_at,
                           verified_at FROM users WHERE id=%s""", (user_id,))
    orgs = db.all_rows(conn, """SELECT o.id AS org_id, o.name, o.slug, o.status, o.region, m.role FROM memberships m
                               JOIN organizations o ON o.id=m.org_id WHERE m.user_id=%s ORDER BY o.created_at""", (user_id,))
    return {**jsonable(user), "memberships": [jsonable(o) for o in orgs]}


@app.get("/v1/account")
def account(request: Request):
    p = principal(request)
    with db.tx() as conn:
        data = _account(conn, p.user_id)
    data["session_mfa"] = p.mfa
    return ok(request, data)


class AccountPatch(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=80)
    locale: Literal["ar", "en"] | None = None


@app.patch("/v1/account")
def account_patch(request: Request, body: AccountPatch):
    p = principal(request)
    plain(body.display_name)
    with db.tx() as conn:
        if body.display_name is not None:
            db.execute(conn, "UPDATE users SET display_name=%s WHERE id=%s", (body.display_name.strip(), p.user_id))
        if body.locale is not None:
            db.execute(conn, "UPDATE users SET locale=%s WHERE id=%s", (body.locale, p.user_id))
        data = _account(conn, p.user_id)
    return ok(request, data)


@app.get("/v1/account/export")
def account_export(request: Request):
    p = principal(request)
    with db.tx() as conn:
        data = _account(conn, p.user_id)
        data["sessions"] = [jsonable(r) for r in db.all_rows(conn, """SELECT created_at, expires_at, revoked_at,
                             revoke_reason, mfa FROM sessions WHERE user_id=%s ORDER BY created_at DESC LIMIT 200""",
                                                              (p.user_id,))]
        data["api_keys_created"] = [jsonable(r) for r in db.all_rows(conn, """SELECT id, org_id, name, prefix, scopes,
                             created_at, expires_at, revoked_at FROM api_keys WHERE created_by=%s""", (p.user_id,))]
        audit.record(conn, actor=p.actor, action="privacy.export", resource_type="user", resource_id=p.user_id,
                     request_id=rid(request))
    data["exported_at"] = now().isoformat()
    return ok(request, data)


@app.delete("/v1/account")
def account_delete(request: Request, body: PasswordIn):
    p = principal(request)
    with db.tx() as conn:
        user = db.one(conn, "SELECT * FROM users WHERE id=%s FOR UPDATE", (p.user_id,))
        if not verify_password(user["password_hash"], body.password):
            raise unauthorized("Password is incorrect", "step_up_failed")
        sole = db.all_rows(conn, """SELECT m.org_id FROM memberships m WHERE m.user_id=%s AND m.role='owner'
             AND (SELECT count(*) FROM memberships x WHERE x.org_id=m.org_id AND x.role='owner') = 1""", (p.user_id,))
        if sole:
            raise conflict("last_owner", "Transfer ownership before deleting the account",
                           {"org_ids": [str(r["org_id"]) for r in sole]})
        db.execute(conn, "DELETE FROM users WHERE id=%s", (p.user_id,))
        audit.record(conn, actor=p.actor, action="privacy.delete_account", resource_type="user", resource_id=p.user_id,
                     request_id=rid(request))
    return no_content()


# --------------------------------------------------------------------------- organizations & members

class OrgCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    region: Literal["gcc", "levant", "egypt", "maghreb", "other"]


@app.post("/v1/organizations")
def org_create(request: Request, body: OrgCreate):
    p = principal(request)
    with db.tx() as conn:
        org_id = create_org(conn, body.name, body.region, p.user_id, "active")
        audit.record(conn, actor=p.actor, action="org.create", resource_type="organization", resource_id=org_id,
                     org_id=org_id, request_id=rid(request))
        org = db.one(conn, "SELECT * FROM organizations WHERE id=%s", (org_id,))
    return ok(request, jsonable(org, drop=("disabled_reason",)), 201)


@app.get("/v1/organizations/{org_id}")
def org_get(request: Request, org_id: uuid.UUID):
    p = principal(request, org_id=str(org_id))
    with db.tx() as conn:
        org = db.one(conn, "SELECT * FROM organizations WHERE id=%s", (str(org_id),))
    data = jsonable(org, drop=("disabled_reason",))
    data["your_role"] = p.role
    return ok(request, data)


class OrgPatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    region: Literal["gcc", "levant", "egypt", "maghreb", "other"] | None = None
    retention_days: int | None = Field(default=None, ge=1, le=90)
    expected_version: int | None = Field(default=None, ge=1)


@app.patch("/v1/organizations/{org_id}")
def org_patch(request: Request, org_id: uuid.UUID, body: OrgPatch):
    p = principal(request, org_id=str(org_id), roles=OWNER_ROLES, require_mfa=True)
    plain(body.name)
    with db.tx() as conn:
        org = db.one(conn, "SELECT * FROM organizations WHERE id=%s FOR UPDATE", (str(org_id),))
        if body.expected_version is not None and body.expected_version != org["version"]:
            raise conflict("version_conflict", "Organization changed since you loaded it", {"version": org["version"]})
        db.execute(conn, """UPDATE organizations SET name=COALESCE(%s,name), region=COALESCE(%s,region),
                            retention_days=COALESCE(%s,retention_days), version=version+1, updated_at=now() WHERE id=%s""",
                   (body.name, body.region, body.retention_days, str(org_id)))
        audit.record(conn, actor=p.actor, action="org.update", resource_type="organization", resource_id=str(org_id),
                     org_id=str(org_id), request_id=rid(request),
                     meta={"fields": [k for k, v in body.model_dump().items() if v is not None and k != "expected_version"]})
        org = db.one(conn, "SELECT * FROM organizations WHERE id=%s", (str(org_id),))
    return ok(request, jsonable(org, drop=("disabled_reason",)))


@app.get("/v1/organizations/{org_id}/members")
def members(request: Request, org_id: uuid.UUID):
    principal(request, org_id=str(org_id), roles=OWNER_ROLES)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT u.id AS user_id, u.email, u.display_name, u.mfa_enabled, m.role, m.created_at
            FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.org_id=%s ORDER BY m.created_at""", (str(org_id),))
        invites = db.all_rows(conn, """SELECT id, email_norm AS email, role, expires_at, created_at FROM invitations
            WHERE org_id=%s AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()""", (str(org_id),))
    return ok(request, {"members": [jsonable(r) for r in rows], "pending_invitations": [jsonable(r) for r in invites]})


class InviteIn(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    role: Literal["owner", "analyst", "viewer"]


@app.post("/v1/organizations/{org_id}/members/invite")
def invite(request: Request, org_id: uuid.UUID, body: InviteIn):
    p = principal(request, org_id=str(org_id), roles=OWNER_ROLES, require_mfa=True)
    limit(f"invite:{org_id}", 50, 86400)
    email = valid_email(body.email)
    with db.tx() as conn:
        org = db.one(conn, "SELECT name FROM organizations WHERE id=%s", (str(org_id),))
        exists = db.one(conn, """SELECT 1 FROM memberships m JOIN users u ON u.id=m.user_id
                                 WHERE m.org_id=%s AND u.email_norm=%s""", (str(org_id), email.lower()))
        if exists:
            raise conflict("already_member", "This person is already a member")
        raw, digest = tokens.opaque("min_")
        inv_id = str(uuid.uuid4())
        db.execute(conn, """INSERT INTO invitations (id, org_id, email_norm, role, token_hash, invited_by, expires_at)
                            VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                   (inv_id, str(org_id), email.lower(), body.role, digest, p.user_id, now() + timedelta(days=7)))
        target = db.one(conn, "SELECT locale FROM users WHERE email_norm=%s", (email.lower(),))
        locale = target["locale"] if target else "ar"
        mail_id = mailer.enqueue(conn, sealer, email, "invite", locale,
                                 {"link": f"{PUBLIC_URL}/{locale}/invite?token={raw}", "org": org["name"], "role": body.role})
        audit.record(conn, actor=p.actor, action="member.invite", resource_type="invitation", resource_id=inv_id,
                     org_id=str(org_id), request_id=rid(request), meta={"role": body.role})
    return ok(request, {"invitation_id": inv_id, "mail_id": mail_id, "expires_in_days": 7}, 201)


class AcceptIn(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    display_name: str | None = Field(default=None, min_length=1, max_length=80)
    password: str | None = Field(default=None, max_length=256)
    locale: Literal["ar", "en"] = "ar"


@app.post("/v1/invitations/accept")
def accept_invite(request: Request, body: AcceptIn):
    limit(f"accept_ip:{client_ip(request)}", 30, 3600)
    signed_in = None
    if request.headers.get("Authorization"):
        signed_in = principal(request)
    with db.tx() as conn:
        inv = db.one(conn, """SELECT * FROM invitations WHERE token_hash=%s AND accepted_at IS NULL AND revoked_at IS NULL
                              AND expires_at > now() FOR UPDATE""", (tokens.digest(body.token),))
        if not inv:
            raise unprocessable("invalid_token", "Invitation is invalid or expired")
        user = db.one(conn, "SELECT * FROM users WHERE email_norm=%s", (inv["email_norm"],))
        if user:
            if not signed_in or signed_in.user_id != str(user["id"]):
                raise unauthorized("Sign in with the invited account to accept", "login_required")
            user_id = str(user["id"])
        else:
            if not body.password or not body.display_name:
                raise unprocessable("account_details_required", "Choose a display name and password")
            problems = password_problems(body.password, inv["email_norm"])
            if problems:
                raise unprocessable("weak_password", "Password does not meet the policy", {"problems": problems})
            user_id = str(uuid.uuid4())
            # Possession of the emailed token proves control of the address.
            db.execute(conn, """INSERT INTO users (id, email, email_norm, password_hash, status, display_name, locale,
                                verified_at) VALUES (%s,%s,%s,%s,'active',%s,%s,now())""",
                       (user_id, inv["email_norm"], inv["email_norm"], hash_password(body.password),
                        body.display_name.strip(), body.locale))
        db.execute(conn, """INSERT INTO memberships (org_id, user_id, role) VALUES (%s,%s,%s)
                            ON CONFLICT (org_id, user_id) DO NOTHING""", (inv["org_id"], user_id, inv["role"]))
        db.execute(conn, "UPDATE invitations SET accepted_at=now() WHERE id=%s", (inv["id"],))
        audit.record(conn, actor=f"user:{user_id}", action="member.accept", resource_type="invitation",
                     resource_id=str(inv["id"]), org_id=str(inv["org_id"]), request_id=rid(request))
    return ok(request, {"org_id": str(inv["org_id"]), "user_id": user_id, "role": inv["role"]}, 201)


def _owner_count(conn, org_id) -> int:
    return db.one(conn, "SELECT count(*) AS n FROM memberships WHERE org_id=%s AND role='owner'", (org_id,))["n"]


class MemberPatch(BaseModel):
    role: Literal["owner", "analyst", "viewer"]


@app.patch("/v1/organizations/{org_id}/members/{user_id}")
def member_patch(request: Request, org_id: uuid.UUID, user_id: uuid.UUID, body: MemberPatch):
    p = principal(request, org_id=str(org_id), roles=OWNER_ROLES, require_mfa=True)
    with db.tx() as conn:
        db.execute(conn, "SELECT id FROM organizations WHERE id=%s FOR UPDATE", (str(org_id),))
        m = db.one(conn, "SELECT role FROM memberships WHERE org_id=%s AND user_id=%s", (str(org_id), str(user_id)))
        if not m:
            raise not_found()
        if m["role"] == "owner" and body.role != "owner" and _owner_count(conn, str(org_id)) <= 1:
            raise conflict("last_owner", "An organization needs at least one owner")
        db.execute(conn, "UPDATE memberships SET role=%s WHERE org_id=%s AND user_id=%s", (body.role, str(org_id), str(user_id)))
        audit.record(conn, actor=p.actor, action="member.role_change", resource_type="membership",
                     resource_id=str(user_id), org_id=str(org_id), request_id=rid(request),
                     meta={"from": m["role"], "to": body.role})
    return ok(request, {"user_id": str(user_id), "role": body.role})


@app.delete("/v1/organizations/{org_id}/members/{user_id}")
def member_remove(request: Request, org_id: uuid.UUID, user_id: uuid.UUID):
    p = principal(request, org_id=str(org_id), roles=OWNER_ROLES, require_mfa=True)
    with db.tx() as conn:
        db.execute(conn, "SELECT id FROM organizations WHERE id=%s FOR UPDATE", (str(org_id),))
        m = db.one(conn, "SELECT role FROM memberships WHERE org_id=%s AND user_id=%s", (str(org_id), str(user_id)))
        if not m:
            raise not_found()
        if m["role"] == "owner" and _owner_count(conn, str(org_id)) <= 1:
            raise conflict("last_owner", "An organization needs at least one owner")
        db.execute(conn, "DELETE FROM memberships WHERE org_id=%s AND user_id=%s", (str(org_id), str(user_id)))
        audit.record(conn, actor=p.actor, action="member.remove", resource_type="membership", resource_id=str(user_id),
                     org_id=str(org_id), request_id=rid(request))
    return no_content()


# --------------------------------------------------------------------------- API keys

class ApiKeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    scopes: list[str] = Field(min_length=1, max_length=10)
    expires_in_days: int = Field(default=90, ge=1, le=365)
    quota_per_day: int | None = Field(default=None, ge=1, le=1_000_000)


@app.get("/v1/organizations/{org_id}/api-keys")
def api_keys(request: Request, org_id: uuid.UUID):
    principal(request, org_id=str(org_id), roles=OWNER_ROLES)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT id, name, prefix, scopes, quota_per_day, created_by, created_at, expires_at,
                                    revoked_at, last_used_at FROM api_keys WHERE org_id=%s ORDER BY created_at DESC""",
                           (str(org_id),))
    return ok(request, [jsonable(r) for r in rows])


@app.post("/v1/organizations/{org_id}/api-keys")
def api_key_create(request: Request, org_id: uuid.UUID, body: ApiKeyIn):
    p = principal(request, org_id=str(org_id), roles=OWNER_ROLES, require_mfa=True)
    plain(body.name)
    bad = sorted(set(body.scopes) - API_SCOPES)
    if bad:
        raise unprocessable("invalid_scope", "Unknown scopes", {"scopes": bad, "allowed": sorted(API_SCOPES)})
    prefix = secrets.token_hex(5)
    secret = f"mtk_{prefix}_{secrets.token_urlsafe(32)}"
    key_id = str(uuid.uuid4())
    with db.tx() as conn:
        db.execute(conn, """INSERT INTO api_keys (id, org_id, name, prefix, key_hash, scopes, quota_per_day, created_by,
                            expires_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                   (key_id, str(org_id), body.name, prefix, tokens.digest(secret), sorted(set(body.scopes)),
                    body.quota_per_day, p.user_id, now() + timedelta(days=body.expires_in_days)))
        audit.record(conn, actor=p.actor, action="api_key.create", resource_type="api_key", resource_id=key_id,
                     org_id=str(org_id), request_id=rid(request), meta={"scopes": sorted(set(body.scopes))})
        row = db.one(conn, "SELECT id, name, prefix, scopes, quota_per_day, created_at, expires_at FROM api_keys WHERE id=%s",
                     (key_id,))
    # The secret is returned once and never stored in clear text.
    return ok(request, {**jsonable(row), "secret": secret}, 201)


@app.delete("/v1/organizations/{org_id}/api-keys/{key_id}")
def api_key_revoke(request: Request, org_id: uuid.UUID, key_id: uuid.UUID):
    p = principal(request, org_id=str(org_id), roles=OWNER_ROLES, require_mfa=True)
    with db.tx() as conn:
        n = db.execute(conn, "UPDATE api_keys SET revoked_at=now() WHERE id=%s AND org_id=%s AND revoked_at IS NULL",
                       (str(key_id), str(org_id)))
        if n == 0 and not db.one(conn, "SELECT 1 FROM api_keys WHERE id=%s AND org_id=%s", (str(key_id), str(org_id))):
            raise not_found()
        audit.record(conn, actor=p.actor, action="api_key.revoke", resource_type="api_key", resource_id=str(key_id),
                     org_id=str(org_id), request_id=rid(request))
    return no_content()


# --------------------------------------------------------------------------- platform administration

class ReasonIn(BaseModel):
    reason: str = Field(min_length=5, max_length=300, pattern=r"^[^\x00-\x1f\x7f]+$")


@app.get("/v1/admin/users")
def admin_users(request: Request, limit_: int | None = Query(None, alias="limit"), cursor: str | None = None, status: str | None = None):
    principal(request, platform_role="platform_admin")
    n = page_params(limit_)
    cur = decode_cursor(cursor)
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT id, email, display_name, status, platform_roles, mfa_enabled, created_at
            FROM users WHERE (%s::text IS NULL OR status=%s)
              AND (%s::timestamptz IS NULL OR (created_at, id) < (%s::timestamptz, %s::uuid))
            ORDER BY created_at DESC, id DESC LIMIT %s""",
                           (status, status, cur[0] if cur else None, cur[0] if cur else None, cur[1] if cur else None, n + 1))
    page = paged(rows, n)
    page["items"] = [jsonable(r) for r in page["items"]]
    return ok(request, page)


def _set_user_status(request, user_id, status, reason):
    p = principal(request, platform_role="platform_admin")
    if str(user_id) == p.user_id:
        raise conflict("self_action", "You cannot change your own account status")
    with db.tx() as conn:
        n = db.execute(conn, "UPDATE users SET status=%s, disabled_reason=%s WHERE id=%s AND status <> 'pending_verification'",
                       (status, reason if status == "disabled" else None, str(user_id)))
        if n == 0:
            raise not_found()
        if status == "disabled":
            revoke_all(conn, str(user_id), "admin_disabled")
        audit.record(conn, actor=p.actor, action=f"admin.user_{status}", resource_type="user", resource_id=str(user_id),
                     request_id=rid(request), meta={"reason": reason})
    return ok(request, {"user_id": str(user_id), "status": status})


@app.post("/v1/admin/users/{user_id}/disable")
def admin_disable_user(request: Request, user_id: uuid.UUID, body: ReasonIn):
    return _set_user_status(request, user_id, "disabled", body.reason)


@app.post("/v1/admin/users/{user_id}/enable")
def admin_enable_user(request: Request, user_id: uuid.UUID, body: ReasonIn):
    return _set_user_status(request, user_id, "active", body.reason)


class RolesIn(BaseModel):
    roles: list[Literal["platform_admin", "intel_reviewer"]] = Field(max_length=2)
    reason: str = Field(min_length=5, max_length=300)


@app.post("/v1/admin/users/{user_id}/platform-roles")
def admin_roles(request: Request, user_id: uuid.UUID, body: RolesIn):
    p = principal(request, platform_role="platform_admin")
    with db.tx() as conn:
        n = db.execute(conn, "UPDATE users SET platform_roles=%s WHERE id=%s", (sorted(set(body.roles)), str(user_id)))
        if n == 0:
            raise not_found()
        revoke_all(conn, str(user_id), "roles_changed")
        audit.record(conn, actor=p.actor, action="admin.platform_roles", resource_type="user", resource_id=str(user_id),
                     request_id=rid(request), meta={"roles": sorted(set(body.roles)), "reason": body.reason})
    return ok(request, {"user_id": str(user_id), "platform_roles": sorted(set(body.roles))})


@app.get("/v1/admin/organizations")
def admin_orgs(request: Request):
    principal(request, platform_role="platform_admin")
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT o.id, o.name, o.slug, o.status, o.region, o.plan_id, o.created_at,
            (SELECT count(*) FROM memberships m WHERE m.org_id=o.id) AS members FROM organizations o
            ORDER BY o.created_at DESC LIMIT 200""")
    return ok(request, [jsonable(r) for r in rows])


@app.post("/v1/admin/organizations/{org_id}/{action}")
def admin_org_status(request: Request, org_id: uuid.UUID, action: Literal["disable", "enable"], body: ReasonIn):
    p = principal(request, platform_role="platform_admin")
    status = "disabled" if action == "disable" else "active"
    with db.tx() as conn:
        n = db.execute(conn, "UPDATE organizations SET status=%s, disabled_reason=%s, updated_at=now() WHERE id=%s",
                       (status, body.reason if status == "disabled" else None, str(org_id)))
        if n == 0:
            raise not_found()
        audit.record(conn, actor=p.actor, action=f"admin.org_{action}", resource_type="organization",
                     resource_id=str(org_id), org_id=str(org_id), request_id=rid(request), meta={"reason": body.reason})
    return ok(request, {"org_id": str(org_id), "status": status})


@app.get("/v1/admin/mail-deliveries")
def admin_mail(request: Request):
    principal(request, platform_role="platform_admin")
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT id, template, locale, status, attempts, last_error, created_at, sent_at
                                    FROM mail_outbox ORDER BY created_at DESC LIMIT 200""")
    return ok(request, [jsonable(r) for r in rows])


# --------------------------------------------------------------------------- organization deletion (FR-31)
PURGE_TARGETS = (("analysis", "/internal/v1/purge-org"), ("url_intel", "/internal/v1/purge-org"),
                 ("ml", "/internal/v1/feedback/purge-org"), ("threat_intel", "/internal/v1/purge-org"),
                 ("compliance", "/internal/v1/purge-org"), ("integrations", "/internal/v1/purge-org"))


class OrgDeleteIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    confirm_slug: str = Field(min_length=3, max_length=49)


@app.delete("/v1/organizations/{org_id}")
def org_delete(request: Request, org_id: uuid.UUID, body: OrgDeleteIn):
    """Owner-only, MFA + password step-up + typed slug. The org is disabled first, then every service purges its
    data; identity rows go last. A failed purge leaves the org disabled so the same call can be repeated."""
    org = str(org_id)
    p = principal(request, org_id=org, roles=OWNER_ROLES, require_mfa=True)
    with db.tx() as conn:
        user = db.one(conn, "SELECT password_hash FROM users WHERE id=%s", (p.user_id,))
        row = db.one(conn, "SELECT * FROM organizations WHERE id=%s FOR UPDATE", (org,))
        if not verify_password(user["password_hash"], body.password):
            raise unauthorized("Password is incorrect", "step_up_failed")
        if not constant_eq(body.confirm_slug.encode(), row["slug"].encode()):
            raise unprocessable("confirmation_mismatch", "Type the organization's slug to confirm deletion")
        db.execute(conn, """UPDATE organizations SET status='disabled', disabled_reason='deletion_in_progress',
                version=version+1, updated_at=now() WHERE id=%s""", (org,))
        audit.record(conn, actor=p.actor, action="org.delete_requested", resource_type="organization",
                     resource_id=org, org_id=org, request_id=rid(request))
    results, failed = {}, []
    for service, path in PURGE_TARGETS:
        try:
            results[service] = rt.internal.json(service, "POST", path, {"org_id": org}, request_id=rid(request))
        except ApiError as exc:
            failed.append({"service": service, "code": exc.code})
    if failed:
        with db.tx() as conn:
            audit.record(conn, actor=p.actor, action="org.delete", resource_type="organization", resource_id=org,
                         result="failure", org_id=org, request_id=rid(request),
                         meta={"failed": [f["service"] for f in failed]})
        raise ApiError(503, "purge_incomplete", "Some services could not purge yet; the organization stays disabled "
                       "and the deletion can be repeated", {"failed": failed})
    with db.tx() as conn:
        counts = {"members": db.execute(conn, "DELETE FROM memberships WHERE org_id=%s", (org,)),
                  "api_keys": db.execute(conn, "DELETE FROM api_keys WHERE org_id=%s", (org,)),
                  "invitations": db.execute(conn, "DELETE FROM invitations WHERE org_id=%s", (org,))}
        db.execute(conn, "DELETE FROM organizations WHERE id=%s", (org,))
        audit.record(conn, actor=p.actor, action="org.delete", resource_type="organization", resource_id=org,
                     org_id=org, request_id=rid(request),
                     meta={k: v for k, v in counts.items()} | {"services": len(results)})
    return ok(request, {"deleted": True, "org_id": org, "identity": counts, "services": results})
