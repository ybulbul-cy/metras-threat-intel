"""Identity: registration, verification, MFA, sessions, tenancy, API keys, admin (TC-01..TC-04 identity side)."""
from __future__ import annotations

import concurrent.futures as cf
import secrets
import time

import pyotp
import pytest

from conftest import next_totp, rand_ip, strong_password


def err(r):
    return r.json()["error"]["code"]


# ---------------------------------------------------------------- TC-01

def test_tc01_no_session_before_verification(st):
    u = st.new_user(verified=False)
    api = u["api"]
    r = api.post("/v1/auth/login", {"email": u["email"], "password": u["password"]}, auth=False, org=False)
    assert r.status_code == 403 and err(r) == "email_not_verified"
    assert "access_token" not in r.text


def test_tc01_register_verify_mfa_login(st):
    u = st.new_user(mfa=True)
    api = st.api()
    r = api.post("/v1/auth/login", {"email": u["email"], "password": u["password"]}, auth=False, org=False)
    assert r.status_code == 200
    d = r.json()["data"]
    assert d["mfa_required"] is True and "access_token" not in d
    # Wrong code: no session.
    r = api.post("/v1/auth/2fa/verify", {"mfa_token": d["mfa_token"], "code": "000000"}, auth=False, org=False)
    assert r.status_code == 401 and err(r) == "invalid_mfa_code"
    code = next_totp(u["totp"])
    r = api.post("/v1/auth/2fa/verify", {"mfa_token": d["mfa_token"], "code": code}, auth=False, org=False)
    assert r.status_code == 200, r.text
    assert r.json()["data"]["mfa"] is True
    # The challenge is single use.
    r2 = api.post("/v1/auth/2fa/verify", {"mfa_token": d["mfa_token"], "code": code}, auth=False, org=False)
    assert r2.status_code == 401


def test_tc01_totp_replay_rejected(st):
    u = st.new_user(mfa=True)
    api = st.api()
    code = next_totp(u["totp"])
    tokens = []
    for _ in range(2):
        r = api.post("/v1/auth/login", {"email": u["email"], "password": u["password"]}, auth=False, org=False)
        tokens.append(r.json()["data"]["mfa_token"])
    assert api.post("/v1/auth/2fa/verify", {"mfa_token": tokens[0], "code": code}, auth=False, org=False).status_code == 200
    r = api.post("/v1/auth/2fa/verify", {"mfa_token": tokens[1], "code": code}, auth=False, org=False)
    assert r.status_code == 401, "the same TOTP step must not be accepted twice"


def test_backup_code_single_use(st):
    u = st.new_user(mfa=True)
    api = st.api()
    code = u["backup_codes"][0]
    for expected in (200, 401):
        r = api.post("/v1/auth/login", {"email": u["email"], "password": u["password"]}, auth=False, org=False)
        r = api.post("/v1/auth/2fa/verify", {"mfa_token": r.json()["data"]["mfa_token"], "backup_code": code},
                     auth=False, org=False)
        assert r.status_code == expected


def test_registration_does_not_reveal_existing_email(st):
    u = st.new_user()
    api = st.api()
    t0 = time.time()
    r = api.post("/v1/auth/register", {"email": u["email"], "password": strong_password(), "display_name": "X",
                                       "org_name": "Other org", "region": "levant"}, auth=False, org=False)
    assert r.status_code == 201 and r.json()["data"] == {"status": "verification_sent"}
    msg = st.wait_mail(u["email"], t0, "already has an account")
    assert "token=" not in msg.get_content()


def test_weak_and_common_passwords_refused(st):
    api = st.api()
    for pw, problem in (("Qz9!kx", "too_short"), ("password1234", "too_common"), ("abababababababab", "too_repetitive")):
        r = api.post("/v1/auth/register", {"email": f"w{secrets.token_hex(4)}@example.test", "password": pw,
                                           "display_name": "W", "org_name": "Weak org", "region": "gcc"},
                     auth=False, org=False)
        assert r.status_code == 422 and problem in r.json()["error"]["details"]["problems"]
        assert pw not in r.text, "the password must never be echoed"


def test_lockout_after_failed_logins(st):
    u = st.new_user()
    api = st.api()
    codes = []
    for _ in range(11):
        r = api.post("/v1/auth/login", {"email": u["email"], "password": "wrong-" + secrets.token_hex(6)},
                     auth=False, org=False, headers={"X-Forwarded-For": rand_ip()})
        codes.append(r.status_code)
    assert codes[:10] == [401] * 10
    assert codes[10] == 429  # either the account lock or the per-account limit; both stop guessing
    r = api.post("/v1/auth/login", {"email": u["email"], "password": u["password"]}, auth=False, org=False,
                 headers={"X-Forwarded-For": rand_ip()})
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_unknown_email_and_wrong_password_look_the_same(st):
    u = st.new_user()
    api = st.api()
    a = api.post("/v1/auth/login", {"email": u["email"], "password": "nope-" + secrets.token_hex(8)}, auth=False, org=False)
    b = api.post("/v1/auth/login", {"email": f"none{secrets.token_hex(5)}@example.test", "password": "nope-x1y2z3w4"},
                 auth=False, org=False)
    assert a.status_code == b.status_code == 401
    assert a.json()["error"] == b.json()["error"]


# ---------------------------------------------------------------- TC-02

def test_tc02_refresh_rotation_and_reuse_revokes_family(st):
    u = st.new_user()
    api = u["api"]
    first = u["refresh"]
    r = api.post("/v1/auth/refresh", {"refresh_token": first}, auth=False, org=False)
    assert r.status_code == 200
    second = r.json()["data"]["refresh_token"]
    new_access = r.json()["data"]["access_token"]
    # Reusing the rotated token is treated as theft: the whole family ends.
    r = api.post("/v1/auth/refresh", {"refresh_token": first}, auth=False, org=False)
    assert r.status_code == 401 and err(r) == "refresh_reuse_detected"
    r = api.post("/v1/auth/refresh", {"refresh_token": second}, auth=False, org=False)
    assert r.status_code == 401
    api.token = new_access
    assert api.get("/v1/account", org=False).status_code == 401


def test_tc02_concurrent_refresh_only_one_wins(st):
    u = st.new_user()
    api = u["api"]

    def go(_):
        return api.post("/v1/auth/refresh", {"refresh_token": u["refresh"]}, auth=False, org=False).status_code

    with cf.ThreadPoolExecutor(8) as ex:
        results = list(ex.map(go, range(8)))
    assert results.count(200) <= 1, results
    assert all(c in (200, 401) for c in results)


def test_logout_ends_session(st):
    u = st.new_user()
    api = u["api"]
    assert api.post("/v1/auth/logout", {"refresh_token": u["refresh"]}, org=False).status_code == 204
    assert api.get("/v1/account", org=False).status_code == 401
    assert api.post("/v1/auth/refresh", {"refresh_token": u["refresh"]}, auth=False, org=False).status_code == 401


def test_password_reset_revokes_sessions(st):
    u = st.new_user()
    api = st.api()
    t0 = time.time()
    r = api.post("/v1/auth/password/reset", {"email": u["email"]}, auth=False, org=False)
    assert r.status_code == 202
    token = st.token_from(st.wait_mail(u["email"], t0, "/reset?token="))
    new_pw = strong_password()
    assert api.post("/v1/auth/password/reset/confirm", {"token": token, "new_password": new_pw},
                    auth=False, org=False).status_code == 200
    assert u["api"].get("/v1/account", org=False).status_code == 401
    assert api.post("/v1/auth/password/reset/confirm", {"token": token, "new_password": strong_password()},
                    auth=False, org=False).status_code == 422
    r = api.post("/v1/auth/login", {"email": u["email"], "password": new_pw}, auth=False, org=False)
    assert r.status_code == 200
    # Unknown email: same answer, no mail.
    r = api.post("/v1/auth/password/reset", {"email": f"no{secrets.token_hex(5)}@example.test"}, auth=False, org=False)
    assert r.status_code == 202


def test_tampered_or_foreign_jwt_rejected(st):
    u = st.new_user()
    api = u["api"]
    head, body, sig = api.token.split(".")
    api.token = ".".join([head, body, sig[:-2] + ("AA" if sig[-2:] != "AA" else "BB")])
    assert api.get("/v1/account", org=False).status_code == 401
    import jwt as pyjwt
    api.token = pyjwt.encode({"sub": u["user_id"], "sid": "x", "typ": "access", "exp": int(time.time()) + 60,
                              "iat": int(time.time()), "iss": "mtr-identity", "aud": "mtr-api"},
                             "k" * 32, algorithm="HS256")
    assert api.get("/v1/account", org=False).status_code == 401


# ---------------------------------------------------------------- TC-03

def test_tc03_cross_tenant_reads_return_404(st):
    a = st.new_user()
    b = st.new_user()
    r = a["api"].get(f"/v1/organizations/{b['api'].org}", org=False)
    assert r.status_code == 404 and err(r) == "not_found"
    r = a["api"].get(f"/v1/organizations/{b['api'].org}/members", org=False)
    assert r.status_code == 404
    random_org = "6f1d2a3b-0000-4000-8000-" + secrets.token_hex(6)
    r2 = a["api"].get(f"/v1/organizations/{random_org}", org=False)
    assert r2.status_code == 404 and r2.json()["error"] == r.json()["error"]


def test_tc03_analyst_cannot_invite_and_owner_needs_mfa(st):
    owner = st.new_user()
    org = owner["api"].org
    # Without MFA the owner cannot perform privileged actions.
    r = owner["api"].post(f"/v1/organizations/{org}/members/invite", {"email": "x@example.test", "role": "viewer"}, org=False)
    assert r.status_code == 403 and err(r) == "mfa_required"
    st.enable_mfa(owner)
    analyst_addr = f"a{secrets.token_hex(5)}@example.test"
    t0 = time.time()
    r = owner["api"].post(f"/v1/organizations/{org}/members/invite", {"email": analyst_addr, "role": "analyst"}, org=False)
    assert r.status_code == 201, r.text
    token = st.token_from(st.wait_mail(analyst_addr, t0, "/invite?token="))
    analyst = st.api()
    pw = strong_password()
    r = analyst.post("/v1/invitations/accept", {"token": token, "display_name": "Ana", "password": pw}, auth=False, org=False)
    assert r.status_code == 201, r.text
    assert analyst.post("/v1/invitations/accept", {"token": token, "display_name": "Ana", "password": pw},
                        auth=False, org=False).status_code == 422
    r = analyst.post("/v1/auth/login", {"email": analyst_addr, "password": pw}, auth=False, org=False)
    analyst.token = r.json()["data"]["access_token"]
    r = analyst.post(f"/v1/organizations/{org}/members/invite", {"email": "y@example.test", "role": "owner"}, org=False)
    assert r.status_code == 403 and err(r) == "insufficient_role"
    r = analyst.get(f"/v1/organizations/{org}", org=False)
    assert r.status_code == 200 and r.json()["data"]["your_role"] == "analyst"
    r = analyst.patch(f"/v1/organizations/{org}/members/{owner['user_id']}", {"role": "viewer"}, org=False)
    assert r.status_code == 403


def test_last_owner_cannot_leave(st):
    owner = st.new_user(mfa=True)
    org = owner["api"].org
    r = owner["api"].delete(f"/v1/organizations/{org}/members/{owner['user_id']}", org=False)
    assert r.status_code == 409 and err(r) == "last_owner"
    r = owner["api"].patch(f"/v1/organizations/{org}/members/{owner['user_id']}", {"role": "analyst"}, org=False)
    assert r.status_code == 409
    r = owner["api"].delete("/v1/account", {"password": owner["password"]}, org=False)
    assert r.status_code == 409 and err(r) == "last_owner"


def test_org_patch_optimistic_lock(st):
    owner = st.new_user(mfa=True)
    org = owner["api"].org
    r = owner["api"].patch(f"/v1/organizations/{org}", {"retention_days": 14, "expected_version": 1}, org=False)
    assert r.status_code == 200 and r.json()["data"]["retention_days"] == 14
    r = owner["api"].patch(f"/v1/organizations/{org}", {"retention_days": 7, "expected_version": 1}, org=False)
    assert r.status_code == 409 and err(r) == "version_conflict"
    r = owner["api"].patch(f"/v1/organizations/{org}", {"retention_days": 120}, org=False)
    assert r.status_code == 422


# ---------------------------------------------------------------- API keys (TC-04 identity side)

def test_api_key_lifecycle_and_identity_scope(st):
    owner = st.new_user(mfa=True)
    org = owner["api"].org
    r = owner["api"].post(f"/v1/organizations/{org}/api-keys", {"name": "ci", "scopes": ["analysis:read"]}, org=False)
    assert r.status_code == 201
    key = r.json()["data"]
    assert key["secret"].startswith("mtk_")
    listing = owner["api"].get(f"/v1/organizations/{org}/api-keys", org=False).text
    assert key["secret"] not in listing, "the key secret is shown once only"
    bad = owner["api"].post(f"/v1/organizations/{org}/api-keys", {"name": "x", "scopes": ["root"]}, org=False)
    assert bad.status_code == 422
    # API keys cannot manage identity.
    api = st.api()
    r = api.get("/v1/account", headers={"X-API-Key": key["secret"]}, auth=False, org=False)
    assert r.status_code == 403 and err(r) == "api_key_not_allowed"
    assert owner["api"].delete(f"/v1/organizations/{org}/api-keys/{key['id']}", org=False).status_code == 204
    # Another org's key id is not found.
    other = st.new_user(mfa=True)
    r = other["api"].delete(f"/v1/organizations/{other['api'].org}/api-keys/{key['id']}", org=False)
    assert r.status_code == 404


# ---------------------------------------------------------------- privacy & admin

def test_account_export_and_delete(st):
    owner = st.new_user(mfa=True)
    member_addr = f"m{secrets.token_hex(5)}@example.test"
    t0 = time.time()
    owner["api"].post(f"/v1/organizations/{owner['api'].org}/members/invite", {"email": member_addr, "role": "viewer"}, org=False)
    token = st.token_from(st.wait_mail(member_addr, t0, "/invite?token="))
    m = st.api()
    pw = strong_password()
    m.post("/v1/invitations/accept", {"token": token, "display_name": "Mem", "password": pw}, auth=False, org=False)
    m.token = m.post("/v1/auth/login", {"email": member_addr, "password": pw}, auth=False, org=False).json()["data"]["access_token"]
    exp = m.get("/v1/account/export", org=False)
    assert exp.status_code == 200 and exp.json()["data"]["email"] == member_addr
    assert "password_hash" not in exp.text
    assert m.delete("/v1/account", {"password": "wrong-password-x"}, org=False).status_code == 401
    assert m.delete("/v1/account", {"password": pw}, org=False).status_code == 204
    assert m.post("/v1/auth/login", {"email": member_addr, "password": pw}, auth=False, org=False).status_code == 401


def test_admin_endpoints_require_platform_role_and_mfa(st):
    u = st.new_user(mfa=True)
    r = u["api"].get("/v1/admin/users", org=False)
    assert r.status_code == 403 and err(r) == "platform_role_required"


def test_platform_admin_via_cli(st, tmp_path):
    import os
    import subprocess
    import sys
    env = stack.service_env(st.cfg, "identity")
    env["PYTHONPATH"] += os.pathsep + str(stack.ROOT / "services" / "identity")
    addr = f"ops{secrets.token_hex(5)}@example.test"
    out = subprocess.run([sys.executable, "-m", "identity_svc.cli", "create-admin", "--email", addr], env=env,
                         capture_output=True, text=True, check=True).stdout
    pw = out.strip().splitlines()[-1]
    admin = {"api": st.api(), "email": addr, "password": pw}
    r = admin["api"].post("/v1/auth/login", {"email": addr, "password": pw}, auth=False, org=False)
    admin["api"].token = r.json()["data"]["access_token"]
    # Without MFA the platform role is not usable.
    assert admin["api"].get("/v1/admin/users", org=False).status_code == 403
    st.enable_mfa(admin)
    r = admin["api"].get("/v1/admin/users?limit=5", org=False)
    assert r.status_code == 200 and len(r.json()["data"]["items"]) <= 5
    victim = st.new_user()
    r = admin["api"].post(f"/v1/admin/users/{victim['user_id']}/disable", {"reason": "test disable"}, org=False)
    assert r.status_code == 200
    assert victim["api"].get("/v1/account", org=False).status_code == 401
    r = admin["api"].post(f"/v1/admin/users/{admin_id(admin)}/disable", {"reason": "self disable attempt"}, org=False)
    assert r.status_code == 409
    r = admin["api"].post(f"/v1/admin/organizations/{victim['api'].org}/disable", {"reason": "abuse test"}, org=False)
    assert r.status_code == 200
    assert admin["api"].get("/v1/admin/mail-deliveries", org=False).status_code == 200


def admin_id(admin):
    return admin["api"].get("/v1/account", org=False).json()["data"]["id"]


import stack  # noqa: E402


# ---------------------------------------------------------------- audit integrity

def test_audit_chain_intact_and_append_only(st):
    from mtr_common import audit
    import psycopg

    with st.db("identity") as conn:
        okay, n = audit.verify_chain(conn)
        assert okay and n > 0
        with pytest.raises(psycopg.errors.Error):
            conn.execute("UPDATE audit_events SET action='x' WHERE seq=1")
        with pytest.raises(psycopg.errors.Error):
            conn.execute("DELETE FROM audit_events WHERE seq=1")
        with pytest.raises(psycopg.errors.Error):
            conn.execute("DROP TABLE audit_events")


def test_internal_routes_not_exposed_and_unsigned_calls_refused(st):
    api = st.api()
    assert api.post("/internal/v1/introspect", {"kind": "bearer", "credential": "x" * 20}, auth=False, org=False).status_code == 404
    import httpx
    port = st.cfg["services"]["identity"]["port"]
    r = httpx.post(f"http://127.0.0.1:{port}/internal/v1/introspect", json={"kind": "bearer", "credential": "x" * 20},
                   headers={"X-Mtr-Caller": "analysis", "X-Mtr-Ts": str(int(time.time())), "X-Mtr-Sig": "AAAA"},
                   trust_env=False)
    assert r.status_code == 401


def test_secrets_file_permissions():
    import os
    import stat
    mode = stat.S_IMODE(os.stat(stack.SECRETS).st_mode)
    assert mode == 0o600
    cfg = stack.load()
    names = [cfg["pg"]["superuser"], cfg["pg"]["db"]] + [s["app"] for s in cfg["services"].values()]
    for n in names:
        assert n not in {"postgres", "admin", "root", "metras", "user", "app"} and any(c.isdigit() for c in n)
