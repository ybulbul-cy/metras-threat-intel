"""Operator commands. Run on the server with the identity runtime environment loaded.

    python -m identity_svc.cli create-admin --email ops@example.org [--name "..."]

There is no default administrator. The operator supplies the email; a random password is generated
and printed once. The account must enroll MFA before platform-admin endpoints accept it.
"""
from __future__ import annotations

import argparse
import secrets
import sys
import uuid

import psycopg

from mtr_common.config import check_identifier, env
from .security import hash_password, normalize_email


def create_admin(email: str, name: str) -> str:
    dsn = env("MTR_DB_DSN", required=True)
    schema = check_identifier(env("MTR_DB_SCHEMA", required=True))
    email = normalize_email(email)
    password = secrets.token_urlsafe(18)
    with psycopg.connect(dsn, options=f"-c search_path={schema}") as conn:
        row = conn.execute("SELECT id FROM users WHERE email_norm=%s", (email.lower(),)).fetchone()
        if row:
            raise SystemExit("a user with this email already exists; grant the role from the admin API instead")
        conn.execute("""INSERT INTO users (id, email, email_norm, password_hash, status, display_name, locale,
                        platform_roles, verified_at) VALUES (%s,%s,%s,%s,'active',%s,'en',ARRAY['platform_admin'],now())""",
                     (str(uuid.uuid4()), email, email.lower(), hash_password(password), name))
    return password


def main(argv=None):
    ap = argparse.ArgumentParser(prog="identity_svc.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-admin")
    c.add_argument("--email", required=True)
    c.add_argument("--name", default="Platform operator")
    a = ap.parse_args(argv)
    if a.cmd == "create-admin":
        pw = create_admin(a.email, a.name)
        sys.stdout.write(f"created; one-time password (store it in your password manager, then enroll MFA):\n{pw}\n")


if __name__ == "__main__":
    main()
