"""Password hashing (Argon2id), opaque tokens, access JWTs (EdDSA) and TOTP."""
from __future__ import annotations

import base64
import secrets
import time
import unicodedata
import uuid
from pathlib import Path

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from mtr_common.config import env_int
from mtr_common.crypto import keyed_hash

ISSUER = "mtr-identity"
AUDIENCE = "mtr-api"
ACCESS_TTL = 600

_hasher = PasswordHasher(time_cost=env_int("MTR_ARGON2_TIME", 3), memory_cost=env_int("MTR_ARGON2_MEMORY_KIB", 65536),
                         parallelism=2, hash_len=32, salt_len=16)
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(24))
_COMMON = {line.strip() for line in (Path(__file__).with_name("common_passwords.txt")).read_text().splitlines()
           if line.strip()}


def normalize_email(email: str) -> str:
    email = unicodedata.normalize("NFKC", email).strip()
    local, _, domain = email.rpartition("@")
    # The local part is kept as written (RFC 5321); only the domain is case-folded.
    return f"{local}@{domain.lower()}"


def password_problems(password: str, email: str) -> list[str]:
    problems = []
    if len(password) < 12:
        problems.append("too_short")
    if len(password) > 128:
        problems.append("too_long")
    lowered = password.lower()
    if lowered in _COMMON:
        problems.append("too_common")
    local = email.split("@", 1)[0].lower()
    if len(local) >= 4 and local in lowered:
        problems.append("contains_email")
    if len(set(password)) < 6:
        problems.append("too_repetitive")
    return problems


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    try:
        return _hasher.verify(stored or _DUMMY_HASH, password) and stored is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored: str) -> bool:
    return _hasher.check_needs_rehash(stored)


class TokenTool:
    def __init__(self, pepper: bytes, jwt_private_b64: str):
        self.pepper = pepper
        raw = base64.urlsafe_b64decode(jwt_private_b64 + "=" * (-len(jwt_private_b64) % 4))
        self._private = Ed25519PrivateKey.from_private_bytes(raw)
        self._public = self._private.public_key()
        self.public_pem = self._public.public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)

    def opaque(self, prefix: str) -> tuple[str, bytes]:
        value = f"{prefix}{secrets.token_urlsafe(32)}"
        return value, keyed_hash(self.pepper, value)

    def digest(self, value: str) -> bytes:
        return keyed_hash(self.pepper, value)

    def access_token(self, user_id: str, session_id: str, mfa: bool) -> str:
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": user_id, "sid": session_id, "mfa": mfa,
                  "typ": "access", "iat": now, "nbf": now, "exp": now + ACCESS_TTL, "jti": str(uuid.uuid4())}
        return jwt.encode(claims, self._private, algorithm="EdDSA")

    def decode_access(self, token: str) -> dict:
        claims = jwt.decode(token, self._public, algorithms=["EdDSA"], audience=AUDIENCE, issuer=ISSUER,
                            options={"require": ["exp", "iat", "sub", "sid", "typ"]})
        if claims.get("typ") != "access":
            raise jwt.InvalidTokenError("wrong token type")
        return claims


def new_totp_secret() -> str:
    return pyotp.random_base32(length=32)


def totp_step_if_valid(secret: str, code: str, last_used_step: int) -> int | None:
    """Return the matched time step, or None. A step already used is refused (replay)."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for step in (now_step - 1, now_step, now_step + 1):
        if step <= last_used_step:
            continue
        if secrets.compare_digest(totp.at(step * 30), code):
            return step
    return None


def backup_code() -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    raw = "".join(secrets.choice(alphabet) for _ in range(12))
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def normalize_backup(code: str) -> str:
    c = (code or "").strip().lower().replace(" ", "").replace("-", "")
    return f"{c[:4]}-{c[4:8]}-{c[8:]}" if len(c) == 12 else ""
