"""Environment-driven settings. Secrets are never defaulted: a missing secret stops the process."""
from __future__ import annotations

import base64
import json
import os
import re

_ROLE_RE = re.compile(r"^[a-z][a-z0-9_]{3,62}$")


class ConfigError(RuntimeError):
    pass


def env(name: str, default: str | None = None, *, required: bool = False) -> str | None:
    value = os.environ.get(name, default)
    if required and (value is None or value == ""):
        raise ConfigError(f"missing required setting {name}")
    return value


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw not in (None, "") else default


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_json(name: str, default=None, *, required: bool = False):
    raw = env(name, None, required=required)
    if raw is None:
        return default
    return json.loads(raw)


def env_b64key(name: str, length: int = 32) -> bytes:
    raw = env(name, required=True)
    key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    if len(key) != length:
        raise ConfigError(f"{name} must decode to {length} bytes")
    return key


def check_identifier(value: str) -> str:
    if not _ROLE_RE.match(value):
        raise ConfigError(f"unsafe SQL identifier: {value!r}")
    return value


class ServiceSettings:
    """Settings shared by every service process."""

    def __init__(self, service: str):
        self.service = service
        self.environment = env("MTR_ENV", "dev")
        if self.environment not in {"dev", "test", "prod"}:
            raise ConfigError("MTR_ENV must be dev, test or prod")
        self.db_dsn = env("MTR_DB_DSN")
        self.db_schema = check_identifier(env("MTR_DB_SCHEMA", service[:3]))
        self.service_urls: dict[str, str] = env_json("MTR_SERVICE_URLS", {})
        # Ed25519 keys for service-to-service calls (private for self, public for allowed callers).
        self.internal_private_key = env("MTR_INTERNAL_PRIVATE_KEY")
        self.internal_public_keys: dict[str, str] = env_json("MTR_INTERNAL_PUBLIC_KEYS", {})
        self.redis_url = env("MTR_REDIS_URL")
        self.max_body_bytes = env_int("MTR_MAX_BODY_BYTES", 262_144)
        self.egress_allow_cidrs = [c for c in (env("MTR_EGRESS_ALLOW_CIDRS", "") or "").split(",") if c]
        self.egress_allow_http = env_bool("MTR_EGRESS_ALLOW_HTTP", False)
        if self.environment == "prod" and (self.egress_allow_cidrs or self.egress_allow_http):
            raise ConfigError("egress test allowances are refused in prod")
        self.data_key_b64 = env("MTR_DATA_KEY")

    @property
    def is_prod(self) -> bool:
        return self.environment == "prod"
