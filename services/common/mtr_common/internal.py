"""Service-to-service calls signed with per-service Ed25519 keys.

Each service holds only its own private key and the public keys of the callers it accepts,
so a compromised receiver cannot impersonate a caller elsewhere.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from urllib.parse import urlencode

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from fastapi import Request

from .errors import ApiError

MAX_SKEW_SECONDS = 60


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def new_keypair() -> tuple[str, str]:
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _b64e(priv), _b64e(pub)


def _message(caller: str, ts: str, method: str, path: str, body: bytes) -> bytes:
    return "\n".join([caller, ts, method.upper(), path, hashlib.sha256(body).hexdigest()]).encode()


class InternalClient:
    def __init__(self, caller: str, private_key_b64: str, service_urls: dict[str, str], timeout: float = 10.0):
        self.caller = caller
        self._key = Ed25519PrivateKey.from_private_bytes(_b64d(private_key_b64))
        self.urls = service_urls
        self._client = httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False)

    def call(self, service: str, method: str, path: str, payload=None, *, request_id: str | None = None,
             params: dict | None = None) -> httpx.Response:
        base = self.urls.get(service)
        if not base:
            raise ApiError(503, "unavailable", f"internal service {service} not configured")
        body = b"" if payload is None else json.dumps(payload, separators=(",", ":"), default=str).encode()
        ts = str(int(time.time()))
        # The query string is part of the signed target, so it cannot be altered in transit.
        target = path + ("?" + urlencode(sorted((k, str(v)) for k, v in params.items() if v is not None))
                         if params else "")
        sig = self._key.sign(_message(self.caller, ts, method, target, body))
        headers = {"X-Mtr-Caller": self.caller, "X-Mtr-Ts": ts, "X-Mtr-Sig": _b64e(sig),
                   "Content-Type": "application/json"}
        if request_id:
            headers["X-Request-ID"] = request_id
        try:
            return self._client.request(method, base.rstrip("/") + target, content=body, headers=headers)
        except httpx.HTTPError as exc:
            raise ApiError(503, "unavailable", f"internal service {service} unreachable") from exc

    def json(self, service: str, method: str, path: str, payload=None, **kw) -> dict:
        resp = self.call(service, method, path, payload, **kw)
        try:
            data = resp.json()
        except ValueError as exc:
            raise ApiError(503, "unavailable", f"bad response from {service}") from exc
        if resp.status_code >= 400:
            err = (data or {}).get("error") or {}
            raise ApiError(resp.status_code, err.get("code", "upstream_error"), err.get("message", "error"),
                           err.get("details"), {k: v for k, v in resp.headers.items() if k.lower() == "retry-after"})
        return data.get("data")


class InternalVerifier:
    def __init__(self, public_keys: dict[str, str]):
        self._keys = {name: Ed25519PublicKey.from_public_bytes(_b64d(k)) for name, k in public_keys.items()}

    async def verify(self, request: Request, allowed: set[str]) -> str:
        caller = request.headers.get("X-Mtr-Caller", "")
        ts = request.headers.get("X-Mtr-Ts", "")
        sig = request.headers.get("X-Mtr-Sig", "")
        if caller not in allowed or caller not in self._keys:
            raise ApiError(403, "forbidden", "caller not allowed")
        try:
            if abs(time.time() - int(ts)) > MAX_SKEW_SECONDS:
                raise ValueError
            body = await request.body()
            target = request.url.path + ("?" + request.url.query if request.url.query else "")
            self._keys[caller].verify(_b64d(sig), _message(caller, ts, request.method, target, body))
        except (ValueError, InvalidSignature):
            raise ApiError(401, "unauthorized", "invalid internal signature")
        return caller
