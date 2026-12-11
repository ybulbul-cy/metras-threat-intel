"""Symmetric encryption for raw inputs, evidence objects and backups (AES-256-GCM)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_VERSION = b"\x01"


def _key(b64: str) -> bytes:
    key = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
    if len(key) != 32:
        raise ValueError("data key must be 32 bytes")
    return key


class Sealer:
    def __init__(self, key_b64: str):
        self._aes = AESGCM(_key(key_b64))

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        nonce = os.urandom(12)
        return _VERSION + nonce + self._aes.encrypt(nonce, plaintext, aad)

    def open(self, blob: bytes, aad: bytes = b"") -> bytes:
        if not blob or blob[:1] != _VERSION:
            raise ValueError("unknown ciphertext version")
        return self._aes.decrypt(blob[1:13], blob[13:], aad)


def new_key_b64() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


def token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def sha256(data: bytes | str) -> bytes:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes | str) -> str:
    return sha256(data).hex()


def keyed_hash(pepper: bytes, value: str) -> bytes:
    """HMAC-SHA256 of a high-entropy secret (tokens, API keys). Passwords use Argon2id instead."""
    return hmac.new(pepper, value.encode(), hashlib.sha256).digest()


def constant_eq(a: bytes | str, b: bytes | str) -> bool:
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return hmac.compare_digest(a, b)
