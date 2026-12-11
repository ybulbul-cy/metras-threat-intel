"""Private evidence objects: type sniffing, encryption at rest, short-lived signed download links."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import time
import unicodedata
from pathlib import Path

from mtr_common.crypto import Sealer

MAX_BYTES = 10 * 1024 * 1024
ALLOWED = {
    "application/pdf": (b"%PDF-",),
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": (b"PK\x03\x04",),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": (b"PK\x03\x04",),
    "text/plain": None,
    "text/csv": None,
}
_NAME_BAD = re.compile(r"[\x00-\x1f\x7f/\\:*?\"<>|]")


class EvidenceError(ValueError):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def clean_filename(name: str | None) -> str:
    name = unicodedata.normalize("NFC", (name or "").strip())
    name = _NAME_BAD.sub("_", name.split("/")[-1].split("\\")[-1]).lstrip(".")
    if not name:
        raise EvidenceError(422, "invalid_filename", "Give a file name")
    return name[:120]


def check_content(content_type: str, data: bytes) -> str:
    ctype = (content_type or "").split(";")[0].strip().lower()
    if ctype not in ALLOWED:
        raise EvidenceError(415, "unsupported_media_type", "Allowed: PDF, PNG, JPEG, DOCX, XLSX, TXT, CSV")
    if not data:
        raise EvidenceError(422, "empty_file", "The file is empty")
    if len(data) > MAX_BYTES:
        raise EvidenceError(413, "payload_too_large", "Evidence files are limited to 10 MB")
    magic = ALLOWED[ctype]
    if magic is None:
        if b"\x00" in data:
            raise EvidenceError(422, "content_mismatch", "Text files must not contain binary data")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise EvidenceError(422, "content_mismatch", "Text files must be UTF-8")
    elif not any(data.startswith(m) for m in magic):
        raise EvidenceError(422, "content_mismatch", "The file content does not match its declared type")
    return ctype


class Store:
    def __init__(self, root: Path, key_b64: str):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.sealer = Sealer(key_b64)

    def _path(self, storage_key: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", storage_key):
            raise ValueError("bad storage key")
        return self.root / storage_key[:2] / storage_key

    def put(self, storage_key: str, evidence_id: str, data: bytes) -> None:
        path = self._path(storage_key)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(self.sealer.seal(data, evidence_id.encode()))
        os.replace(tmp, path)

    def get(self, storage_key: str, evidence_id: str) -> bytes:
        return self.sealer.open(self._path(storage_key).read_bytes(), evidence_id.encode())

    def delete(self, storage_key: str) -> None:
        try:
            self._path(storage_key).unlink()
        except FileNotFoundError:
            pass


class Links:
    def __init__(self, key_b64: str):
        key = base64.urlsafe_b64decode(key_b64 + "=" * (-len(key_b64) % 4))
        if len(key) < 32:
            raise ValueError("link signing key too short")
        self.key = key

    def _sig(self, evidence_id: str, org_id: str, exp: int) -> str:
        mac = hmac.new(self.key, f"evidence|{evidence_id}|{org_id}|{exp}".encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac).decode().rstrip("=")

    def make(self, evidence_id: str, org_id: str, ttl: int) -> tuple[str, int]:
        exp = int(time.time()) + ttl
        return f"/v1/compliance/evidence/{evidence_id}/download?exp={exp}&sig={self._sig(evidence_id, org_id, exp)}", exp

    def check(self, evidence_id: str, org_id: str, exp: int, sig: str) -> None:
        if not hmac.compare_digest(self._sig(evidence_id, org_id, exp), sig or ""):
            raise EvidenceError(403, "invalid_link", "This download link is not valid")
        if exp < int(time.time()):
            raise EvidenceError(410, "link_expired", "This download link has expired; request a new one")
