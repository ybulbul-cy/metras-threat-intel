"""Control catalogue import rules: structure, canonical content hash, licence and demo handling."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date
from pathlib import Path

CONTROL_KEYS = ("control_code", "domain", "question_ar", "question_en", "guidance_ar", "guidance_en", "weight")
CODE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,30}$")
DEMO_FILE = Path(__file__).resolve().parent.parent / "data" / "demo_framework.json"


class CatalogueError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def content_hash(controls: list[dict]) -> str:
    return hashlib.sha256(canonical([{k: c[k] for k in CONTROL_KEYS} for c in controls])).hexdigest()


def validate(body: dict, *, prod: bool) -> dict:
    controls = body.get("controls")
    if not isinstance(controls, list) or not 1 <= len(controls) <= 500:
        raise CatalogueError("invalid_controls", "controls must hold 1 to 500 entries")
    seen = set()
    for c in controls:
        if not isinstance(c, dict) or set(c) - set(CONTROL_KEYS) or any(k not in c for k in CONTROL_KEYS):
            raise CatalogueError("invalid_control", f"each control needs exactly: {', '.join(CONTROL_KEYS)}")
        if not isinstance(c["control_code"], str) or not CODE.match(c["control_code"]):
            raise CatalogueError("invalid_control", "control_code is not valid")
        if c["control_code"] in seen:
            raise CatalogueError("duplicate_control", f"control {c['control_code']} appears twice")
        seen.add(c["control_code"])
        for k in CONTROL_KEYS[1:6]:
            if not isinstance(c[k], str) or not 2 <= len(c[k]) <= 2000:
                raise CatalogueError("invalid_control", f"{k} must be text")
        if not isinstance(c["weight"], (int, float)) or isinstance(c["weight"], bool) or not 0 < c["weight"] <= 100:
            raise CatalogueError("invalid_control", "weight must be between 0 and 100")
    actual = content_hash(controls)
    if body.get("content_hash") != actual:
        raise CatalogueError("content_hash_mismatch", "content_hash does not match the controls; the text may have "
                                                      "been altered in transit")
    if body.get("is_demo") and prod:
        raise CatalogueError("demo_refused_in_prod", "Demo catalogues cannot be loaded in production")
    if not body.get("is_demo") and not body.get("source_url"):
        raise CatalogueError("source_required", "A real catalogue needs the https source it was obtained from")
    try:
        published = date.fromisoformat(str(body.get("published_at")))
    except ValueError:
        raise CatalogueError("invalid_published_at", "published_at must be a date")
    if published > date.today():
        raise CatalogueError("invalid_published_at", "published_at is in the future")
    return {"controls": controls, "content_hash": actual, "published_at": published}


def demo_payload() -> dict:
    return json.loads(DEMO_FILE.read_text(encoding="utf-8"))
