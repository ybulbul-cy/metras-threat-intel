"""Licensed enrichment adapters behind the SSRF-safe egress client.

Each adapter speaks the "METRAS adapter protocol v1" (GET {endpoint}/v1/{kind}?domain=...). A real provider
needs a thin translator to this protocol, its own licence and key; none is configured by default, so every
source reports `unavailable / not_configured` instead of a guess. Only the host name is ever sent: never the
path, query or fragment of the submitted URL. Errors, timeouts, redirects and rate limits are reported as
`unavailable` with a reason; nothing is ever turned into "safe".
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlencode

from mtr_common.egress import EgressDenied, EgressPolicy, safe_request

KINDS = ("dns", "rdap", "cert", "reputation")
VERDICTS = {"malicious", "suspicious", "clean", "unknown"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def source(name: str, status: str, *, reason: str | None = None, data: dict | None = None,
           fixture: bool = False, licence: str | None = None, retry_after: int | None = None) -> dict:
    out = {"name": name, "status": status, "checked_at": now_iso()}
    if reason:
        out["reason"] = reason
    if data is not None:
        out["data"] = data
    if licence:
        out["licence"] = licence
    if fixture:
        out["fixture"] = True
    if retry_after:
        out["retry_after"] = retry_after
    return out


def _strs(value, limit=20, maxlen=255) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("expected a list")
    return [str(v)[:maxlen] for v in value[:limit] if isinstance(v, (str, int))]


def _validate(kind: str, body: dict) -> dict:
    """Keeps only the fields this service understands, with bounded sizes."""
    if kind == "dns":
        return {"nxdomain": bool(body.get("nxdomain", False)), "a": _strs(body.get("a", [])),
                "aaaa": _strs(body.get("aaaa", [])), "mx": _strs(body.get("mx", []))}
    if kind == "rdap":
        created = body.get("created")
        if created is not None:
            datetime.fromisoformat(str(created).replace("Z", "+00:00"))
        return {"created": created, "registrar": str(body.get("registrar", ""))[:120] or None}
    if kind == "cert":
        if body.get("none"):
            return {"none": True}
        for k in ("not_before", "not_after"):
            if body.get(k):
                datetime.fromisoformat(str(body[k]).replace("Z", "+00:00"))
        return {"issuer": str(body.get("issuer", ""))[:200], "not_before": body.get("not_before"),
                "not_after": body.get("not_after"), "san_count": len(_strs(body.get("san", []), limit=500))}
    if kind == "reputation":
        verdict = str(body.get("verdict", "unknown"))
        if verdict not in VERDICTS:
            raise ValueError("unknown verdict")
        return {"verdict": verdict, "categories": _strs(body.get("categories", []), limit=10, maxlen=40),
                "listed_at": body.get("listed_at")}
    raise ValueError(kind)


class AdapterSet:
    def __init__(self, config: dict, policy: EgressPolicy, cooldown_get=None, cooldown_set=None):
        self.config = config or {}
        self.policy = policy
        self._cd_get = cooldown_get or (lambda name: None)
        self._cd_set = cooldown_set or (lambda name, seconds: None)

    def describe(self) -> list[dict]:
        return [{"name": k, "configured": k in self.config, "licence": self.config.get(k, {}).get("licence")}
                for k in KINDS]

    def _one(self, kind: str, host: str) -> dict:
        cfg = self.config.get(kind)
        if not cfg:
            return source(kind, "unavailable", reason="not_configured")
        licence = cfg.get("licence")
        if not licence:
            return source(kind, "unavailable", reason="licence_missing")
        wait = self._cd_get(kind)
        if wait:
            return source(kind, "unavailable", reason="rate_limited", retry_after=int(wait), licence=licence)
        url = cfg["endpoint"].rstrip("/") + f"/v1/{kind}?" + urlencode({"domain": host})
        headers = {"Accept": "application/json"}
        if cfg.get("key"):
            headers["Authorization"] = f"Bearer {cfg['key']}"
        started = time.monotonic()
        try:
            resp = safe_request("GET", url, EgressPolicy(self.policy.allow_cidrs, self.policy.allow_http,
                                                           timeout=float(cfg.get("timeout", 5)),
                                                           max_bytes=int(cfg.get("max_bytes", 65536))),
                                headers=headers)
        except EgressDenied as exc:
            return source(kind, "unavailable", reason=f"egress_refused:{exc.reason}", licence=licence)
        except Exception as exc:  # timeouts, refused connections, dropped sockets
            name = type(exc).__name__
            reason = "timeout" if "Timeout" in name else "unreachable"
            return source(kind, "unavailable", reason=reason, licence=licence)
        if 300 <= resp.status_code < 400:
            return source(kind, "unavailable", reason="redirect_refused", licence=licence)
        if resp.status_code == 429:
            try:
                retry = max(1, min(3600, int(resp.headers.get("Retry-After", "60"))))
            except ValueError:
                retry = 60
            self._cd_set(kind, retry)
            return source(kind, "unavailable", reason="rate_limited", retry_after=retry, licence=licence)
        if resp.status_code != 200:
            return source(kind, "unavailable", reason=f"http_{resp.status_code}", licence=licence)
        try:
            body = json.loads(resp.content)
            if not isinstance(body, dict):
                raise ValueError("not an object")
            data = _validate(kind, body)
        except (ValueError, TypeError):
            return source(kind, "unavailable", reason="invalid_response", licence=licence)
        out = source(kind, "available", data=data, licence=licence, fixture=bool(body.get("fixture")))
        out["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
        return out

    def lookup(self, host: str, registrable: str) -> list[dict]:
        """DNS and certificate data are per host; registration and reputation are per registrable domain."""
        targets = {"dns": host, "cert": host, "rdap": registrable, "reputation": registrable}
        with ThreadPoolExecutor(max_workers=len(KINDS)) as pool:
            return list(pool.map(lambda k: self._one(k, targets[k]), KINDS))
