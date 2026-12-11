"""Local, clearly-labelled test fixtures for url_intel adapters. TEST USE ONLY.

Two listeners:
- the adapter API on 127.0.0.77:<port> (METRAS adapter protocol v1, synthetic data, every body has "fixture": true)
- a canary on 127.0.0.1:<canary_port> that records every connection it receives; tests read the record to prove
  that no request reached a private address.

Behaviour is driven by <state>/control.json, re-read on every request:
  {"modes": {"dns": "normal|drop|429|500|redirect_private|slow|garbage", ...},
   "domains": {"name.example": {"dns": {...}, "rdap": {...}, "cert": {...}, "reputation": {...}}}}
Usage: adapter_fixtures.py <port> <canary_port> <state_dir>   (the bearer key comes from MTR_FIXTURE_KEY)
"""
from __future__ import annotations

import hmac
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

PORT, CANARY_PORT, STATE = int(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3])
KEY = os.environ["MTR_FIXTURE_KEY"]
LOCK = threading.Lock()


def control() -> dict:
    try:
        return json.loads((STATE / "control.json").read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def default(kind: str, domain: str) -> dict:
    return {
        "dns": {"nxdomain": False, "a": [], "aaaa": [], "mx": []},
        "rdap": {"created": "2015-06-01T00:00:00Z", "registrar": "Fixture Registrar"},
        "cert": {"issuer": "Fixture CA", "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
                 "san": [domain]},
        "reputation": {"verdict": "unknown", "categories": []},
    }[kind]


class AdapterHandler(BaseHTTPRequestHandler):
    server_version = "fixture"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: dict | bytes, headers: dict | None = None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        if self.path.startswith("/hooks/"):
            return _webhook_post(self)
        return self._send(404, {"error": "not_found"})

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        auth = self.headers.get("Authorization", "")
        if not hmac.compare_digest(auth.encode(), f"Bearer {KEY}".encode()):
            return self._send(401, {"error": "unauthorised"})
        kind = parts.path.rsplit("/", 1)[-1]
        if parts.path != f"/v1/{kind}" or kind not in ("dns", "rdap", "cert", "reputation"):
            return self._send(404, {"error": "not_found"})
        domain = (parse_qs(parts.query).get("domain") or [""])[0]
        ctl = control()
        mode = ctl.get("modes", {}).get(kind, "normal")
        with LOCK:
            with open(STATE / "adapter_requests.jsonl", "a") as fh:
                fh.write(json.dumps({"kind": kind, "path": self.path, "mode": mode, "t": time.time()}) + "\n")
        if mode == "drop":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        if mode == "429":
            return self._send(429, {"error": "rate_limited"}, {"Retry-After": str(int(ctl.get("retry_after", 2)))})
        if mode == "500":
            return self._send(500, {"error": "fixture_failure"})
        if mode == "redirect_private":
            return self._send(302, {}, {"Location": f"http://127.0.0.1:{CANARY_PORT}/latest/meta-data/"})
        if mode == "slow":
            time.sleep(8)
        if mode == "garbage":
            return self._send(200, b"<html>not json</html>")
        data = ctl.get("domains", {}).get(domain, {}).get(kind) or default(kind, domain)
        return self._send(200, dict(data) | {"fixture": True})


WEBHOOK_CALLS: dict[str, int] = {}


def _webhook_post(handler: "AdapterHandler") -> None:
    """Test webhook receiver: POST /hooks/<name>. Records headers + raw body; replies with the next status from
    control.json {"webhooks": {"<name>": {"statuses": [500, 200]}}} (last one repeats; default 200)."""
    name = handler.path.split("/", 2)[2] if handler.path.count("/") >= 2 else ""
    length = min(int(handler.headers.get("Content-Length", "0") or 0), 1_000_000)
    raw = handler.rfile.read(length)
    statuses = control().get("webhooks", {}).get(name, {}).get("statuses") or [200]
    with LOCK:
        n = WEBHOOK_CALLS.get(name, 0)
        WEBHOOK_CALLS[name] = n + 1
        status = int(statuses[min(n, len(statuses) - 1)])
        with open(STATE / "webhook_hits.jsonl", "a") as fh:
            fh.write(json.dumps({"name": name, "headers": {k: v for k, v in handler.headers.items()},
                                 "body": raw.decode("utf-8", "replace"), "status": status, "t": time.time()}) + "\n")
    handler._send(status, {"received": status < 300, "fixture": True})


class CanaryHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _hit(self):
        with LOCK:
            with open(STATE / "canary_hits.jsonl", "a") as fh:
                fh.write(json.dumps({"method": self.command, "path": self.path, "t": time.time()}) + "\n")
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = do_POST = do_HEAD = _hit  # noqa: N815


def main() -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    api = ThreadingHTTPServer(("127.0.0.77", PORT), AdapterHandler)
    canary = ThreadingHTTPServer(("127.0.0.1", CANARY_PORT), CanaryHandler)
    threading.Thread(target=canary.serve_forever, daemon=True).start()
    api.serve_forever()


if __name__ == "__main__":
    main()
