#!/usr/bin/env python3
"""Evaluate the METRAS alert rules (infra/monitoring/alerts.yml) against live /metrics scrapes.

    alert_check.py [--interval SECONDS]

Scrapes every service twice, `interval` seconds apart, and prints the alerts that would fire as
JSON. Exit code 0 means none fired, 1 means at least one fired, 2 means a scrape failed. Rule
thresholds match alerts.yml; the `for:` durations are not modelled, so this is a point-in-time check.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))

ERROR_RATIO = 0.05
MIN_RPS = 0.05
QUEUE_DEPTH = 200
QUEUE_OLDEST_S = 300

LINE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+([-+0-9.eE]+|NaN|\+Inf)$')
LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def parse(text: str) -> list[tuple[str, dict, float]]:
    out = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = LINE.match(line.strip())
        if m:
            out.append((m.group(1), dict(LABEL.findall(m.group(2) or "")), float(m.group(3))))
    return out


def totals(samples) -> tuple[float, float]:
    req = err = 0.0
    for name, labels, v in samples:
        if name == "mtr_http_requests_total":
            req += v
            if labels.get("status", "").startswith("5"):
                err += v
    return req, err


def gauge(samples, name: str) -> float | None:
    vals = [v for n, _, v in samples if n == name]
    return sum(vals) if vals else None


def evaluate(before: dict[str, str | None], after: dict[str, str | None], seconds: float) -> list[dict]:
    """`before`/`after` map service name to its /metrics text (None if the scrape failed)."""
    alerts = []
    for svc, text in after.items():
        if text is None:
            alerts.append({"alert": "MetrasServiceDown", "service": svc})
            continue
        a = parse(text)
        b = parse(before.get(svc) or "")
        req0, err0 = totals(b)
        req1, err1 = totals(a)
        dreq, derr = max(req1 - req0, 0), max(err1 - err0, 0)
        if seconds > 0 and dreq / seconds > MIN_RPS and derr / dreq > ERROR_RATIO:
            alerts.append({"alert": "MetrasHighErrorRate", "service": svc, "ratio": round(derr / dreq, 3)})
        depth = gauge(a, "mtr_analysis_queue_depth")
        if depth is not None and depth > QUEUE_DEPTH:
            alerts.append({"alert": "MetrasAnalysisQueueBacklog", "service": svc, "depth": depth})
        oldest = gauge(a, "mtr_analysis_queue_oldest_seconds")
        if oldest is not None and oldest > QUEUE_OLDEST_S:
            alerts.append({"alert": "MetrasAnalysisQueueStale", "service": svc, "oldest_s": round(oldest)})
        dlq0, dlq1 = gauge(b, "mtr_webhook_deliveries_dlq"), gauge(a, "mtr_webhook_deliveries_dlq")
        if dlq0 is not None and dlq1 is not None and dlq1 > dlq0:
            alerts.append({"alert": "MetrasWebhookDeadLetters", "service": svc, "new": dlq1 - dlq0})
    return alerts


def scrape(ports: dict[str, int]) -> dict[str, str | None]:
    out = {}
    for name, port in ports.items():
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/metrics", timeout=5)
            out[name] = r.text if r.status_code == 200 else None
        except httpx.HTTPError:
            out[name] = None
    return out


def main() -> int:
    import stack

    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=float, default=10.0)
    a = ap.parse_args()
    ports = {name: svc["port"] for name, svc in stack.load()["services"].items()}
    before = scrape(ports)
    t0 = time.time()
    time.sleep(a.interval)
    after = scrape(ports)
    alerts = evaluate(before, after, time.time() - t0)
    print(json.dumps({"alerts": alerts}, indent=1))
    if any(x["alert"] == "MetrasServiceDown" for x in alerts):
        return 2
    return 1 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
