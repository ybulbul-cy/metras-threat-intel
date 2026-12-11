#!/usr/bin/env python3
"""Performance measurement for NFR-08 (IoC reads at 20 rps over 100k IoCs) and NFR-10 (analysis latency).

Runs against the local stack (scripts/stack.py up). The 100k synthetic IoCs are tagged `perf-seed-<run>` and
deleted at the end. Results go to docs/perf/perf-<date>.json and are summarised in docs/TEST_REPORT.md.

    .venv/bin/python tests/perf/run_perf.py [--seconds 120] [--rps 20] [--iocs 100000]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import random
import secrets
import statistics
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "scripts")]

import conftest  # noqa: E402
import stack  # noqa: E402

REGIONS = ["SA", "AE", "QA", "KW", "BH", "OM", "JO", "PS", "EG", "LB", "MA", "TN", "DZ", "IQ", "MENA", "GLOBAL"]
TYPES = ["domain", "ip", "url", "hash", "email"]
LEVELS = ["low", "medium", "high", "critical"]


def pct(values: list[float], p: float) -> float:
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round(p / 100 * len(s) + 0.5)) - 1))
    return s[k]


def value_for(kind: str, i: int, tag: str) -> str:
    h = secrets.token_hex(6)
    return {"domain": f"p{i}-{h}.{tag}.example", "ip": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}",
            "url": f"https://p{i}-{h}.{tag}.example/login", "hash": secrets.token_hex(32),
            "email": f"p{i}-{h}@{tag}.example"}[kind]


def owner_db(st):
    """The schema owner can ANALYZE after the bulk load; the app role could only insert."""
    import psycopg
    from psycopg.rows import dict_row

    svc = st.cfg["services"]["threat_intel"]
    return psycopg.connect(stack.role_dsn(st.cfg, svc["owner"], svc["owner_password"]),
                           options=f"-c search_path={svc['schema']}", row_factory=dict_row, autocommit=True)


def seed(st, n: int, tag: str) -> list[str]:
    now = datetime.now(timezone.utc)
    ids = []
    t0 = time.time()
    with owner_db(st) as conn:
        with conn.cursor() as cur:
            with cur.copy("COPY iocs (id, type, normalized_value, region, level, score, confidence, status, tags, "
                          "first_seen, last_seen) FROM STDIN") as cp:
                for i in range(n):
                    kind = TYPES[i % len(TYPES)]
                    if kind == "ip":
                        v = value_for(kind, i, tag)
                        v = f"198.{18 + (i >> 16) % 2}.{(i >> 8) & 255}.{i & 255}"
                    else:
                        v = value_for(kind, i, tag)
                    seen = now - timedelta(days=30 + random.random() * 300)
                    iid = str(uuid.uuid4())
                    ids.append(iid)
                    cp.write_row((iid, kind, v, random.choice(REGIONS), random.choice(LEVELS),
                                  round(random.random(), 3), round(0.5 + random.random() / 2, 3), "VERIFIED",
                                  "{" + tag + "}", seen - timedelta(days=5), seen))
            with cur.copy("COPY ioc_sources (id, ioc_id, source_kind, source_id, external_id, observed_at, licence, "
                          "confidence) FROM STDIN") as cp:
                for iid in ids:
                    cp.write_row((str(uuid.uuid4()), iid, "feed", "perf-synthetic", iid, now - timedelta(days=40),
                                  "synthetic test data", 0.7))
        conn.execute("ANALYZE iocs")
        conn.execute("ANALYZE ioc_sources")
        total = conn.execute("SELECT count(*) AS n FROM iocs").fetchone()["n"]
    print(f"seeded {n} IoCs in {time.time() - t0:.1f}s; table now holds {total}")
    return ids


def cleanup(st, tag: str) -> None:
    with owner_db(st) as conn:
        conn.execute("DELETE FROM ioc_sources WHERE ioc_id IN (SELECT id FROM iocs WHERE %s = ANY(tags))", (tag,))
        n = conn.execute("DELETE FROM iocs WHERE %s = ANY(tags)", (tag,)).rowcount
    print(f"removed {n} seeded IoCs")


async def read_load(base: str, users: list[dict], ids: list[str], seconds: int, rps: float) -> dict:
    lat: dict[str, list[float]] = {"list": [], "filter": [], "search": [], "get": []}
    statuses: dict[int, int] = {}
    items: dict[str, list[int]] = {k: [] for k in lat}
    errors = 0

    def pick():
        r = random.random()
        if r < 0.3:
            return "list", "/v1/intelligence/iocs?limit=50", None
        if r < 0.55:
            q = f"type={random.choice(TYPES)}&region={random.choice(REGIONS)}&level={random.choice(LEVELS)}"
            return "filter", f"/v1/intelligence/iocs?{q}&limit=50", None
        if r < 0.8:
            return "search", f"/v1/intelligence/iocs/search?q=p{5 * random.randint(1, 19999)}-&type=domain&limit=20", None
        return "get", f"/v1/intelligence/iocs/{random.choice(ids)}", None

    async with httpx.AsyncClient(base_url=base, timeout=10, trust_env=False,
                                 limits=httpx.Limits(max_connections=64)) as client:
        async def one(kind, path, user):
            nonlocal errors
            t = time.perf_counter()
            try:
                r = await client.get(path, headers=user["h"])
                statuses[r.status_code] = statuses.get(r.status_code, 0) + 1
                if r.status_code == 200:
                    lat[kind].append((time.perf_counter() - t) * 1000)
                    data = r.json()["data"]
                    items[kind].append(len(data["items"]) if "items" in data else 1)
            except httpx.HTTPError:
                errors += 1

        tasks = []
        start = time.perf_counter()
        n = int(seconds * rps)
        for i in range(n):  # open loop: requests are sent on schedule whatever the latency
            due = start + i / rps
            delay = due - time.perf_counter()
            if delay > 0:
                await asyncio.sleep(delay)
            kind, path, _ = pick()
            tasks.append(asyncio.create_task(one(kind, path, users[i % len(users)])))
        await asyncio.gather(*tasks)
        elapsed = time.perf_counter() - start
    every = [v for vs in lat.values() for v in vs]
    return {"requests": n, "achieved_rps": round(n / elapsed, 2), "statuses": statuses, "transport_errors": errors,
            "p50_ms": round(pct(every, 50), 1), "p95_ms": round(pct(every, 95), 1), "p99_ms": round(pct(every, 99), 1),
            "max_ms": round(max(every), 1),
            "by_kind": {k: {"n": len(v), "p50_ms": round(pct(v, 50), 1), "p95_ms": round(pct(v, 95), 1),
                            "mean_items_returned": round(statistics.mean(items[k]), 1)}
                        for k, v in lat.items() if v}}


def analysis_latency(st, kind: str, count: int, concurrency: int) -> dict:
    user = st.new_user()
    api = user["api"]
    texts = ["عاجل: تم إيقاف حسابك البنكي، أرسل رمز التحقق الآن على هذا الرقم",
             "Your parcel is held. Pay the 2 SAR fee at the link today or it will be returned",
             "مرحبا، موعد اجتماع الفريق غداً الساعة العاشرة في القاعة الثانية",
             "تهانينا! ربحت جائزة 50000 ريال، أرسل بيانات بطاقتك لاستلامها"]
    durations, states = [], {}

    def submit(i):
        if kind == "text":
            body = {"text": random.choice(texts) + f" #{i}", "context": random.choice(["sms", "whatsapp", "email"])}
        else:
            body = {"url": f"https://login-{secrets.token_hex(3)}.perf.example/verify?id={i}"}
        t = time.perf_counter()
        r = api.post(f"/v1/analyze/{kind}", body, headers=conftest.idem())
        assert r.status_code == 202, r.text
        return r.json()["data"]["analysis_id"], t

    pending = []
    i = 0
    while i < count or pending:
        while i < count and len(pending) < concurrency:
            pending.append(submit(i))
            i += 1
        still = []
        for aid, t in pending:
            v = api.get(f"/v1/analyses/{aid}").json()["data"]
            if v["status"] in ("SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED"):
                durations.append(time.perf_counter() - t)
                states[v["status"]] = states.get(v["status"], 0) + 1
            else:
                still.append((aid, t))
        pending = still
        time.sleep(0.05)
    return {"count": count, "concurrency": concurrency, "states": states,
            "p50_s": round(pct(durations, 50), 3), "p95_s": round(pct(durations, 95), 3),
            "max_s": round(max(durations), 3)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--rps", type=float, default=20)
    ap.add_argument("--iocs", type=int, default=100_000)
    args = ap.parse_args()
    st = conftest.Stack()
    tag = f"perf-seed-{secrets.token_hex(3)}"
    ids = seed(st, args.iocs, tag)
    try:
        users = []
        for _ in range(4):  # distinct client addresses so one IP's rate limit is not the thing being measured
            u = st.new_user()
            users.append({"h": u["api"].h()})
        warm = asyncio.run(read_load(st.gateway, users, ids, 10, args.rps))
        reads = asyncio.run(read_load(st.gateway, users, ids, args.seconds, args.rps))
    finally:
        cleanup(st, tag)
    text = analysis_latency(st, "text", 120, 4)
    url = analysis_latency(st, "url", 40, 4)
    cpu = os.cpu_count()
    mem_gb = round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)
    model = next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                  if l.startswith("model name")), platform.processor())
    out = {"date": datetime.now(timezone.utc).isoformat(timespec="seconds"), "hardware": {
               "vcpu": cpu, "memory_gb": mem_gb, "cpu_model": model, "python": platform.python_version()},
           "setup": {"iocs_seeded": args.iocs, "seconds": args.seconds, "target_rps": args.rps,
                     "workers_per_service": 1, "env": "test (local stack, one uvicorn worker per service)"},
           "warmup": {k: warm[k] for k in ("requests", "p95_ms")},
           "nfr08_reads": reads, "nfr10_text": text, "nfr10_url": url,
           "verdict": {"nfr08": reads["p95_ms"] <= 500 and set(reads["statuses"]) == {200} and reads["achieved_rps"] >= args.rps * 0.95,
                       "nfr10_text": text["p95_s"] <= 5.0, "nfr10_url": url["p95_s"] <= 30.0}}
    d = ROOT / "docs" / "perf"
    d.mkdir(parents=True, exist_ok=True)
    path = d / "perf-latest.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    print(f"written {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
