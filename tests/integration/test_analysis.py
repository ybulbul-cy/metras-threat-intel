"""Phase 3 acceptance: analysis jobs, ML inference, quotas, feedback (TC-04..TC-08, TC-16, TC-17, TC-19)."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import threading
import time

import pytest

from conftest import idem, stack, wait_analysis

PHISH = ("عميلنا العزيز، سيتم إيقاف حسابك خلال 24 ساعة. يرجى تحديث بياناتك عبر الرابط "
         "secure-acct-check.example/login وأرسل رمز التحقق فوراً.")
BENIGN = "تذكير: موعد اجتماع الفريق يوم الخميس الساعة العاشرة في القاعة الثانية."


def err(r):
    return r.json()["error"]["code"]


def submit(api, text=PHISH, headers=None, **extra):
    h = idem()
    h.update(headers or {})
    return api.post("/v1/analyze/text", {"text": text, "context": "sms", **extra}, headers=h)


# ---------------------------------------------------------------- TC-05 explainable scores
def test_tc05_benign_and_fraud_scores_are_explained(st):
    u = st.new_user()
    api = u["api"]
    r1, r2 = submit(api, PHISH, dialect="msa"), submit(api, BENIGN)
    assert r1.status_code == 202 and r2.status_code == 202, (r1.text, r2.text)
    fraud = wait_analysis(api, r1.json()["data"]["analysis_id"])
    benign = wait_analysis(api, r2.json()["data"]["analysis_id"])
    fr, br = fraud["result"], benign["result"]
    assert fr["risk_score"] > br["risk_score"]
    assert fr["risk_level"] in ("high", "critical") and br["risk_level"] == "low"
    assert fr["label"] == "phishing" and br["label"] == "legitimate"
    cats = {e["category"] for e in fr["explanations"]}
    assert {"fear", "urgency", "credential_request", "link"} <= cats
    text = fraud["input"]["text"]
    for e in fr["explanations"]:
        assert text[e["start"]:e["end"]] == e["evidence"], "evidence offsets point into the original text"
        assert e["explanation_ar"] and e["explanation_en"]
    # The baseline model did not pass the NFR-09 gate: it is not used in scores and the result says so.
    assert fraud["status"] == "PARTIAL" and fr["partial_reasons"] == ["model_not_accepted"]
    assert fr["model_version"] is None and fr["rules_version"].startswith("rules-")
    assert benign["result"]["explanations"] == [] or all(e["category"] != "credential_request"
                                                         for e in benign["result"]["explanations"])


def test_model_performance_and_gate_refuses_promotion(st, platform_admin):
    u = st.new_user()
    r = u["api"].get("/v1/intelligence/model/performance")
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert d["active_model_status"] == "experimental" and d["used_in_scores"] is False
    m = d["models"][0]
    assert m["gate"]["accepted"] is False and m["gate"]["checks"]["licensed_real_world_data"] is False
    assert m["metrics"]["test"]["examples"] >= 500
    card = u["api"].get("/v1/intelligence/model/card")
    assert card.status_code == 200 and "EXPERIMENTAL" in card.json()["data"]["markdown"]
    r = platform_admin["api"].post(f"/v1/admin/models/{m['version']}/promote", {"reason": "try promote"}, org=False)
    assert r.status_code == 409 and err(r) == "gate_not_passed"
    assert u["api"].post(f"/v1/admin/models/{m['version']}/promote", {"reason": "try promote"}, org=False).status_code == 403


# ---------------------------------------------------------------- TC-06 limits
def test_tc06_limits_and_bulk_all_or_nothing(st):
    u = st.new_user()
    api = u["api"]
    assert submit(api, "قصير جدا").status_code == 422
    assert submit(api, "ا" * 5001).status_code == 422
    assert submit(api, "valid text\x00with nul").status_code == 422
    assert api.post("/v1/analyze/text", {"text": BENIGN, "context": "fax"}, headers=idem()).status_code == 422
    items = [{"text": f"{BENIGN} {i}"} for i in range(51)]
    assert api.post("/v1/analyze/text/bulk", {"items": items}, headers=idem()).status_code == 422
    before = api.get("/v1/analyses?limit=100").json()["data"]["items"]
    bad = [{"text": BENIGN, "client_ref": "a"}, {"text": "short", "client_ref": "b"}]
    r = api.post("/v1/analyze/text/bulk", {"items": bad}, headers=idem())
    assert r.status_code == 422 and r.json()["error"]["details"]["items"][0]["index"] == 1
    assert len(api.get("/v1/analyses?limit=100").json()["data"]["items"]) == len(before), "no partial batch"
    good = [{"text": PHISH, "client_ref": "first"}, {"text": BENIGN, "client_ref": "second"},
            {"text": "مبروك! ربحت جائزة 100000 ريال، ادفع رسوم التحويل الآن لاستلامها.", "client_ref": "third"}]
    r = api.post("/v1/analyze/text/bulk", {"items": good}, headers=idem())
    assert r.status_code == 202, r.text
    out = r.json()["data"]
    assert [i["client_ref"] for i in out["items"]] == ["first", "second", "third"]
    results = [wait_analysis(api, i["analysis_id"]) for i in out["items"]]
    assert [x["item_index"] for x in results] == [0, 1, 2]
    assert [x["result"]["label"] for x in results] == ["phishing", "legitimate", "scam"]
    listed = api.get(f"/v1/analyses?batch_id={out['batch_id']}").json()["data"]["items"]
    assert len(listed) == 3


def test_idempotency_replay_mismatch_and_required(st):
    u = st.new_user()
    api = u["api"]
    assert api.post("/v1/analyze/text", {"text": BENIGN}).status_code == 400
    h = idem()
    r1 = api.post("/v1/analyze/text", {"text": BENIGN}, headers=h)
    r2 = api.post("/v1/analyze/text", {"text": BENIGN}, headers=h)
    assert r1.status_code == r2.status_code == 202
    assert r1.json()["data"] == r2.json()["data"] and r2.headers.get("Idempotent-Replayed") == "true"
    r3 = api.post("/v1/analyze/text", {"text": BENIGN + " مختلف"}, headers=h)
    assert r3.status_code == 409 and err(r3) == "idempotency_mismatch"
    with st.db("integrations") as conn:
        n = conn.execute("SELECT count(*) AS n FROM usage_events WHERE org_id=%s", (api.org,)).fetchone()["n"]
    assert n == 1, "quota counted once per idempotent request"


# ---------------------------------------------------------------- TC-04 API key scopes
def test_tc04_api_key_read_cannot_write_and_revoked_key_fails(st):
    owner = st.new_user(mfa=True)
    org = owner["api"].org
    r = owner["api"].post(f"/v1/organizations/{org}/api-keys", {"name": "reader", "scopes": ["analysis:read"]}, org=False)
    key = r.json()["data"]
    api = st.api()
    hk = {"X-API-Key": key["secret"]}
    r = api.post("/v1/analyze/text", {"text": BENIGN}, headers={**hk, **idem()}, auth=False, org=False)
    assert r.status_code == 403 and err(r) == "insufficient_scope"
    assert api.get("/v1/analyses", headers=hk, auth=False, org=False).status_code == 200
    assert owner["api"].delete(f"/v1/organizations/{org}/api-keys/{key['id']}", org=False).status_code == 204
    assert api.get("/v1/analyses", headers=hk, auth=False, org=False).status_code == 401
    # A write key works and is bound to its own org; it never reads another org's analysis.
    r = owner["api"].post(f"/v1/organizations/{org}/api-keys", {"name": "writer", "scopes": ["analysis:read", "analysis:write"]},
                          org=False)
    wk = {"X-API-Key": r.json()["data"]["secret"]}
    r = api.post("/v1/analyze/text", {"text": BENIGN}, headers={**wk, **idem()}, auth=False, org=False)
    assert r.status_code == 202, r.text
    aid = r.json()["data"]["analysis_id"]
    other = st.new_user()
    assert other["api"].get(f"/v1/analyses/{aid}").status_code == 404
    assert other["api"].get(f"/v1/jobs/{r.json()['data']['job_id']}").status_code == 404
    assert other["api"].delete(f"/v1/analyses/{aid}").status_code == 404


def test_api_key_daily_quota(st):
    owner = st.new_user(mfa=True)
    org = owner["api"].org
    r = owner["api"].post(f"/v1/organizations/{org}/api-keys",
                          {"name": "small", "scopes": ["analysis:write"], "quota_per_day": 2}, org=False)
    assert r.status_code == 201, r.text
    hk = {"X-API-Key": r.json()["data"]["secret"]}
    api = st.api()
    codes = [api.post("/v1/analyze/text", {"text": BENIGN}, headers={**hk, **idem()}, auth=False, org=False)
             for _ in range(3)]
    assert [c.status_code for c in codes] == [202, 202, 429]
    assert int(codes[2].headers["Retry-After"]) > 0 and codes[2].json()["error"]["details"]["limit"] == "api_key"


# ---------------------------------------------------------------- tenant isolation, delete, cancel
def test_delete_and_cancel_rules(st):
    u = st.new_user()
    api = u["api"]
    r = submit(api, BENIGN)
    data = r.json()["data"]
    wait_analysis(api, data["analysis_id"])
    assert api.post(f"/v1/jobs/{data['job_id']}/cancel").status_code == 409
    assert api.delete(f"/v1/analyses/{data['analysis_id']}").status_code == 204
    assert api.get(f"/v1/analyses/{data['analysis_id']}").status_code == 404
    with st.db("analysis") as conn:
        row = conn.execute("SELECT input_sealed, deleted_at FROM submissions WHERE id=%s", (data["analysis_id"],)).fetchone()
        assert row["input_sealed"] is None and row["deleted_at"] is not None
        assert conn.execute("SELECT count(*) AS n FROM text_results WHERE submission_id=%s",
                            (data["analysis_id"],)).fetchone()["n"] == 0


def test_viewer_cannot_submit(st):
    owner = st.new_user(mfa=True)
    addr = f"v{secrets.token_hex(5)}@example.test"
    t0 = time.time()
    owner["api"].post(f"/v1/organizations/{owner['api'].org}/members/invite", {"email": addr, "role": "viewer"}, org=False)
    token = st.token_from(st.wait_mail(addr, t0, "/invite?token="))
    v = st.api()
    pw = "Pw-" + secrets.token_urlsafe(18)
    v.post("/v1/invitations/accept", {"token": token, "display_name": "Viewer", "password": pw}, auth=False, org=False)
    v.token = v.post("/v1/auth/login", {"email": addr, "password": pw}, auth=False, org=False).json()["data"]["access_token"]
    v.org = owner["api"].org
    r = submit(v, BENIGN)
    assert r.status_code == 403 and err(r) == "insufficient_role"
    assert v.get("/v1/analyses").status_code == 200


# ---------------------------------------------------------------- retention
def test_raw_input_deleted_after_retention(st):
    u = st.new_user()
    api = u["api"]
    aid = submit(api, BENIGN).json()["data"]["analysis_id"]
    wait_analysis(api, aid)
    with st.db("analysis") as conn:
        conn.execute("UPDATE submissions SET retention_until = now() - interval '1 minute' WHERE id=%s", (aid,))
    deadline = time.time() + 15
    while time.time() < deadline:
        d = api.get(f"/v1/analyses/{aid}").json()["data"]
        if d["input"]["deleted"]:
            break
        time.sleep(0.5)
    assert d["input"]["deleted"] and d["input"]["text"] is None
    assert d["result"] is not None, "derived results are kept for their own (longer) period"
    with st.db("analysis") as conn:
        conn.execute("UPDATE submissions SET result_retention_until = now() - interval '1 minute' WHERE id=%s", (aid,))
    time.sleep(5)
    assert api.get(f"/v1/analyses/{aid}").status_code == 404


# ---------------------------------------------------------------- TC-19 hostile text
def test_tc19_xss_and_sql_text_is_inert_and_not_logged(st):
    u = st.new_user()
    api = u["api"]
    marker = "mk" + secrets.token_hex(6)
    hostile = f"<script>alert('{marker}')</script> '; DROP TABLE submissions; -- {marker} اضغط الرابط"
    aid = submit(api, hostile).json()["data"]["analysis_id"]
    d = wait_analysis(api, aid)
    assert d["input"]["text"] == hostile, "returned as data, unchanged, inside JSON"
    r = api.get(f"/v1/analyses/{aid}")
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    with st.db("analysis") as conn:
        assert conn.execute("SELECT count(*) AS n FROM submissions").fetchone()["n"] > 0
    for log in (stack.VAR / "log").glob("*.log"):
        assert marker not in log.read_text(errors="replace"), f"raw text leaked into {log.name}"


# ---------------------------------------------------------------- TC-07 crash after save
def _stack_up():
    return subprocess.run([sys.executable, str(stack.ROOT / "scripts" / "stack.py"), "up"], capture_output=True, text=True)


@pytest.fixture
def restore_stack():
    yield
    stack_marker = stack.VAR / "state" / "analysis" / "crash_after_save"
    stack_marker.unlink(missing_ok=True)
    _stack_up()


def test_tc07_worker_crash_after_saving_result_no_duplicate(st, restore_stack):
    u = st.new_user()
    api = u["api"]
    pid_before = stack.pids().get("analysis")
    marker = stack.VAR / "state" / "analysis" / "crash_after_save"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("1")
    r = submit(api, PHISH)
    assert r.status_code == 202, r.text
    data = r.json()["data"]
    deadline = time.time() + 20
    while time.time() < deadline and stack.alive(pid_before):
        time.sleep(0.3)
    assert not stack.alive(pid_before), "worker process should exit right after committing the result"
    assert not marker.exists()
    with st.db("analysis") as conn:
        job = conn.execute("SELECT status FROM jobs WHERE id=%s", (data["job_id"],)).fetchone()
        assert job["status"] == "running", "job was left mid-flight by the crash"
    up = _stack_up()
    assert up.returncode == 0, up.stdout + up.stderr
    deadline = time.time() + 30
    while time.time() < deadline:
        with st.db("analysis") as conn:
            job = conn.execute("SELECT status, attempts FROM jobs WHERE id=%s", (data["job_id"],)).fetchone()
        if job["status"] == "done":
            break
        time.sleep(0.5)
    assert job["status"] == "done" and job["attempts"] == 2, job
    with st.db("analysis") as conn:
        assert conn.execute("SELECT count(*) AS n FROM text_results WHERE submission_id=%s",
                            (data["analysis_id"],)).fetchone()["n"] == 1
        assert conn.execute("SELECT count(*) AS n FROM outbox_events WHERE payload->>'analysis_id'=%s",
                            (data["analysis_id"],)).fetchone()["n"] == 1
    with st.db("integrations") as conn:
        assert conn.execute("SELECT coalesce(sum(units),0) AS n FROM usage_events WHERE org_id=%s",
                            (api.org,)).fetchone()["n"] == 1
    assert wait_analysis(api, data["analysis_id"])["status"] == "PARTIAL"


# ---------------------------------------------------------------- TC-17 concurrent quota
def test_tc17_concurrent_quota_no_overrun_no_double_count(st, platform_admin):
    code = "q" + secrets.token_hex(4)
    r = platform_admin["api"].post("/v1/plans", {"code": code, "name": "Tiny test plan", "daily_quota": 5}, org=False)
    assert r.status_code == 201, r.text
    u = st.new_user()
    api = u["api"]
    r = platform_admin["api"].req("PUT", f"/v1/plans/assignments/{api.org}", json_body={"plan_code": code}, org=False)
    assert r.status_code == 200, r.text
    results = []

    def go():
        results.append(submit(api, BENIGN))

    threads = [threading.Thread(target=go) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    codes = sorted(r.status_code for r in results)
    assert codes.count(202) == 5 and codes.count(429) == 7, codes
    assert all(int(r.headers["Retry-After"]) > 0 for r in results if r.status_code == 429)
    with st.db("integrations") as conn:
        used = conn.execute("SELECT used FROM usage_counters WHERE scope='org' AND scope_id=%s", (api.org,)).fetchone()["used"]
        events = conn.execute("SELECT count(*) AS n FROM usage_events WHERE org_id=%s", (api.org,)).fetchone()["n"]
    assert used == 5 and events == 5
    with st.db("analysis") as conn:
        assert conn.execute("SELECT count(*) AS n FROM submissions WHERE org_id=%s", (api.org,)).fetchone()["n"] == 5
    usage = api.get("/v1/dashboard/usage").json()["data"]
    assert usage["used_today"] == 5 and usage["daily_quota"] == 5


# ---------------------------------------------------------------- TC-16 feedback consent
def test_tc16_feedback_without_consent_never_reaches_training(st, reviewer, tmp_path):
    u = st.new_user()
    api = u["api"]
    a1 = submit(api, PHISH).json()["data"]["analysis_id"]
    a2 = submit(api, BENIGN).json()["data"]["analysis_id"]
    wait_analysis(api, a1)
    wait_analysis(api, a2)
    r1 = api.post("/v1/feedback", {"analysis_id": a1, "label": "phishing", "consent": True})
    r2 = api.post("/v1/feedback", {"analysis_id": a2, "label": "legitimate", "consent": False})
    assert r1.status_code == 201 and r2.status_code == 201, (r1.text, r2.text)
    assert r1.json()["data"]["text_retained_for_training"] is True
    assert r2.json()["data"]["text_retained_for_training"] is False
    assert api.post("/v1/feedback", {"analysis_id": a2, "label": "scam", "consent": False}).status_code == 409
    other = st.new_user()
    assert other["api"].post("/v1/feedback", {"analysis_id": a1, "label": "scam", "consent": True}).status_code == 404
    # Reviewer queue shows metadata only; both are approved.
    ids = [r1.json()["data"]["id"], r2.json()["data"]["id"]]
    pages, cursor = [], None
    while True:
        q = reviewer["api"].get("/v1/feedback/review-queue?limit=20" + (f"&cursor={cursor}" if cursor else ""), org=False)
        assert q.status_code == 200 and PHISH not in q.text
        pages.append(q.json()["data"])
        cursor = pages[-1]["next_cursor"]
        if not cursor:
            break
    queued = [x["id"] for pg in pages for x in pg["items"]]
    assert set(ids) <= set(queued) and len(queued) == len(set(queued))      # every item once, none lost between pages
    bad = reviewer["api"].get("/v1/feedback/review-queue?cursor=not-a-cursor", org=False)
    assert bad.status_code == 422
    for fid in ids:
        r = reviewer["api"].patch(f"/v1/feedback/{fid}/review", {"decision": "approved", "reason": "label checked"}, org=False)
        assert r.status_code == 200, r.text
    assert u["api"].patch(f"/v1/feedback/{ids[0]}/review", {"decision": "approved", "reason": "self approve"},
                          org=False).status_code == 403
    out = tmp_path / "export.jsonl"
    env = stack.service_env(st.cfg, "ml")
    res = subprocess.run([sys.executable, "-m", "ml_svc.export_training", "--out", str(out)], env=env,
                         capture_output=True, text=True, check=True)
    summary = json.loads(res.stdout.strip().splitlines()[-1])
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    exported = {r["feedback_id"] for r in rows}
    assert ids[0] in exported and ids[1] not in exported
    assert BENIGN not in out.read_text()
    assert oct(os.stat(out).st_mode & 0o777) == "0o600"
    assert summary["excluded"] >= 1
    with st.db("ml") as conn:
        row = conn.execute("SELECT consent, text_sealed FROM feedback WHERE id=%s", (ids[1],)).fetchone()
        assert row["consent"] is False and row["text_sealed"] is None
