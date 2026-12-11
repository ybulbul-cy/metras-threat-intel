"""NFR-11: queue and error-rate alerting from /metrics, with no sensitive values in metrics."""
from __future__ import annotations

import hashlib
import secrets
import sys
import uuid
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import alert_check  # noqa: E402

HDR = "# TYPE mtr_http_requests_total counter\n"


def req(status: int, n: int) -> str:
    return f'mtr_http_requests_total{{service="x",route="/v1/a",method="GET",status="{status}"}} {n}\n'


def names(alerts):
    return sorted(a["alert"] for a in alerts)


def test_error_rate_rule_fires_only_above_threshold_and_minimum_traffic():
    before = {"svc": HDR + req(200, 100) + req(500, 0)}
    assert names(alert_check.evaluate(before, {"svc": HDR + req(200, 190) + req(500, 10)}, 10)) == [
        "MetrasHighErrorRate"]
    assert alert_check.evaluate(before, {"svc": HDR + req(200, 199) + req(500, 1)}, 10) == []
    # Too little traffic to judge: 1 request in 100 s.
    assert alert_check.evaluate(before, {"svc": HDR + req(200, 100) + req(500, 1)}, 100) == []


def test_queue_dlq_and_down_rules():
    g = "mtr_analysis_queue_depth{{service=\"analysis\"}} {}\nmtr_analysis_queue_oldest_seconds{{service=\"analysis\"}} {}\n"
    assert names(alert_check.evaluate({}, {"analysis": g.format(201, 10)}, 10)) == ["MetrasAnalysisQueueBacklog"]
    assert names(alert_check.evaluate({}, {"analysis": g.format(3, 301)}, 10)) == ["MetrasAnalysisQueueStale"]
    assert alert_check.evaluate({}, {"analysis": g.format(3, 10)}, 10) == []
    d = 'mtr_webhook_deliveries_dlq{{service="integrations"}} {}\n'
    assert names(alert_check.evaluate({"i": d.format(2)}, {"i": d.format(3)}, 10)) == ["MetrasWebhookDeadLetters"]
    assert alert_check.evaluate({"i": d.format(3)}, {"i": d.format(3)}, 10) == []
    assert names(alert_check.evaluate({}, {"gone": None}, 10)) == ["MetrasServiceDown"]


def scrape(st, name):
    r = httpx.get(f"http://127.0.0.1:{st.cfg['services'][name]['port']}/metrics", timeout=5)
    assert r.status_code == 200
    return r.text


def test_live_gauges_match_the_database(st):
    a = alert_check.parse(scrape(st, "analysis"))
    with st.db("analysis") as conn:
        depth = conn.execute("SELECT count(*) AS n FROM jobs WHERE status IN ('queued','running')").fetchone()["n"]
    assert alert_check.gauge(a, "mtr_analysis_queue_depth") == depth
    i = alert_check.parse(scrape(st, "integrations"))
    with st.db("integrations") as conn:
        dlq = conn.execute("SELECT count(*) AS n FROM webhook_deliveries WHERE status='dlq'").fetchone()["n"]
    assert alert_check.gauge(i, "mtr_webhook_deliveries_dlq") == dlq
    # Gauges carry only the service label.
    for name, labels, _ in a + i:
        if name.startswith(("mtr_analysis_queue", "mtr_webhook_deliveries")):
            assert set(labels) == {"service"}


def test_live_stale_job_raises_the_queue_alert(st):
    sid, jid, org = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    ports = {"analysis": st.cfg["services"]["analysis"]["port"]}
    with st.db("analysis") as conn:
        # A job held for a later retry (not due), created ten minutes ago: the worker leaves it alone.
        conn.execute("""INSERT INTO submissions (id, org_id, actor, kind, status, input_hash, retention_until,
                        result_retention_until, created_at) VALUES (%s,%s,'monitoring-test','text','QUEUED',%s,
                        now() + interval '1 day', now() + interval '1 day', now() - interval '10 minutes')""",
                     (sid, org, hashlib.sha256(secrets.token_bytes(8)).digest()))
        conn.execute("""INSERT INTO jobs (id, submission_id, org_id, status, next_run, created_at)
                        VALUES (%s,%s,%s,'queued', now() + interval '1 hour', now() - interval '10 minutes')""",
                     (jid, sid, org))
        conn.commit()
    try:
        before = alert_check.scrape(ports)
        after = alert_check.scrape(ports)
        fired = alert_check.evaluate(before, after, 1)
        assert "MetrasAnalysisQueueStale" in names(fired), fired
    finally:
        with st.db("analysis") as conn:
            conn.execute("DELETE FROM submissions WHERE id=%s", (sid,))
            conn.commit()
    assert "MetrasAnalysisQueueStale" not in names(alert_check.evaluate({}, alert_check.scrape(ports), 1))
