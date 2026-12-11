"""FR-24 history filters and FR-33 readiness."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import httpx

from conftest import idem, wait_analysis

PHISH = ("عميلنا العزيز، سيتم إيقاف حسابك خلال 24 ساعة. يرجى تحديث بياناتك عبر الرابط "
         "secure-acct-check.example/login وأرسل رمز التحقق فوراً.")
BENIGN = "تذكير: موعد اجتماع الفريق يوم الخميس الساعة العاشرة في القاعة الثانية."


def ids(api, query: str) -> set[str]:
    r = api.get(f"/v1/analyses?limit=100&{query}")
    assert r.status_code == 200, r.text
    return {i["id"] for i in r.json()["data"]["items"]}


def test_fr24_history_filters_by_kind_status_level_and_period(st):
    u = st.new_user()
    api = u["api"]
    other = st.new_user()["api"]
    made = {}
    for name, text in (("fraud", PHISH), ("benign", BENIGN)):
        r = api.post("/v1/analyze/text", {"text": text, "context": "sms"}, headers=idem())
        assert r.status_code == 202, r.text
        made[name] = wait_analysis(api, r.json()["data"]["analysis_id"])
    fraud, benign = made["fraud"]["id"], made["benign"]["id"]
    level = made["fraud"]["result"]["risk_level"]
    assert level in ("high", "critical") and made["benign"]["result"]["risk_level"] == "low"

    assert ids(api, "") == {fraud, benign}
    assert ids(api, "kind=text") == {fraud, benign}
    assert ids(api, "kind=url") == set()
    assert ids(api, f"risk_level={level}") == {fraud}
    assert ids(api, "risk_level=low") == {benign}
    assert ids(api, "status=PARTIAL") == {fraud, benign}
    assert ids(api, "status=SUCCEEDED") == set()

    now = datetime.now(timezone.utc)
    window = f"from={quote((now - timedelta(hours=1)).isoformat())}&to={quote((now + timedelta(minutes=5)).isoformat())}"
    assert ids(api, window) == {fraud, benign}
    past = f"from={quote((now - timedelta(days=3)).isoformat())}&to={quote((now - timedelta(days=2)).isoformat())}"
    assert ids(api, past) == set()

    # Unknown filter values are refused, and another organisation sees none of these rows.
    assert api.get("/v1/analyses?risk_level=severe").status_code == 422
    assert ids(other, "") == set()


def test_fr33_every_service_reports_ready_with_its_database(st):
    for name, svc in st.cfg["services"].items():
        r = httpx.get(f"http://127.0.0.1:{svc['port']}/health/ready", timeout=5)
        assert r.status_code == 200, (name, r.text)
        checks = r.json()["data"]["checks"]
        assert checks and all(checks.values()), (name, checks)
        assert httpx.get(f"http://127.0.0.1:{svc['port']}/health/live", timeout=5).text == "ok"
