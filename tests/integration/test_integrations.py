"""Phase 7 acceptance: webhooks (FR-28, TC-18), notifications (FR-29), dashboard (FR-23), audit (FR-30),
organization deletion across services (FR-31).

The webhook receiver is the labelled local fixture on 127.0.0.77 (test mode only). A canary on 127.0.0.1 records
any connection, which proves that refused destinations were never contacted.
"""
from __future__ import annotations

import json
import secrets
import time

import pytest
from mtr_common import webhook_sig

from conftest import idem, stack, wait_analysis
from test_analysis import BENIGN, PHISH

FIX = stack.VAR / "state" / "fixtures"


def err(r):
    return r.json()["error"]["code"]


def hook_control(webhooks: dict) -> None:
    tmp = FIX / "control.json.tmp"
    tmp.write_text(json.dumps({"modes": {}, "domains": {}, "webhooks": webhooks}))
    tmp.replace(FIX / "control.json")


def hits(name: str) -> list[dict]:
    f = FIX / "webhook_hits.jsonl"
    rows = [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []
    return [r for r in rows if r["name"] == name]


def canary_hits() -> int:
    f = FIX / "canary_hits.jsonl"
    return len(f.read_text().splitlines()) if f.exists() else 0


def wait_for(fn, timeout=20.0, step=0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(step)
    raise AssertionError("condition not met in time")


def hook_url(st, name: str) -> str:
    return f"http://127.0.0.77:{st.cfg['fixtures']['port']}/hooks/{name}"


def make_hook(api, url: str, topics: list[str]):
    return api.post("/v1/webhooks", {"url": url, "topics": topics, "description": "test receiver"})


@pytest.fixture(autouse=True)
def reset_control():
    hook_control({})
    yield
    hook_control({})


@pytest.fixture(scope="module")
def owner(st):
    return st.new_user(mfa=True)


def deliveries(api, wid, status=None):
    q = f"?status={status}" if status else ""
    r = api.get(f"/v1/webhooks/{wid}/deliveries{q}")
    assert r.status_code == 200, r.text
    return r.json()["data"]["items"]


# ------------------------------------------------------------------------------------------------ TC-18
def test_tc18_signed_delivery_and_replay_rejected(st, owner):
    api = owner["api"]
    name = "h" + secrets.token_hex(6)
    r = make_hook(api, hook_url(st, name), ["webhook.test"])
    assert r.status_code == 201, r.text
    hook = r.json()["data"]
    secret = hook["secret"]
    assert secret.startswith("whsec_") and len(secret) > 40
    listing = api.get("/v1/webhooks").text
    assert secret not in listing and "secret_sealed" not in listing, "the secret is shown once only"
    with st.db("integrations") as conn:
        raw = conn.execute("SELECT secret_sealed FROM webhook_endpoints WHERE id=%s", (hook["id"],)).fetchone()
    assert secret.encode() not in bytes(raw["secret_sealed"]), "the secret is stored sealed"

    r = api.post(f"/v1/webhooks/{hook['id']}/test")
    assert r.status_code == 202, r.text
    event_id = r.json()["data"]["event_id"]
    hit = wait_for(lambda: hits(name))[0]
    body = hit["body"].encode()
    assert json.loads(body)["id"] == event_id and hit["headers"]["X-Metras-Event-Id"] == event_id

    receiver = webhook_sig.Verifier(secret, tolerance=300)
    assert receiver.verify(hit["headers"], body) == event_id
    with pytest.raises(webhook_sig.SignatureError) as e:
        receiver.verify(hit["headers"], body)
    assert e.value.code == "replayed_event"
    with pytest.raises(webhook_sig.SignatureError) as e:
        webhook_sig.Verifier(secret).verify(hit["headers"], body.replace(b"test", b"tost"))
    assert e.value.code == "bad_signature"
    with pytest.raises(webhook_sig.SignatureError) as e:
        webhook_sig.Verifier("whsec_" + "x" * 43).verify(hit["headers"], body)
    assert e.value.code == "bad_signature"
    with pytest.raises(webhook_sig.SignatureError) as e:
        webhook_sig.Verifier(secret).verify(hit["headers"], body, now=time.time() + 3600)
    assert e.value.code == "stale_timestamp"
    wait_for(lambda: deliveries(api, hook["id"], "delivered"))

    # Rotating the secret makes the old one useless for new deliveries.
    r = api.post(f"/v1/webhooks/{hook['id']}/rotate-secret")
    assert r.status_code == 200 and r.json()["data"]["secret"] != secret
    new_secret = r.json()["data"]["secret"]
    api.post(f"/v1/webhooks/{hook['id']}/test")
    second = wait_for(lambda: hits(name)[1:])[0]
    with pytest.raises(webhook_sig.SignatureError):
        webhook_sig.Verifier(secret).verify(second["headers"], second["body"].encode())
    webhook_sig.Verifier(new_secret).verify(second["headers"], second["body"].encode())


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:{canary}/latest/meta-data/", "http://169.254.169.254/latest/meta-data/", "http://10.1.2.3/x",
    "http://192.168.1.10/x", "http://localhost/x", "http://metadata.google.internal/x", "http://[::1]/x",
    "http://0.0.0.0/x", "ftp://example.org/x", "https://user:pw@example.org/x", "http://2130706433/x",
    "http://127.0.0.77.nip.invalid/x", "file:///etc/passwd"])
def test_tc18_unsafe_destinations_refused(st, owner, url):
    before = canary_hits()
    r = make_hook(owner["api"], url.format(canary=st.cfg["fixtures"]["canary_port"]), ["webhook.test"])
    assert r.status_code == 422, r.text
    assert err(r) in ("unsafe_destination", "validation_error")
    assert canary_hits() == before


def test_tc18_delivery_time_check_and_dlq(st, owner):
    """A destination that later points at a private address (e.g. DNS rebinding) is refused at delivery time."""
    api = owner["api"]
    name = "h" + secrets.token_hex(6)
    hook = make_hook(api, hook_url(st, name), ["webhook.test"]).json()["data"]
    with st.db("integrations") as conn:
        conn.execute("UPDATE webhook_endpoints SET url=%s WHERE id=%s",
                     (f"http://127.0.0.1:{st.cfg['fixtures']['canary_port']}/hook", hook["id"]))
    before = canary_hits()
    api.post(f"/v1/webhooks/{hook['id']}/test")
    dead = wait_for(lambda: deliveries(api, hook["id"], "dlq"))[0]
    assert dead["last_error"] == "egress_refused:non_public_address" and dead["attempts"] == 1
    assert canary_hits() == before, "nothing reached the private address"
    notes = api.get("/v1/notifications?unread=true").json()["data"]["items"]
    assert any(n["topic"] == "webhook.dlq" and n["data"]["delivery_id"] == dead["id"] for n in notes)


def test_tc18_bounded_retries_dlq_and_redeliver(st, owner):
    api = owner["api"]
    name = "h" + secrets.token_hex(6)
    hook_control({name: {"statuses": [503, 200]}})
    hook = make_hook(api, hook_url(st, name), ["webhook.test"]).json()["data"]
    api.post(f"/v1/webhooks/{hook['id']}/test")
    done = wait_for(lambda: deliveries(api, hook["id"], "delivered"))[0]
    assert done["attempts"] == 2
    got = hits(name)
    assert [h["status"] for h in got] == [503, 200]
    assert got[0]["headers"]["X-Metras-Event-Id"] == got[1]["headers"]["X-Metras-Event-Id"], "retries keep the event id"

    name2 = "h" + secrets.token_hex(6)
    hook_control({name2: {"statuses": [500]}})
    hook2 = make_hook(api, hook_url(st, name2), ["webhook.test"]).json()["data"]
    api.post(f"/v1/webhooks/{hook2['id']}/test")
    dead = wait_for(lambda: deliveries(api, hook2["id"], "dlq"))[0]
    assert dead["attempts"] == 4 and dead["last_status_code"] == 500  # MTR_WEBHOOK_MAX_ATTEMPTS=4 in test mode
    time.sleep(1.5)
    assert len(hits(name2)) == 4, "no attempt after the DLQ"
    assert api.post(f"/v1/webhooks/{hook2['id']}/deliveries/{done['id']}/redeliver").status_code == 404
    assert err(api.post(f"/v1/webhooks/{hook['id']}/deliveries/{done['id']}/redeliver")) == "not_in_dlq"
    hook_control({name2: {"statuses": [200]}})
    r = api.post(f"/v1/webhooks/{hook2['id']}/deliveries/{dead['id']}/redeliver")
    assert r.status_code == 202, r.text
    wait_for(lambda: deliveries(api, hook2["id"], "delivered"))
    assert hits(name2)[-1]["headers"]["X-Metras-Event-Id"] == dead["event_id"]


def test_webhook_permissions_and_isolation(st, owner):
    api = owner["api"]
    no_mfa = st.new_user()
    r = make_hook(no_mfa["api"], hook_url(st, "x"), ["webhook.test"])
    assert r.status_code == 403 and err(r) == "mfa_required"
    org = api.org
    key = api.post(f"/v1/organizations/{org}/api-keys", {"name": "dash", "scopes": ["dashboard:read"]},
                   org=False).json()["data"]
    r = st.api().get("/v1/webhooks", headers={"X-API-Key": key["secret"]}, auth=False, org=False)
    assert r.status_code == 403 and err(r) == "api_key_not_allowed"
    hook = make_hook(api, hook_url(st, "iso" + secrets.token_hex(4)), ["webhook.test"]).json()["data"]
    other = st.new_user(mfa=True)
    assert other["api"].get(f"/v1/webhooks/{hook['id']}/deliveries").status_code == 404
    assert other["api"].delete(f"/v1/webhooks/{hook['id']}").status_code == 404
    assert err(make_hook(api, hook_url(st, "t"), ["analysis.everything"])) == "invalid_topics"
    r = api.patch(f"/v1/webhooks/{hook['id']}", {"status": "disabled", "expected_version": 99})
    assert r.status_code == 409 and r.json()["error"]["details"]["current_version"] == hook["version"]
    r = api.patch(f"/v1/webhooks/{hook['id']}", {"status": "disabled", "expected_version": hook["version"]})
    assert r.status_code == 200 and r.json()["data"]["status"] == "disabled"
    assert api.delete(f"/v1/webhooks/{hook['id']}").status_code == 204


def test_events_fan_out_to_own_org_only(st, owner):
    api = owner["api"]
    mine, theirs = "h" + secrets.token_hex(6), "h" + secrets.token_hex(6)
    make_hook(api, hook_url(st, mine), ["analysis.completed"])
    other = st.new_user(mfa=True)
    make_hook(other["api"], hook_url(st, theirs), ["analysis.completed"])
    r = api.post("/v1/analyze/text", {"text": PHISH, "context": "sms"}, headers=idem())
    assert r.status_code == 202, r.text
    aid = r.json()["data"]["analysis_id"]
    wait_analysis(api, aid)
    hit = wait_for(lambda: hits(mine))[0]
    body = json.loads(hit["body"])
    assert body["topic"] == "analysis.completed" and body["data"]["analysis_id"] == aid and body["org_id"] == api.org
    assert PHISH[:20] not in hit["body"], "webhooks carry identifiers and verdicts, never the submitted text"
    time.sleep(1.0)
    assert hits(theirs) == [], "another organization's endpoint never receives this event"


# ------------------------------------------------------------------------------------------------ FR-29
def test_fr29_notifications_from_events_and_read_state(st, platform_admin):
    owner = st.new_user(mfa=True)
    api = owner["api"]
    r = api.post("/v1/analyze/text", {"text": PHISH, "context": "sms"}, headers=idem())
    res = wait_analysis(api, r.json()["data"]["analysis_id"])
    level = res["result"]["risk_level"]
    code = "q" + secrets.token_hex(4)
    padmin = platform_admin["api"]
    assert padmin.post("/v1/plans", {"code": code, "name": "Tiny", "daily_quota": 2}, org=False).status_code == 201
    r = padmin.req("PUT", f"/v1/plans/assignments/{api.org}", json_body={"plan_code": code}, org=False)
    assert r.status_code == 200, r.text
    for _ in range(3):
        api.post("/v1/analyze/text", {"text": BENIGN, "context": "sms"}, headers=idem())
    # quota.exhausted is written synchronously by integrations; analysis.high_risk arrives through the
    # analysis outbox relay, so wait until every expected topic is there.
    expected = {"quota.exhausted"} | ({"analysis.high_risk"} if level in ("high", "critical") else set())
    data = wait_for(lambda: (lambda d: d if expected <= {n["topic"] for n in d["items"]} else None)(
        api.get("/v1/notifications").json()["data"]))
    topics = [n["topic"] for n in data["items"]]
    assert topics.count("quota.exhausted") == 1, "one quota notice per day, not one per refused request"
    if level in ("high", "critical"):
        assert "analysis.high_risk" in topics
    q = next(n for n in data["items"] if n["topic"] == "quota.exhausted")
    assert q["title_ar"] and q["title_en"] and q["data"]["quota"] == 2
    unread = data["unread"]
    assert api.post(f"/v1/notifications/{q['id']}/read").status_code == 200
    assert api.get("/v1/notifications").json()["data"]["unread"] == unread - 1
    other = st.new_user()
    assert other["api"].post(f"/v1/notifications/{q['id']}/read").status_code == 404
    assert other["api"].get("/v1/notifications").json()["data"]["items"] == []
    assert api.post("/v1/notifications/read-all").status_code == 200
    assert api.get("/v1/notifications?unread=true").json()["data"]["items"] == []


# ------------------------------------------------------------------------------------------------ FR-23
def test_fr23_overview_counts_are_exact(st):
    owner = st.new_user(mfa=True)
    api = owner["api"]
    first = api.get("/v1/dashboard/overview?days=7").json()["data"]
    assert first["unavailable"] == [] and first["period"]["timezone"] == "UTC" and first["as_of"]
    assert first["sections"]["analyses"]["text"]["total"] == 0
    ids = []
    for text in (PHISH, BENIGN, BENIGN):
        r = api.post("/v1/analyze/text", {"text": text, "context": "sms"}, headers=idem())
        ids.append(r.json()["data"]["analysis_id"])
    results = [wait_analysis(api, i) for i in ids]
    after = api.get("/v1/dashboard/overview?days=7").json()["data"]
    text = after["sections"]["analyses"]["text"]
    assert text["total"] == 3
    assert sum(text["by_risk_level"].values()) == 3
    for lvl in {r["result"]["risk_level"] for r in results}:
        assert text["by_risk_level"][lvl] == sum(1 for r in results if r["result"]["risk_level"] == lvl)
    assert after["sections"]["usage"]["units_in_period"] == 3
    other = st.new_user()["api"]
    assert other.get("/v1/dashboard/overview").json()["data"]["sections"]["analyses"]["text"]["total"] == 0
    assert api.get("/v1/dashboard/overview?days=0").status_code == 422


# ------------------------------------------------------------------------------------------------ FR-30
def test_fr30_audit_aggregation_no_raw_content(st, platform_admin):
    owner = st.new_user(mfa=True)
    api = owner["api"]
    marker = "MARKER" + secrets.token_hex(6)
    r = api.post("/v1/analyze/text", {"text": PHISH + " " + marker, "context": "sms"}, headers=idem())
    wait_analysis(api, r.json()["data"]["analysis_id"])
    make_hook(api, "http://10.9.9.9/x", ["webhook.test"])  # refused, audited as denied
    r = api.get("/v1/audit?limit=200")
    assert r.status_code == 200, r.text
    data = r.json()["data"]
    assert data["unavailable"] == []
    services = {e["service"] for e in data["events"]}
    assert {"identity", "integrations"} <= services
    assert all(e["org_id"] == api.org for e in data["events"])
    denied = [e for e in data["events"] if e["action"] == "webhook.destination_refused"]
    assert denied and denied[0]["result"] == "denied"
    for e in data["events"]:
        assert set(e) >= {"actor", "action", "resource_type", "occurred_at", "result"}
    assert marker not in r.text, "audit views never carry submitted content"
    viewer_attempt = st.new_user()["api"]
    viewer_attempt.org = api.org
    assert viewer_attempt.get("/v1/audit").status_code == 404, "non-members do not learn that the org exists"
    r = platform_admin["api"].get(f"/v1/admin/audit?org_id={api.org}&verify=true&limit=50", org=False)
    assert r.status_code == 200, r.text
    chains = r.json()["data"]["chains"]
    assert set(chains) == {"identity", "analysis", "ml", "url_intel", "threat_intel", "compliance", "integrations"}
    assert all(c["ok"] for c in chains.values()), chains
    assert owner["api"].get("/v1/admin/audit", org=False).status_code == 403


# ------------------------------------------------------------------------------------------------ FR-31
def test_fr31_org_deletion_purges_every_service(st):
    owner = st.new_user(mfa=True)
    api = owner["api"]
    org = api.org
    r = api.post("/v1/analyze/text", {"text": PHISH, "context": "sms"}, headers=idem())
    wait_analysis(api, r.json()["data"]["analysis_id"])
    make_hook(api, hook_url(st, "del" + secrets.token_hex(4)), ["webhook.test"])
    value = f"evil-{secrets.token_hex(5)}.example"
    assert api.post("/v1/intelligence/iocs", {"type": "domain", "value": value, "region": "GLOBAL",
                                              "level": "high", "note": "to be purged"}).status_code == 201
    slug = api.get(f"/v1/organizations/{org}", org=False).json()["data"]["slug"]
    r = api.delete(f"/v1/organizations/{org}", {"password": owner["password"], "confirm_slug": slug + "x"}, org=False)
    assert r.status_code == 422 and err(r) == "confirmation_mismatch"
    r = api.delete(f"/v1/organizations/{org}", {"password": "wrong-" + owner["password"], "confirm_slug": slug},
                   org=False)
    assert r.status_code == 401
    no_mfa = st.new_user()
    r = no_mfa["api"].delete(f"/v1/organizations/{no_mfa['api'].org}", {"password": no_mfa["password"],
                                                                        "confirm_slug": "whatever"}, org=False)
    assert r.status_code == 403 and err(r) == "mfa_required"
    r = api.delete(f"/v1/organizations/{org}", {"password": owner["password"], "confirm_slug": slug}, org=False)
    assert r.status_code == 200, r.text
    assert r.json()["data"]["deleted"] is True
    checks = {"analysis": "SELECT count(*) AS n FROM submissions WHERE org_id=%s",
              "threat_intel": "SELECT count(*) AS n FROM ioc_reports WHERE org_id=%s",
              "integrations": "SELECT count(*) AS n FROM webhook_endpoints WHERE org_id=%s",
              "identity": "SELECT count(*) AS n FROM organizations WHERE id=%s"}
    for service, sql in checks.items():
        with st.db(service) as conn:
            assert conn.execute(sql, (org,)).fetchone()["n"] == 0, service
    with st.db("integrations") as conn:
        assert conn.execute("SELECT count(*) AS n FROM notifications WHERE org_id=%s", (org,)).fetchone()["n"] == 0
    with st.db("identity") as conn:
        rows = conn.execute("SELECT action, result FROM audit_events WHERE org_id=%s ORDER BY seq", (org,)).fetchall()
    assert ("org.delete", "success") in [(x["action"], x["result"]) for x in rows], "the deletion itself stays audited"
    assert api.get("/v1/analyses").status_code in (403, 404)
