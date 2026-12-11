"""Phase 4 acceptance: URL analysis (FR-11..FR-14, NFR-03, NFR-10 for URLs, TC-09, TC-10, TC-11).

Adapters talk to the labelled local fixture on 127.0.0.77; a canary on 127.0.0.1 records any connection so
tests can prove that nothing reached a private address.
"""
from __future__ import annotations

import json
import secrets
import time
from datetime import date

import pytest

from conftest import idem, stack, wait_analysis

FIX = stack.VAR / "state" / "fixtures"
CYR = {"a": "а", "c": "с", "e": "е", "o": "о", "p": "р", "x": "х"}


def control(modes: dict | None = None, domains: dict | None = None, retry_after: int = 2) -> None:
    tmp = FIX / "control.json.tmp"
    tmp.write_text(json.dumps({"modes": modes or {}, "domains": domains or {}, "retry_after": retry_after}))
    tmp.replace(FIX / "control.json")


def canary_hits() -> int:
    f = FIX / "canary_hits.jsonl"
    return len(f.read_text().splitlines()) if f.exists() else 0


def adapter_requests() -> list[dict]:
    f = FIX / "adapter_requests.jsonl"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


@pytest.fixture(autouse=True)
def reset_fixture():
    control()
    yield
    control()


def analyse_url(api, url: str, timeout: float = 40) -> dict:
    r = api.post("/v1/analyze/url", {"url": url}, headers=idem())
    assert r.status_code == 202, r.text
    return wait_analysis(api, r.json()["data"]["analysis_id"], timeout=timeout)


def src(result: dict, name: str) -> dict:
    return next(s for s in result["result"]["source_status"] if s["name"] == name)


def codes(result: dict) -> list[str]:
    return [s["code"] for s in result["result"]["signals"]]


def fake_brand() -> str:
    """A fictitious name built only from letters that have Cyrillic look-alikes."""
    return "".join(secrets.choice("acepox") for _ in range(7)) + "pay"


def make_reference(reviewer, reviewer2, name: str) -> str:
    r = reviewer["api"].post("/v1/reference-domains", {
        "official_domain": name, "entity": "Fictitious test entity", "region": "PS",
        "source_url": "https://registry.example/entities/test", "source_note": "Synthetic entry for automated tests",
        "verified_at": date.today().isoformat()}, org=False)
    assert r.status_code == 201, r.text
    body = r.json()["data"]
    own = reviewer["api"].post(f"/v1/reference-domains/revisions/{body['revision_id']}/review",
                               {"decision": "approve"}, org=False)
    assert own.status_code == 403 and own.json()["error"]["code"] == "self_review_forbidden"
    r = reviewer2["api"].post(f"/v1/reference-domains/revisions/{body['revision_id']}/review",
                              {"decision": "approve", "note": "checked against the source"}, org=False)
    assert r.status_code == 200, r.text
    return body["id"]


# ---------------------------------------------------------------- FR-11 / FR-13 local analysis and redaction
def test_local_normalisation_redaction_and_only_domain_sent(st):
    api = st.new_user()["api"]
    before = len(adapter_requests())
    secret_token = "tok" + secrets.token_hex(12)
    res = analyse_url(api, f"https://Login.Secure-Shop-{secrets.token_hex(3)}.example/reset/{secret_token}"
                           f"?session={secret_token}&mail=someone@mail.example")
    r = res["result"]
    assert r["display_url"].endswith("/reset/REDACTED?session=REDACTED&mail=REDACTED")
    assert secret_token not in json.dumps(res)
    assert r["details"]["network"] == {"performed": True, "reason": None, "submitted_url_fetched": False}
    assert r["details"]["assessment"] == "indicators_only" and r["details"]["note"]["ar"]
    assert "lure_words" in codes(res)
    for name in ("dns", "rdap", "cert", "reputation"):
        s = src(res, name)
        assert s["status"] == "available" and s["fixture"] is True and s["checked_at"] and s["licence"]
    sent = adapter_requests()[before:]
    assert len(sent) == 4
    for req in sent:  # only the host or registrable domain leaves the service: no path, query or token
        assert secret_token not in req["path"] and "reset" not in req["path"] and "session" not in req["path"]
    for log in (stack.VAR / "log").glob("*.log"):
        assert secret_token not in log.read_text(errors="replace"), f"token leaked into {log.name}"
    with st.db("analysis") as conn:
        row = conn.execute("SELECT display_url FROM url_results WHERE submission_id=%s", (res["id"],)).fetchone()
    assert secret_token not in row["display_url"]


def test_invalid_urls_are_refused(st):
    api = st.new_user()["api"]
    for bad in ("ftp://files.example/x", "https://user:pw@bank.example/", "https://x.example/" + "a" * 2100,
                "javascript:alert(1)", "https://bad host.example/"):
        r = api.post("/v1/analyze/url", {"url": bad}, headers=idem())
        assert r.status_code == 422, (bad, r.text)


# ---------------------------------------------------------------- FR-14 / TC-09 reference domains and IDNA look-alike
def test_tc09_idna_lookalike_is_explained_not_condemned(st, reviewer, reviewer2):
    brand = fake_brand()
    official = f"{brand}.example"
    ref_id = make_reference(reviewer, reviewer2, official)
    listed = reviewer["api"].get("/v1/reference-domains", org=False).json()["data"]["items"]
    assert any(x["official_domain"] == official and x["status"] == "active" for x in listed)
    api = st.new_user()["api"]
    # Ordinary members see the active list but not unreviewed proposals.
    assert api.get("/v1/reference-domains", org=False).status_code == 200
    assert api.get("/v1/reference-domains?status=pending", org=False).status_code == 403
    time.sleep(0.2)
    swapped = "".join(CYR.get(c, c) if i in (0, 3) else c for i, c in enumerate(brand))
    res = analyse_url(api, f"https://{swapped}.example/login")
    homoglyph = next(s for s in res["result"]["signals"] if s["code"] == "lookalike_homoglyph")
    assert homoglyph["evidence"]["reference_domain"] == official
    assert "U+04" in homoglyph["evidence"]["detail"]  # names the Cyrillic code points that were swapped in
    assert "not proof" in homoglyph["explanation"]["en"] and homoglyph["explanation"]["ar"]
    assert "idn_mixed_script" in codes(res)
    assert res["result"]["details"]["host_unicode"] == f"{swapped}.example"
    assert res["result"]["details"]["assessment"] == "indicators_only"
    assert res["result"]["risk_level"] in ("medium", "high", "critical")
    assert "malicious" not in json.dumps(res["result"]["signals"]).lower()  # similarity is not a criminal verdict
    typo = analyse_url(api, f"https://{brand[:-1]}i.example/")
    assert "lookalike_typosquat" in codes(typo)
    same = analyse_url(api, f"https://www.{official}/help")
    assert "matches_reference_domain" in codes(same) and not any(c.startswith("lookalike_") for c in codes(same))
    # Versioned changes: an update and a retirement each need a second reviewer.
    r = reviewer["api"].req("PATCH", f"/v1/reference-domains/{ref_id}", json_body={
        "entity": "Fictitious test entity (renamed)", "source_note": "Re-checked source", "verified_at": date.today().isoformat()},
        org=False)
    assert r.status_code == 202, r.text
    upd = r.json()["data"]
    assert reviewer["api"].req("PATCH", f"/v1/reference-domains/{ref_id}", json_body={
        "source_note": "second change", "verified_at": date.today().isoformat()}, org=False).status_code == 409
    assert reviewer2["api"].post(f"/v1/reference-domains/revisions/{upd['revision_id']}/review",
                                 {"decision": "approve"}, org=False).status_code == 200
    r = reviewer2["api"].post(f"/v1/reference-domains/{ref_id}/retire", {"source_note": "Entity closed (test)"}, org=False)
    ret = r.json()["data"]
    assert reviewer["api"].post(f"/v1/reference-domains/revisions/{ret['revision_id']}/review",
                                {"decision": "approve"}, org=False).status_code == 200
    hist = reviewer["api"].get(f"/v1/reference-domains/{ref_id}/history", org=False).json()["data"]["items"]
    assert [(h["revision"], h["action"], h["status"]) for h in hist] == [
        (1, "create", "approved"), (2, "update", "approved"), (3, "retire", "approved")]
    assert all(h["proposed_by"] != h["reviewed_by"] for h in hist)
    time.sleep(0.2)
    after = analyse_url(api, f"https://{swapped}.example/login")
    assert "lookalike_homoglyph" not in codes(after)  # retired entries are no longer compared
    with st.db("url_intel") as conn:
        n = conn.execute("""SELECT count(*) AS n FROM audit_events WHERE resource_id=%s
                            AND action LIKE 'reference_domain.%%'""", (ref_id,)).fetchone()["n"]
    assert n >= 7


def test_reference_domain_needs_reviewer_role(st):
    api = st.new_user()["api"]
    r = api.post("/v1/reference-domains", {"official_domain": "x" + secrets.token_hex(3) + ".example",
                                           "entity": "Some entity", "region": "PS", "source_note": "attempt by member",
                                           "verified_at": "2026-01-01"}, org=False)
    assert r.json()["error"]["code"] == "platform_role_required"
    assert r.status_code == 403


# ---------------------------------------------------------------- TC-10 local URL and redirect to a private network
def test_tc10_local_targets_and_private_redirect_never_connect(st):
    api = st.new_user()["api"]
    cport = st.cfg["fixtures"]["canary_port"]
    hits = canary_hits()
    for url in (f"http://127.0.0.1:{cport}/admin", f"http://2130706433:{cport}/", f"http://0x7f.1:{cport}/",
                f"http://[::ffff:127.0.0.1]:{cport}/", "http://169.254.169.254/latest/meta-data/",
                f"http://localhost:{cport}/"):
        res = analyse_url(api, url)
        assert res["status"] == "SUCCEEDED", res
        assert res["result"]["details"]["network"]["performed"] is False
        assert all(s["status"] == "not_applicable" for s in res["result"]["source_status"])
        assert "private_or_local_address" in codes(res)
    before_req = len(adapter_requests())
    control(modes={k: "redirect_private" for k in ("dns", "rdap", "cert", "reputation")})
    res = analyse_url(api, f"https://redirect-{secrets.token_hex(3)}.example/")
    assert res["status"] == "PARTIAL"
    for name in ("dns", "rdap", "cert", "reputation"):
        assert src(res, name)["status"] == "unavailable" and src(res, name)["reason"] == "redirect_refused"
    assert len(adapter_requests()) - before_req == 4  # the adapters were asked; their redirects were not followed
    time.sleep(0.5)
    assert canary_hits() == hits, "a request reached the private canary address"


def test_tc10_egress_guard_refuses_private_addresses_directly(st):
    from mtr_common.egress import EgressDenied, EgressPolicy, safe_request

    policy = EgressPolicy(["127.0.0.77/32"], allow_http=True, timeout=2)
    cport = st.cfg["fixtures"]["canary_port"]
    hits = canary_hits()
    for url, reason in ((f"http://127.0.0.1:{cport}/", "non_public_address"),
                        (f"http://[::1]:{cport}/", "non_public_address"),
                        ("http://169.254.169.254/latest/", "non_public_address"),
                        ("http://10.0.0.1/", "non_public_address"),
                        ("http://metadata.google.internal/", "internal_hostname"),
                        (f"http://localhost:{cport}/", "internal_hostname"),
                        (f"http://user@127.0.0.77:{st.cfg['fixtures']['port']}/", "userinfo_not_allowed")):
        with pytest.raises(EgressDenied) as exc:
            safe_request("GET", url, policy)
        assert exc.value.reason == reason, url
    with pytest.raises(EgressDenied):
        safe_request("GET", "http://203.0.113.5/", EgressPolicy([], allow_http=False))  # http refused without allowance
    assert canary_hits() == hits


# ---------------------------------------------------------------- TC-11 adapter offline or rate limited
def test_tc11_offline_and_rate_limited_sources_give_partial_never_safe(st):
    api = st.new_user()["api"]
    domain = f"partial-{secrets.token_hex(3)}.example"
    control(modes={"dns": "drop", "reputation": "429", "rdap": "slow", "cert": "garbage"}, retry_after=12)
    started = time.time()
    res = analyse_url(api, f"https://{domain}/")
    elapsed = time.time() - started
    assert res["status"] == "PARTIAL"
    assert src(res, "dns")["reason"] == "unreachable"
    assert src(res, "reputation")["reason"] == "rate_limited" and src(res, "reputation")["retry_after"] >= 1
    assert src(res, "rdap")["reason"] == "timeout"
    assert src(res, "cert")["reason"] == "invalid_response"
    reasons = res["result"]["partial_reasons"]
    assert {"dns:unreachable", "reputation:rate_limited", "rdap:timeout", "cert:invalid_response"} <= set(reasons)
    assert elapsed < 30, f"URL analysis took {elapsed:.1f}s (NFR-10 limit 30s)"
    # While the provider asked us to back off, it is not called again.
    rep_calls = sum(1 for x in adapter_requests() if x["kind"] == "reputation")
    again = analyse_url(api, f"https://{domain}/x")
    assert src(again, "reputation")["reason"] == "rate_limited"
    assert sum(1 for x in adapter_requests() if x["kind"] == "reputation") == rep_calls
    rep = api.get(f"/v1/analyze/url/reputation?domain={domain}").json()["data"]
    assert rep["verdict"] == "unknown" and rep["cache"] == "hit"  # an unavailable source is never reported as clean
    assert "safe" not in json.dumps(rep["sources"]).lower()
    control()
    time.sleep(max(0.0, started + 13 - time.time()))
    ok = analyse_url(api, f"https://{domain}/y")
    assert src(ok, "reputation")["status"] == "available"


# ---------------------------------------------------------------- FR-12 / FR-13 reputation, per-organisation cache
def test_reputation_from_licensed_source_and_cache_isolated_per_org(st):
    a, b = st.new_user()["api"], st.new_user()["api"]
    domain = f"bad-{secrets.token_hex(3)}.example"
    control(domains={domain: {"reputation": {"verdict": "malicious", "categories": ["phishing"]},
                              "rdap": {"created": time.strftime("%Y-%m-%dT00:00:00Z", time.gmtime(time.time() - 3 * 86400))},
                              },
                     f"login.{domain}": {"dns": {"nxdomain": False, "a": ["10.0.0.8"], "aaaa": [], "mx": []}}})
    res = analyse_url(a, f"https://login.{domain}/")
    assert {"reputation_malicious", "recently_registered", "dns_private_answer"} <= set(codes(res))
    assert res["result"]["risk_level"] in ("high", "critical")
    rep = a.get(f"/v1/analyze/url/reputation?url=https://www.{domain}/anything?q=1").json()["data"]
    assert rep["verdict"] == "malicious" and rep["cache"] == "hit" and rep["checked_at"]
    assert all(s["checked_at"] and s["status"] for s in rep["sources"])
    other = b.get(f"/v1/analyze/url/reputation?domain={domain}").json()["data"]
    assert other["verdict"] == "unknown" and other["cache"] == "miss"  # no cross-tenant disclosure
    info = a.get("/v1/analyze/url/sources").json()["data"]
    assert {x["name"] for x in info["adapters"]} == {"dns", "rdap", "cert", "reputation"}
    assert info["psl_version"].startswith("2025-")
