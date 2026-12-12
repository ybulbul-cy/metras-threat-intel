"""Phase 6 acceptance: compliance self-assessment (FR-21, FR-22, TC-14, TC-15; FR-20 mechanics only).

The catalogue used here is the synthetic DEMO-SYNTH framework (services/compliance/data), never an official
NCA/NESA text. Each test session imports it under a fresh version label.
"""
from __future__ import annotations

import copy
import hashlib
import json
import secrets
import time

import psycopg
import pytest

from conftest import stack

DEMO = json.loads((stack.ROOT / "services/compliance/data/demo_framework.json").read_text(encoding="utf-8"))
EVIDENCE_DIR = stack.VAR / "state" / "compliance" / "evidence"


def rehash(fw: dict) -> dict:
    keys = ("control_code", "domain", "question_ar", "question_en", "guidance_ar", "guidance_en", "weight")
    canon = json.dumps([{k: c[k] for k in keys} for c in fw["controls"]], sort_keys=True, ensure_ascii=False,
                       separators=(",", ":")).encode()
    fw["content_hash"] = hashlib.sha256(canon).hexdigest()
    return fw


def import_fw(admin, fw: dict, verify: bool = True) -> dict:
    r = admin["api"].post("/v1/admin/frameworks", fw, org=False)
    assert r.status_code == 201, r.text
    row = r.json()["data"]
    if verify:
        r = admin["api"].post(f"/v1/admin/frameworks/{row['id']}/licence",
                              {"status": "verified", "note": "Synthetic CC0 catalogue written for tests"}, org=False)
        assert r.status_code == 200, r.text
        row = r.json()["data"]
    return row


def demo_version(**changes) -> dict:
    fw = copy.deepcopy(DEMO)
    fw["version"] = f"1.0.{secrets.randbelow(10**6)}"
    fw.update(changes)
    return fw


@pytest.fixture(scope="module")
def framework(platform_admin):
    return import_fw(platform_admin, demo_version())


def start(api, fw_id: str, title="Quarterly self-check"):
    r = api.post("/v1/compliance/assessments", {"framework_id": fw_id, "title": title})
    return r


def upload(api, aid: str, data: bytes, ctype: str, name: str = "policy.pdf"):
    return api.client.post(f"/v1/compliance/assessments/{aid}/evidence", params={"filename": name}, content=data,
                           headers=api.h({"Content-Type": ctype}))


def pdf(marker: str) -> bytes:
    return b"%PDF-1.4\n% synthetic evidence\n" + marker.encode() + b"\n%%EOF\n"


# ---------------------------------------------------------------- TC-14 / FR-20 mechanics
def test_tc14_unverified_tampered_or_changed_catalogue_is_refused(st, platform_admin):
    admin = platform_admin["api"]
    tampered = demo_version()
    tampered["controls"][0]["question_en"] += " (edited)"
    r = admin.post("/v1/admin/frameworks", tampered, org=False)
    assert r.status_code == 422 and r.json()["error"]["code"] == "content_hash_mismatch"
    real = demo_version(is_demo=False, code="REAL-NOSRC")
    r = admin.post("/v1/admin/frameworks", real, org=False)
    assert r.status_code == 422 and r.json()["error"]["code"] == "source_required"
    user = st.new_user()["api"]
    assert user.post("/v1/admin/frameworks", demo_version(), org=False).status_code == 403
    unverified = import_fw(platform_admin, demo_version(), verify=False)
    assert unverified["licence_status"] == "unverified"
    listed = {x["id"] for x in user.get("/v1/compliance/frameworks").json()["data"]["items"]}
    assert unverified["id"] not in listed
    r = start(user, unverified["id"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "framework_not_verified"
    same = demo_version(version=unverified["version"])
    r = admin.post("/v1/admin/frameworks", same, org=False)
    assert r.status_code == 409 and r.json()["error"]["code"] == "framework_exists"
    changed = rehash(demo_version(version=unverified["version"]))
    changed["controls"][1]["weight"] = 5
    rehash(changed)
    r = admin.post("/v1/admin/frameworks", changed, org=False)
    assert r.status_code == 409 and r.json()["error"]["code"] == "version_text_changed"


def test_tc14_new_version_keeps_running_assessments_on_their_frozen_version(st, platform_admin):
    v1 = import_fw(platform_admin, demo_version())
    api = st.new_user()["api"]
    r = start(api, v1["id"])
    assert r.status_code == 201, r.text
    a = r.json()["data"]
    assert a["state"] == "DRAFT" and a["framework"]["content_hash"] == DEMO["content_hash"]
    assert api.post(f"/v1/compliance/assessments/{a['id']}/answers",
                    {"answers": [{"control_code": "GOV-1", "status": "compliant"}]}).status_code == 200
    v2_body = demo_version()
    v2_body["controls"][0]["question_en"] = "Is the security policy approved by top management and reviewed yearly?"
    v2_body["controls"].append({**v2_body["controls"][-1], "control_code": "RSP-4"})
    v2 = import_fw(platform_admin, rehash(v2_body))
    assert v2["content_hash"] != DEMO["content_hash"]
    assert platform_admin["api"].post(f"/v1/admin/frameworks/{v1['id']}/retire", org=False).status_code == 200
    r = start(api, v1["id"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "framework_retired"
    # the running assessment continues on v1 exactly as frozen
    r = api.post(f"/v1/compliance/assessments/{a['id']}/answers",
                 {"answers": [{"control_code": "GOV-2", "status": "partial"}]})
    assert r.status_code == 200 and r.json()["data"]["progress"] == {"answered": 2, "total": 12, "percent": 16.7}
    r = api.post(f"/v1/compliance/assessments/{a['id']}/answers",
                 {"answers": [{"control_code": "RSP-4", "status": "compliant"}]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unknown_control"
    view = api.get(f"/v1/compliance/assessments/{a['id']}").json()["data"]
    assert view["framework"]["version"] == v1["version"] and view["framework"]["current_status"] == "retired"
    assert view["controls"][0]["question_en"] == DEMO["controls"][0]["question_en"]
    # the database itself refuses edits to a stored catalogue, even from the service's own role
    with st.db("compliance") as conn:
        with pytest.raises(psycopg.Error):
            conn.execute("UPDATE controls SET question_en='x' WHERE framework_id=%s", (v1["id"],))
        with pytest.raises(psycopg.Error):
            conn.execute("UPDATE frameworks SET content_hash=repeat('0',64) WHERE id=%s", (v1["id"],))


# ---------------------------------------------------------------- FR-21 progressive save and isolation
def test_fr21_progressive_save_locking_and_tenant_isolation(st, framework):
    a_api, b_api = st.new_user()["api"], st.new_user()["api"]
    a = start(a_api, framework["id"]).json()["data"]
    r = a_api.post(f"/v1/compliance/assessments/{a['id']}/answers", {
        "expected_version": a["version"], "answers": [{"control_code": "IAM-1", "status": "partial",
                                                       "comment": "Admins only"}]})
    assert r.status_code == 200 and r.json()["data"]["state"] == "IN_PROGRESS"
    stale = a_api.post(f"/v1/compliance/assessments/{a['id']}/answers", {
        "expected_version": a["version"], "answers": [{"control_code": "IAM-2", "status": "compliant"}]})
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "version_conflict"
    dup = a_api.post(f"/v1/compliance/assessments/{a['id']}/answers", {
        "answers": [{"control_code": "IAM-2", "status": "compliant"}, {"control_code": "IAM-2", "status": "partial"}]})
    assert dup.status_code == 422
    # another organisation cannot see, list, answer or report on it
    assert b_api.get(f"/v1/compliance/assessments/{a['id']}").status_code == 404
    assert b_api.post(f"/v1/compliance/assessments/{a['id']}/answers",
                      {"answers": [{"control_code": "IAM-2", "status": "compliant"}]}).status_code == 404
    assert b_api.post(f"/v1/compliance/assessments/{a['id']}/generate-report").status_code == 404
    assert a["id"] not in {x["id"] for x in b_api.get("/v1/compliance/assessments").json()["data"]["items"]}
    mine = a_api.get(f"/v1/compliance/assessments/{a['id']}").json()["data"]
    iam1 = next(c for c in mine["controls"] if c["control_code"] == "IAM-1")
    assert iam1["answer"]["status"] == "partial" and iam1["answer"]["comment"] == "Admins only"


# ---------------------------------------------------------------- TC-15 / FR-22 evidence and reports
def test_tc15_private_evidence_temporary_links_and_immutable_reports(st, framework):
    owner, other = st.new_user()["api"], st.new_user()["api"]
    a = start(owner, framework["id"]).json()["data"]
    aid = a["id"]
    marker = "SECRET-EVIDENCE-" + secrets.token_hex(6)
    r = upload(owner, aid, pdf(marker), "application/pdf", "سياسة الأمن.pdf")
    assert r.status_code == 201, r.text
    ev = r.json()["data"]
    assert ev["sha256"] == hashlib.sha256(pdf(marker)).hexdigest()
    bad = [(b"MZ\x90\x00binary", "application/x-msdownload", 415), (pdf("x"), "image/png", 422),
           (b"", "application/pdf", 422), (b"a\x00b", "text/plain", 422)]
    for data, ctype, code in bad:
        assert upload(owner, aid, data, ctype).status_code == code, ctype
    assert upload(owner, aid, b"%PDF-" + b"0" * (10 * 1024 * 1024 + 70000), "application/pdf").status_code == 413
    assert upload(other, aid, pdf("x"), "application/pdf").status_code == 404
    # stored encrypted: the plaintext marker is nowhere on disk
    blobs = [p.read_bytes() for p in EVIDENCE_DIR.rglob("*") if p.is_file()]
    assert blobs and not any(marker.encode() in b for b in blobs)
    # temporary link: works for the owner organisation, not for others, not after tampering or expiry
    link = owner.post(f"/v1/compliance/evidence/{ev['id']}/link", {"ttl_seconds": 5}).json()["data"]
    got = owner.get(link["url"])
    assert got.status_code == 200 and got.content == pdf(marker)
    assert got.headers["cache-control"] == "no-store" and "attachment" in got.headers["content-disposition"]
    assert got.headers["x-content-type-options"] == "nosniff"
    assert other.get(link["url"]).status_code == 403
    assert st.api().get(link["url"], auth=False, org=False).status_code == 401
    assert owner.get(link["url"][:-3] + "AAA").status_code == 403
    assert other.post(f"/v1/compliance/evidence/{ev['id']}/link", {}).status_code == 404
    time.sleep(6)
    late = owner.get(link["url"])
    assert late.status_code == 410 and late.json()["error"]["code"] == "link_expired"
    # spare evidence can be deleted; evidence linked to an answer cannot
    spare = upload(owner, aid, b"note,value\nx,1\n", "text/csv", "../../etc/passwd.csv").json()["data"]
    assert spare["filename"] == "passwd.csv"
    statuses = {c["control_code"]: "compliant" for c in DEMO["controls"]}
    statuses.update({"GOV-1": "non_compliant", "IAM-1": "partial", "RSP-3": "not_applicable"})
    answers = [{"control_code": k, "status": v, **({"evidence_ids": [ev["id"]]} if k == "GOV-2" else {})}
               for k, v in statuses.items()]
    assert owner.post(f"/v1/compliance/assessments/{aid}/answers", {"answers": answers[:6]}).status_code == 200
    draft = owner.post(f"/v1/compliance/assessments/{aid}/generate-report").json()["data"]
    assert draft["version"] == 1 and draft["final"] is False
    r = owner.post(f"/v1/compliance/assessments/{aid}/answers", {"answers": answers[6:]})
    assert r.status_code == 200
    version = r.json()["data"]["version"]
    assert owner.delete(f"/v1/compliance/evidence/{ev['id']}").json()["error"]["code"] == "evidence_in_use"
    assert owner.delete(f"/v1/compliance/evidence/{spare['id']}").status_code == 200
    assert owner.post(f"/v1/compliance/evidence/{spare['id']}/link", {}).status_code == 404
    wrong = owner.post(f"/v1/compliance/assessments/{aid}/complete", {"expected_version": version - 1})
    assert wrong.status_code == 409
    done = owner.post(f"/v1/compliance/assessments/{aid}/complete", {"expected_version": version})
    assert done.status_code == 200, done.text
    rep = done.json()["data"]["report"]
    assert rep["version"] == 2 and rep["final"] is True
    # completed assessments are frozen
    assert owner.post(f"/v1/compliance/assessments/{aid}/answers",
                      {"answers": [{"control_code": "GOV-1", "status": "compliant"}]}).status_code == 409
    assert upload(owner, aid, pdf("late"), "application/pdf").status_code == 409
    # report content is accurate and verifiable: weights 33, n/a (2) excluded → 31 possible; 26 earned
    body = owner.get(f"/v1/compliance/assessments/{aid}/reports/2").json()["data"]
    content = body["content"]
    assert body["hash_verified"] is True and body["content_hash"] == rep["content_hash"]
    assert content["score_percent"] == round(100 * 26 / 31, 1) == 83.9
    assert [g["control_code"] for g in content["gaps"]] == ["IAM-1", "GOV-1"]
    assert content["gaps"][0]["recommendation_ar"] and content["totals"] == {"controls": 12, "answered": 12,
                                                                              "unanswered": 0}
    assert content["framework"]["version"] == framework["version"] and content["framework"]["is_demo"] is True
    assert content["data_as_of"] and "certification" in content["disclaimer_en"]
    gov2 = next(x for x in content["answers"] if x["control_code"] == "GOV-2")
    assert gov2["evidence"] == [{"id": ev["id"], "filename": "سياسة الأمن.pdf", "sha256": ev["sha256"]}]
    first = owner.get(f"/v1/compliance/assessments/{aid}/reports/1").json()["data"]
    assert first["content"]["totals"]["answered"] == 6 and first["hash_verified"] is True
    assert other.get(f"/v1/compliance/assessments/{aid}/reports/2").status_code == 404
    with st.db("compliance") as conn:
        with pytest.raises(psycopg.Error):
            conn.execute("UPDATE report_versions SET content='{}' WHERE assessment_id=%s", (aid,))
        with pytest.raises(psycopg.Error):
            conn.execute("DELETE FROM report_versions WHERE assessment_id=%s", (aid,))
        n = conn.execute("""SELECT count(*) AS n FROM audit_events WHERE resource_id = ANY(%s)""",
                         ([aid, ev["id"]],)).fetchone()["n"]
    assert n >= 8
    deadline = time.time() + 15
    while time.time() < deadline:
        with st.db("integrations") as conn:
            seen = conn.execute("""SELECT count(*) AS n FROM event_log WHERE topic='assessment.completed'
                    AND payload->>'assessment_id'=%s""", (aid,)).fetchone()["n"]
        if seen:
            break
        time.sleep(0.3)
    assert seen == 1


# ---------------------------------------------------------------- NFR-06 malware scan before availability
# The local test stack runs scripts/clamd_fixture.py in place of clamd; the deployment tests use the real ClamAV.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-" + b"TEST-FILE!$H+H*"
CLAMD_MODE = stack.VAR / "state" / "clamd" / "mode"


def evidence_rows(st, aid: str) -> int:
    with st.db("compliance") as conn:
        return conn.execute("SELECT count(*) AS n FROM evidence_objects WHERE assessment_id=%s",
                            (aid,)).fetchone()["n"]


def test_nfr06_uploads_are_scanned_and_infected_files_never_stored(st, framework):
    owner = st.new_user()["api"]
    aid = start(owner, framework["id"]).json()["data"]["id"]
    blobs_before = {p for p in EVIDENCE_DIR.rglob("*") if p.is_file()}
    r = upload(owner, aid, EICAR, "text/plain", "eicar.txt")
    assert r.status_code == 422 and r.json()["error"]["code"] == "malware_detected", r.text
    assert evidence_rows(st, aid) == 0
    assert {p for p in EVIDENCE_DIR.rglob("*") if p.is_file()} == blobs_before
    with st.db("compliance") as conn:
        row = conn.execute("""SELECT meta FROM audit_events WHERE resource_id=%s
                              AND action='evidence.malware_refused'""", (aid,)).fetchone()
    assert row and row["meta"]["filename"] == "eicar.txt" and len(row["meta"]["sha256"]) == 64
    # a clean file is stored and marked with the engine that passed it
    clean = upload(owner, aid, pdf("clean"), "application/pdf")
    assert clean.status_code == 201, clean.text
    ev = clean.json()["data"]
    assert ev["scan"]["status"] == "clean" and ev["scan"]["engine"].startswith("ClamAV")
    with st.db("compliance") as conn:
        stored = conn.execute("SELECT scan_status, scanned_at FROM evidence_objects WHERE id=%s",
                              (ev["id"],)).fetchone()
    assert stored["scan_status"] == "clean" and stored["scanned_at"] is not None
    # a file that has not passed the scan is never served, even with a valid link
    link = owner.post(f"/v1/compliance/evidence/{ev['id']}/link", {"ttl_seconds": 30}).json()["data"]
    assert owner.get(link["url"]).status_code == 200
    with st.db("compliance") as conn:
        conn.execute("UPDATE evidence_objects SET scan_status='unscanned' WHERE id=%s", (ev["id"],))
    blocked = owner.get(link["url"])
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == "evidence_not_scanned"
    # when the scanner fails, the upload fails closed: nothing is stored
    CLAMD_MODE.write_text("error")
    try:
        r = upload(owner, aid, pdf("while-down"), "application/pdf")
        assert r.status_code == 503 and r.json()["error"]["code"] == "scanner_error", r.text
    finally:
        CLAMD_MODE.unlink()
    assert evidence_rows(st, aid) == 1
    assert upload(owner, aid, pdf("after"), "application/pdf").status_code == 201
