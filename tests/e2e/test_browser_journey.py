"""TC-21 / FR-32: the whole journey in a real browser (Chromium via Playwright), once in Arabic and once in English:
register an organisation, verify the email, sign in, analyse a message, then run and complete a compliance
self-assessment. A screenshot of every step is written to METRAS_SCREENSHOT_DIR (default var/screenshots).

Skipped when Playwright or its Chromium is not installed. The catalogue is the synthetic DEMO-SYNTH framework."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path

import pytest

from tests.conftest import strong_password

sync_api = pytest.importorskip("playwright.sync_api")

ROOT = Path(__file__).resolve().parents[2]
SHOTS = Path(os.environ.get("METRAS_SCREENSHOT_DIR", ROOT / "var" / "screenshots"))
PHISH = "عاجل: تم إيقاف حسابك البنكي، أرسل رمز التحقق فوراً على هذا الرقم"


def tr(lang: str, key: str, **vars_) -> str:
    """The interface's own text for a key, read from frontend/src/i18n so the test checks what users see."""
    src = (ROOT / "frontend/src/i18n" / f"{lang}.ts").read_text(encoding="utf-8")
    m = re.search(r'"' + re.escape(key) + r'":\s*"((?:[^"\\]|\\.)*)"', src)
    assert m, (lang, key)
    text = m.group(1)
    for k, v in vars_.items():
        text = text.replace("{" + k + "}", str(v))
    return text


def demo_framework(admin) -> dict:
    fw = copy.deepcopy(json.loads((ROOT / "services/compliance/data/demo_framework.json").read_text(encoding="utf-8")))
    fw["version"] = f"1.0.{secrets.randbelow(10**6)}"
    keys = ("control_code", "domain", "question_ar", "question_en", "guidance_ar", "guidance_en", "weight")
    canon = json.dumps([{k: c[k] for k in keys} for c in fw["controls"]], sort_keys=True, ensure_ascii=False,
                       separators=(",", ":")).encode()
    fw["content_hash"] = hashlib.sha256(canon).hexdigest()
    r = admin.post("/v1/admin/frameworks", fw, org=False)
    assert r.status_code == 201, r.text
    row = r.json()["data"]
    r = admin.post(f"/v1/admin/frameworks/{row['id']}/licence",
                   {"status": "verified", "note": "Synthetic CC0 catalogue written for tests"}, org=False)
    assert r.status_code == 200, r.text
    return {**row, "controls": [c["control_code"] for c in fw["controls"]]}


@pytest.fixture(scope="module")
def browser():
    try:
        pw = sync_api.sync_playwright().start()
        b = pw.chromium.launch()
    except Exception as exc:  # noqa: BLE001 - any launch failure means no usable browser here
        pytest.skip(f"Chromium for Playwright is not available: {exc.__class__.__name__}")
    yield b
    b.close()
    pw.stop()


@pytest.fixture(scope="module")
def framework(platform_admin):
    return demo_framework(platform_admin["api"])


@pytest.mark.parametrize("lang", ["ar", "en"])
def test_tc21_full_journey_in_a_real_browser(st, web, browser, framework, lang):
    SHOTS.mkdir(parents=True, exist_ok=True)
    shot = lambda page, name: page.screenshot(path=str(SHOTS / f"{lang}-{name}.png"), full_page=True)  # noqa: E731
    ctx = browser.new_context(locale="ar-SA" if lang == "ar" else "en-US", viewport={"width": 1280, "height": 900})
    ctx.add_cookies([{"name": "mtr_lang", "value": lang, "url": web}])
    page = ctx.new_page()
    errors: list[str] = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    expect = sync_api.expect
    try:
        # 1. register an organisation
        page.goto(web + "/register")
        assert page.locator("html").get_attribute("dir") == ("rtl" if lang == "ar" else "ltr")
        assert page.locator("html").get_attribute("lang") == lang
        addr, pw = f"b{secrets.token_hex(6)}@example.test", strong_password()
        page.fill("#r-name", "سارة" if lang == "ar" else "Sara")
        page.fill("#r-email", addr)
        page.fill("#r-pass", pw)
        page.fill("#r-org", f"{'مؤسسة' if lang == 'ar' else 'Org'} {secrets.token_hex(3)}")
        shot(page, "01-register")
        t0 = time.time()
        page.get_by_role("button", name=tr(lang, "auth.register")).click()
        expect(page.get_by_role("status")).to_have_text(tr(lang, "auth.check_mail"))
        # 2. verify the email with the link that was mailed
        token = st.token_from(st.wait_mail(addr, t0, "/verify?token="))
        page.goto(f"{web}/verify?token={token}")
        expect(page.get_by_role("status")).to_have_text(tr(lang, "auth.verified"))
        shot(page, "02-verified")
        # 3. sign in
        page.goto(web + "/login")
        page.fill("#email", addr)
        page.fill("#password", pw)
        shot(page, "03-login")
        page.get_by_role("button", name=tr(lang, "auth.login")).click()
        page.wait_for_url(re.compile(r"/dashboard$"), timeout=20000)
        page.wait_for_load_state("networkidle")
        shot(page, "04-dashboard")
        # 4. analyse a message
        page.goto(web + "/analyze")
        page.fill("#a-text", PHISH)
        page.get_by_role("button", name=tr(lang, "analyze.submit")).click()
        expect(page.get_by_text(tr(lang, "analyze.risk"), exact=True)).to_be_visible(timeout=60000)
        page.wait_for_load_state("networkidle")
        shot(page, "05-analysis-result")
        # 5. self-assessment: start, answer every control, save, complete; the final report is shown
        page.goto(web + "/compliance")
        row = page.locator("li", has_text=f"({framework['code']} {framework['version']})")
        row.get_by_role("button", name=tr(lang, "comp.start")).click()
        link = page.locator("a[href^='/compliance/']").first
        expect(link).to_be_visible()
        shot(page, "06-compliance")
        link.click()
        page.wait_for_url(re.compile(r"/compliance/[0-9a-f-]{36}$"))
        for i, code in enumerate(framework["controls"]):
            status = "partial" if i == 0 else "compliant"
            page.locator(f"input[name='{code}'][value='{status}']").check()
        page.get_by_role("button", name=tr(lang, "comp.save")).click()
        expect(page.get_by_role("status")).to_have_text(tr(lang, "comp.saved"))
        page.get_by_role("button", name=tr(lang, "comp.complete")).click()
        expect(page.get_by_role("status")).to_have_text(tr(lang, "comp.completed"))
        report = page.locator("section[aria-labelledby='rep-h']")
        expect(report).to_contain_text(tr(lang, "comp.final"))
        expect(report).to_contain_text(tr(lang, "comp.score"))
        assert report.locator("li").count() == 1          # the one partial control is the only gap
        shot(page, "07-report")
        assert not errors, errors
    except BaseException:
        with contextlib.suppress(Exception):
            shot(page, "99-failure")                      # the page as it stood when the journey broke
        raise
    finally:
        ctx.close()
