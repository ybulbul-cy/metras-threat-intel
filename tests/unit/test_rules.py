"""FR-10: each psychological indicator is detected with its position in the original text and an explanation."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "services" / "ml"), str(ROOT / "services" / "common")]

from ml_svc import rules  # noqa: E402

CASES = {
    "urgency": "يرجى الرد عاجل على هذه الرسالة",
    "fear": "نود إبلاغك أنه سيتم إيقاف الخدمة مؤقتا",
    "authority": "رسالة من الشرطة بخصوص طلبك",
    "greed": "مبروك لقد ربحت جائزة في السحب الشهري",
    "trust": "أنا ابنك وهذا رقمي الجديد لا تخبر أحدا",
}


@pytest.mark.parametrize("category,text", CASES.items())
def test_each_indicator_has_offsets_evidence_and_both_languages(category, text):
    res = rules.analyze(text)
    hits = [e for e in res["explanations"] if e["category"] == category]
    assert hits, res["explanations"]
    for e in hits:
        assert text[e["start"]:e["end"]] == e["evidence"]
        assert e["explanation_ar"] and e["explanation_en"]


def test_indicator_offsets_survive_unicode_normalisation():
    # Tatweel, diacritics and a different alef form must not shift the offsets into the original text.
    text = "عـــاجل: سَيتم إيقاف حسابك"
    res = rules.analyze(text)
    for e in res["explanations"]:
        assert text[e["start"]:e["end"]] == e["evidence"]
    assert {"urgency", "fear"} <= {e["category"] for e in res["explanations"]}


def test_plain_message_has_no_psychological_indicators():
    res = rules.analyze("تم استلام طلبك وسنتواصل معك لتأكيد موعد التوصيل")
    assert not [e for e in res["explanations"] if e["category"] in rules.PSYCH]
