"""Explainable rule signals for Arabic (MSA and common dialects) and English messages.

Each rule is a phrase list; phrases are normalized with the same function as the input, so matches
can be mapped back to exact spans of the original text. Rules describe *signals*; they never decide
on their own that a message is fraudulent, and writing quality is never used as a signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import URL_RE, has_invisible_controls, normalize, original_span

RULES_VERSION = "rules-2026.12.3"
PSYCH = ("urgency", "fear", "authority", "greed", "trust")

CATEGORY_TEXT = {
    "urgency": ("يضغط عليك للتصرف بسرعة أو يضع مهلة قصيرة", "Pushes you to act fast or sets a short deadline"),
    "fear": ("يهدد بعقوبة أو إيقاف أو خسارة", "Threatens a penalty, suspension or loss"),
    "authority": ("ينتحل أو يستحضر جهة رسمية أو مؤسسة", "Invokes an official body or institution"),
    "greed": ("يعد بجائزة أو ربح أو استرداد مالي", "Promises a prize, profit or refund"),
    "trust": ("يحاول كسب الثقة أو طلب السرية", "Tries to build trust or asks for secrecy"),
    "credential_request": ("يطلب رمزاً أو كلمة مرور أو بيانات بطاقة", "Asks for a code, password or card details"),
    "payment_request": ("يطلب دفع رسوم أو تحويل مال", "Asks for a fee or a money transfer"),
    "link": ("يحتوي رابطاً يطلب الضغط عليه", "Contains a link to open"),
    "safety_advice": ("يتضمن تحذيراً أمنياً معتاداً في الرسائل الرسمية", "Contains the safety advice typical of genuine notices"),
}

LEXICON: dict[str, list[tuple[str, float]]] = {
    "urgency": [
        ("عاجل", .45), ("فورا", .4), ("حالا", .4), ("خلال 24 ساعة", .5), ("خلال ساعة", .5), ("آخر فرصة", .5),
        ("قبل فوات الأوان", .5), ("بأسرع وقت", .35), ("اليوم فقط", .4), ("تنتهي صلاحية", .35), ("المهلة", .3),
        ("بسرعة", .3), ("على طول", .25), ("دغري", .25), ("قبل نهاية اليوم", .4), ("لم يتبق", .35),
        ("urgent", .45), ("immediately", .4), ("within 24 hours", .5), ("act now", .5), ("last chance", .5),
        ("expires today", .45),
        ("وإلا", .35),
    ],
    "fear": [
        ("سيتم إيقاف", .55), ("تم إيقاف", .5), ("موقوف", .45), ("تجميد", .45), ("تعليق حسابك", .55),
        ("إغلاق حسابك", .55), ("غرامة", .45), ("مخالفة", .4), ("قضية", .35), ("دعوى", .4), ("حظر", .35),
        ("اختراق حسابك", .5), ("نشاط مشبوه", .45), ("محاولة دخول", .4), ("سيتم حذف", .45), ("عقوبة", .45),
        ("راح ينقفل", .5), ("هيتقفل", .5), ("بيتسكر", .45), ("حسابك مهدد", .55), ("مسائلة قانونية", .5),
        ("suspended", .5), ("locked", .4), ("blocked", .4), ("legal action", .55), ("penalty", .45),
        ("unauthorized", .4), ("will be closed", .5),
        ("سيتم إتلاف", .45), ("محجوز", .35), ("محتجز", .4), ("تعذر تسليم", .35), ("انتهت صلاحية", .35),
    ],
    "authority": [
        ("البنك", .3), ("المصرف", .3), ("البنك المركزي", .45), ("وزارة", .35), ("الشرطة", .45), ("النيابة", .5),
        ("الجمارك", .4), ("هيئة", .3), ("الضرائب", .35), ("المحكمة", .45), ("الدعم الفني", .35),
        ("خدمة العملاء", .3), ("الإدارة العامة", .3), ("الجهات الرسمية", .4), ("شركة الشحن", .35), ("البريد", .3),
        ("bank", .3), ("ministry", .35), ("police", .45), ("customs", .4), ("support team", .35),
        ("tax authority", .4),
    ],
    "greed": [
        ("مبروك", .4), ("ربحت", .5), ("فزت", .5), ("جائزة", .45), ("السحب", .3), ("مكافأة", .4), ("هدية", .35),
        ("مجانا", .3), ("استرداد", .4), ("تعويض", .4), ("ربح مضمون", .6), ("أرباح يومية", .6), ("عائد", .3),
        ("استثمار", .3), ("مليون", .3), ("بطاقة هدايا", .45), ("عرض حصري", .35), ("كسبت", .5),
        ("congratulations", .4), ("you won", .55), ("winner", .45), ("prize", .45), ("reward", .4),
        ("refund", .4), ("guaranteed profit", .6), ("free gift", .45),
        ("دون خبرة", .35), ("بدون خبرة", .35), ("دون ضمانات", .45), ("بدون ضمانات", .45), ("بدون كفيل", .4),
        ("تم قبولك", .35), ("ضاعف", .45), ("قرض فوري", .45),
    ],
    "trust": [
        ("عزيزي العميل", .35), ("عميلنا العزيز", .35), ("سري", .35), ("بيننا", .35), ("لا تخبر أحدا", .55),
        ("موثوق", .3), ("رسمي", .25), ("مضمون 100", .45), ("أنا موظف", .45), ("رقمي الجديد", .5),
        ("غيرت رقمي", .5), ("أنا ابنك", .55), ("أنا بنتك", .55), ("ثق بي", .45), ("صديقك القديم", .35),
        ("dear customer", .35), ("trusted", .3), ("official", .25), ("keep this secret", .55),
        ("my new number", .5),
        ("تواصل معنا على واتساب", .35), ("كلمنا واتس", .35),
    ],
    "credential_request": [
        ("أرسل الرمز", .7), ("ارسل لي الرمز", .7), ("زودنا بالرمز", .7), ("أرسل رمز التحقق", .75),
        ("شارك الرمز", .7), ("ابعتلي الكود", .7), ("ابعث الكود", .7), ("كلمة المرور", .45), ("الرقم السري", .5),
        ("بيانات البطاقة", .6), ("رقم البطاقة", .55), ("cvv", .7), ("حدث بياناتك", .55), ("تحديث بياناتك", .5),
        ("أدخل بياناتك", .55), ("send the code", .7), ("verification code", .35), ("your password", .45),
        ("card number", .55), ("update your details", .5),
        ("كلمة السر", .45), ("ادخل كلمة", .55), ("أكد بياناتك", .55), ("أكمل البيانات", .5),
        ("تحديث بيانات", .5), ("بياناتك البنكية", .6), ("تحقق من هويتك", .45), ("password", .45),
        ("verify your identity", .45), ("confirm your details", .5),
    ],
    "payment_request": [
        ("حول مبلغ", .6), ("تحويل مبلغ", .55), ("رسوم", .35), ("ادفع", .45), ("سداد", .3), ("رسوم جمركية", .5),
        ("رسوم توصيل", .45), ("حوالة", .45), ("ابعتلي فلوس", .6), ("transfer", .4), ("pay a fee", .55),
        ("delivery fee", .45),
        ("حول لي", .55), ("حوليلي", .55), ("حول رسوم", .6), ("ادفع رسوم", .6), ("رسوم التسجيل", .5),
        ("رسوم التأمين", .5), ("رسوم الاستلام", .5), ("رسوم التحويل", .5), ("رسوم فتح", .5), ("مقدما", .4),
        ("على المحفظة", .4), ("wire", .4), ("processing fee", .55),
    ],
    "link": [
        ("اضغط على الرابط", .5), ("ادخل على الرابط", .5), ("الرابط التالي", .4), ("افتح الرابط", .45),
        ("click the link", .5), ("tap here", .45),
    ],
    "safety_advice": [
        ("لا تشارك", .6), ("لا تشاركه", .6), ("لن نطلب منك", .7), ("لا نطلب", .6), ("لا تعطي", .5),
        ("never share", .6), ("we will never ask", .7), ("do not share", .6),
    ],
}

# How much each category contributes to the rule score. safety_advice lowers credential_request.
CATEGORY_WEIGHT = {"urgency": .35, "fear": .45, "authority": .2, "greed": .4, "trust": .3,
                   "credential_request": .65, "payment_request": .45, "link": .3}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at"}
SUSPICIOUS_TLDS = {"xyz", "top", "click", "link", "info", "icu", "buzz", "rest", "zip", "mov"}
PHONE_RE = re.compile(r"(?:\+|00)?9[0-9]{1,2}[\s-]?[0-9]{2,4}[\s-]?[0-9]{3,4}[\s-]?[0-9]{3,4}|\b05[0-9]{8}\b|\b01[0-9]{9}\b")
AMOUNT_RE = re.compile(r"\b[0-9][0-9,\.]{2,}\s?(?:ريال|درهم|دينار|جنيه|دولار|ر\.س|sar|aed|usd|egp|kwd)", re.I)


def _phrase_regex(phrase: str) -> re.Pattern:
    norm, _ = normalize(phrase)
    body = r"\s+".join(re.escape(part) for part in norm.split(" "))
    # A word may carry the usual one- or two-letter Arabic prefixes (و ف ب ل ك س and the article).
    return re.compile(r"(?<!\w)(?:[وفبلكس]{1,2})?(?:ال)?" + body if re.search(r"[؀-ۿ]", norm)
                      else r"(?<![a-z0-9])" + body + r"(?![a-z0-9])")


_COMPILED = {cat: [(p, w, _phrase_regex(p)) for p, w in items] for cat, items in LEXICON.items()}


@dataclass
class Evidence:
    category: str
    text: str
    start: int
    end: int
    weight: float


def _combine(weights) -> float:
    s = 1.0
    for w in weights:
        s *= 1 - max(0.0, min(1.0, w))
    return round(1 - s, 4)


def analyze(text: str) -> dict:
    norm, mapping = normalize(text)
    evidence: list[Evidence] = []
    seen: set[tuple[str, int]] = set()
    url_spans = [(m.start(), m.end()) for m in URL_RE.finditer(norm)]
    for cat, items in _COMPILED.items():
        for phrase, weight, rx in items:
            for m in rx.finditer(norm):
                key = (cat, m.start())
                # Words inside a URL are judged by the URL checks, not as message wording.
                if key in seen or any(a <= m.start() < b for a, b in url_spans):
                    continue
                seen.add(key)
                a, b = original_span(mapping, m.start(), m.end())
                evidence.append(Evidence(cat, text[a:b], a, b, weight))

    signals: list[dict] = []
    for m in URL_RE.finditer(norm):
        a, b = original_span(mapping, m.start(), m.end())
        url = m.group(0)
        host = re.sub(r"^(?:https?://)?(?:www\.)?", "", url).split("/")[0].split(":")[0]
        weight = .35
        reasons = ["url_present"]
        if host in SHORTENERS:
            weight, reasons = .5, reasons + ["url_shortener"]
        if re.fullmatch(r"[0-9.]+", host):
            weight, reasons = .6, reasons + ["ip_address_url"]
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            weight, reasons = max(weight, .45), reasons + ["uncommon_tld"]
        if host.startswith("xn--") or ".xn--" in host:
            weight, reasons = max(weight, .5), reasons + ["punycode_domain"]
        evidence.append(Evidence("link", text[a:b], a, b, weight))
        signals.append({"type": "url", "reasons": reasons, "start": a, "end": b})
    for m in PHONE_RE.finditer(norm):
        a, b = original_span(mapping, m.start(), m.end())
        signals.append({"type": "phone_number", "start": a, "end": b})
    for m in AMOUNT_RE.finditer(norm):
        a, b = original_span(mapping, m.start(), m.end())
        signals.append({"type": "money_amount", "start": a, "end": b})
    if has_invisible_controls(text):
        signals.append({"type": "invisible_control_characters"})

    by_cat: dict[str, list[Evidence]] = {}
    for e in evidence:
        by_cat.setdefault(e.category, []).append(e)
    scores = {cat: _combine(e.weight for e in by_cat.get(cat, [])) for cat in CATEGORY_TEXT}
    advice = scores.pop("safety_advice")
    # Safety advice ("we will never ask for your code") is how genuine OTP notices read; it lowers
    # the credential signal but never the others.
    cred = scores["credential_request"] * (1 - 0.8 * advice)
    contributions = {cat: scores[cat] * CATEGORY_WEIGHT[cat] for cat in CATEGORY_WEIGHT}
    contributions["credential_request"] = cred * CATEGORY_WEIGHT["credential_request"]
    if any(s["type"] == "invisible_control_characters" for s in signals):
        contributions["invisible_controls"] = 0.3
    rule_score = _combine(contributions.values())
    present = [c for c in PSYCH if scores[c] > 0]
    # Several manipulation levers at once is a stronger signal than any single one.
    if len(present) >= 3:
        rule_score = min(1.0, rule_score + 0.05 * (len(present) - 2))

    explanations = []
    for e in sorted(evidence, key=lambda x: (x.start, x.category)):
        ar, en = CATEGORY_TEXT[e.category]
        explanations.append({"category": e.category, "evidence": e.text, "start": e.start, "end": e.end,
                             "weight": e.weight, "explanation_ar": ar, "explanation_en": en})
    return {
        "version": RULES_VERSION,
        "score": round(rule_score, 4),
        "pattern_scores": {c: scores[c] for c in PSYCH},
        "other_scores": {"credential_request": round(cred, 4), "payment_request": scores["payment_request"],
                         "link": scores["link"], "safety_advice": advice},
        "signals": signals,
        "explanations": explanations,
    }


def classify(result: dict) -> str:
    """Map rule evidence to one of the four labels (used when no accepted model is available)."""
    ps = {**result["pattern_scores"], **result["other_scores"]}
    if result["score"] < 0.30:
        return "legitimate"
    if ps.get("credential_request", 0) >= 0.4 or (ps.get("link", 0) and ps.get("credential_request", 0)):
        return "phishing"
    if ps.get("payment_request", 0) >= 0.4 or ps.get("greed", 0) >= 0.5:
        return "scam"
    return "suspicious"
