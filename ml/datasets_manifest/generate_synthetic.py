#!/usr/bin/env python3
"""Deterministic generator of a clearly SYNTHETIC Arabic message dataset (4 labels, 5 dialect tags).

Licence: written from scratch by this repository's code (CC0-1.0). It contains no real messages, no
real people and no real organisations: every entity is a fictitious "مثال" name and every domain uses
the reserved .example/.test/.invalid TLDs. It exists to exercise the training/evaluation pipeline end
to end. It is NOT a licensed real-world dataset, so a model trained on it can never pass the NFR-09 gate.

Split is by campaign family (train/val/test families are disjoint) to avoid template leakage.

    python ml/datasets_manifest/generate_synthetic.py --out ml/data/synthetic-v1 --seed 20261211
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
from pathlib import Path

BANKS = ["بنك المثال الوطني", "مصرف الواحة التجريبي", "بنك الرمال (مثال)", "المصرف الافتراضي المتحد"]
SHIPPERS = ["شركة الشحن التجريبية", "بريد المثال السريع", "خدمة التوصيل الافتراضية"]
AGENCIES = ["هيئة المثال للخدمات", "وزارة الخدمات التجريبية", "مكتب الجمارك الافتراضي"]
STORES = ["متجر المثال", "سوق الواحة التجريبي", "مكتبة المثال"]
NAMES = ["سارة", "خالد", "نور", "يوسف", "ليلى", "عمر", "هند", "مازن", "رهف", "طارق"]
CITIES = ["الرياض", "دبي", "عمّان", "القاهرة", "الدار البيضاء", "الدوحة", "تونس", "مسقط"]
CURR = ["ريال", "درهم", "دينار", "جنيه"]
BAD_DOMAINS = ["secure-acct-check.example", "verify-now.test", "login-update.invalid", "bank-verify.example",
               "parcel-hold.test", "refund-portal.example", "gift-claim.test", "acct-review.invalid"]
GOOD_DOMAINS = ["app.example-bank.test", "www.example-gov.test", "track.example-post.test"]


def money(r):
    return f"{r.choice([50, 75, 120, 250, 500, 1500, 3000, 25000, 100000])} {r.choice(CURR)}"


def code(r):
    return str(r.randint(1000, 999999))


# family -> label, dialect -> list of templates. Slots: {bank} {ship} {agency} {store} {name} {city}
# {money} {code} {bad} {good} {hour} {day}
FAMILIES: dict[str, tuple[str, dict[str, list[str]]]] = {
    # ------------------------------------------------------------- legitimate
    "otp_notice": ("legitimate", {
        "msa": ["رمز التحقق الخاص بك هو {code}. لا تشارك هذا الرمز مع أي شخص، ولن يطلبه منك {bank}.",
                "{code} هو رمز الدخول لمرة واحدة. صالح لمدة خمس دقائق. لن نطلب منك هذا الرمز أبداً."],
        "gulf": ["رمزك {code}، لا تعطيه لأحد حتى لو قال إنه من {bank}."]}),
    "appointment": ("legitimate", {
        "msa": ["تذكير: موعدك في عيادة الأسنان يوم {day} الساعة {hour}. للإلغاء يرجى الاتصال بالعيادة.",
                "نذكركم بموعد اجتماع أولياء الأمور يوم {day} في مدرسة {city} الابتدائية."],
        "levant": ["مرحبا {name}، بذكرك إنو موعدك بكرا الساعة {hour}، إذا بدك تأجل احكيني."],
        "egypt": ["يا {name} متنساش ميعاد الدكتور يوم {day} الساعة {hour}."]}),
    "family_chat": ("legitimate", {
        "gulf": ["{name} وين صرت؟ ننتظرك على العشا الساعة {hour}.", "يا {name} لا تنسى تجيب الخبز وأنت راجع."],
        "levant": ["شو أخبارك يا {name}؟ اشتقنالك، منشوفك الجمعة إن شاء الله."],
        "egypt": ["إنت فين يا {name}؟ ماما بتسأل عليك.", "هنتقابل عند {name} الساعة {hour} متتأخرش."],
        "maghreb": ["{name} فين راك؟ غادي نتلاقاو مع {hour}."]}),
    "transaction_alert": ("legitimate", {
        "msa": ["تمت عملية شراء بمبلغ {money} من {store} باستخدام بطاقتك المنتهية بـ 4417. إن لم تكن أنت فاتصل بالرقم المدون خلف بطاقتك.",
                "تم إيداع راتب بقيمة {money} في حسابك لدى {bank}."]}),
    "delivery_update": ("legitimate", {
        "msa": ["طلبك من {store} في الطريق وسيصل يوم {day}. يمكنك تتبع الشحنة من تطبيق {ship} الرسمي.",
                "تم تسليم شحنتك بنجاح. شكراً لاستخدامك {ship}."],
        "gulf": ["المندوب بيوصل طلبك اليوم بين {hour} والساعة ثمان."]}),
    "work_message": ("legitimate", {
        "msa": ["تم نقل اجتماع الفريق إلى يوم {day} الساعة {hour} في القاعة الثانية.",
                "يرجى مراجعة مسودة التقرير وإرسال ملاحظاتك قبل نهاية الأسبوع."],
        "levant": ["يا جماعة الاجتماع صار الساعة {hour} بدل العشرة."]}),
    "store_promo": ("legitimate", {
        "msa": ["تخفيضات نهاية الموسم في {store} تبدأ يوم {day}. زورونا في فرع {city}.",
                "شكراً لتسوقك من {store}. نقاط الولاء في حسابك: 320 نقطة."]}),
    "gov_reminder": ("legitimate", {
        "msa": ["تذكير من {agency}: موعد تجديد الوثيقة بعد ثلاثين يوماً. يمكنك التجديد عبر التطبيق الرسمي أو زيارة أقرب فرع.",
                "تم استلام طلبك رقم {code} لدى {agency} وجاري معالجته."]}),
    # ------------------------------------------------------------- suspicious
    "unknown_link": ("suspicious", {
        "msa": ["شاهد هذا الفيديو عنك {bad}", "هل هذه صورتك؟ {bad}"],
        "egypt": ["بص على الصور دي كده {bad}"],
        "gulf": ["شف وش قالوا عنك هنا {bad}"]}),
    "callback_request": ("suspicious", {
        "msa": ["يرجى الاتصال بنا على الرقم 0551234567 بخصوص حسابك في أقرب وقت.",
                "لديك رسالة صوتية مهمة، اتصل على 0097150000000 للاستماع إليها."],
        "levant": ["ضروري تتصل فينا على هالرقم 0791234567 بخصوص طلبك."]}),
    "job_offer": ("suspicious", {
        "msa": ["مطلوب موظفين للعمل من المنزل براتب {money} يومياً دون خبرة. تواصل معنا على واتساب.",
                "فرصة عمل جزئي بدخل ممتاز، أرسل سيرتك الذاتية إلى hr@jobs-fast.example"],
        "egypt": ["شغل من البيت ومرتب حلو، كلمنا واتس."]}),
    "app_update": ("suspicious", {
        "msa": ["نسخة جديدة من التطبيق متوفرة، حملها من هنا {bad}", "حدّث تطبيقك لتجنب توقف الخدمة: {bad}"]}),
    "survey_reward": ("suspicious", {
        "msa": ["أجب على استبيان قصير واحصل على مكافأة {money}: {bad}"],
        "gulf": ["عبي الاستبيان وخذ هدية {bad}"]}),
    # ------------------------------------------------------------- phishing
    "account_suspended": ("phishing", {
        "msa": ["عميلنا العزيز، سيتم إيقاف حسابك لدى {bank} خلال 24 ساعة. يرجى تحديث بياناتك عبر الرابط: {bad}",
                "تم تعليق حسابك بسبب نشاط مشبوه. لإعادة التفعيل ادخل على الرابط {bad} فوراً."],
        "gulf": ["حسابك راح ينقفل اليوم إذا ما حدثت بياناتك من هنا {bad}"],
        "egypt": ["حسابك هيتقفل النهارده لو محدثتش بياناتك من اللينك ده {bad}"]}),
    "otp_theft": ("phishing", {
        "msa": ["معك موظف {bank}، وصلك رمز تحقق الآن، أرسل الرمز لإلغاء العملية المشبوهة.",
                "لإيقاف عملية سحب {money} من حسابك أرسل رمز التحقق الذي وصلك فوراً."],
        "egypt": ["أنا من خدمة العملاء، ابعتلي الكود اللي جالك عشان نوقف العملية."],
        "levant": ["أنا موظف بالبنك، ابعتلي الكود اللي وصلك هلأ حتى ما ينسحب المبلغ."]}),
    "card_update": ("phishing", {
        "msa": ["انتهت صلاحية بطاقتك، أدخل رقم البطاقة و CVV لتجديدها عبر {bad}",
                "مطلوب تحديث بيانات البطاقة لتجنب تجميد الحساب: {bad}"]}),
    "tax_refund": ("phishing", {
        "msa": ["لديك استرداد ضريبي بقيمة {money} من {agency}. للمطالبة أدخل بياناتك هنا {bad}",
                "تعويض مالي مستحق لك من {agency}، أكمل البيانات خلال 24 ساعة: {bad}"]}),
    "parcel_hold": ("phishing", {
        "msa": ["شحنتك محجوزة لدى {ship} بسبب عنوان غير مكتمل، أكد عنوانك وبياناتك عبر {bad}",
                "تعذر تسليم الطرد، يرجى تحديث بياناتك خلال ساعة: {bad}"],
        "gulf": ["شحنتك واقفة، حدث عنوانك من الرابط {bad} قبل نهاية اليوم"]}),
    "fake_login": ("phishing", {
        "msa": ["محاولة دخول غير معتادة إلى بريدك. تحقق من هويتك بإدخال كلمة المرور هنا: {bad}",
                "تنبيه أمني: تم اختراق حسابك، غير كلمة المرور فوراً من خلال {bad}"],
        "maghreb": ["كاين واحد بغا يدخل لحسابك، دخل كلمة السر ديالك هنا {bad}"]}),
    # ------------------------------------------------------------- scam
    "lottery_fee": ("scam", {
        "msa": ["مبروك! ربحت جائزة {money} في سحب {store}. لاستلامها ادفع رسوم التحويل {money} الآن.",
                "فزت بسيارة في السحب السنوي، حول مبلغ {money} رسوم تسجيل لاستلامها."],
        "egypt": ["مبروك كسبت {money}! ابعت رسوم الاستلام على المحفظة دي."]}),
    "investment": ("scam", {
        "msa": ["استثمر {money} واحصل على أرباح يومية مضمونة 100%. العرض لفترة محدودة.",
                "ربح مضمون من التداول، ضاعف أموالك خلال أسبوع. حول المبلغ إلى الحساب المرفق."],
        "gulf": ["استثمار مضمون، حط {money} وتطلع لك أرباح يومية."]}),
    "family_emergency": ("scam", {
        "msa": ["أمي هذا رقمي الجديد، أنا في مشكلة وأحتاج {money} حالاً، لا تخبري أحداً.",
                "أنا ابنك، غيرت رقمي، حول لي {money} بسرعة وسأشرح لك لاحقاً."],
        "levant": ["ماما هاد رقمي الجديد، بدي {money} ضروري، حوليلي ولا تحكي لحدا."],
        "egypt": ["يا ماما ده رقمي الجديد، محتاج {money} حالاً ابعتيهم ومتقوليش لحد."]}),
    "customs_fee": ("scam", {
        "msa": ["طردك محتجز لدى {agency}، ادفع رسوم جمركية {money} عبر حوالة لتحريره اليوم.",
                "لديك شحنة دولية بانتظار الرسوم. حول {money} وإلا سيتم إتلاف الشحنة."]}),
    "advance_fee_loan": ("scam", {
        "msa": ["تمت الموافقة على قرض بقيمة {money} دون ضمانات، ادفع رسوم فتح الملف {money} مقدماً.",
                "قرض فوري بدون كفيل، فقط حول رسوم التأمين واستلم المبلغ خلال ساعة."]}),
    "job_deposit": ("scam", {
        "msa": ["تم قبولك في الوظيفة براتب {money}. ادفع تأمين الزي والتدريب {money} لتأكيد الحجز.",
                "مبروك تم اختيارك للعمل في الخارج، حول رسوم التأشيرة {money} اليوم."]}),
}
# Families held out entirely from training (campaign-level split).
VAL_FAMILIES = {"store_promo", "survey_reward", "card_update", "advance_fee_loan"}
TEST_FAMILIES = {"gov_reminder", "app_update", "tax_refund", "fake_login", "job_deposit", "customs_fee",
                 "work_message", "job_offer"}
EN_TEMPLATES = {
    "legitimate": ["Your verification code is {code}. Never share it with anyone.",
                   "Reminder: your appointment is on {day} at {hour}."],
    "phishing": ["Your account will be suspended within 24 hours. Update your details at {bad}"],
    "scam": ["Congratulations, you won {money}! Pay a fee to claim your prize."],
    "suspicious": ["Is this you in the photo? {bad}"],
}


def fill(r: random.Random, template: str) -> str:
    return template.format(bank=r.choice(BANKS), ship=r.choice(SHIPPERS), agency=r.choice(AGENCIES),
                           store=r.choice(STORES), name=r.choice(NAMES), city=r.choice(CITIES), money=money(r),
                           code=code(r), bad=r.choice(BAD_DOMAINS) + r.choice(["", "/login", "/verify?id=" + code(r)]),
                           good=r.choice(GOOD_DOMAINS), hour=r.choice(["التاسعة", "الرابعة", "7:30", "10"]),
                           day=r.choice(["الأحد", "الإثنين", "الثلاثاء", "الخميس", "السبت"]))


def perturb(r: random.Random, text: str) -> str:
    """Light, realistic variation: punctuation, emoji-free spacing, digit style, greetings."""
    if r.random() < 0.3:
        text = text.translate(str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩"))
    if r.random() < 0.25:
        text = r.choice(["مرحباً، ", "السلام عليكم، ", "تنبيه: ", ""]) + text
    if r.random() < 0.2:
        text = text.replace("،", ",")
    if r.random() < 0.15:
        text = text.rstrip(".") + r.choice([" !!", ".", " ..."])
    return text


def generate(seed: int, per_template: int) -> dict[str, list[dict]]:
    r = random.Random(seed)
    splits: dict[str, list[dict]] = {"train": [], "val": [], "test": []}
    for family, (label, by_dialect) in FAMILIES.items():
        split = "test" if family in TEST_FAMILIES else "val" if family in VAL_FAMILIES else "train"
        for dialect, templates in by_dialect.items():
            for t in templates:
                for _ in range(per_template):
                    text = perturb(r, fill(r, t))
                    splits[split].append({"text": text, "label": label, "dialect": dialect, "family": family,
                                          "language": "ar"})
    for label, templates in EN_TEMPLATES.items():
        for t in templates:
            for i in range(per_template // 2):
                split = ["train", "val", "test"][i % 3]
                splits[split].append({"text": fill(r, t), "label": label, "dialect": "en", "family": f"en_{label}",
                                      "language": "en"})
    for name, rows in splits.items():
        r.shuffle(rows)
        for i, row in enumerate(rows):
            row["id"] = f"syn-{name}-{i:05d}"
    return splits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="ml/data/synthetic-v1")
    ap.add_argument("--seed", type=int, default=20261211)
    ap.add_argument("--per-template", type=int, default=26)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    splits = generate(a.seed, a.per_template)
    manifest = {"dataset": "metras-synthetic", "version": out.name, "seed": a.seed, "licence": "CC0-1.0 (synthetic, repository-generated)",
                "real_data": False, "licensed_real_world": False, "labels": ["legitimate", "suspicious", "phishing", "scam"],
                "split_strategy": "by campaign family", "val_families": sorted(VAL_FAMILIES),
                "test_families": sorted(TEST_FAMILIES), "files": {}}
    for name, rows in splits.items():
        path = out / f"{name}.jsonl"
        data = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows).encode()
        path.write_bytes(data)
        counts: dict[str, int] = {}
        for row in rows:
            counts[row["label"]] = counts.get(row["label"], 0) + 1
        manifest["files"][path.name] = {"sha256": hashlib.sha256(data).hexdigest(), "rows": len(rows), "labels": counts}
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n")
    print(json.dumps({k: v["rows"] for k, v in manifest["files"].items()}))


if __name__ == "__main__":
    main()
