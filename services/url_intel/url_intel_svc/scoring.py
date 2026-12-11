"""Turns local signals, look-alike matches and adapter results into one explainable, versioned score."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from mtr_common.egress import ip_is_public

VERSION = "url-score-2026.12.1"
LEVELS = [("low", 0.30), ("medium", 0.60), ("high", 0.85), ("critical", 1.01)]
TECHNIQUE_WEIGHT = {"homoglyph": 0.55, "typosquat": 0.45, "tld_swap": 0.4, "combosquat": 0.35,
                    "brand_in_subdomain": 0.4}
NOTE = {"en": "These are indicators for a person to weigh. A similar name or a missing source does not prove that "
              "the site is malicious, and a valid certificate or a clean source does not prove that it is safe.",
        "ar": "هذه مؤشرات يقدّرها شخص مختص. تشابه الاسم أو غياب مصدر لا يثبت أن الموقع ضار، "
              "ووجود شهادة صالحة أو مصدر نظيف لا يثبت أنه آمن."}


def level(score: float) -> str:
    for name, upper in LEVELS:
        if score < upper:
            return name
    return "critical"


def _sig(code, weight, en, ar, **evidence) -> dict:
    return {"code": code, "weight": weight, "explanation": {"en": en, "ar": ar}, "evidence": evidence}


def lookalike_signals(result: dict) -> list[dict]:
    out = []
    if result.get("official"):
        ref = result["official"]
        out.append(_sig("matches_reference_domain", 0.0,
                        "The domain is on the reviewed list of official domains. That confirms the name, not that "
                        "every page on it is safe.",
                        "النطاق موجود في القائمة الرسمية المراجَعة؛ هذا يؤكد الاسم ولا يعني أن كل صفحة فيه آمنة.",
                        reference_domain=ref["official_domain"], entity=ref.get("entity")))
    for m in result.get("matches", []):
        d = m.as_dict()
        out.append(_sig("lookalike_" + d["technique"], TECHNIQUE_WEIGHT[d["technique"]],
                        f"The domain resembles the official domain {d['reference_domain']} ({d['entity']}): "
                        f"{d['detail']}. This is an indicator, not proof of impersonation.",
                        f"النطاق يشبه النطاق الرسمي {d['reference_domain']} ({d['entity']}). "
                        "هذا مؤشر وليس دليلاً قاطعاً على الانتحال.", **d))
    return out


def source_signals(sources: list[dict]) -> list[dict]:
    out = []
    by = {s["name"]: s for s in sources if s["status"] == "available"}
    dns = by.get("dns", {}).get("data")
    if dns:
        if dns["nxdomain"]:
            out.append(_sig("dns_nxdomain", 0.1, "The domain does not resolve in DNS.", "النطاق لا يُحَلّ في DNS."))
        bad = []
        for ip in dns["a"] + dns["aaaa"]:
            try:
                if not ip_is_public(ipaddress.ip_address(ip)):
                    bad.append(ip)
            except ValueError:
                continue
        if bad:
            out.append(_sig("dns_private_answer", 0.2, "The public domain resolves to private or reserved addresses.",
                            "النطاق العام يُحَلّ إلى عناوين داخلية أو محجوزة.", count=len(bad)))
    rdap = by.get("rdap", {}).get("data")
    if rdap and rdap.get("created"):
        created = datetime.fromisoformat(str(rdap["created"]).replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - created).days
        if age < 30:
            out.append(_sig("recently_registered", 0.2, f"The domain was registered {max(age, 0)} day(s) ago.",
                            f"سُجّل النطاق قبل {max(age, 0)} يوم.", age_days=max(age, 0)))
    cert = by.get("cert", {}).get("data")
    if cert:
        if cert.get("none"):
            out.append(_sig("no_certificate_seen", 0.05, "No TLS certificate was found for this host.",
                            "لم يُعثر على شهادة TLS لهذا المضيف."))
        elif cert.get("not_before"):
            issued = datetime.fromisoformat(str(cert["not_before"]).replace("Z", "+00:00"))
            days = (datetime.now(timezone.utc) - issued).days
            if days < 7:
                out.append(_sig("very_new_certificate", 0.05, "The certificate was issued in the last week.",
                                "صدرت الشهادة خلال الأسبوع الأخير.", age_days=max(days, 0)))
    rep = by.get("reputation", {}).get("data")
    if rep and rep["verdict"] in ("malicious", "suspicious"):
        w = 0.6 if rep["verdict"] == "malicious" else 0.3
        out.append(_sig("reputation_" + rep["verdict"], w,
                        f"A licensed reputation source lists this domain as {rep['verdict']}.",
                        "مصدر سمعة مرخّص يصنّف هذا النطاق بأنه " + ("ضار." if w == 0.6 else "مشبوه."),
                        categories=rep.get("categories", [])))
    ioc = by.get("ioc", {}).get("data")
    if ioc and ioc.get("matches"):
        out.append(_sig("ioc_listed", 0.6, "The domain matches a verified indicator of compromise.",
                        "النطاق يطابق مؤشر اختراق تم التحقق منه.", count=len(ioc["matches"])))
    return out


def combine(signals: list[dict]) -> float:
    """Noisy-OR of signal weights: independent indicators add up without exceeding 1."""
    keep = 1.0
    for s in signals:
        keep *= 1.0 - max(0.0, min(0.95, s["weight"]))
    return round(1.0 - keep, 4)
