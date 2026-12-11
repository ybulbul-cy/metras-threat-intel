"""In-platform notifications, built from events. Titles are fixed bilingual strings; data holds identifiers only."""
from __future__ import annotations

import json
import uuid

from mtr_common import db

TITLES = {
    "analysis.failed": ("warning", "An analysis could not be completed", "تعذّر إكمال أحد التحليلات"),
    "analysis.high_risk": ("warning", "High-risk analysis result", "نتيجة تحليل عالية الخطورة"),
    "assessment.completed": ("info", "Compliance assessment completed", "اكتمل تقييم الامتثال"),
    "webhook.dlq": ("warning", "A webhook delivery moved to the dead-letter queue",
                    "انتقل تسليم webhook إلى قائمة الرسائل المتعذّرة (DLQ)"),
    "quota.exhausted": ("warning", "Daily analysis quota reached", "تم بلوغ حصة التحليل اليومية"),
}
SAFE_KEYS = {"analysis_id", "kind", "risk_level", "label", "error", "assessment_id", "framework", "report_version",
             "delivery_id", "endpoint_id", "event_topic", "reason", "limit", "quota", "day", "batch_id"}


def create(conn, org_id: str, *, event_id: str, topic: str, severity: str | None = None, data: dict | None = None) -> bool:
    sev, en, ar = TITLES[topic]
    clean = {k: v for k, v in (data or {}).items() if k in SAFE_KEYS and isinstance(v, (str, int, float, type(None)))}
    return db.execute(conn, """INSERT INTO notifications (id, org_id, event_id, topic, severity, title_en, title_ar, data)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb) ON CONFLICT (org_id, event_id) DO NOTHING""",
                      (str(uuid.uuid4()), org_id, event_id, topic, severity or sev, en, ar, json.dumps(clean))) == 1


def from_event(conn, event) -> None:
    if not event.org_id:
        return
    org, eid, p = str(event.org_id), str(event.event_id), event.payload
    if event.topic == "analysis.failed":
        create(conn, org, event_id=eid, topic="analysis.failed", data=p)
    elif event.topic == "analysis.completed" and p.get("risk_level") in ("high", "critical"):
        create(conn, org, event_id=eid, topic="analysis.high_risk",
               severity="critical" if p.get("risk_level") == "critical" else "warning", data=p)
    elif event.topic == "assessment.completed":
        create(conn, org, event_id=eid, topic="assessment.completed", data=p)


def quota_exhausted(conn, org_id: str, day, limit: str, quota: int) -> None:
    eid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"metras:quota:{org_id}:{limit}:{day.isoformat()}"))
    create(conn, org_id, event_id=eid, topic="quota.exhausted", data={"limit": limit, "quota": quota,
                                                                       "day": day.isoformat()})
