"""Export reviewed, consented feedback as a candidate training file (a separate, audited release step).

Only rows with consent=true AND status='approved' AND a retained text are exported. Nothing is trained
automatically; the export is an input to a manual, reviewed dataset release.

    MTR_* env (as the ML service) python -m ml_svc.export_training --out /path/feedback-export.jsonl
"""
from __future__ import annotations

import argparse
import json
import os

from mtr_common import audit, db
from mtr_common.config import ServiceSettings, env
from mtr_common.crypto import Sealer


def export(out_path: str, actor: str = "cli:export_training") -> dict:
    sealer = Sealer(env("MTR_DATA_KEY", required=True))
    with db.tx() as conn:
        rows = db.all_rows(conn, """SELECT id, org_id, label, text_sealed FROM feedback
                WHERE consent AND status='approved' AND text_sealed IS NOT NULL ORDER BY created_at""")
        excluded = db.one(conn, """SELECT count(*) AS n FROM feedback WHERE NOT (consent AND status='approved'
                AND text_sealed IS NOT NULL)""")["n"]
        audit.record(conn, actor=actor, action="feedback.export", resource_type="dataset", resource_id=None,
                     meta={"exported": len(rows), "excluded": excluded})
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for r in rows:
            text = sealer.open(bytes(r["text_sealed"]), aad=str(r["org_id"]).encode()).decode()
            fh.write(json.dumps({"feedback_id": str(r["id"]), "label": r["label"], "text": text,
                                 "source": "consented_feedback"}, ensure_ascii=False) + "\n")
    return {"exported": len(rows), "excluded": excluded, "path": out_path}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    s = ServiceSettings("ml")
    db.init_pool(s.db_dsn, s.db_schema, max_size=2)
    print(json.dumps(export(a.out)))


if __name__ == "__main__":
    main()
