#!/usr/bin/env python3
"""Train the baseline on a dataset directory produced by ml/datasets_manifest/generate_synthetic.py.

    python ml/train/train_baseline.py --data ml/data/synthetic-v1 --out ml/artifacts/baseline-syn-v1
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "ml"))

from sklearn.linear_model import LogisticRegression  # noqa: E402

from ml_svc.model import LABELS, prep, save, vectorizer  # noqa: E402


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="ml/data/synthetic-v1")
    ap.add_argument("--out", default="ml/artifacts/baseline-syn-v1")
    ap.add_argument("--c", type=float, default=4.0)
    a = ap.parse_args()
    data = Path(a.data)
    manifest = json.loads((data / "manifest.json").read_text())
    rows = read(data / "train.jsonl")
    x = vectorizer().transform(prep([r["text"] for r in rows]))
    y = [LABELS.index(r["label"]) for r in rows]
    clf = LogisticRegression(alpha=1.0 / a.c, max_iter=2000, class_weight="balanced", random_state=0)
    clf.fit(x, y)
    version = Path(a.out).name
    meta = save(Path(a.out), version, clf.coef_, clf.intercept_, {
        "dataset": manifest["dataset"], "dataset_version": manifest["version"],
        "dataset_train_sha256": manifest["files"]["train.jsonl"]["sha256"],
        "licensed_real_world": manifest["licensed_real_world"], "trained_rows": len(rows),
        "algorithm": f"LogisticRegression(C={a.c}, class_weight=balanced)"})
    print(json.dumps({"version": version, "weights_sha256": meta["weights_sha256"], "rows": len(rows)}))


if __name__ == "__main__":
    main()
