#!/usr/bin/env python3
"""Evaluate a baseline artifact (and the rules engine, and their 0.7/0.3 combination) on an independent split.

Writes metrics JSON and applies the NFR-09 acceptance gate. Every number is computed here from the files;
nothing is typed in by hand.

    python ml/evaluate/evaluate.py --model ml/artifacts/baseline-syn-v1.json --data ml/data/synthetic-v1 \
        --split test --out ml/evaluate/results/baseline-syn-v1.test.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "ml"))

from ml_svc import rules  # noqa: E402
from ml_svc.model import LABELS, load  # noqa: E402

GATE = {"min_test_examples": 500, "min_macro_f1": 0.75, "min_recall_phishing": 0.80, "min_recall_scam": 0.80,
        "requires_licensed_real_world": True}


def prf(y_true, y_pred, n):
    cm = np.zeros((n, n), dtype=int)
    for t, p in zip(y_true, y_pred):
        cm[t, p] += 1
    per = {}
    for i in range(n):
        tp = cm[i, i]
        prec = tp / cm[:, i].sum() if cm[:, i].sum() else 0.0
        rec = tp / cm[i, :].sum() if cm[i, :].sum() else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        per[LABELS[i]] = {"precision": round(float(prec), 4), "recall": round(float(rec), 4),
                          "f1": round(float(f1), 4), "support": int(cm[i, :].sum())}
    present = [k for k, v in per.items() if v["support"]]
    macro = float(np.mean([per[k]["f1"] for k in present])) if present else 0.0
    return per, round(macro, 4), cm.tolist()


def ece(conf, correct, bins=10):
    conf, correct = np.asarray(conf), np.asarray(correct, dtype=float)
    total = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        m = (conf > lo) & (conf <= hi) if b else (conf >= lo) & (conf <= hi)
        if m.any():
            total += m.mean() * abs(conf[m].mean() - correct[m].mean())
    return round(float(total), 4)


def rules_label(r: dict) -> int:
    return LABELS.index(rules.classify(r))


def evaluate(model_meta: Path, data: Path, split: str) -> dict:
    model = load(model_meta)
    manifest = json.loads((data / "manifest.json").read_text())
    rows = [json.loads(x) for x in (data / f"{split}.jsonl").read_text().splitlines() if x.strip()]
    y = [LABELS.index(r["label"]) for r in rows]
    proba = model.predict_proba([r["text"] for r in rows])
    pred = proba.argmax(axis=1).tolist()
    per, macro, cm = prf(y, pred, len(LABELS))
    conf = proba.max(axis=1)
    out = {"model": model.version, "model_weights_sha256": model.meta["weights_sha256"], "dataset": manifest["dataset"],
           "dataset_version": manifest["version"], "split": split,
           "split_sha256": manifest["files"][f"{split}.jsonl"]["sha256"], "examples": len(rows),
           "licensed_real_world": manifest["licensed_real_world"],
           "model_only": {"macro_f1": macro, "per_class": per, "confusion_matrix": {"labels": LABELS, "rows_true_cols_pred": cm},
                          "ece_10bin": ece(conf, [p == t for p, t in zip(pred, y)])}}
    # per dialect
    dialects = sorted({r["dialect"] for r in rows})
    out["model_only"]["per_dialect"] = {}
    for d in dialects:
        idx = [i for i, r in enumerate(rows) if r["dialect"] == d]
        _, m, _ = prf([y[i] for i in idx], [pred[i] for i in idx], len(LABELS))
        acc = float(np.mean([y[i] == pred[i] for i in idx]))
        out["model_only"]["per_dialect"][d] = {"examples": len(idx), "macro_f1": m, "accuracy": round(acc, 4)}
    # rules only and combined risk (binary view: legitimate vs not)
    rr = [rules.analyze(r["text"]) for r in rows]
    rp = [rules_label(x) for x in rr]
    rper, rmacro, rcm = prf(y, rp, len(LABELS))
    out["rules_only"] = {"macro_f1": rmacro, "per_class": rper, "confusion_matrix": rcm}
    bin_true = [int(t != 0) for t in y]
    for name, risk in (("model_risk", 1 - proba[:, 0]), ("rules_risk", np.array([x["score"] for x in rr])),
                       ("combined_risk_0.7_0.3", 0.7 * (1 - proba[:, 0]) + 0.3 * np.array([x["score"] for x in rr]))):
        bp = [int(v >= 0.30) for v in risk]
        tp = sum(1 for a, b in zip(bin_true, bp) if a and b)
        fp = sum(1 for a, b in zip(bin_true, bp) if not a and b)
        fn = sum(1 for a, b in zip(bin_true, bp) if a and not b)
        out.setdefault("binary_threshold_0.30", {})[name] = {
            "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0, "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0}
    out["gate"] = gate(out)
    return out


def gate(m: dict) -> dict:
    checks = {
        "test_examples>=500": m["examples"] >= GATE["min_test_examples"],
        "macro_f1>=0.75": m["model_only"]["macro_f1"] >= GATE["min_macro_f1"],
        "recall_phishing>=0.80": m["model_only"]["per_class"]["phishing"]["recall"] >= GATE["min_recall_phishing"],
        "recall_scam>=0.80": m["model_only"]["per_class"]["scam"]["recall"] >= GATE["min_recall_scam"],
        "licensed_real_world_data": bool(m["licensed_real_world"]),
        "independent_split": m["split"] == "test",
    }
    return {"criteria": GATE, "checks": checks, "accepted": all(checks.values()),
            "status": "accepted" if all(checks.values()) else "experimental"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="ml/artifacts/baseline-syn-v1.json")
    ap.add_argument("--data", default="ml/data/synthetic-v1")
    ap.add_argument("--split", default="test")
    ap.add_argument("--out")
    a = ap.parse_args()
    res = evaluate(Path(a.model), Path(a.data), a.split)
    text = json.dumps(res, ensure_ascii=False, indent=1) + "\n"
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
    print(json.dumps({"split": a.split, "examples": res["examples"], "macro_f1": res["model_only"]["macro_f1"],
                      "rules_macro_f1": res["rules_only"]["macro_f1"], "ece": res["model_only"]["ece_10bin"],
                      "gate": res["gate"]["status"], "checks": res["gate"]["checks"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
