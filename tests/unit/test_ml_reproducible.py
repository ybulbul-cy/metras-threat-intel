"""FR-09: the dataset and the baseline weights rebuild bit-for-bit from the committed pipeline."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run(*args: str) -> str:
    r = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_dataset_and_weights_rebuild_identically(tmp_path):
    run("ml/datasets_manifest/generate_synthetic.py", "--out", str(tmp_path / "data"), "--seed", "20261211")
    fresh = json.loads((tmp_path / "data" / "manifest.json").read_text())["files"]
    committed = json.loads((ROOT / "ml/data/synthetic-v1/manifest.json").read_text())["files"]
    assert fresh == committed
    out = json.loads(run("ml/train/train_baseline.py", "--data", str(tmp_path / "data"),
                         "--out", str(tmp_path / "baseline-syn-v1")).strip().splitlines()[-1])
    meta = json.loads((ROOT / "ml/artifacts/baseline-syn-v1.json").read_text())
    assert out["weights_sha256"] == meta["weights_sha256"]


def test_model_card_and_gate_are_published_with_the_model():
    meta = json.loads((ROOT / "ml/artifacts/baseline-syn-v1.json").read_text())
    assert meta["licensed_real_world"] is False
    cards = list((ROOT / "ml/model_cards").glob("baseline-syn-v1*"))
    assert cards, "model card missing"
    res = json.loads((ROOT / "ml/evaluate/results/baseline-syn-v1.test.json").read_text())
    text = json.dumps(res)
    assert "macro_f1" in text
