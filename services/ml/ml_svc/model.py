"""Baseline text classifier: char n-gram hashing features + multinomial logistic regression.

Artifacts are stored as a plain .npz (weights) + .json (metadata incl. sha256 of the npz). No pickle is
ever loaded: np.load(allow_pickle=False) and the hash is verified before use.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer

from .normalize import normalize

LABELS = ["legitimate", "suspicious", "phishing", "scam"]
N_FEATURES = 2 ** 18


def vectorizer() -> HashingVectorizer:
    return HashingVectorizer(analyzer="char_wb", ngram_range=(2, 5), n_features=N_FEATURES,
                             alternate_sign=False, norm="l2", lowercase=False)


def prep(texts: list[str]) -> list[str]:
    return [normalize(t)[0] for t in texts]


class ArtifactError(Exception):
    pass


@dataclass
class Model:
    version: str
    coef: np.ndarray      # (classes, features)
    intercept: np.ndarray  # (classes,)
    meta: dict

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        x = vectorizer().transform(prep(texts))
        z = x @ self.coef.T + self.intercept
        z = z - z.max(axis=1, keepdims=True)
        e = np.exp(z)
        return e / e.sum(axis=1, keepdims=True)

    def predict(self, text: str) -> dict:
        p = self.predict_proba([text])[0]
        probs = {label: float(p[i]) for i, label in enumerate(LABELS)}
        top = max(probs, key=probs.get)
        return {"label": top, "probabilities": probs, "risk": float(1.0 - probs["legitimate"]),
                "version": self.version}


def save(path_prefix: Path, version: str, coef: np.ndarray, intercept: np.ndarray, meta: dict) -> dict:
    path_prefix.parent.mkdir(parents=True, exist_ok=True)
    npz = path_prefix.with_suffix(".npz")
    np.savez_compressed(npz, coef=coef.astype(np.float32), intercept=intercept.astype(np.float32))
    digest = hashlib.sha256(npz.read_bytes()).hexdigest()
    full = {**meta, "version": version, "labels": LABELS, "n_features": N_FEATURES,
            "features": "char_wb 2-5 hashing l2", "weights_file": npz.name, "weights_sha256": digest}
    path_prefix.with_suffix(".json").write_text(json.dumps(full, ensure_ascii=False, indent=1) + "\n")
    return full


def load(meta_path: Path) -> Model:
    meta = json.loads(meta_path.read_text())
    npz = meta_path.parent / meta["weights_file"]
    if "/" in meta["weights_file"] or meta["weights_file"].startswith("."):
        raise ArtifactError("bad weights path")
    data = npz.read_bytes()
    if hashlib.sha256(data).hexdigest() != meta["weights_sha256"]:
        raise ArtifactError("weights hash mismatch")
    if meta.get("labels") != LABELS or meta.get("n_features") != N_FEATURES:
        raise ArtifactError("incompatible artifact")
    with np.load(npz, allow_pickle=False) as z:
        return Model(meta["version"], z["coef"].astype(np.float64), z["intercept"].astype(np.float64), meta)
