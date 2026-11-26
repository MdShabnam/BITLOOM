"""Model loading and fragment prediction with unknown-class handling."""
import os, json, glob
import numpy as np
import joblib
from .features import batch_features
from .train import MODELS_DIR

_cache = {}


def list_models():
    out = []
    for d in sorted(glob.glob(os.path.join(MODELS_DIR, "*", "metrics.json"))):
        try:
            out.append(json.load(open(d)))
        except Exception:
            pass
    return out


def load(version=None):
    ms = list_models()
    if not ms:
        raise FileNotFoundError("No trained model found. Run: python -m ml.train")
    if not version:
        try:
            from backend import db
            c = db.connect()
            r = c.execute("SELECT version FROM models WHERE active=1 LIMIT 1").fetchone()
            c.close()
            if r and r[0]:
                version = r[0]
        except Exception:
            pass
    if not version:
        rf_models = [m["version"] for m in ms if m.get("algorithm") == "random_forest"]
        version = rf_models[-1] if rf_models else ms[-1]["version"]
    if version not in _cache:
        _cache[version] = joblib.load(os.path.join(MODELS_DIR, version, "model.joblib"))
    return version, _cache[version]


def predict_blocks(blocks, version=None, threshold=None):
    """Return list of dicts: label (or 'unknown'/'empty'/'uniform_fill'), confidence, top3, raw_label."""
    version, m = load(version)
    thr = m["threshold"] if threshold is None else threshold
    res = [None] * len(blocks)
    todo = []
    for i, b in enumerate(blocks):
        if len(b) and b.count(b[:1]) == len(b):          # uniform block: not an ML decision
            res[i] = {"label": "empty" if b[0] == 0 else "uniform_fill", "confidence": 1.0, "raw_label": None, "top3": [], "rule": "uniform-byte block"}
        else:
            todo.append(i)
    if todo:
        P = m["model"].predict_proba(batch_features([blocks[i] for i in todo]))
        cls = m["labels"]
        for row, i in zip(P, todo):
            o = np.argsort(row)[::-1]
            raw, conf = cls[o[0]], float(row[o[0]])
            res[i] = {"label": raw if conf >= thr else "unknown", "confidence": conf, "raw_label": raw,
                      "top3": [(cls[j], float(row[j])) for j in o[:3]], "rule": None}
    return version, res
