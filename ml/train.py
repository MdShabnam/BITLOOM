"""Train/evaluate fragment classifiers (Random Forest, SVM, Logistic Regression) and save the best.

Usage:  python -m ml.train [--roots DIR ...] [--files-per-class 120] [--blocks-per-file 5] [--block 4096]
All reported numbers come from this run on held-out FILES (group split); nothing is hard-coded.
"""
import argparse, json, os, random, time, hashlib, datetime
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix, f1_score

from .features import batch_features, FEATURE_VERSION
from . import corpus

MODELS_DIR = os.path.join(os.path.dirname(__file__), "models")


def build_dataset(roots, files_per_class, blocks_per_file, block, seed=7):
    rng = random.Random(seed)
    buckets, ood_files = corpus.scan(roots, files_per_class, seed)
    X_blocks, y, groups, provenance = [], [], [], []
    gid = 0
    for cls, files in buckets.items():
        for p in files:
            for b, off in corpus.sample_blocks(p, block, blocks_per_file, rng):
                X_blocks.append(b); y.append(cls); groups.append(gid); provenance.append("real")
            gid += 1
    # clearly-labelled synthetic additions for scarce classes (seeds disjoint from evaluation scenarios)
    synth = corpus.synthetic_additions(n_each=30, seed=10001)
    for cls, data in synth:
        if cls == "pdf":
            continue
        n = len(data) // block
        for i in rng.sample(range(1, n), min(blocks_per_file, n - 1)) if n > 2 else []:
            X_blocks.append(data[i * block:(i + 1) * block]); y.append(cls); groups.append(gid); provenance.append("synthetic")
        gid += 1
    # encrypted class: benign keystream-XOR of real interior blocks (simulated ransomware encryption)
    pool = list(zip(X_blocks, groups))
    rng.shuffle(pool)
    for k, (b, g) in enumerate(pool[: max(len(pool) // 9, 200)]):
        X_blocks.append(corpus.encrypt_sim(b, k)[:block]); y.append("encrypted"); groups.append(10_000_000 + g); provenance.append("simulated-encryption")
    ood_blocks = []
    for p in ood_files:
        for b, off in corpus.sample_blocks(p, block, 3, rng):
            ood_blocks.append(b)
    return X_blocks, np.array(y), np.array(groups), np.array(provenance), ood_blocks, {c: len(v) for c, v in buckets.items()}


def split_by_group(groups, seed=7):
    ug = np.unique(groups)
    rng = np.random.RandomState(seed)
    rng.shuffle(ug)
    n = len(ug)
    tr, va = set(ug[: int(.6 * n)]), set(ug[int(.6 * n): int(.8 * n)])
    return (np.array([g in tr for g in groups]), np.array([g in va for g in groups]),
            np.array([(g not in tr) and (g not in va) for g in groups]))


def metrics(y_true, y_pred, labels):
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    fpr = {}
    for i, l in enumerate(labels):
        fp = cm[:, i].sum() - cm[i, i]
        tn = cm.sum() - cm[i, :].sum() - cm[:, i].sum() + cm[i, i]
        fpr[l] = float(fp / (fp + tn)) if (fp + tn) else 0.0
    return {"accuracy": float(accuracy_score(y_true, y_pred)),
            "macro_precision": float(p.mean()), "macro_recall": float(r.mean()), "macro_f1": float(f.mean()),
            "per_class": {l: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]), "support": int(s[i]), "fpr": fpr[l]} for i, l in enumerate(labels)},
            "macro_fpr": float(np.mean(list(fpr.values()))), "confusion_matrix": cm.tolist(), "labels": list(labels)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--roots", nargs="*", default=None)
    ap.add_argument("--files-per-class", type=int, default=120)
    ap.add_argument("--blocks-per-file", type=int, default=5)
    ap.add_argument("--block", type=int, default=4096)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--quick", action="store_true", help="skip SVM probability CV (faster)")
    a = ap.parse_args(argv)
    t0 = time.time()
    roots = a.roots or corpus.default_roots()
    print("Scanning:", roots)
    blocks, y, groups, prov, ood_blocks, per_class_files = build_dataset(roots, a.files_per_class, a.blocks_per_file, a.block, a.seed)
    print("Blocks: %d  classes: %s" % (len(blocks), dict(zip(*np.unique(y, return_counts=True)))))
    X = batch_features(blocks)
    tr, va, te = split_by_group(groups, a.seed)
    labels = sorted(set(y))
    cands = {
        "random_forest": RandomForestClassifier(n_estimators=250, n_jobs=-1, random_state=a.seed, class_weight="balanced"),
        "svm_rbf": make_pipeline(StandardScaler(), SVC(kernel="rbf", C=10, gamma="scale", probability=True, class_weight="balanced", random_state=a.seed)),
        "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=1.0, class_weight="balanced")),
    }
    results, fitted = {}, {}
    for name, m in cands.items():
        t = time.time()
        m.fit(X[tr], y[tr])
        pred = m.predict(X[va])
        results[name] = {"validation": metrics(y[va], pred, labels), "train_seconds": round(time.time() - t, 2)}
        fitted[name] = m
        print("%-20s val acc %.3f macroF1 %.3f (%.1fs)" % (name, results[name]["validation"]["accuracy"], results[name]["validation"]["macro_f1"], time.time() - t))
    best = max(results, key=lambda k: results[k]["validation"]["macro_f1"])
    model = fitted[best]
    # unknown threshold: smallest threshold giving >=0.90 accuracy on accepted validation blocks
    pv = model.predict_proba(X[va]); conf = pv.max(1); pred = model.classes_[pv.argmax(1)]
    thr = 0.5
    for t_ in np.arange(0.3, 0.96, 0.025):
        acc = (pred[conf >= t_] == y[va][conf >= t_])
        if acc.size >= 20 and acc.mean() >= 0.90:
            thr = float(round(t_, 3)); break
    # held-out test
    pt = model.predict_proba(X[te]); ct = pt.max(1); predt = model.classes_[pt.argmax(1)]
    test_m = metrics(y[te], predt, labels)
    acc_mask = ct >= thr
    test_m["with_unknown_threshold"] = {"threshold": thr, "coverage": float(acc_mask.mean()),
                                        "accuracy_on_accepted": float((predt[acc_mask] == y[te][acc_mask]).mean()) if acc_mask.any() else None}
    ood = None
    if ood_blocks:
        po = model.predict_proba(batch_features(ood_blocks)).max(1)
        ood = {"n_blocks": len(ood_blocks), "types": sorted(corpus.OOD_EXT), "rejected_as_unknown": float((po < thr).mean())}
    # per-test-set comparison of all models (for the evaluation page)
    all_test = {n: metrics(y[te], m.predict(X[te]), labels) for n, m in fitted.items()}
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    version = "frag-%s-%s-b%d" % (best.replace("_", ""), ts, a.block)
    d = os.path.join(MODELS_DIR, version)
    os.makedirs(d, exist_ok=True)
    mp = os.path.join(d, "model.joblib")
    joblib.dump({"model": model, "labels": list(model.classes_), "threshold": thr, "block": a.block, "feature_version": FEATURE_VERSION}, mp)
    sha = hashlib.sha256(open(mp, "rb").read()).hexdigest()
    report = {"version": version, "algorithm": best, "block_size": a.block, "feature_version": FEATURE_VERSION, "model_sha256": sha,
              "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "unknown_threshold": thr,
              "dataset": {"n_blocks": int(len(y)), "roots": roots, "files_per_class": per_class_files,
                          "class_counts": {k: int(v) for k, v in zip(*np.unique(y, return_counts=True))},
                          "provenance_counts": {k: int(v) for k, v in zip(*np.unique(prov, return_counts=True))},
                          "split": "by source file 60/20/20", "n_train": int(tr.sum()), "n_val": int(va.sum()), "n_test": int(te.sum()),
                          "notes": "Real files from this machine; sqlite/zip augmented with synthetic files; 'encrypted' = benign keystream XOR of real blocks."},
              "candidates_validation": {k: v for k, v in results.items()}, "selected_test": test_m, "all_models_test": all_test,
              "ood_unknown_test": ood, "train_total_seconds": round(time.time() - t0, 1),
              "caveat": "Compressed (zip/png/jpeg/gzip) and encrypted blocks are intrinsically hard to separate; see confusion matrix."}
    json.dump(report, open(os.path.join(d, "metrics.json"), "w"), indent=1)
    print("Saved", version, "test acc %.3f macroF1 %.3f thr %.3f" % (test_m["accuracy"], test_m["macro_f1"], thr))
    return version


if __name__ == "__main__":
    main()
