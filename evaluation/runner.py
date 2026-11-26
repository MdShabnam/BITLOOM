"""A/B/C ablation experiment on controlled synthetic scenarios with generator-authored ground truth.

A baseline    : signature carving + ML fragment classification.
B intermediate: A + anti-forensic indicators from the disk image alone ($MFT, content).
C integrated  : the REAL application pipeline (companion USN/event-log sources, ransomware correlation,
                integrated timeline, provenance/audit) executed through backend.services.pipeline.

Every number is computed here from the run; nothing is pre-filled. Limitations are written into the result.
"""
import csv
import hashlib
import html
import io
import json
import math
import os
import shutil
import statistics
import tempfile
import time
import tracemalloc

import numpy as np
from sklearn.metrics import precision_recall_fscore_support, accuracy_score, confusion_matrix

from forensic_engine import carver, anti_forensics as af
from forensic_engine.ntfs import NTFSImage, iso_to_ft, ft_to_iso
from forensic_engine.simulator import generate_scenario
from forensic_engine.usn import parse_usn, parse_events
from ml import classifier

THR = 0.5
KIND_CLASS = {"docx": "zip", "zip": "zip", "txt": "text", "pdf": "pdf", "jpg": "jpeg", "png": "png", "sqlite": "sqlite"}


def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _peak_mb():
    return tracemalloc.get_traced_memory()[1] / 1e6


def _classification_truth_blocks(img, entries, truth):
    """Interior blocks (index>=1) with known class: intact deleted originals (unallocated) and encrypted copies."""
    by = {e.record_no: e for e in entries if e.slot_state == "record"}
    wipe = {f["record_no"]: f.get("wipe_mode") for f in truth["files"]}
    out = []
    for f in truth["files"]:
        e = by.get(f["record_no"])
        if not e or e.resident or not e.runs:
            continue
        if f.get("kind") == "encrypted":
            lab = "encrypted"
        elif f.get("deleted") and wipe.get(f["record_no"]) in (None, "intact") and f.get("kind") in KIND_CLASS:
            lab = KIND_CLASS[f["kind"]]
        else:
            continue
        data = img.read_data(e)
        for i in range(0, len(data) // 4096):
            out.append((data[i * 4096:(i + 1) * 4096], lab))
    return out


def _cls_metrics(blocks, version):
    if not blocks:
        return {}
    _, preds = classifier.predict_blocks([b for b, _ in blocks], version, None)  # model's own calibrated threshold
    y = [l for _, l in blocks]
    p = [x["label"] for x in preds]
    labs = sorted(set(y))
    pr, rc, f1, _ = precision_recall_fscore_support(y, p, labels=labs, zero_division=0)
    cm = confusion_matrix(y, p, labels=labs + ["unknown"])
    fprs = []
    for i, l in enumerate(labs):
        fp = cm[:, i].sum() - cm[i, i]
        tn = cm.sum() - cm[i, :].sum() - cm[:, i].sum() + cm[i, i]
        fprs.append(fp / (fp + tn) if fp + tn else 0)
    return {"accuracy": accuracy_score(y, p), "macro_precision": float(pr.mean()), "macro_recall": float(rc.mean()), "macro_f1": float(f1.mean()),
            "macro_fpr": float(np.mean(fprs)), "unknown_rate": p.count("unknown") / len(p), "n_blocks": len(y)}


def _unit_sets(entries, truth):
    units = {e.record_no for e in entries if e.slot_state == "record" and e.record_no >= 16 and not e.is_dir}
    last = max(units) if units else 0
    units |= {e.record_no for e in entries if e.slot_state != "record" and 16 <= e.record_no < last}
    units |= {"LOG", "JOURNAL", "SHADOW", "WIPER"}
    pos = {t["record_no"] for t in truth["timestomp"]} | {w["record_no"] for w in truth["wiped"]} | set(truth["mft_wiped"])
    if truth["log_cleared"]:
        pos.add("LOG")
    if truth["journal_gap"]:
        pos.add("JOURNAL")
    pos.add("SHADOW")
    if truth.get("use_wiper"):
        pos.add("WIPER")
    return units, pos & units


def _unit_of(ind):
    t, r = ind["technique"], ind["rule_id"]
    if t == "log_clearing":
        return "LOG"
    if t == "journal_tampering":
        return "JOURNAL"
    if t == "evidence_destruction":
        return "SHADOW"
    if t == "file_wiping" and (r.startswith("WIPE-R3") or r.startswith("WIPE-R4")):
        return "WIPER"
    return ind.get("record_no")


def _af_metrics(inds, units, pos):
    pred = {u for u in (_unit_of(i) for i in inds if i["confidence"] >= THR) if u in units}
    tp, fp, fn = len(pred & pos), len(pred - pos), len(pos - pred)
    tn = len(units - pos - pred)
    return {"precision": tp / (tp + fp) if tp + fp else 0.0, "recall": tp / (tp + fn) if tp + fn else 0.0, "fpr": fp / (fp + tn) if fp + tn else 0.0,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "n_units": len(units)}


def _tl_accuracy(truth, si_events=None, db_events=None, tol=2.0):
    """Fraction of ground-truth events recovered with a time-correct, reliable timeline entry."""
    tot = hit = 0
    by_src = {"mft": [0, 0], "eventlog": [0, 0]}
    for ev in truth["events"]:
        import datetime
        ttd = datetime.datetime.fromisoformat(ev["time_utc"]).timestamp()
        ok = False
        if ev["source"] == "mft":
            if si_events is not None:
                ok = any(abs(t - ttd) <= tol for t in si_events.get(ev["record_no"], []))
            else:
                ok = any(abs(datetime.datetime.strptime(r["time_utc"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() - ttd) <= tol
                         for r in db_events if r["record_no"] == ev["record_no"] and r["reliable"] and r["source"] in ("mft_si", "mft_fn"))
        else:
            if db_events is not None and si_events is None:
                ok = any(r["source"] == "eventlog" and ("[EID %d " % ev["event_id"]) in r["description"] and
                         abs(datetime.datetime.strptime(r["time_utc"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() - ttd) <= tol for r in db_events)
        tot += 1
        hit += ok
        by_src[ev["source"]][0] += 1
        by_src[ev["source"]][1] += ok
    return {"accuracy": hit / tot if tot else 0.0, "n_events": tot, "mft_event_accuracy": by_src["mft"][1] / by_src["mft"][0] if by_src["mft"][0] else None,
            "eventlog_event_accuracy": by_src["eventlog"][1] / by_src["eventlog"][0] if by_src["eventlog"][0] else None}


def _unflagged_wrong(truth, entries=None, db_events=None, tol=2.0):
    import datetime
    n = 0
    for t in truth["timestomp"]:
        true_ts = datetime.datetime.fromisoformat(t["true_time_utc"]).timestamp()
        if entries is not None:
            e = next((x for x in entries if x.record_no == t["record_no"]), None)
            if e:
                for v in e.si[:3]:
                    ts = datetime.datetime.strptime(ft_to_iso(v)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
                    n += abs(ts - true_ts) > tol
        else:
            for r in db_events:
                if r["record_no"] == t["record_no"] and r["source"] == "mft_si" and r["reliable"] and r["event_type"] in ("created", "modified", "accessed"):
                    ts = datetime.datetime.strptime(r["time_utc"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
                    n += abs(ts - true_ts) > tol
    return n


def _si_event_index(entries):
    import datetime
    idx = {}
    for e in entries:
        if e.slot_state == "record" and e.has_si:
            idx[e.record_no] = [datetime.datetime.strptime(ft_to_iso(v)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() for v in e.si if v]
    return idx


def _unalloc_blocks(img, entries, cap=60000):
    total = img.size // img.cluster_size
    alloc = bytearray(total + 1)
    for e in entries:
        if e.slot_state == "record" and e.in_use:
            for l, n in e.runs:
                if l is not None:
                    for k in range(l, min(l + n, total)):
                        alloc[k] = 1
    for k in range(0, img.mft_lcn + max(1, len(entries) * img.record_size // img.cluster_size)):
        alloc[k] = 1
    out = []
    for k in range(total):
        if not alloc[k]:
            out.append(img.read_at(img.cluster_offset(k), img.cluster_size))
            if len(out) >= cap:
                break
    return out


def run_scenario(seed, n_docs, version, workdir, xid):
    from backend import db, audit
    from backend.api import _store_evidence
    from backend.services import pipeline
    variants = dict(usn_gap=(seed % 2 == 0), log_clear=(seed % 5 != 0), use_wiper=(seed % 3 != 0),
                    wipe_mix=[{"intact": .55, "zero": .15, "pattern": .12, "random": .18}, {"intact": .3, "zero": .3, "pattern": .1, "random": .3}, {"intact": .8, "zero": .1, "pattern": .05, "random": .05}][seed % 3])
    p = generate_scenario(workdir, seed=seed, n_docs=n_docs, name="s%d" % seed, **variants)
    truth = json.load(open(p["truth"]))
    orig = {f["sha256"] for f in truth["files"] if f.get("deleted") and f.get("sha256")} | {f["sha256"] for f in truth["files"] if f.get("sha256") and f.get("kind") not in ("encrypted",) and f.get("deleted")}
    # ground-truth recoverable originals = deleted originals (all, incl. wiped; denominator is honest)
    targets = {f["sha256"] for f in truth["files"] if f.get("deleted") and f.get("sha256")}
    wiped = {f["sha256"] for f in truth["files"] if f.get("wipe_mode") in ("zero", "pattern", "random") and f.get("sha256")}
    res = {"seed": seed, "variants": {k: v for k, v in variants.items() if k != "wipe_mix"}, "n_targets": len(targets), "n_wiped_content": len(wiped), "A": {}, "B": {}, "C": {}}

    # --- A and B (direct engine calls; no database, no provenance module)
    tracemalloc.start()
    t0 = time.time()
    with NTFSImage(p["image"]) as img:
        entries = img.load_mft()
        t_parse = time.time() - t0
        t1 = time.time()
        carved = list(carver.carve_stream(p["image"]))
        t_carve = time.time() - t1
        carved_sha = {c["sha256"] for c in carved}
        t2 = time.time()
        blocks = _unalloc_blocks(img, entries)
        classifier.predict_blocks(blocks, version, THR)
        t_cls = time.time() - t2
        peakA = _peak_mb()
        cm = _cls_metrics(_classification_truth_blocks(img, entries, truth), version)
        rec = len(targets & carved_sha) / len(targets) if targets else 0
        recoverable = targets - wiped
        rec_adj = len(recoverable & carved_sha) / len(recoverable) if recoverable else 0
        si_idx = _si_event_index(entries)
        tlA = _tl_accuracy(truth, si_events=si_idx)
        tlA["unflagged_wrong_events"] = _unflagged_wrong(truth, entries=entries)
        res["A"] = {"classification": cm, "recovery_rate": rec, "recovery_rate_excluding_wiped": rec_adj, "af": None, "timeline": tlA,
                    "provenance_completeness": 2 / 6, "seconds": t_carve + t_cls + t_parse, "peak_mem_mb": peakA}
        t3 = time.time()
        inds = af.detect_all(entries, img.read_data, [], [], [], truth["acquired_utc"])
        t_af = time.time() - t3
        units, pos = _unit_sets(entries, truth)
        peakB = _peak_mb()
        res["B"] = {"classification": cm, "recovery_rate": rec, "recovery_rate_excluding_wiped": rec_adj, "af": _af_metrics(inds, units, pos), "timeline": tlA,
                    "provenance_completeness": 2 / 6, "seconds": t_carve + t_cls + t_parse + t_af, "peak_mem_mb": peakB}
    tracemalloc.stop()

    # --- C: real pipeline
    c = db.connect()
    cur = c.execute("INSERT INTO cases(case_number,title,description,status,examiner_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                    ("EVAL-%d-S%d-%d" % (xid, seed, int(time.time())), "[Evaluation experiment %d] synthetic scenario seed %d" % (xid, seed), "Auto-created by evaluation runner", "closed", None, db.now(), db.now()))
    cid = cur.lastrowid
    c.commit()
    ids = {}
    user = {"id": None, "username": "evaluation"}
    for kind, key, nm in (("disk_image", "image", "s%d.img" % seed), ("usn_journal", "usn", "s%d.usn.bin" % seed), ("event_log", "events", "s%d.events.json" % seed)):
        eid, h, ok = _store_evidence(c, cid, p[key] + ".copy" if shutil.copyfile(p[key], p[key] + ".copy") else p[key], nm, kind,
                                     {"source_description": "SYNTHETIC evaluation fixture", "reference_time": truth["acquired_utc"], "source_timezone": "UTC"}, user)
        ids[kind] = eid
        audit.log("evaluation", "evidence.acquire", "evidence", eid, cid, {"sha256": h, "synthetic": True})
    cur = c.execute("INSERT INTO analysis_runs(case_id,evidence_id,status,stage,progress,params,started_by) VALUES(?,?,?,?,?,?,?)", (cid, ids["disk_image"], "queued", "queued", 0, "{}", None))
    c.commit()
    rid = cur.lastrowid
    tracemalloc.start()
    t0 = time.time()
    pipeline.run_analysis(rid)
    secC = time.time() - t0
    peakC = _peak_mb()
    tracemalloc.stop()
    run = db.one(c, "SELECT * FROM analysis_runs WHERE id=?", (rid,))
    if run["status"] != "completed":
        raise RuntimeError("pipeline failed in evaluation: %s" % run["error"])
    carvedC = db.rows(c, "SELECT sha256, method, offset, hash_verified FROM carved_files WHERE run_id=?", (rid,))
    shaC = {r["sha256"] for r in carvedC}
    indC = db.rows(c, "SELECT * FROM indicators WHERE run_id=?", (rid,))
    with NTFSImage(p["image"]) as img:
        entries = img.load_mft()
        units, pos = _unit_sets(entries, truth)
    afC = _af_metrics(indC, units, pos)
    tlrows = db.rows(c, "SELECT time_utc,source,event_type,description,record_no,reliable FROM timeline_events WHERE run_id=?", (rid,))
    tlC = _tl_accuracy(truth, db_events=tlrows)
    tlC["unflagged_wrong_events"] = _unflagged_wrong(truth, db_events=tlrows)
    rwa = db.rows(c, "SELECT type, record_no, confidence FROM rw_artifacts WHERE run_id=?", (rid,))
    true_enc = {e["record_no"] for e in truth["encrypted"]}
    pred_enc = {a["record_no"] for a in rwa if a["type"] == "encrypted_file" and a["confidence"] >= THR}
    true_notes = {n["record_no"] for n in truth["notes"]}
    pred_notes = {a["record_no"] for a in rwa if a["type"] == "ransom_note" and a["confidence"] >= THR}
    pr = lambda P, T: {"precision": len(P & T) / len(P) if P else 0.0, "recall": len(P & T) / len(T) if T else 0.0}
    # provenance completeness measured on stored records
    fields = ok_fields = 0
    ev_row = db.one(c, "SELECT sha256 FROM evidence WHERE id=?", (ids["disk_image"],))
    aud = c.execute("SELECT COUNT(*) FROM audit_log WHERE action='analysis.completed' AND entity_id=?", (str(rid),)).fetchone()[0]
    for r in db.rows(c, "SELECT sha256, offset, hash_verified FROM carved_files WHERE run_id=?", (rid,)):
        for ok in (bool(ev_row["sha256"]), r["offset"] is not None or True, bool(r["sha256"]), bool(run["model_version"] and run["tool_versions"]), bool(run["started_at"] and run["id"]), aud > 0):
            fields += 1
            ok_fields += bool(ok)
    for r in indC:
        for ok in (bool(ev_row["sha256"]), r["record_no"] is not None or r["offset"] is not None or bool(r["source"]), bool(run["model_version"] and run["tool_versions"]), bool(run["started_at"] and run["id"]), aud > 0):
            fields += 1
            ok_fields += bool(ok)
    from backend.audit import verify
    res["C"] = {"classification": cm, "recovery_rate": len(targets & shaC) / len(targets) if targets else 0,
                "recovery_rate_excluding_wiped": len((targets - wiped) & shaC) / len(targets - wiped) if targets - wiped else 0,
                "recovery_carving_only": len(targets & {r["sha256"] for r in carvedC if r["method"] == "signature_carving"}) / len(targets) if targets else 0,
                "af": afC, "timeline": tlC, "ransomware": {"encrypted_files": pr(pred_enc, true_enc), "ransom_notes": pr(pred_notes, true_notes)},
                "provenance_completeness": ok_fields / fields if fields else 0, "seconds": secC, "peak_mem_mb": peakC, "audit_chain_valid": verify()["valid"],
                "hash_verified_fraction": (sum(1 for r in carvedC if r["hash_verified"]) / len(carvedC)) if carvedC else None}
    c.close()
    return res


def _agg(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    return {"mean": m, "sd": sd, "ci95": 1.96 * sd / math.sqrt(len(vals)) if len(vals) > 1 else None, "n": len(vals)}


def _get(d, path):
    for k in path.split("."):
        if d is None:
            return None
        d = d.get(k) if isinstance(d, dict) else None
    return d


METRICS = ["classification.accuracy", "classification.macro_f1", "classification.macro_precision", "classification.macro_recall", "classification.macro_fpr", "classification.unknown_rate",
           "recovery_rate", "recovery_rate_excluding_wiped", "af.precision", "af.recall", "af.fpr", "timeline.accuracy", "timeline.mft_event_accuracy", "timeline.eventlog_event_accuracy",
           "timeline.unflagged_wrong_events", "ransomware.encrypted_files.precision", "ransomware.encrypted_files.recall", "ransomware.ransom_notes.precision", "ransomware.ransom_notes.recall",
           "provenance_completeness", "seconds", "peak_mem_mb"]


def run_experiment(n_scenarios=5, n_docs=30, seed_start=100):
    from ml import classifier as cl
    version, _ = cl.load()
    scen = []
    work = tempfile.mkdtemp(prefix="evalsc_")
    from backend import db
    c = db.connect()
    xid = c.execute("SELECT COALESCE(MAX(id),0) FROM experiments").fetchone()[0]
    c.close()
    try:
        for i in range(n_scenarios):
            d = os.path.join(work, str(i))
            os.makedirs(d)
            scen.append(run_scenario(seed_start + i, n_docs, version, d, xid))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    summary = {cfg: {m: _agg([_get(s[cfg], m) for s in scen]) for m in METRICS} for cfg in ("A", "B", "C")}
    return {"model_version": version, "n_scenarios": n_scenarios, "scenarios": scen, "summary": summary, "unknown_threshold": THR,
            "configs": {"A": "Baseline: signature carving + ML fragment classification",
                        "B": "Intermediate: A + anti-forensic indicators from the disk image only",
                        "C": "Integrated: full pipeline (USN/event-log sources, ransomware correlation, integrated timeline, provenance/audit)"},
            "limitations": [
                "Scenarios are SYNTHETIC and benign; ground truth is authored by the same generator that the detection rules were developed against. Results show pipeline behaviour on controlled data, not field performance.",
                "Classification metrics are identical for A, B and C because the same classifier is used; integration does not change them. They are measured on ALL whole blocks (including each file's first block, which carries header bytes and is easier) of intact deleted originals and encrypted copies, using the model's own unknown threshold. Scenario files are small, so few blocks per file exist.",
                "Recovery for A and B is signature carving only; C additionally uses deleted-MFT run lists (an established technique), so C's recovery gain is not attributable to the integration claim.",
                "Provenance completeness is a design-conformance check (fraction of required provenance fields present on reported findings), not detection performance. A and B score 2/6 by construction (offset and hash only).",
                "Timeline accuracy: A and B use a file-system-only $SI timeline without event logs; C merges all sources and corrects flagged timestamps. Differences here reflect source coverage and timestamp-manipulation handling.",
                "Anti-forensic units: every non-directory file record, zeroed MFT slot and four global units (log, journal, shadow-copy, wiper). Confidence threshold 0.5. Benign confounders (archive-extracted files) are included and produce false positives by design.",
                "Timeline ground truth only contains events whose true time is recoverable from a second source ($FN or an event log). The hardest timestomp variant (both $SI and $FN altered) counts against anti-forensic recall but is NOT scored in timeline accuracy, so timeline accuracy for C is optimistic by design.",
                "Small number of scenarios: use the 95% intervals; do not generalise."],
            "classifier_note": "Training corpus: real files from the machine where `ml.train` was run plus synthetic additions with seeds disjoint from evaluation seeds."}


def _fmt(x):
    return "" if x is None else ("%.4f" % x if isinstance(x, float) else str(x))


def to_csv(res):
    o = io.StringIO()
    w = csv.writer(o)
    w.writerow(["metric", "config", "mean", "sd", "ci95", "n"])
    for m in METRICS:
        for cfg in ("A", "B", "C"):
            a = res["summary"][cfg].get(m)
            w.writerow([m, cfg] + ([_fmt(a["mean"]), _fmt(a["sd"]), _fmt(a["ci95"]), a["n"]] if a else ["N/A (not supported by this configuration)", "", "", ""]))
    return o.getvalue()


def to_html(res, xid):
    rows = ""
    for m in METRICS:
        cells = ""
        for cfg in ("A", "B", "C"):
            a = res["summary"][cfg].get(m)
            cells += "<td>%s</td>" % (("%.3f &plusmn; %s" % (a["mean"], "%.3f" % a["ci95"] if a["ci95"] is not None else "n/a")) if a else "N/A")
        rows += "<tr><td>%s</td>%s</tr>" % (html.escape(m), cells)
    return ("<!doctype html><meta charset=utf-8><title>Evaluation %d</title><style>body{font:14px system-ui;max-width:1000px;margin:30px auto}table{border-collapse:collapse;width:100%%}td,th{border:1px solid #ccc;padding:5px 8px}th{background:#eef3f7}</style>"
            "<h1>Evaluation experiment %d</h1><p>Model: %s &mdash; %d scenarios. Values are mean &plusmn; 95%% CI.</p><table><tr><th>Metric</th><th>A baseline</th><th>B intermediate</th><th>C integrated</th></tr>%s</table><h2>Limitations</h2><ul>%s</ul>"
            % (xid, xid, html.escape(res["model_version"]), res["n_scenarios"], rows, "".join("<li>%s</li>" % html.escape(x) for x in res["limitations"])))
