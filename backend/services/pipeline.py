"""End-to-end multi-evidence forensic analysis pipeline.

Supports:
- Forensic disk images (RAW, DD, IMG): NTFS MFT parsing, signature carving, MFT deleted recovery, unallocated ML classification, anti-forensic detection, ransomware correlation, timeline.
- Network packet captures (PCAP): packet parsing, DNS queries, HTTP requests, TLS SNI C2 domains, SMB lateral movement detection, network timeline.
- Memory dumps (RAW, DMP, VMEM): PE header carving, in-memory ransomware commands, ransom note string detection, entropy scanning, network strings.
- Evidence archives (ZIP, TAR): internal file inspection, entropy encryption detection, ransom extension flagging, safe extraction.
- Individual files / artifacts: magic signature inspection, declared vs true extension mismatch (spoofing), entropy, ML classification, string extraction.
- Event logs & USN journals: event log gap detection, event clearing (Event 1102), USN journal gap analysis.
"""
import hashlib
import json
import os
import platform
import sys
import threading
import time
import traceback

from .. import db, audit, config
from forensic_engine.ntfs import NTFSImage, ft_to_iso
from forensic_engine import carver, anti_forensics as af, ransomware as rw, timeline as tl
from forensic_engine.usn import parse_usn, parse_events
from forensic_engine.carver import validate, EXT
from forensic_engine import pcap, memory, archive, single_file
from ml import classifier

SIG_KIND = [(b"\xff\xd8\xff", "jpeg"), (b"\x89PNG", "png"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"GIF8", "gif"), (b"SQLite format 3", "sqlite")]
KIND_TO_CLASS = {"jpeg": "jpeg", "png": "png", "pdf": "pdf", "zip": "zip", "sqlite": "sqlite", "pe": "executable", "gif": "unknown", "txt": "text"}


def sniff(head):
    for m, k in SIG_KIND:
        if head.startswith(m):
            return k
    if head[:2] == b"MZ":
        return "pe"
    return None


def _sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _flush(c, run_id, eid, cur, model_version):
    conf = sum(cur["confs"]) / len(cur["confs"])
    c.execute("INSERT INTO fragments(run_id,evidence_id,offset,length,n_blocks,label,confidence,top3,damaged,model_version,rule,sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
              (run_id, eid, cur["start"], cur["end"] - cur["start"], cur["n"], cur["label"], round(conf, 4), json.dumps(cur["top3"]), int(cur["label"] == "unknown" or conf < 0.5),
               model_version, cur["rule"], cur["h"].hexdigest()))


def start(run_id):
    t = threading.Thread(target=_safe, args=(run_id,), daemon=True)
    t.start()
    return t


def _safe(run_id):
    c = db.connect()
    try:
        run_analysis(run_id)
    except Exception as e:
        tb = traceback.format_exc()
        c.execute("UPDATE analysis_runs SET status='failed', error=?, finished_at=? WHERE id=?", (str(e)[:500] + "\n" + tb[-1500:], db.now(), run_id))
        c.commit()
        r = db.one(c, "SELECT case_id FROM analysis_runs WHERE id=?", (run_id,))
        audit.log("system", "analysis.failed", "analysis_run", run_id, r["case_id"] if r else None, {"error": str(e)[:300]})
    finally:
        c.close()


def run_analysis(run_id):
    c = db.connect()
    run = db.one(c, "SELECT * FROM analysis_runs WHERE id=?", (run_id,))
    ev = db.one(c, "SELECT * FROM evidence WHERE id=?", (run["evidence_id"],))
    params = json.loads(run["params"] or "{}")
    case_id, eid = run["case_id"], ev["id"]
    secs = {}
    t_all = time.time()

    def stage(name, prog):
        c.execute("UPDATE analysis_runs SET stage=?, progress=? WHERE id=?", (name, prog, run_id))
        c.commit()

    def timed(name):
        class T:
            def __enter__(s):
                s.t = time.time()
            def __exit__(s, *a):
                secs[name] = round(time.time() - s.t, 3)
        return T()

    c.execute("UPDATE analysis_runs SET status='running', started_at=? WHERE id=?", (db.now(), run_id))
    c.commit()
    audit.log("system", "analysis.start", "analysis_run", run_id, case_id, {"evidence_id": eid, "params": params, "kind": ev["kind"]})

    # Stage 1: Verify Integrity of Working Copy
    stage("verify_integrity", 0.02)
    path = ev["working_path"]
    with timed("integrity"):
        h = _sha256(path)
        if h != ev["sha256"]:
            raise RuntimeError("Working copy hash %s does not match recorded evidence hash %s; aborting." % (h[:16], ev["sha256"][:16]))
    audit.log("system", "evidence.verified", "evidence", eid, case_id, {"sha256": h, "stage": "pre-analysis"})

    model_version = None
    try:
        model_version, _ = classifier.load(params.get("model_version"))
    except Exception:
        pass

    ev_kind = ev["kind"]
    rdir = os.path.join(config.RECOVERY_DIR, str(run_id))
    os.makedirs(rdir, exist_ok=True)
    warnings = []

    # -------------------------------------------------------------------------
    # Route by evidence type
    # -------------------------------------------------------------------------
    if ev_kind == "network_pcap":
        summary = _analyze_pcap(c, run_id, case_id, eid, path, timed, stage, warnings)
    elif ev_kind == "memory_dump":
        summary = _analyze_memory(c, run_id, case_id, eid, path, rdir, timed, stage, model_version, warnings)
    elif ev_kind == "archive":
        summary = _analyze_archive(c, run_id, case_id, eid, path, rdir, timed, stage, model_version, warnings)
    elif ev_kind == "file":
        summary = _analyze_single_file(c, run_id, case_id, eid, path, ev["original_name"], rdir, timed, stage, model_version, warnings)
    elif ev_kind == "event_log":
        summary = _analyze_event_log(c, run_id, case_id, eid, path, ev["original_name"], ev["source_timezone"] or "UTC", timed, stage, warnings)
    elif ev_kind == "usn_journal":
        summary = _analyze_usn_journal(c, run_id, case_id, eid, path, timed, stage, warnings)
    elif ev_kind == "disk_image":
        summary = _analyze_disk_image(c, run_id, case_id, eid, path, rdir, params, timed, stage, model_version, ev, warnings)
    else:
        raise ValueError("Unsupported evidence format '%s'. Must be disk_image, memory_dump, network_pcap, event_log, usn_journal, archive, or file." % ev_kind)

    # Finalize run
    tools = {"python": platform.python_version(), "platform": platform.platform(), "engine": "forensic_engine/2.0", "evidence_kind": ev_kind, "carver": "builtin-signature"}
    c.execute("UPDATE analysis_runs SET status='completed', stage='done', progress=1, finished_at=?, summary=?, model_version=?, tool_versions=?, stage_seconds=? WHERE id=?",
              (db.now(), json.dumps(summary), model_version, json.dumps(tools), json.dumps(secs), run_id))
    c.commit()
    audit.log("system", "analysis.completed", "analysis_run", run_id, case_id,
              {"evidence_sha256": ev["sha256"], "model_version": model_version, "kind": ev_kind, "summary": {k: v for k, v in summary.items() if k != "warnings"}, "seconds": round(time.time() - t_all, 2)})
    c.close()


# -------------------------------------------------------------------------
# 1. PCAP Network Analysis
# -------------------------------------------------------------------------
def _analyze_pcap(c, run_id, case_id, eid, path, timed, stage, warnings):
    stage("pcap_parse", 0.20)
    with timed("pcap_parse"):
        with open(path, "rb") as f:
            pcap_data = f.read()
        res = pcap.parse_pcap(pcap_data)

    stage("network_indicators", 0.50)
    with timed("indicators"):
        for ind in res["indicators"]:
            c.execute("INSERT INTO indicators(run_id,evidence_id,technique,rule_id,source,reason,severity,confidence,record_no,offset,path,event_time,features,benign_explanations) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (run_id, eid, ind["technique"], ind["rule_id"], ind["source"], ind["reason"], ind["severity"], ind["confidence"], None, None, ind["path"], ind["event_time"],
                       json.dumps(ind["features"], default=str), ind["benign_explanations"]))
        for q in res["dns_queries"]:
            c.execute("INSERT INTO rw_artifacts(run_id,evidence_id,akey,type,label,time_utc,confidence,evidence_text,record_no,path,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (run_id, eid, f"dns:{q['query']}", "network_dns", f"DNS Query: {q['query']}", q["time_utc"], 0.85, f"Queried by {q['src_ip']}", None, q["query"], json.dumps(q)))

    stage("network_timeline", 0.80)
    with timed("timeline"):
        c.executemany("INSERT INTO timeline_events(run_id,case_id,evidence_id,time_utc,source,event_type,category,description,ref,reliable,anomaly,anomaly_reason,record_no) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      [(run_id, case_id, eid, ev["time_utc"], ev["source"], ev["event_type"], ev["category"], ev["description"], ev["ref"], int(ev["reliable"]), ev["anomaly"], ev["anomaly_reason"], None) for ev in res["timeline_events"]])
    c.commit()

    st = res["statistics"]
    return {
        "mft_records": 0, "valid_records": 0, "deleted_files": 0, "carved": 0, "recovered_from_mft": 0,
        "fragments": 0, "indicators": len(res["indicators"]), "anti_forensic_score": 15 if res["indicators"] else 0,
        "ransomware_score": 75 if any("C2" in i["rule_id"] for i in res["indicators"]) else (35 if res["indicators"] else 0),
        "ransomware_score_components": {"network_c2": len(res["indicators"]), "dns_queries": st["dns_queries_count"], "tls_snis": st["tls_snis_count"]},
        "timeline_events": len(res["timeline_events"]), "event_log_events": 0, "usn_records": 0, "usn_gaps": 0,
        "pcap_packets": st["packet_count"], "pcap_bytes": st["total_bytes"], "unique_endpoints": st["unique_endpoints"],
        "warnings": warnings,
    }


# -------------------------------------------------------------------------
# 2. Memory Dump Analysis
# -------------------------------------------------------------------------
def _analyze_memory(c, run_id, case_id, eid, path, rdir, timed, stage, model_version, warnings):
    stage("memory_scan", 0.20)
    with timed("memory_scan"):
        res = memory.analyze_memory(path)

    stage("carve_memory_pes", 0.50)
    carved = []
    with timed("carving"):
        for pe in res["carved_pes"]:
            fp = os.path.join(rdir, f"mem_pe_0x{pe['offset']:X}.exe")
            with open(fp, "wb") as o:
                o.write(pe["data"])
            lab = conf = None
            if len(pe["data"]) >= 4096 and model_version:
                _, preds = classifier.predict_blocks([pe["data"][:4096]], model_version)
                lab, conf = preds[0]["label"], preds[0]["confidence"]
            carved.append((run_id, eid, "memory_carving", "pe", pe["offset"], pe["length"], pe["sha256"], "valid", f"Sections: {pe['sections']}, Entropy: {pe['entropy']}", None, f"in_memory_0x{pe['offset']:X}.exe", 0, fp, lab, conf, 1))

        c.executemany("INSERT INTO carved_files(run_id,evidence_id,method,kind,offset,length,sha256,status,note,record_no,original_name,in_allocated_space,recovered_path,ml_label,ml_confidence,hash_verified) VALUES(" + ",".join("?" * 16) + ")", carved)

    stage("memory_indicators", 0.75)
    with timed("indicators"):
        for ind in res["indicators"]:
            c.execute("INSERT INTO indicators(run_id,evidence_id,technique,rule_id,source,reason,severity,confidence,record_no,offset,path,event_time,features,benign_explanations) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (run_id, eid, ind["technique"], ind["rule_id"], ind["source"], ind["reason"], ind["severity"], ind["confidence"], None, ind["features"].get("offset"), ind["path"], ind["event_time"],
                       json.dumps(ind["features"], default=str), ind["benign_explanations"]))
    c.commit()

    return {
        "mft_records": 0, "valid_records": 0, "deleted_files": 0, "carved": len(carved), "recovered_from_mft": 0,
        "fragments": 0, "indicators": len(res["indicators"]),
        "anti_forensic_score": 60 if any("DELETE" in i["rule_id"] or "CLEAR" in i["rule_id"] for i in res["indicators"]) else 15,
        "ransomware_score": 85 if any("RANSOM" in i["rule_id"] or "BITCOIN" in i["rule_id"] for i in res["indicators"]) else 25,
        "ransomware_score_components": {"carved_pes": len(carved), "in_memory_commands": len(res["indicators"])},
        "timeline_events": len(res["timeline_events"]), "event_log_events": 0, "usn_records": 0, "usn_gaps": 0,
        "memory_size": res["file_size"], "carved_executables": len(carved),
        "warnings": warnings,
    }


# -------------------------------------------------------------------------
# 3. Archive Inspection
# -------------------------------------------------------------------------
def _analyze_archive(c, run_id, case_id, eid, path, rdir, timed, stage, model_version, warnings):
    stage("archive_inspect", 0.25)
    with timed("archive_inspect"):
        res = archive.analyze_archive(path, recovery_dir=rdir)

    stage("store_archive_files", 0.50)
    carved = []
    with timed("carving"):
        for f in res["carved_files"]:
            lab = conf = None
            if f["length"] >= 4096 and model_version:
                with open(f["recovered_path"], "rb") as rf:
                    blk = rf.read(4096)
                if len(blk) == 4096:
                    _, preds = classifier.predict_blocks([blk], model_version)
                    lab, conf = preds[0]["label"], preds[0]["confidence"]
            carved.append((run_id, eid, "archive_extraction", f["kind"], 0, f["length"], f["sha256"], "valid", f"Entropy: {f['entropy']}", None, f["original_name"], 0, f["recovered_path"], lab, conf, 1))
        c.executemany("INSERT INTO carved_files(run_id,evidence_id,method,kind,offset,length,sha256,status,note,record_no,original_name,in_allocated_space,recovered_path,ml_label,ml_confidence,hash_verified) VALUES(" + ",".join("?" * 16) + ")", carved)

    stage("archive_indicators", 0.75)
    with timed("indicators"):
        for ind in res["indicators"]:
            c.execute("INSERT INTO indicators(run_id,evidence_id,technique,rule_id,source,reason,severity,confidence,record_no,offset,path,event_time,features,benign_explanations) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (run_id, eid, ind["technique"], ind["rule_id"], ind["source"], ind["reason"], ind["severity"], ind["confidence"], None, None, ind["path"], ind["event_time"],
                       json.dumps(ind["features"], default=str), ind["benign_explanations"]))

    stage("archive_timeline", 0.90)
    with timed("timeline"):
        c.executemany("INSERT INTO timeline_events(run_id,case_id,evidence_id,time_utc,source,event_type,category,description,ref,reliable,anomaly,anomaly_reason,record_no) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      [(run_id, case_id, eid, ev["time_utc"], ev["source"], ev["event_type"], ev["category"], ev["description"], ev["ref"], int(ev["reliable"]), ev["anomaly"], ev["anomaly_reason"], None) for ev in res["timeline_events"]])
    c.commit()

    return {
        "mft_records": 0, "valid_records": 0, "deleted_files": 0, "carved": len(carved), "recovered_from_mft": 0,
        "fragments": 0, "indicators": len(res["indicators"]),
        "anti_forensic_score": 10,
        "ransomware_score": 80 if any("RANSOM" in i["rule_id"] for i in res["indicators"]) else 20,
        "ransomware_score_components": {"archive_files": len(res["items"]), "encrypted_files": sum(1 for i in res["indicators"] if "ENCRYPTED" in i["rule_id"])},
        "timeline_events": len(res["timeline_events"]), "event_log_events": 0, "usn_records": 0, "usn_gaps": 0,
        "archive_files_count": len(res["items"]),
        "warnings": warnings,
    }


# -------------------------------------------------------------------------
# 4. Individual File Analysis
# -------------------------------------------------------------------------
def _analyze_single_file(c, run_id, case_id, eid, path, orig_name, rdir, timed, stage, model_version, warnings):
    stage("file_inspection", 0.30)
    with timed("file_inspection"):
        res = single_file.analyze_file(path, orig_name)

    stage("ml_block_classify", 0.60)
    nfrag = 0
    with timed("ml_classify"):
        if model_version:
            with open(path, "rb") as f:
                blks = []
                while True:
                    b = f.read(4096)
                    if not b or len(b) < 4096:
                        break
                    blks.append(b)
                    if len(blks) >= 200:
                        break
            if blks:
                _, preds = classifier.predict_blocks(blks, model_version)
                for i, p in enumerate(preds):
                    if p["label"] != "empty":
                        _flush(c, run_id, eid, {"label": p["label"], "start": i * 4096, "end": (i + 1) * 4096, "n": 1, "confs": [p["confidence"]], "top3": p["top3"], "rule": p["rule"], "h": hashlib.sha256(blks[i])}, model_version)
                        nfrag += 1

    stage("store_file_indicators", 0.85)
    with timed("indicators"):
        for ind in res["indicators"]:
            c.execute("INSERT INTO indicators(run_id,evidence_id,technique,rule_id,source,reason,severity,confidence,record_no,offset,path,event_time,features,benign_explanations) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (run_id, eid, ind["technique"], ind["rule_id"], ind["source"], ind["reason"], ind["severity"], ind["confidence"], None, 0, ind["path"], ind["event_time"],
                       json.dumps(ind["features"], default=str), ind["benign_explanations"]))
        if res["timeline_events"]:
            c.executemany("INSERT INTO timeline_events(run_id,case_id,evidence_id,time_utc,source,event_type,category,description,ref,reliable,anomaly,anomaly_reason,record_no) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          [(run_id, case_id, eid, ev["time_utc"], ev["source"], ev["event_type"], ev["category"], ev["description"], ev["ref"], int(ev["reliable"]), ev["anomaly"], ev["anomaly_reason"], None) for ev in res["timeline_events"]])
    c.commit()

    meta = res["metadata"]
    return {
        "mft_records": 0, "valid_records": 0, "deleted_files": 0, "carved": 1, "recovered_from_mft": 0,
        "fragments": nfrag, "indicators": len(res["indicators"]),
        "anti_forensic_score": 70 if any("MISMATCH" in i["rule_id"] for i in res["indicators"]) else 10,
        "ransomware_score": 85 if any("RANSOM" in i["rule_id"] for i in res["indicators"]) else 15,
        "ransomware_score_components": {"file_entropy": meta["entropy"], "true_type": meta["true_type"]},
        "timeline_events": len(res["timeline_events"]), "event_log_events": 0, "usn_records": 0, "usn_gaps": 0,
        "file_true_type": meta["true_type"], "file_entropy": meta["entropy"],
        "warnings": warnings,
    }


# -------------------------------------------------------------------------
# 5. Event Log Analysis
# -------------------------------------------------------------------------
def _analyze_event_log(c, run_id, case_id, eid, path, orig_name, tz, timed, stage, warnings):
    stage("log_parse", 0.40)
    with timed("log_parse"):
        with open(path, "rb") as f:
            data = f.read()
        events, w = parse_events(data, orig_name, tz)
        warnings += w

    stage("log_timeline", 0.80)
    indicators = []
    with timed("timeline"):
        for ev in events:
            # Check for Event ID 1102 (The audit log was cleared)
            desc = ev.get("description", "")
            if "1102" in str(ev.get("event_type", "")) or "cleared" in desc.lower():
                indicators.append({
                    "technique": "log_clearing",
                    "rule_id": "EVT_LOG_CLEARED_1102",
                    "source": "event_log",
                    "severity": "critical",
                    "confidence": 0.99,
                    "reason": f"Audit/Event log clearance event detected: {desc[:150]}",
                    "event_time": ev["time_utc"],
                    "path": orig_name,
                    "features": ev,
                    "benign_explanations": "System administrator maintenance or policy change.",
                })
        for ind in indicators:
            c.execute("INSERT INTO indicators(run_id,evidence_id,technique,rule_id,source,reason,severity,confidence,record_no,offset,path,event_time,features,benign_explanations) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (run_id, eid, ind["technique"], ind["rule_id"], ind["source"], ind["reason"], ind["severity"], ind["confidence"], None, None, ind["path"], ind["event_time"],
                       json.dumps(ind["features"], default=str), ind["benign_explanations"]))
        c.executemany("INSERT INTO timeline_events(run_id,case_id,evidence_id,time_utc,source,event_type,category,description,ref,reliable,anomaly,anomaly_reason,record_no) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      [(run_id, case_id, eid, ev["time_utc"], "event_log", ev["event_type"], "logs", ev["description"], orig_name, 1, 1 if "cleared" in ev["description"].lower() else 0, "Log cleared" if "cleared" in ev["description"].lower() else None, None) for ev in events])
    c.commit()

    return {
        "mft_records": 0, "valid_records": 0, "deleted_files": 0, "carved": 0, "recovered_from_mft": 0,
        "fragments": 0, "indicators": len(indicators),
        "anti_forensic_score": 85 if indicators else 10,
        "ransomware_score": 30,
        "ransomware_score_components": {"cleared_logs": len(indicators)},
        "timeline_events": len(events), "event_log_events": len(events), "usn_records": 0, "usn_gaps": 0,
        "warnings": warnings,
    }


# -------------------------------------------------------------------------
# 6. USN Journal Analysis
# -------------------------------------------------------------------------
def _analyze_usn_journal(c, run_id, case_id, eid, path, timed, stage, warnings):
    stage("usn_parse", 0.40)
    with timed("usn_parse"):
        with open(path, "rb") as f:
            data = f.read()
        recs, gaps = parse_usn(data)

    stage("usn_timeline", 0.80)
    indicators = []
    with timed("timeline"):
        if gaps:
            indicators.append({
                "technique": "usn_journal_gap_truncation",
                "rule_id": "USN_GAP_DETECTED",
                "source": "usn_journal",
                "severity": "high",
                "confidence": 0.90,
                "reason": f"USN journal contains {len(gaps)} sequence gaps (evidence of selective record deletion or journal truncation)",
                "event_time": recs[0]["time_utc"] if recs else None,
                "path": "$UsnJrnl",
                "features": {"gaps_count": len(gaps)},
                "benign_explanations": "Volume resize or standard journal wrap-around under high I/O.",
            })
        for ind in indicators:
            c.execute("INSERT INTO indicators(run_id,evidence_id,technique,rule_id,source,reason,severity,confidence,record_no,offset,path,event_time,features,benign_explanations) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (run_id, eid, ind["technique"], ind["rule_id"], ind["source"], ind["reason"], ind["severity"], ind["confidence"], None, None, ind["path"], ind["event_time"],
                       json.dumps(ind["features"], default=str), ind["benign_explanations"]))
        c.executemany("INSERT INTO timeline_events(run_id,case_id,evidence_id,time_utc,source,event_type,category,description,ref,reliable,anomaly,anomaly_reason,record_no) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      [(run_id, case_id, eid, r["time_utc"], "usn_journal", "usn_change", "filesystem", f"USN #{r['usn']} on {r['name']} ({', '.join(r['reasons'])})", f"ref {r['file_ref']}", 1, 0, None, None) for r in recs[:2000]])
    c.commit()

    return {
        "mft_records": 0, "valid_records": 0, "deleted_files": 0, "carved": 0, "recovered_from_mft": 0,
        "fragments": 0, "indicators": len(indicators),
        "anti_forensic_score": 75 if gaps else 10,
        "ransomware_score": 25,
        "ransomware_score_components": {"usn_gaps": len(gaps)},
        "timeline_events": min(len(recs), 2000), "event_log_events": 0, "usn_records": len(recs), "usn_gaps": len(gaps),
        "warnings": warnings,
    }


# -------------------------------------------------------------------------
# 7. Forensic Disk Image Analysis (NTFS MFT + Carving + Correlate)
# -------------------------------------------------------------------------
def _analyze_disk_image(c, run_id, case_id, eid, path, rdir, params, timed, stage, model_version, ev, warnings):
    stage("ntfs_parse", 0.08)
    with timed("ntfs_parse"):
        img = NTFSImage(path)
        entries = img.load_mft()
        live_n = sum(1 for e in entries if e.slot_state == "record")
        for e in entries:
            e.sig = None

    rows = []
    with timed("mft_hash_signature"):
        for e in entries:
            digest = sig = None
            if e.slot_state == "record" and e.has_data and not e.is_dir and e.record_no >= 16:
                data = img.read_data(e, 8 << 20)
                sig = sniff(data[:16])
                if data and (e.real_size <= (8 << 20)):
                    digest = hashlib.sha256(data).hexdigest()
            e.sig = sig
            rows.append((run_id, eid, e.record_no, e.offset, e.path, e.name if e.slot_state == "record" else None, int(e.in_use), int(e.is_dir), e.slot_state, e.real_size,
                         *e.si, *e.fn, int(e.resident), json.dumps(e.runs), digest, sig))
    c.executemany("INSERT INTO mft_entries(run_id,evidence_id,record_no,offset,path,name,in_use,is_dir,slot_state,size,si_c,si_m,si_mft,si_a,fn_c,fn_m,fn_mft,fn_a,resident,runs,content_sha256,signature) VALUES(" + ",".join("?" * 22) + ")", rows)
    c.commit()

    # companion evidence (same case)
    stage("companion_evidence", 0.15)
    events, usn_recs, usn_gaps = [], [], []
    with timed("companion"):
        for comp in db.rows(c, "SELECT * FROM evidence WHERE case_id=? AND kind IN ('event_log','usn_journal')", (case_id,)):
            try:
                if comp["kind"] == "event_log":
                    evs, w = parse_events(open(comp["working_path"], "rb").read(), comp["original_name"], comp["source_timezone"] or "UTC")
                    events += evs
                    warnings += w
                else:
                    r_, g_ = parse_usn(open(comp["working_path"], "rb").read())
                    usn_recs += r_
                    usn_gaps += g_
            except Exception as ex:
                warnings.append("companion %s (%s): %s" % (comp["original_name"], comp["kind"], ex))
    events.sort(key=lambda e: e["time_utc"])

    # allocation bitmap
    total_clusters = img.size // img.cluster_size
    alloc = bytearray(total_clusters + 1)
    for e in entries:
        if e.slot_state == "record" and e.in_use:
            for lcn, ln in e.runs:
                if lcn is not None:
                    for k in range(lcn, min(lcn + ln, total_clusters)):
                        alloc[k] = 1
    mft_lcn_end = img.mft_lcn + max(1, (len(entries) * img.record_size) // img.cluster_size)
    for k in range(0, min(mft_lcn_end, total_clusters)):
        alloc[k] = 1

    def overlaps_alloc(off, ln):
        a, b = (off - img.offset) // img.cluster_size, (off - img.offset + ln - 1) // img.cluster_size
        return any(alloc[k] for k in range(max(a, 0), min(b, total_clusters) + 1)) if ln else False

    # carving
    stage("file_carving", 0.25)
    carved = []
    with timed("carving"):
        for f in carver.carve_stream(path, include_data=True):
            fp = os.path.join(rdir, "carved_%010d.%s" % (f["offset"], f["ext"]))
            with open(fp, "wb") as o:
                o.write(f["data"])
            ok = _sha256(fp) == f["sha256"]
            mid = f["data"][len(f["data"]) // 2: len(f["data"]) // 2 + 4096] if f["length"] > 8192 else None
            lab = conf = None
            if mid and len(mid) == 4096 and model_version:
                _, r = classifier.predict_blocks([mid], model_version)
                lab, conf = r[0]["label"], r[0]["confidence"]
            carved.append((run_id, eid, "signature_carving", f["kind"], f["offset"], f["length"], f["sha256"], f["status"], f["note"], None, None,
                           int(overlaps_alloc(f["offset"], f["length"])), fp, lab, conf, int(ok)))

    # MFT-based recovery of deleted files
    stage("deleted_file_recovery", 0.4)
    with timed("mft_recovery"):
        for e in entries:
            if e.slot_state != "record" or e.in_use or e.is_dir or e.record_no < 16 or not e.has_data or e.real_size == 0:
                continue
            data = img.read_data(e)
            kind = sniff(data[:16])
            if kind and kind != "pe":
                status, note = validate(kind, data)
            elif kind == "pe":
                status, note = "valid", "PE signature present"
            else:
                status, note = "unvalidated", "no known signature at start (wiped, overwritten, text or unknown type)"
            if data and data.count(data[:1]) == len(data):
                status, note = "wiped", "all bytes identical (%s); content destroyed" % ("0x00" if data[0] == 0 else hex(data[0]))
            fp = os.path.join(rdir, "mft_%d_%s" % (e.record_no, "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in e.name)))
            with open(fp, "wb") as o:
                o.write(data)
            ext_off = img.file_extents(e)[0][0] if e.runs and e.runs[0][0] is not None else None
            lab = conf = None
            if len(data) >= 8192 and model_version and status != "wiped":
                _, r = classifier.predict_blocks([data[4096:8192]], model_version)
                lab, conf = r[0]["label"], r[0]["confidence"]
            carved.append((run_id, eid, "mft_deleted_recovery", kind or "unknown", ext_off, len(data), hashlib.sha256(data).hexdigest(), status, note, e.record_no, e.name,
                           0, fp, lab, conf, 1))
    c.executemany("INSERT INTO carved_files(run_id,evidence_id,method,kind,offset,length,sha256,status,note,record_no,original_name,in_allocated_space,recovered_path,ml_label,ml_confidence,hash_verified) VALUES(" + ",".join("?" * 16) + ")", carved)
    c.commit()

    # fragment classification of unallocated space
    stage("fragment_classification", 0.55)
    nfrag = 0
    max_blocks = int(params.get("max_blocks", 60000))
    with timed("fragment_classification"):
        cs = img.cluster_size
        groups, blocks_done, truncated = [], 0, False
        k = 0
        while k < total_clusters:
            if alloc[k]:
                k += 1
                continue
            j = k
            while j < total_clusters and not alloc[j]:
                j += 1
            groups.append((k, j))
            k = j
        for a, b in groups:
            if blocks_done >= max_blocks:
                truncated = True
                break
            n = min(b - a, max_blocks - blocks_done)
            buf = img.read_at(img.cluster_offset(a), n * cs)
            blks = [buf[i * cs:(i + 1) * cs] for i in range(n)]
            blks = [x for x in blks if len(x) == cs]
            if not model_version:
                break
            _, preds = classifier.predict_blocks(blks, model_version, params.get("unknown_threshold"))
            blocks_done += n
            cur = None
            for i, p in enumerate(preds):
                if p["label"] == "empty":
                    if cur:
                        _flush(c, run_id, eid, cur, model_version); nfrag += 1; cur = None
                    continue
                off = img.cluster_offset(a + i)
                if cur and cur["label"] == p["label"] and cur["end"] == off:
                    cur["end"] += cs; cur["n"] += 1; cur["confs"].append(p["confidence"]); cur["top3"] = p["top3"]
                    cur["rule"] = p["rule"]; cur["h"].update(blks[i])
                else:
                    if cur:
                        _flush(c, run_id, eid, cur, model_version); nfrag += 1
                    cur = {"label": p["label"], "start": off, "end": off + cs, "n": 1, "confs": [p["confidence"]], "top3": p["top3"], "rule": p["rule"], "h": hashlib.sha256(blks[i])}
            if cur:
                _flush(c, run_id, eid, cur, model_version); nfrag += 1
        if truncated:
            warnings.append("Fragment classification truncated at %d blocks (max_blocks)." % max_blocks)
        if not model_version:
            warnings.append("No trained ML model available: fragment classification skipped. Run `python -m ml.train`.")
    c.commit()

    # indicators
    stage("anti_forensic_detection", 0.75)
    ref_time = ev["reference_time"] or ev["acquired_at"]
    with timed("anti_forensics"):
        inds = af.detect_all(entries, img.read_data, events, usn_recs, usn_gaps, ref_time)
        for i in inds:
            cur = c.execute("INSERT INTO indicators(run_id,evidence_id,technique,rule_id,source,reason,severity,confidence,record_no,offset,path,event_time,features,benign_explanations) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (run_id, eid, i["technique"], i["rule_id"], i["source"], i["reason"], i["severity"], i["confidence"], i["record_no"], i["offset"], i["path"], i["event_time"],
                             json.dumps(i["features"], default=str), i["benign_explanations"]))
            i["id"] = cur.lastrowid
        score = af.anti_forensic_score(inds)
    c.commit()

    stage("ransomware_correlation", 0.85)
    with timed("ransomware"):
        rwres = rw.analyze(entries, img.read_data, events)
        for a in rwres["artifacts"]:
            c.execute("INSERT INTO rw_artifacts(run_id,evidence_id,akey,type,label,time_utc,confidence,evidence_text,record_no,path,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (run_id, eid, a["key"], a["type"], a["label"], a["time"], a["confidence"], a["evidence"], a["record_no"], a["path"],
                       json.dumps({k: v for k, v in a.items() if k not in ("key", "type", "label", "time", "confidence", "evidence", "record_no", "path", "review_status")}, default=str)))
        for e_ in rwres["edges"]:
            c.execute("INSERT INTO rw_edges(run_id,src,dst,relation,evidence_text,score) VALUES(?,?,?,?,?,?)", (run_id, e_["src"], e_["dst"], e_["relation"], e_["evidence"], e_["score"]))
    c.commit()

    stage("timeline", 0.93)
    with timed("timeline"):
        stomped = {i["record_no"] for i in inds if i["technique"] == "timestamp_manipulation" and i["confidence"] >= 0.5 and i["record_no"] is not None}
        tlev = tl.build(entries, events, usn_recs, inds, rwres, None, stomped)
        c.executemany("INSERT INTO timeline_events(run_id,case_id,evidence_id,time_utc,source,event_type,category,description,ref,reliable,anomaly,anomaly_reason,record_no) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      [(run_id, case_id, eid, e["time_utc"], e["source"], e["event_type"], e["category"], e["description"], e["ref"], int(e["reliable"]), e["anomaly"], e["anomaly_reason"], e.get("record_no")) for e in tlev])
    c.commit()
    img.close()

    return {
        "mft_records": len(entries), "valid_records": live_n, "deleted_files": sum(1 for e in entries if e.slot_state == "record" and not e.in_use and not e.is_dir and e.record_no >= 16),
        "carved": sum(1 for x in carved if x[2] == "signature_carving"), "recovered_from_mft": sum(1 for x in carved if x[2] == "mft_deleted_recovery"),
        "fragments": nfrag, "indicators": len(inds), "anti_forensic_score": score, "ransomware_score": rwres["score"], "ransomware_score_components": rwres["score_components"],
        "timeline_events": len(tlev), "event_log_events": len(events), "usn_records": len(usn_recs), "usn_gaps": len(usn_gaps),
        "model_version": model_version, "warnings": warnings,
    }
