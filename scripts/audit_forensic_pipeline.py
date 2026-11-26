"""Comprehensive Forensic Engine Implementation Audit & Ground Truth Benchmark.
Audits the complete forensic processing pipeline against synthetic_seed1 with known ground truth.
Measures execution time, memory usage, evidence integrity, recovery statistics, and anti-forensics.
"""
import os, sys, json, time, hashlib, tempfile, tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from forensic_engine.ntfs import NTFSImage
from forensic_engine.usn import parse_usn, parse_events
from forensic_engine import carver, anti_forensics as af, ransomware as rw, timeline as tl
from ml import classifier
from backend.services import reports
from backend import db, config

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def run_audit():
    tracemalloc.start()
    t_start = time.time()
    
    img_path = os.path.abspath("sample_data/synthetic_seed1/synthetic_seed1.img")
    usn_path = os.path.abspath("sample_data/synthetic_seed1/synthetic_seed1.usn.bin")
    evt_path = os.path.abspath("sample_data/synthetic_seed1/synthetic_seed1.events.json")
    truth_path = os.path.abspath("sample_data/synthetic_seed1/synthetic_seed1.truth.json")
    
    print("=" * 80)
    print("BITLOOM FORENSIC INVESTIGATION SYSTEM - IMPLEMENTATION AUDIT")
    print("=" * 80)
    print(f"Target Evidence Image:   {img_path}")
    print(f"Image Size:              {os.path.getsize(img_path):,} bytes ({os.path.getsize(img_path)/(1024*1024):.2f} MB)")
    
    # 1. Evidence Integrity & Chain of Custody Pre-Check
    initial_hash = sha256_file(img_path)
    print(f"Initial SHA-256:         {initial_hash}")
    
    # Load Ground Truth
    with open(truth_path) as f:
        truth = json.load(f)
    print(f"Ground Truth Document:   {truth_path}")
    print(f"Ground Truth Files:      {len(truth.get('files', []))}")
    print(f"Ground Truth Encrypted:  {len(truth.get('encrypted', []))}")
    print(f"Ground Truth Timestomps: {len(truth.get('timestomp', []))}")
    print(f"Ground Truth Wiped:      {len(truth.get('wiped', []))}")
    print(f"Log Cleared Flag:        {truth.get('log_cleared_flag')}")
    print(f"USN Gap Flag:            {truth.get('usn_gap')}")
    print("-" * 80)
    
    # 2. NTFS & Filesystem Parsing
    print("[1/7] Parsing NTFS Boot Sector and Master File Table ($MFT)...")
    t0 = time.time()
    img = NTFSImage(img_path)
    entries = img.load_mft()
    t_mft = time.time() - t0
    
    live_records = [e for e in entries if e.slot_state == "record"]
    allocated_files = [e for e in live_records if e.in_use and not e.is_dir and e.record_no >= 16]
    deleted_files = [e for e in live_records if not e.in_use and not e.is_dir and e.record_no >= 16]
    directories = [e for e in live_records if e.is_dir]
    
    print(f"  Cluster Size:          {img.cluster_size} bytes")
    print(f"  Record Size:           {img.record_size} bytes")
    print(f"  MFT Cluster Offset:    LCN {img.mft_lcn} (byte offset 0x{img.cluster_offset(img.mft_lcn):X})")
    print(f"  Total MFT Records:     {len(entries)} (parsed in {t_mft:.3f}s)")
    print(f"  Allocated Files:       {len(allocated_files)}")
    print(f"  Deleted Files:         {len(deleted_files)}")
    print(f"  Directories:           {len(directories)}")
    
    # 3. Companion Evidence Parsing (USN Journal & Event Logs)
    print("\n[2/7] Parsing Companion Evidence (USN Change Journal & Windows Events)...")
    t0 = time.time()
    usn_recs, usn_gaps = parse_usn(open(usn_path, "rb").read())
    events, evt_warn = parse_events(open(evt_path, "rb").read(), "synthetic_seed1.events.json")
    t_comp = time.time() - t0
    print(f"  USN Records Parsed:    {len(usn_recs)}")
    print(f"  USN Gaps Detected:     {len(usn_gaps)}")
    print(f"  Event Log Events:      {len(events)} (parsed in {t_comp:.3f}s)")
    
    # 4. Deleted File Recovery & Ground Truth Verification
    print("\n[3/7] Recovering Deleted Files and Comparing with Ground Truth...")
    t0 = time.time()
    out_dir = tempfile.mkdtemp(prefix="fx_audit_rec_")
    mft_by_rec = {e.record_no: e for e in entries if e.slot_state == "record"}
    
    recovered_count = 0
    intact_hash_match = 0
    wiped_correctly_detected = 0
    
    gt_deleted = [f for f in truth["files"] if f.get("deleted")]
    for f in gt_deleted:
        rec_no = f["record_no"]
        if rec_no in mft_by_rec:
            e = mft_by_rec[rec_no]
            data = img.read_data(e)
            data_hash = hashlib.sha256(data).hexdigest()
            is_wiped = data and data.count(data[:1]) == len(data)
            
            if f.get("wipe_mode") == "zeroed" or f.get("wipe_mode") == "random":
                if is_wiped:
                    wiped_correctly_detected += 1
            else:
                if data_hash == f.get("sha256"):
                    intact_hash_match += 1
            recovered_count += 1
            
    t_rec = time.time() - t0
    print(f"  Ground Truth Deleted:  {len(gt_deleted)}")
    print(f"  MFT Identified:        {recovered_count}")
    print(f"  Intact Hash Matches:   {intact_hash_match} (exact bit-stream hash match with ground truth)")
    print(f"  Wiped Records Flagged: {wiped_correctly_detected} (detected zeroed/wiped content)")
    print(f"  Recovery Rate:         {intact_hash_match / max(len(gt_deleted) - wiped_correctly_detected, 1):.1%} of intact deleted files")
    
    # 5. Raw Signature Carving from Disk Image
    print("\n[4/7] Raw Signature Carving from Disk Image...")
    t0 = time.time()
    carved_items = list(carver.carve_stream(img_path))
    t_carve = time.time() - t0
    kinds = {}
    valid_count = 0
    for c in carved_items:
        kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
        if c["status"] == "valid":
            valid_count += 1
    print(f"  Carved File Objects:   {len(carved_items)} in {t_carve:.3f}s")
    print(f"  Carved Valid Headers:  {valid_count}")
    print(f"  Carved by Type:        {kinds}")
    
    # 6. ML Fragment Classification
    print("\n[5/7] Machine Learning Fragment Classification (Active Model)...")
    t0 = time.time()
    ver, active_model = classifier.load()
    total_clusters = img.size // img.cluster_size
    
    # Build allocation bitmap
    alloc = bytearray(total_clusters + 1)
    for e in entries:
        if e.slot_state == "record" and e.in_use:
            for lcn, ln in e.runs:
                if lcn is not None:
                    for k in range(lcn, min(lcn + ln, total_clusters)):
                        alloc[k] = 1
                        
    unalloc_clusters = [k for k in range(total_clusters) if not alloc[k]]
    sample_clusters = unalloc_clusters[:50] # Sample 50 clusters
    blocks = [img.read_at(img.cluster_offset(k), img.cluster_size) for k in sample_clusters]
    v_ret, preds = classifier.predict_blocks(blocks, ver)
    t_ml = time.time() - t0
    
    pred_classes = {}
    for p in preds:
        pred_classes[p["label"]] = pred_classes.get(p["label"], 0) + 1
        
    print(f"  Model Version Used:    {ver}")
    print(f"  Unallocated Clusters:  {len(unalloc_clusters)} / {total_clusters}")
    print(f"  Blocks Evaluated:      {len(blocks)} (sampled, {t_ml:.3f}s)")
    print(f"  Prediction Summary:    {pred_classes}")
    
    # 7. Anti-Forensic Detection & Ransomware Correlation
    print("\n[6/7] Anti-Forensic Indicator Rules & Ransomware Artifact Correlation...")
    t0 = time.time()
    ref_time = truth["acquired_utc"]
    inds = af.detect_all(entries, img.read_data, events, usn_recs, usn_gaps, ref_time)
    rw_res = rw.analyze(entries, img.read_data, events)
    af_score = af.anti_forensic_score(inds)
    t_af = time.time() - t0
    
    by_tech = {}
    for i in inds:
        by_tech[i["technique"]] = by_tech.get(i["technique"], 0) + 1
        
    print(f"  Anti-Forensic Score:   {af_score} / 100")
    print(f"  Indicators Found:      {len(inds)} (evaluated in {t_af:.3f}s)")
    print(f"  Indicators by Tech:    {by_tech}")
    print(f"  Ransomware Score:      {rw_res['score']} / 100")
    print(f"  Ransomware Artifacts:  {len(rw_res['artifacts'])}")
    print(f"  Ransomware Graph Edges:{len(rw_res['edges'])}")
    
    # 8. Post-Processing Evidence Immutability Verification
    final_hash = sha256_file(img_path)
    print("\n[7/7] Post-Processing Evidence Immutability Verification...")
    print(f"  Post-Analysis SHA-256: {final_hash}")
    integrity_ok = initial_hash == final_hash
    print(f"  Integrity Verified:    {'PASS (Bit-stream 100% Identical)' if integrity_ok else 'FAIL (EVIDENCE ALTERED!)'}")
    
    img.close()
    
    current_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    total_time = time.time() - t_start
    
    print("\n" + "=" * 80)
    print("AUDIT EXECUTION METRICS & RESOURCE USAGE")
    print("=" * 80)
    print(f"Total Execution Time:    {total_time:.2f} seconds")
    print(f"Peak Python Memory:      {peak_mem / (1024 * 1024):.2f} MB")
    print(f"Current Heap Usage:      {current_mem / (1024 * 1024):.2f} MB")
    print("=" * 80)
    
    results = {
        "integrity_verified": integrity_ok,
        "initial_sha256": initial_hash,
        "final_sha256": final_hash,
        "mft_records": len(entries),
        "allocated_files": len(allocated_files),
        "deleted_files": len(deleted_files),
        "gt_deleted": len(gt_deleted),
        "intact_recovered": intact_hash_match,
        "wiped_detected": wiped_correctly_detected,
        "carved_files": len(carved_items),
        "anti_forensic_score": af_score,
        "indicators_count": len(inds),
        "indicators_by_tech": by_tech,
        "ransomware_score": rw_res["score"],
        "ransomware_artifacts": len(rw_res["artifacts"]),
        "ransomware_edges": len(rw_res["edges"]),
        "total_time_seconds": round(total_time, 2),
        "peak_mem_mb": round(peak_mem / (1024 * 1024), 2)
    }
    
    with open("data/audit_results.json", "w") as fp:
        json.dump(results, fp, indent=2)
    print("Audit results exported to data/audit_results.json")

if __name__ == "__main__":
    run_audit()
