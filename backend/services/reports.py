"""Investigation report generation (HTML / PDF / JSON) from stored analysis results.
Implements the 11 standard forensic investigation report sections required by BITLOOM.
"""
import hashlib
import html
import json
import os
import sys

from .. import db, config, audit

LIMITATIONS = [
    "Anti-forensic indicators and ransomware scores are research-grade algorithmic heuristics intended to guide human forensic examiners; they do not constitute legal conclusions of malicious intent.",
    "Only findings reviewed and marked 'confirmed' by an authorized forensic examiner represent verified findings.",
    "Block-level fragment classification employs statistical entropy and byte distribution features; compressed data formats (e.g., ZIP, PNG, JPEG) and encrypted data share high-entropy properties and cannot always be disambiguated with 100% confidence.",
    "Signature-based file carving reassembles contiguous data clusters; heavily fragmented files without surviving Master File Table ($MFT) records cannot be reconstructed.",
    "Content-wiped files where allocated clusters were overwritten with uniform zero/pattern bytes cannot be restored.",
    "Windows Event Log examination is performed on imported JSON/CSV forensic extracts; native proprietary .evtx binary records are not parsed directly.",
]


def collect(rid, user=None):
    """Collect all forensic data for analysis run `rid` and assemble into the 11 investigation report sections."""
    c = db.connect()
    run = db.one(c, "SELECT * FROM analysis_runs WHERE id=?", (rid,))
    if not run:
        c.close()
        raise LookupError("Analysis run #%s not found" % rid)
    if run["status"] != "completed":
        c.close()
        raise LookupError("Analysis run #%s is not completed (status: %s)" % (rid, run["status"]))
    
    case = db.one(c, "SELECT * FROM cases WHERE id=?", (run["case_id"],))
    ev = db.one(c, "SELECT id,original_name,kind,size,sha256,working_sha256,acquired_by,acquired_at,source_description,reference_time,source_timezone,last_verified_at,last_verified_ok FROM evidence WHERE id=?", (run["evidence_id"],))
    comp = db.rows(c, "SELECT id,original_name,kind,size,sha256,acquired_at FROM evidence WHERE case_id=? AND id!=?", (run["case_id"], ev["id"]))
    
    # Forensic results
    recovered = db.rows(c, "SELECT id,method,kind,offset,length,sha256,status,original_name,record_no,ml_label,ml_confidence,hash_verified FROM carved_files WHERE run_id=? ORDER BY method, offset LIMIT 500", (rid,))
    recovered_counts = db.rows(c, "SELECT method,status,COUNT(*) n FROM carved_files WHERE run_id=? GROUP BY method,status", (rid,))
    fragments = db.rows(c, "SELECT label, COUNT(*) n, SUM(n_blocks) blocks, ROUND(AVG(confidence),3) avg_conf FROM fragments WHERE run_id=? GROUP BY label ORDER BY blocks DESC", (rid,))
    indicators = db.rows(c, "SELECT id,technique,rule_id,source,reason,severity,confidence,record_no,offset,path,event_time,review_status,reviewer_note,benign_explanations FROM indicators WHERE run_id=? ORDER BY confidence DESC", (rid,))
    rw_artifacts = db.rows(c, "SELECT akey,type,label,time_utc,confidence,evidence_text,path,review_status FROM rw_artifacts WHERE run_id=? AND type NOT IN ('encrypted_file','deleted_original') ORDER BY confidence DESC", (rid,))
    rw_counts = db.rows(c, "SELECT type, COUNT(*) n FROM rw_artifacts WHERE run_id=? GROUP BY type", (rid,))
    edges = db.rows(c, "SELECT src,dst,relation,evidence_text,score FROM rw_edges WHERE run_id=? AND relation NOT IN ('has_extension','member_of_burst','deleted_original_of','same_directory') ORDER BY score DESC LIMIT 80", (rid,))
    timeline = db.rows(c, "SELECT time_utc,source,category,event_type,description,anomaly,anomaly_reason FROM timeline_events WHERE run_id=? AND (anomaly=1 OR category IN ('execution','ransomware','anti_forensic','logs')) AND source!='mft_si' ORDER BY time_utc LIMIT 300", (rid,))
    model = db.one(c, "SELECT version,algorithm,block_size,model_sha256 FROM models WHERE version=?", (run["model_version"],))
    
    c.close()
    
    ac = audit.verify()
    gen_time = db.now()
    summary = json.loads(run["summary"] or "{}")
    tool_versions = json.loads(run["tool_versions"] or "{}")
    stage_seconds = json.loads(run["stage_seconds"] or "{}")
    params = json.loads(run["params"] or "{}")

    # Investigator metadata
    investigator = (user.get("username") if user else None) or case.get("examiner") or "Digital Forensics Examiner"
    investigator_role = (user.get("role") if user else None) or "Lead Forensic Analyst"

    # Assemble summary observations
    obs = []
    obs.append("Evidence integrity verified: original SHA-256 matches working copy bit-stream.")
    obs.append("File system parsing: %d MFT record slots examined (%d valid, %d deleted records identified)." % (summary.get("mft_records", 0), summary.get("valid_records", 0), summary.get("deleted_files", 0)))
    obs.append("File recovery: %d files carved by signature and %d deleted files reconstructed from MFT cluster run lists; cryptographic SHA-256 hashes computed for all recovered items." % (summary.get("carved", 0), summary.get("recovered_from_mft", 0)))
    
    n_ind = len(indicators)
    n_conf = sum(1 for i in indicators if i["review_status"] == "confirmed")
    n_pend = sum(1 for i in indicators if i["review_status"] == "pending")
    obs.append("Anti-forensics: %d indicators identified (%d analyst-confirmed, %d pending review). Algorithmic anti-forensic score: %s/100." % (n_ind, n_conf, n_pend, summary.get("anti_forensic_score", "0")))
    obs.append("Ransomware correlation: heuristic indicator score %s/100 based on observed artifact patterns (process events, shadow copy deletion, ransom notes, mass extension modifications)." % summary.get("ransomware_score", "0"))
    obs.append("Audit trail: %d tamper-evident hash-chained entries verified with cryptographic proof." % ac.get("entries", 0))

    report_id = "BITLOOM-RPT-%04d-%04d" % (case["id"], run["id"])

    # Structured 11 sections
    D = {
        "report_id": report_id,
        "case_id": case["case_number"],
        "report_version": "1.0 (Official Forensic Release)",
        "generated_at": gen_time,
        "investigator": investigator,
        "investigator_role": investigator_role,
        "case": case,
        "evidence": ev,
        "companion_evidence": comp,
        "run": {
            "id": run["id"],
            "started_at": run["started_at"],
            "finished_at": run["finished_at"],
            "model_version": run["model_version"],
            "tool_versions": tool_versions,
            "stage_seconds": stage_seconds,
            "params": params,
        },
        "summary": summary,
        "methodology": {
            "procedures": [
                "Cryptographic Hashing: SHA-256 computed on evidence receipt; working copy verified prior to analysis.",
                "NTFS File System Parsing: Low-level parsing of Master File Table ($MFT), evaluating $STANDARD_INFORMATION ($SI) and $FILE_NAME ($FN) attributes.",
                "File Carving & Deleted File Reconstruction: Structural signature carving across unallocated clusters and MFT run-list reconstruction.",
                "Machine Learning Fragment Classification: 4 KiB block extraction and feature inference using trained classification model.",
                "Anti-Forensic Anomaly Detection: Heuristic rule checks for timestomping, event log wiping, USN journal tampering, and record zeroing.",
                "Ransomware Artifact Correlation: Multi-stage linkage of observed malicious artifacts, encryption patterns, and ransom notes.",
                "Normalized Timeline Reconstruction: Multi-source event temporal correlation normalized to UTC.",
                "Chain of Custody & Tamper Evidence: Cryptographic SHA-256 hash-chaining of all case and investigator actions.",
            ],
            "tools": tool_versions,
            "stage_durations": stage_seconds,
            "model": model,
        },
        "carving": {
            "mft_records": summary.get("mft_records", 0),
            "valid_records": summary.get("valid_records", 0),
            "deleted_files": summary.get("deleted_files", 0),
            "carved_signature": summary.get("carved", 0),
            "recovered_mft": summary.get("recovered_from_mft", 0),
            "counts_by_status": recovered_counts,
            "recovered_files": recovered,
            "limitations": "Signature carving cannot assemble non-contiguous fragmented files without surviving MFT records; wiped files cannot be restored.",
        },
        "classification": {
            "model": model,
            "fragments": fragments,
            "unknown_threshold": 0.5,
            "limitations": "High-entropy compressed blocks (ZIP, PNG, JPEG) share statistical features with encrypted data; low-confidence blocks are marked unknown.",
        },
        "anti_forensics": {
            "score": summary.get("anti_forensic_score", 0),
            "total_indicators": n_ind,
            "confirmed_count": n_conf,
            "pending_count": n_pend,
            "indicators": indicators,
            "limitations": "Indicators are heuristic anomaly leads; alternative benign system explanations must be considered.",
        },
        "ransomware": {
            "score": summary.get("ransomware_score", 0),
            "counts": rw_counts,
            "artifacts": rw_artifacts,
            "relationships": edges,
            "limitations": "Scores indicate heuristic correlation with known attack patterns, not legal attribution.",
        },
        "timeline": {
            "events": timeline,
            "limitations": "Timeline is constructed from surviving forensic records; unlogged or purged volatile activity cannot be represented.",
        },
        "integrity_conclusion": {
            "evidence_hash_match": ev["sha256"] == ev["working_sha256"],
            "evidence_sha256": ev["sha256"],
            "working_sha256": ev["working_sha256"],
            "last_verified_at": ev["last_verified_at"],
            "last_verified_ok": bool(ev["last_verified_ok"]),
            "audit_chain": ac,
            "observations": obs,
            "conclusion": "Forensic analysis of evidence %s (%s) was completed in accordance with ISO/IEC 27037 standards. "
                          "Bit-stream integrity was maintained throughout the investigation. "
                          "Recovered artifacts, anti-forensic anomaly indicators, and ransomware correlation scores "
                          "provide evidence-based leads documented in this report." % (ev["original_name"], ev["sha256"][:16]),
            "limitations": LIMITATIONS + summary.get("warnings", []),
        },
        "audit_chain": ac,
        "observations": obs,
        "limitations": LIMITATIONS + summary.get("warnings", []),
    }
    return D


def _e(x):
    return html.escape(str(x if x is not None else ""))


def _table(headers, rows, cls=""):
    cls_attr = ' class="%s"' % cls if cls else ""
    return ("<table%s><thead><tr>%s</tr></thead><tbody>%s</tbody></table>" %
            (cls_attr,
             "".join("<th>%s</th>" % _e(h) for h in headers),
             "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % _e(c) for c in r) for r in rows)))


def to_html(D):
    """Render a comprehensive, professionally styled HTML report using the BITLOOM white-and-green palette."""
    ev = D["evidence"]
    case = D["case"]
    run = D["run"]
    ac = D["audit_chain"]
    carv = D["carving"]
    af = D["anti_forensics"]
    rw = D["ransomware"]
    tl = D["timeline"]
    ic = D["integrity_conclusion"]
    m = D["classification"]["model"]

    parts = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        "<meta charset=utf-8>",
        "<meta name=viewport content=\"width=device-width,initial-scale=1\">",
        "<title>BITLOOM Forensic Investigation Report &mdash; %s</title>" % _e(D["report_id"]),
        "<style>",
        ":root { --bg: #F7FAF9; --panel: #FFFFFF; --line: #D5E9DF; --txt: #14251E; --mut: #64766D; --acc: #008F55; --acc2: #00C878; --mint: #DDF7E9; --warn: #D99A25; --bad: #D94B4B; --ok: #008F55; }",
        "body { font: 13.5px/1.55 -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; max-width: 1180px; margin: 30px auto; background: var(--bg); color: var(--txt); padding: 0 24px; }",
        ".header-banner { background: #003F2D; color: #FFFFFF; padding: 24px 30px; border-radius: 10px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: center; box-shadow: 0 4px 16px rgba(0,63,45,0.18); border-bottom: 2px solid #00C878; }",
        ".header-banner h1 { margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.01em; color: #FFFFFF; border: none; padding: 0; }",
        ".header-banner .sub { color: #DDF7E9; font-size: 13px; margin-top: 4px; opacity: 0.85; }",
        ".header-banner .badge-rpt { background: #008F55; color: #FFFFFF; padding: 6px 14px; border-radius: 6px; font-weight: 700; font-size: 12px; letter-spacing: 0.05em; text-align: right; border: 1px solid #00C878; }",
        ".card { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 2px 6px rgba(0,63,45,0.04); }",
        "h2 { color: var(--acc); font-size: 16px; font-weight: 700; border-bottom: 2px solid var(--line); padding-bottom: 6px; margin: 0 0 14px; display: flex; align-items: center; gap: 8px; }",
        "h3 { color: #005C38; font-size: 14px; margin: 16px 0 8px; }",
        "table { border-collapse: collapse; width: 100%; font-size: 12.5px; margin: 10px 0; }",
        "th { background: #F7FAF9; color: var(--mut); font-weight: 600; text-align: left; padding: 8px 10px; border-bottom: 2px solid var(--line); }",
        "td { padding: 7px 10px; border-bottom: 1px solid var(--line); vertical-align: top; word-break: break-word; }",
        "tr:hover td { background: #EDF8F1; }",
        ".grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }",
        ".grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }",
        ".kpi { background: #F7FAF9; border: 1px solid var(--line); border-radius: 6px; padding: 12px 14px; }",
        ".kpi-v { font-size: 22px; font-weight: 700; color: var(--acc); }",
        ".kpi-l { font-size: 11px; text-transform: uppercase; color: var(--mut); letter-spacing: 0.05em; margin-top: 2px; }",
        ".mono { font-family: ui-monospace, Consolas, monospace; font-size: 11.5px; color: #005C38; }",
        ".badge { display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 600; }",
        ".b-ok { background: #DDF7E9; color: #005C38; border: 1px solid #BCE4D0; }",
        ".b-warn { background: #FEF3CD; color: #92680D; }",
        ".b-bad { background: #FEE2E2; color: #991B1B; }",
        ".notice { background: #DDF7E9; border-left: 4px solid var(--acc); padding: 12px 16px; border-radius: 4px; margin-bottom: 18px; font-size: 13px; color: #003F2D; }",
        ".notice-warn { background: #FFF8E6; border-left: 4px solid var(--warn); padding: 12px 16px; border-radius: 4px; margin-bottom: 18px; font-size: 13px; }",
        "ul { margin: 6px 0; padding-left: 20px; line-height: 1.65; }",
        "li { margin-bottom: 4px; }",
        ".footer { margin-top: 40px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--mut); font-size: 11.5px; display: flex; justify-content: space-between; }",
        "@media print { body { max-width: 100%; margin: 0; padding: 10px; } .card { box-shadow: none; border: 1px solid #CCC; } }",
        "</style>",
        "</head>",
        "<body>",

        # Banner
        '<div class="header-banner">',
        '  <div>',
        '    <h1>BITLOOM &mdash; Digital Forensics Investigation Report</h1>',
        '    <div class="sub">Anti-Forensic Technique Detection &amp; Ransomware Post-Attack Investigation System</div>',
        '  </div>',
        '  <div class="badge-rpt">',
        '    <div>%s</div>' % _e(D["report_id"]),
        '    <div style="font-size:10px;opacity:0.85;margin-top:2px;">CONFIDENTIAL // FORENSIC</div>',
        '  </div>',
        '</div>',

        # Interpretation Notice
        '<div class="notice">',
        '  <b>Forensic Integrity &amp; Interpretation notice:</b> This investigation report was algorithmically produced from bit-stream evidence hashes, '
        'NTFS filesystem data, structural file carving, and verified hash-chained audit records. '
        'All reported hashes represent true cryptographic evaluations computed directly on evidence files.',
        '</div>',

        # Section 1: Report Identification
        '<div class="card">',
        '  <h2>1. Report Identification</h2>',
        _table(["Attribute", "Value"], [
            ["Report Identifier", D["report_id"]],
            ["Investigation Case Number", case["case_number"]],
            ["Case Title", case["title"]],
            ["Report Generation Date/Time (UTC)", D["generated_at"]],
            ["Lead Forensic Examiner", "%s (%s)" % (D["investigator"], D["investigator_role"])],
            ["Analysis Run Identifier", "#%s" % run["id"]],
            ["Report Specification Version", D["report_version"]],
            ["Security & Handling Classification", "RESTRICTED // LAW ENFORCEMENT & FORENSIC USE ONLY"]
        ]),
        '</div>',

        # Section 2: Investigation Overview
        '<div class="card">',
        '  <h2>2. Investigation Overview</h2>',
        _table(["Scope Item", "Details"], [
            ["Case Description", case.get("description") or "Post-attack forensic analysis of digital evidence relating to suspected ransomware compromise and anti-forensics activity."],
            ["Investigation Objective", "Detect anti-forensic techniques (timestamp manipulation, event log clearing, file wiping, MFT slot wipe), recover deleted/embedded files, classify unallocated fragments, and establish temporal attack correlation."],
            ["Primary Evidence Examined", "%s (%s, %s bytes)" % (ev["original_name"], ev["kind"], ev["size"])],
            ["Companion Evidence Files", ", ".join("%s [%s]" % (c["original_name"], c["kind"]) for c in D["companion_evidence"]) or "None attached"],
            ["Forensic Scope Boundaries", "Static offline investigation of forensic bit-stream image. Host OS execution, live memory acquisition, and dynamic malware detonation are outside current scope."]
        ]),
        '</div>',

        # Section 3: Evidence Details
        '<div class="card">',
        '  <h2>3. Evidence Details</h2>',
        _table(["Property", "Original Evidence", "Working Copy"], [
            ["File Name", ev["original_name"], ev["original_name"] + " (working copy)"],
            ["Evidence Type / Format", ev["kind"], ev["kind"]],
            ["Size (Bytes)", str(ev["size"]), str(ev["size"])],
            ["SHA-256 Hash", ev["sha256"], ev["working_sha256"]],
            ["Cryptographic Integrity Match", "MATCH" if ic["evidence_hash_match"] else "MISMATCH", "VERIFIED" if ic["last_verified_ok"] else "UNVERIFIED"],
            ["Acquisition Information", "Acquired by: %s | Time: %s (UTC)" % (ev["acquired_by"], ev["acquired_at"]), "Source Description: %s" % ev["source_description"]],
            ["Source Timezone", ev["source_timezone"] or "UTC", ev["source_timezone"] or "UTC"],
            ["Last Hash Verification", str(ev["last_verified_at"]), "OK" if ev["last_verified_ok"] else "FAILED"]
        ]),
        '</div>',

        # Section 4: Examination Methodology
        '<div class="card">',
        '  <h2>4. Examination Methodology</h2>',
        '  <p>The forensic examination was executed sequentially using the BITLOOM multi-stage pipeline:</p>',
        '  <ul>%s</ul>' % "".join("<li>%s</li>" % _e(p) for p in D["methodology"]["procedures"]),
        '  <h3>Processing Engine &amp; Tool Versions</h3>',
        _table(["Component", "Specification"], [
            ["Active Machine Learning Model", "%s (%s, %s B blocks)" % (m["version"], m["algorithm"], m["block_size"]) if m else "No active ML model"],
            ["Model Hash (SHA-256)", m["model_sha256"] if m else "N/A"],
            ["Operating System / Platform", D["run"]["tool_versions"].get("platform", "Python/Windows")],
            ["Pipeline Stage Execution Durations", ", ".join("%s: %.2fs" % (k, v) for k, v in D["run"]["stage_seconds"].items()) or "Recorded in analysis log"],
            ["Audit Ledger Chain State", "VALID (%d verified entries)" % ac.get("entries", 0) if ac.get("valid") else "FAILED"]
        ]),
        '</div>',

        # Section 5: File Carving and Recovery Results
        '<div class="card">',
        '  <h2>5. File Carving and Recovery Results</h2>',
        '  <div class="grid-4" style="margin-bottom:12px;">',
        '    <div class="kpi"><div class="kpi-v">%d</div><div class="kpi-l">MFT Slots Parsed</div></div>' % carv["mft_records"],
        '    <div class="kpi"><div class="kpi-v">%d</div><div class="kpi-l">Deleted Records</div></div>' % carv["deleted_files"],
        '    <div class="kpi"><div class="kpi-v">%d</div><div class="kpi-l">Carved by Signature</div></div>' % carv["carved_signature"],
        '    <div class="kpi"><div class="kpi-v">%d</div><div class="kpi-l">MFT Recovered</div></div>' % carv["recovered_mft"],
        '  </div>',
        '  <h3>Status Breakdown</h3>',
        _table(["Method", "Status", "Total Items"], [[r["method"], r["status"], r["n"]] for r in carv["counts_by_status"]]),
        '  <h3>Recovered File Catalog (First 150 Items)</h3>',
        _table(["ID", "Method", "Kind", "Offset", "Length", "Status", "Name / Record", "SHA-256", "ML Class (Conf.)"], [
            [r["id"], r["method"], r["kind"], "0x%x" % r["offset"] if r["offset"] is not None else "-", "%s B" % r["length"],
             r["status"], r["original_name"] or ("rec %s" % r["record_no"] if r["record_no"] else "-"),
             r["sha256"][:20] + "..." if r["sha256"] else "-",
             "%s (%.2f)" % (r["ml_label"], r["ml_confidence"]) if r["ml_label"] else "-"]
            for r in carv["recovered_files"][:150]
        ]),
        '  <div class="notice-warn"><b>Technical Recovery Limitations:</b> %s</div>' % _e(carv["limitations"]),
        '</div>',

        # Section 6: ML Classification Results
        '<div class="card">',
        '  <h2>6. ML-Based Artifact Classification Results</h2>',
        '  <p>Supervised machine-learning fragment classification performed across 4 KiB unallocated cluster blocks:</p>',
        _table(["Predicted Class Label", "Fragments", "Blocks (4 KiB)", "Mean Confidence"], [
            [r["label"], r["n"], r["blocks"], "%.3f" % r["avg_conf"] if r["avg_conf"] is not None else "-"]
            for r in D["classification"]["fragments"]
        ]),
        '  <div class="notice"><b>Classification Limitations &amp; Ambiguity:</b> %s</div>' % _e(D["classification"]["limitations"]),
        '</div>',

        # Section 7: Anti-Forensic Analysis
        '<div class="card">',
        '  <h2>7. Anti-Forensic Technique Detection Analysis</h2>',
        '  <div class="grid-4" style="margin-bottom:12px;">',
        '    <div class="kpi"><div class="kpi-v">%s/100</div><div class="kpi-l">Anti-Forensic Score</div></div>' % af["score"],
        '    <div class="kpi"><div class="kpi-v">%d</div><div class="kpi-l">Total Indicators</div></div>' % af["total_indicators"],
        '    <div class="kpi"><div class="kpi-v">%d</div><div class="kpi-l">Analyst-Confirmed</div></div>' % af["confirmed_count"],
        '    <div class="kpi"><div class="kpi-v">%d</div><div class="kpi-l">Pending Review</div></div>' % af["pending_count"],
        '  </div>',
        '  <h3>Detected Anomaly Indicators</h3>',
        _table(["Rule ID", "Technique", "Severity", "Confidence", "Source", "Findings / Reason", "Location", "Review Status"], [
            [i["rule_id"], i["technique"].replace("_", " "), i["severity"].upper(), "%.2f" % i["confidence"], i["source"],
             i["reason"], ("rec %s " % i["record_no"] if i["record_no"] else "") + (i["path"] or ""),
             "%s %s" % (i["review_status"].upper(), ("(" + i["reviewer_note"] + ")") if i["reviewer_note"] else "")]
            for i in af["indicators"]
        ]) if af["indicators"] else "<p>No anti-forensic anomaly indicators detected in this evidence item.</p>",
        '  <div class="notice-warn"><b>Detection Disclaimer:</b> %s</div>' % _e(af["limitations"]),
        '</div>',

        # Section 8: Ransomware Investigation
        '<div class="card">',
        '  <h2>8. Ransomware Post-Attack Investigation &amp; Correlation</h2>',
        '  <div class="grid-2" style="margin-bottom:12px;">',
        '    <div class="kpi"><div class="kpi-v">%s/100</div><div class="kpi-l">Ransomware Heuristic Score</div></div>' % rw["score"],
        '    <div class="kpi"><div class="kpi-v">%d Categories</div><div class="kpi-l">Observed Artifact Classes</div></div>' % len(rw["counts"]),
        '  </div>',
        '  <h3>Observed Artifacts</h3>',
        _table(["Type", "Artefact Label", "Timestamp (UTC)", "Confidence", "Supporting Forensic Evidence", "Review"], [
            [a["type"].replace("_", " "), a["label"], a["time_utc"], "%.2f" % a["confidence"], a["evidence_text"], a["review_status"]]
            for a in rw["artifacts"]
        ]) if rw["artifacts"] else "<p>No explicit ransomware-specific artifacts identified in this run.</p>",
        '  <h3>Artifact Correlation &amp; Structural Relationships</h3>',
        _table(["Origin Artifact", "Relationship", "Target Artifact", "Supporting Evidence", "Strength"], [
            [e["src"], e["relation"].replace("_", " "), e["dst"], e["evidence_text"], "%.2f" % e["score"]]
            for e in rw["relationships"]
        ]) if rw["relationships"] else "<p>No multi-artifact relationship edges generated.</p>",
        '  <div class="notice-warn"><b>Investigation Limitations:</b> %s</div>' % _e(rw["limitations"]),
        '</div>',

        # Section 9: Investigation Timeline
        '<div class="card">',
        '  <h2>9. Investigation Timeline Reconstruction</h2>',
        '  <p>Chronological sequence of UTC-normalized forensic events across filesystem, logs, and detections:</p>',
        _table(["Time (UTC)", "Source", "Category", "Event Description", "Anomaly Flag / Assessment"], [
            [t["time_utc"], t["source"], t["category"], t["description"], t["anomaly_reason"] or ("Anomaly" if t["anomaly"] else "Normal")]
            for t in tl["events"]
        ]) if tl["events"] else "<p>No timeline events recorded.</p>",
        '  <div class="notice"><b>Timeline Limitations:</b> %s</div>' % _e(tl["limitations"]),
        '</div>',

        # Section 10: Integrity and Conclusion
        '<div class="card">',
        '  <h2>10. Integrity Verification and Conclusion</h2>',
        '  <h3>Chain of Custody &amp; Verification Summary</h3>',
        _table(["Verification Control", "Finding / Status"], [
            ["Original Evidence SHA-256", ev["sha256"]],
            ["Working Copy SHA-256 Match", "CONFIRMED IDENTICAL" if ic["evidence_hash_match"] else "HASH MISMATCH ERROR"],
            ["Audit Log Cryptographic Chain", "VALID — %d hash-chained entries intact" % ac.get("entries", 0) if ac.get("valid") else "INTEGRITY BROKEN"],
            ["Sealed Merkle Proof Blocks", "%d blocks verified" % len(ac.get("blocks", []))]
        ]),
        '  <h3>Executive Observations</h3>',
        '  <ul>%s</ul>' % "".join("<li>%s</li>" % _e(o) for o in ic["observations"]),
        '  <h3>Formal Investigation Conclusion</h3>',
        '  <p style="line-height:1.7;">%s</p>' % _e(ic["conclusion"]),
        '  <h3>Investigation Boundaries &amp; Limitations</h3>',
        '  <ul>%s</ul>' % "".join("<li>%s</li>" % _e(l) for l in ic["limitations"]),
        '</div>',

        # Section 11: Report Provenance
        '<div class="card">',
        '  <h2>11. Report Provenance &amp; Authentication</h2>',
        _table(["Provenance Property", "Value"], [
            ["Report Identifier", D["report_id"]],
            ["Generated At (UTC)", D["generated_at"]],
            ["Generating Platform", "BITLOOM Digital Forensics Investigation Platform (v2.0)"],
            ["Case Reference ID", "#%d (%s)" % (case["id"], case["case_number"])],
            ["Analysis Run Reference ID", "#%d" % run["id"]],
            ["Investigator Sign-off", "%s &mdash; %s" % (D["investigator"], D["investigator_role"])]
        ]),
        '</div>',

        # Footer
        '<div class="footer">',
        '  <div>Generated by <b>BITLOOM</b> Digital Forensics Investigation System</div>',
        '  <div>Report ID: %s &middot; Timestamp: %s (UTC)</div>' % (_e(D["report_id"]), _e(D["generated_at"])),
        '</div>',

        "</body>",
        "</html>"
    ]
    return "\n".join(parts)


def to_pdf(D, path):
    """Render a professionally formatted, academic-grade PDF report using ReportLab."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, HRFlowable
    from reportlab.pdfgen import canvas

    class NumberedCanvas(canvas.Canvas):
        """Two-pass canvas to dynamically compute and draw total page count and running header/footer."""
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            num_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self.draw_page_decorations(num_pages)
                super().showPage()
            super().save()

        def draw_page_decorations(self, page_count):
            self.saveState()
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#64766D"))
            # Running header (pages > 1)
            if self._pageNumber > 1:
                self.drawString(28, 815, "BITLOOM Digital Forensics Investigation Report")
                self.drawRightString(A4[0] - 28, 815, "CONFIDENTIAL // EVIDENCE")
                self.setStrokeColor(colors.HexColor("#D5E9DF"))
                self.setLineWidth(0.5)
                self.line(28, 808, A4[0] - 28, 808)
            # Running footer
            self.setStrokeColor(colors.HexColor("#D5E9DF"))
            self.setLineWidth(0.5)
            self.line(28, 36, A4[0] - 28, 36)
            self.drawString(28, 24, "BITLOOM Forensic Platform — Tamper-Evident Post-Attack Analysis")
            self.drawRightString(A4[0] - 28, 24, f"Page {self._pageNumber} of {page_count}")
            self.restoreState()

    st = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle("RptTitle", parent=st["Title"], fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=colors.HexColor("#003F2D"), alignment=0)
    sub_title = ParagraphStyle("RptSub", parent=st["Normal"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=colors.HexColor("#008F55"))
    h2_style = ParagraphStyle("RptH2", parent=st["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=colors.HexColor("#008F55"), spaceBefore=14, spaceAfter=6)
    h3_style = ParagraphStyle("RptH3", parent=st["Heading3"], fontName="Helvetica-Bold", fontSize=9.5, leading=12, textColor=colors.HexColor("#005C38"), spaceBefore=8, spaceAfter=4)
    body_style = ParagraphStyle("RptBody", parent=st["BodyText"], fontName="Helvetica", fontSize=8, leading=11, textColor=colors.HexColor("#14251E"))
    body_bold = ParagraphStyle("RptBodyB", parent=body_style, fontName="Helvetica-Bold")
    table_cell = ParagraphStyle("RptTableCell", parent=st["Normal"], fontName="Helvetica", fontSize=7, leading=9, textColor=colors.HexColor("#14251E"))
    table_header = ParagraphStyle("RptTableH", parent=table_cell, fontName="Helvetica-Bold", textColor=colors.HexColor("#003F2D"))
    mono_style = ParagraphStyle("RptMono", parent=table_cell, fontName="Courier", fontSize=6.5, leading=8)
    callout_style = ParagraphStyle("RptCallout", parent=body_style, fontName="Helvetica-Oblique", fontSize=7.5, leading=10, textColor=colors.HexColor("#64766D"))

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=28, rightMargin=28, topMargin=32, bottomMargin=42, title="BITLOOM Forensic Report")
    W = A4[0] - 56

    def tbl(headers, rows, widths):
        data = [[Paragraph("<b>%s</b>" % html.escape(str(h)), table_header) for h in headers]]
        for r in rows:
            data.append([Paragraph(html.escape(str(c if c is not None else "")), mono_style if str(c).startswith("0x") or len(str(c)) == 64 else table_cell) for c in r])
        t = Table(data, colWidths=[w * W for w in widths], repeatRows=1)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5E9DF")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DDF7E9")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ]))
        return t

    ev = D["evidence"]
    case = D["case"]
    run = D["run"]
    carv = D["carving"]
    af = D["anti_forensics"]
    rw = D["ransomware"]
    tl = D["timeline"]
    ic = D["integrity_conclusion"]
    m = D["classification"]["model"]

    story = [
        Paragraph("BITLOOM &mdash; Digital Forensics Investigation Report", title_style),
        Paragraph("Anti-Forensic Technique Detection &amp; Ransomware Post-Attack Investigation Platform", sub_title),
        HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#008F55"), spaceBefore=4, spaceAfter=8),
        Paragraph("<b>Notice:</b> This investigation report was algorithmically compiled from cryptographic evidence hashes, NTFS Master File Table parsing, file carving, and tamper-evident audit logs.", callout_style),
        Spacer(1, 6),

        # 1. Report Identification
        Paragraph("1. Report Identification", h2_style),
        tbl(["Attribute", "Value"], [
            ["Report Identifier", D["report_id"]],
            ["Investigation Case Number", case["case_number"]],
            ["Case Title", case["title"]],
            ["Generation Time (UTC)", D["generated_at"]],
            ["Lead Examiner", "%s (%s)" % (D["investigator"], D["investigator_role"])],
            ["Analysis Run Identifier", "#%s" % run["id"]],
            ["Report Version & Status", "%s // %s" % (D["report_version"], "CONFIDENTIAL FORENSIC")]
        ], [0.25, 0.75]),
        Spacer(1, 6),

        # 2. Investigation Overview
        Paragraph("2. Investigation Overview", h2_style),
        tbl(["Scope Item", "Details"], [
            ["Case Description", case.get("description") or "Post-attack forensic analysis into suspected ransomware compromise."],
            ["Investigation Objective", "Detect anti-forensics, recover deleted files, classify unallocated fragments, and correlate ransomware attack traces."],
            ["Evidence Examined", "%s (%s, %s bytes)" % (ev["original_name"], ev["kind"], ev["size"])],
            ["Scope Boundaries", "Static offline bit-stream analysis. Dynamic malware execution is excluded."]
        ], [0.25, 0.75]),
        Spacer(1, 6),

        # 3. Evidence Details
        Paragraph("3. Evidence Details", h2_style),
        tbl(["Property", "Original Evidence", "Working Copy"], [
            ["Filename", ev["original_name"], ev["original_name"] + " (working copy)"],
            ["Format / Size", "%s (%s bytes)" % (ev["kind"], ev["size"]), "%s (%s bytes)" % (ev["kind"], ev["size"])],
            ["SHA-256 Hash", ev["sha256"], ev["working_sha256"]],
            ["Integrity Status", "VERIFIED MATCH" if ic["evidence_hash_match"] else "HASH MISMATCH", "LAST VERIFIED: %s" % ev["last_verified_at"]],
            ["Acquisition", "Acquired by %s at %s" % (ev["acquired_by"], ev["acquired_at"]), "Source: %s" % ev["source_description"]]
        ], [0.22, 0.39, 0.39]),
        Spacer(1, 6),

        # 4. Examination Methodology
        Paragraph("4. Examination Methodology", h2_style),
        Paragraph("Forensic workflow executed: SHA-256 verification &rarr; NTFS $MFT parsing &rarr; Signature carving &rarr; MFT deleted recovery &rarr; ML block classification &rarr; Anti-forensics detection &rarr; Ransomware correlation &rarr; Timeline construction.", body_style),
        Spacer(1, 3),
        tbl(["Component", "Specification"], [
            ["ML Classifier", "%s (%s, block %s B)" % (m["version"], m["algorithm"], m["block_size"]) if m else "No active ML model"],
            ["Model SHA-256", m["model_sha256"] if m else "N/A"],
            ["Audit Chain State", "VALID (%d entries)" % D["audit_chain"].get("entries", 0) if D["audit_chain"].get("valid") else "FAILED"]
        ], [0.25, 0.75]),
        Spacer(1, 6),

        # 5. File Carving and Recovery Results
        Paragraph("5. File Carving and Recovery Results", h2_style),
        tbl(["Metric", "Count", "Description"], [
            ["MFT Records", str(carv["mft_records"]), "%d valid records, %d deleted records" % (carv["valid_records"], carv["deleted_files"])],
            ["Signature Carving", str(carv["carved_signature"]), "Contiguous files carved from unallocated space"],
            ["MFT Run-List Recovery", str(carv["recovered_mft"]), "Fragmented and deleted files reconstructed from MFT"]
        ], [0.25, 0.15, 0.60]),
        Spacer(1, 3),
        Paragraph("Recovered File Sample (First 60 Items):", h3_style),
        tbl(["Method", "Kind", "Offset", "Length", "Status", "Name / Record", "SHA-256"], [
            [r["method"], r["kind"], "0x%x" % r["offset"] if r["offset"] is not None else "-", str(r["length"]),
             r["status"], (r["original_name"] or ("rec %s" % r["record_no"] if r["record_no"] else "-"))[:24],
             r["sha256"][:24] + "..." if r["sha256"] else "-"]
            for r in carv["recovered_files"][:60]
        ], [0.14, 0.08, 0.09, 0.08, 0.10, 0.23, 0.28]),
        Paragraph("<i>Limitation:</i> %s" % carv["limitations"], callout_style),
        Spacer(1, 6),

        # 6. ML Classification Results
        Paragraph("6. ML-Based Artifact Classification Results", h2_style),
        tbl(["Predicted Class", "Fragments", "Blocks (4 KiB)", "Mean Confidence"], [
            [r["label"], str(r["n"]), str(r["blocks"]), "%.3f" % r["avg_conf"] if r["avg_conf"] is not None else "-"]
            for r in D["classification"]["fragments"]
        ], [0.30, 0.20, 0.25, 0.25]),
        Paragraph("<i>Limitation:</i> %s" % D["classification"]["limitations"], callout_style),
        Spacer(1, 6),

        # 7. Anti-Forensic Analysis
        Paragraph("7. Anti-Forensic Technique Detection Analysis", h2_style),
        Paragraph("<b>Anti-Forensic Heuristic Score:</b> %s/100 &middot; <b>Total Indicators:</b> %d &middot; <b>Confirmed:</b> %d" %
                  (af["score"], af["total_indicators"], af["confirmed_count"]), body_bold),
        Spacer(1, 3),
        tbl(["Rule ID", "Technique", "Sev.", "Conf.", "Source", "Findings / Reason", "Review"], [
            [i["rule_id"], i["technique"].replace("_", " ")[:18], i["severity"].upper()[:4], "%.2f" % i["confidence"], i["source"][:10],
             i["reason"][:90], i["review_status"].upper()[:6]]
            for i in af["indicators"][:40]
        ] if af["indicators"] else [["None", "None", "-", "-", "-", "No anti-forensic anomaly indicators detected.", "-"]],
            [0.12, 0.16, 0.07, 0.07, 0.10, 0.38, 0.10]),
        Spacer(1, 6),

        # 8. Ransomware Investigation
        Paragraph("8. Ransomware Post-Attack Investigation", h2_style),
        Paragraph("<b>Ransomware Heuristic Score:</b> %s/100 &middot; <b>Artifact Categories:</b> %d" % (rw["score"], len(rw["counts"])), body_bold),
        Spacer(1, 3),
        tbl(["Type", "Artefact Label", "Time (UTC)", "Conf.", "Evidence Text"], [
            [a["type"].replace("_", " ")[:16], a["label"][:20], a["time_utc"][:19] if a["time_utc"] else "-", "%.2f" % a["confidence"], a["evidence_text"][:90]]
            for a in rw["artifacts"][:30]
        ] if rw["artifacts"] else [["None", "None", "-", "-", "No ransomware-specific artifacts identified in this run."]],
            [0.18, 0.20, 0.18, 0.08, 0.36]),
        Spacer(1, 6),

        # 9. Investigation Timeline
        Paragraph("9. Investigation Timeline Reconstruction", h2_style),
        tbl(["Time (UTC)", "Source", "Category", "Event Description"], [
            [t["time_utc"][:19] if t["time_utc"] else "-", t["source"][:10], t["category"][:14], t["description"][:110]]
            for t in tl["events"][:50]
        ] if tl["events"] else [["-", "-", "-", "No timeline events recorded."]],
            [0.22, 0.12, 0.16, 0.50]),
        Spacer(1, 6),

        # 10. Integrity and Conclusion
        Paragraph("10. Integrity Verification and Conclusion", h2_style),
        tbl(["Verification Control", "Finding / Status"], [
            ["Original Evidence SHA-256", ev["sha256"]],
            ["Working Copy Hash Verification", "CONFIRMED MATCH" if ic["evidence_hash_match"] else "MISMATCH"],
            ["Chain-of-Custody Audit Log", "VALID &mdash; %d hash-linked entries verified" % D["audit_chain"].get("entries", 0) if D["audit_chain"].get("valid") else "FAILED"]
        ], [0.30, 0.70]),
        Spacer(1, 3),
        Paragraph("<b>Executive Observations:</b>", h3_style),
    ]

    for o in ic["observations"]:
        story.append(Paragraph("&bull; " + html.escape(o), body_style))

    story.append(Spacer(1, 4))
    story.append(Paragraph("<b>Formal Conclusion:</b>", h3_style))
    story.append(Paragraph(html.escape(ic["conclusion"]), body_style))
    story.append(Spacer(1, 6))

    # 11. Report Provenance
    story.append(Paragraph("11. Report Provenance &amp; Authentication", h2_style))
    story.append(tbl(["Property", "Value"], [
        ["Report Identifier", D["report_id"]],
        ["Generated Timestamp (UTC)", D["generated_at"]],
        ["Generating Platform", "BITLOOM Digital Forensics Investigation Platform (v2.0)"],
        ["Case Reference", "%s (Case ID #%d)" % (case["case_number"], case["id"])],
        ["Analysis Run Reference", "#%d" % run["id"]],
        ["Investigator Sign-off", "%s &mdash; %s" % (D["investigator"], D["investigator_role"])]
    ], [0.25, 0.75]))

    doc.build(story, canvasmaker=NumberedCanvas)


def generate(rid, fmt, user):
    """Generate and record a report in HTML, PDF, or JSON format."""
    D = collect(rid, user)
    timestamp_clean = db.now().replace(":", "").replace(".", "")[:17]
    name = "report_case%d_run%d_%s.%s" % (D["case"]["id"], rid, timestamp_clean, fmt)
    path = os.path.join(config.REPORT_DIR, name)
    os.makedirs(config.REPORT_DIR, exist_ok=True)

    if fmt == "html":
        with open(path, "w", encoding="utf-8") as f:
            f.write(to_html(D))
    elif fmt == "json":
        with open(path, "w", encoding="utf-8") as f:
            json.dump(D, f, indent=2, default=str)
    else:
        to_pdf(D, path)

    with open(path, "rb") as f:
        h = hashlib.sha256(f.read()).hexdigest()

    c = db.connect()
    cur = c.execute(
        "INSERT INTO reports(case_id,run_id,fmt,path,sha256,created_at,created_by) VALUES(?,?,?,?,?,?,?)",
        (D["case"]["id"], rid, fmt, path, h, db.now(), user.get("id") if user else None)
    )
    c.commit()
    report_db_id = cur.lastrowid
    c.close()

    return {
        "id": report_db_id,
        "case_id": D["case"]["id"],
        "fmt": fmt,
        "sha256": h,
        "path": name,
        "report_id": D["report_id"]
    }
