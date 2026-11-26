"""Explainable, rule-based anti-forensic indicators. Every indicator carries evidence source,
reason, severity, confidence and analyst review status. Indicators are LEADS, not conclusions:
each rule lists benign explanations. Confidence values are research heuristics, not calibrated probabilities.
"""
import re
from .ntfs import ft_to_iso, iso_to_ft

TICK = 10_000_000
SDELETE_NAME = re.compile(r"^[A-Z]{6,}\.[A-Z]{3}$")
WIPER_TOOLS = re.compile(r"(sdelete\d*|cipher(\.exe)?\s+/w|eraser|bleachbit|ccleaner|wipe|shred)", re.I)
LOG_CLEAR_CMD = re.compile(r"(wevtutil(\.exe)?\s+(cl|clear-log)|clear-eventlog|fsutil\s+usn\s+deletejournal)", re.I)
SHADOW_CMD = re.compile(r"(vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete|bcdedit.*recoveryenabled\s+no)", re.I)
SIG = {b"\xff\xd8\xff": {"jpg", "jpeg"}, b"\x89PNG": {"png"}, b"%PDF": {"pdf"}, b"PK\x03\x04": {"zip", "docx", "xlsx", "pptx", "jar", "whl"},
       b"MZ": {"exe", "dll", "sys"}, b"SQLite": {"db", "sqlite", "sqlite3"}, b"GIF8": {"gif"}}


def noisy_or(ps):
    r = 1.0
    for p in ps:
        r *= (1 - p)
    return round(min(0.97, 1 - r), 3)


def sev(conf, base):
    order = ["info", "low", "medium", "high"]
    i = order.index(base)
    if conf >= 0.85:
        i = min(3, i + 1)
    elif conf < 0.4:
        i = max(0, i - 1)
    return order[i]


def _ind(tech, rule, source, reason, conf, severity, record_no=None, offset=None, path=None, ts=None, features=None, benign=None):
    return {"technique": tech, "rule_id": rule, "source": source, "reason": reason, "confidence": round(conf, 3),
            "severity": sev(conf, severity), "record_no": record_no, "offset": offset, "path": path, "event_time": ts,
            "features": features or {}, "benign_explanations": benign or "", "review_status": "pending"}


def detect_timestamps(entries, acquisition_iso=None, usn_records=None):
    """$SI vs $FN discordance, zero sub-second ticks, future timestamps, journal corroboration."""
    out = []
    bi_change = {}
    for r in usn_records or []:
        if r["reason_mask"] & 0x8000:
            bi_change.setdefault(r["file_ref"], []).append(r)
    acq = iso_to_ft(acquisition_iso) if acquisition_iso else None
    for e in entries:
        if e.slot_state != "record" or e.record_no < 16 or not (e.has_si and e.has_fn):
            continue
        hits = []
        feats = {"si_created": ft_to_iso(e.si[0]), "fn_created": ft_to_iso(e.fn[0]), "si_modified": ft_to_iso(e.si[1]),
                 "fn_modified": ft_to_iso(e.fn[1]), "si_mft_changed": ft_to_iso(e.si[2])}
        d = e.fn[0] - e.si[0]
        if d > 2 * TICK:
            hits.append(("TS-R1", 0.62, "$STANDARD_INFORMATION created (%s) is earlier than $FILE_NAME created (%s) by %.1f days; "
                         "user-mode tools can change $SI but normally not $FN." % (feats["si_created"][:19], feats["fn_created"][:19], d / TICK / 86400),
                         "Files extracted from archives or moved with preserved timestamps can show this."))
        dm = e.fn[1] - e.si[1]
        if dm > 2 * TICK and d > 2 * TICK:
            hits.append(("TS-R1b", 0.12, "$SI modified also precedes $FN modified.", ""))
        si_zero = [t % TICK == 0 for t in e.si[:3]]
        if all(si_zero) and any(t % TICK != 0 for t in e.fn):
            hits.append(("TS-R2", 0.5, "All $SI created/modified/MFT-changed timestamps have zero sub-second ticks while $FN has non-zero ticks "
                         "(typical of timestamp-setting tools that use whole-second input).", "Archive extraction or FAT-origin files also have whole-second times."))
        elif all(si_zero) and all(t % TICK == 0 for t in e.fn):
            hits.append(("TS-R2w", 0.22, "All timestamps (both attributes) have zero sub-second ticks; consistent with tool-set times applied to both attributes.",
                         "Common for archive extraction and copied-from-FAT files."))
        if acq and max(e.si[:3]) > acq:
            hits.append(("TS-R4", 0.6, "$SI timestamp (%s) is later than the evidence acquisition/reference time." % ft_to_iso(max(e.si[:3]))[:19], "Wrong system clock."))
        elif e.fn[0] and max(e.si[:3]) > e.fn[3] + 365 * 86400 * TICK:
            hits.append(("TS-R4b", 0.55, "$SI timestamp is more than a year later than any $FN timestamp.", "Clock changes."))
        if e.record_no in bi_change and hits:
            hits.append(("TS-R6", 0.3, "USN journal contains %d BASIC_INFO_CHANGE record(s) for this file, corroborating a metadata/time change." % len(bi_change[e.record_no]), ""))
        elif e.record_no in bi_change and not hits and all(t % TICK == 0 for t in e.si[:3]):
            hits.append(("TS-R6", 0.35, "BASIC_INFO_CHANGE journal record(s) exist and $SI times are whole-second.", "Attribute changes by backup/AV tools."))
        if hits:
            conf = noisy_or([h[1] for h in hits])
            reasons = " | ".join(h[2] for h in hits if h[2])
            out.append(_ind("timestamp_manipulation", "+".join(h[0] for h in hits), "mft:$STANDARD_INFORMATION/$FILE_NAME", reasons, conf, "medium",
                            e.record_no, e.offset, e.path, ft_to_iso(e.fn[0]), feats, " ".join(h[3] for h in hits if h[3])))
    return out


def detect_log_clearing(events, entries):
    out = []
    for ev in events:
        if ev["event_id"] == 1102 or (ev["event_id"] == 104 and "clear" in (ev.get("message") or "").lower()):
            out.append(_ind("log_clearing", "LOG-R1", "eventlog:%s EventID %d (record %s)" % (ev["channel"], ev["event_id"], ev["record_id"]),
                            "Event %d records that an event log was cleared." % ev["event_id"], 0.9, "high", ts=ev["time_utc"],
                            features={"channel": ev["channel"], "record_id": ev["record_id"], "message": (ev["message"] or "")[:120]},
                            benign="Administrators legitimately clear logs; verify against change records."))
        cmd = (ev.get("command_line") or "") + " " + (ev.get("message") or "")
        if LOG_CLEAR_CMD.search(cmd):
            out.append(_ind("log_clearing", "LOG-R2", "eventlog:process-creation (record %s)" % ev["record_id"],
                            "Process command line invokes a log/journal clearing command: %s" % cmd.strip()[:140], 0.8, "high", ts=ev["time_utc"],
                            features={"command_line": cmd.strip()[:200]}, benign="Maintenance scripts."))
    ids = sorted((e["record_id"], e["time_utc"], e["channel"]) for e in events if e["record_id"] is not None and e["channel"] == "Security")
    for (a, ta, _), (b, tb, _) in zip(ids, ids[1:]):
        if b - a > 1:
            out.append(_ind("log_clearing", "LOG-R3", "eventlog:Security record-id sequence",
                            "Record IDs jump from %d to %d (%d records missing) between %s and %s." % (a, b, b - a - 1, ta[:19], tb[:19]), 0.45, "medium", ts=tb,
                            features={"from": a, "to": b}, benign="Export filtering (only some events exported)."))
    for e in entries:
        if e.slot_state == "record" and e.has_fn and re.search(r"\.evtx$", e.name, re.I) and not e.in_use:
            out.append(_ind("log_clearing", "LOG-R4", "mft:deleted .evtx", "Event-log file record is marked deleted.", 0.6, "high", e.record_no, e.offset, e.path))
    return out


def detect_wiping(entries, read_data, usn_records, events):
    """Deleted files whose still-referenced clusters hold uniform/zero/pattern data; wiper tool traces; sdelete rename pattern."""
    out = []
    for e in entries:
        if e.slot_state != "record" or e.in_use or e.is_dir or e.record_no < 16 or not e.has_data or e.resident or e.real_size < 4096:
            continue
        sample = read_data(e, 65536)
        if len(sample) < 1024:
            continue
        b0 = sample[:1]
        uniform = sample.count(b0) == len(sample)
        pat = len(set(sample)) <= 2
        if uniform or pat:
            kind = "zero-filled" if sample.count(0) == len(sample) else "constant/pattern-filled"
            out.append(_ind("file_wiping", "WIPE-R1", "mft:deleted record + data clusters",
                            "Deleted file '%s' (%d bytes) still references clusters that are entirely %s; ordinary deletion leaves content intact." % (e.name, e.real_size, kind),
                            0.75 if uniform else 0.65, "high", e.record_no, e.offset, e.path, ft_to_iso(e.fn[1]),
                            {"distinct_byte_values": len(set(sample)), "bytes_sampled": len(sample)},
                            "Sparse files, TRIM/secure-erase by SSD firmware, or disk cleanup utilities."))
    names = {}
    for r in usn_records or []:
        if SDELETE_NAME.match(r["name"]) and r["reason_mask"] & 0x2000:
            names.setdefault(r["file_ref"], []).append(r)
    for ref, rs in names.items():
        out.append(_ind("file_wiping", "WIPE-R2", "usn-journal:RENAME_NEW_NAME", "File was renamed to a repeating-letter name (%s), the pattern used by secure-delete tools such as SDelete before deletion." % rs[0]["name"],
                        0.7, "high", ref, ts=rs[0]["ts"], features={"usn": rs[0]["usn"], "new_name": rs[0]["name"]}, benign="Rare outside secure-delete tools."))
    for e in entries:
        if e.slot_state == "record" and e.has_fn and re.search(r"^(SDELETE\d*|CIPHER|ERASER|BLEACHBIT|CCLEANER)\.EXE-[0-9A-F]{8}\.pf$", e.name, re.I):
            out.append(_ind("file_wiping", "WIPE-R3", "mft:prefetch", "Prefetch entry '%s' shows a wiping/cleaning utility executed." % e.name, 0.6, "medium",
                            e.record_no, e.offset, e.path, ft_to_iso(e.fn[0]), benign="Legitimate disk-maintenance use (CCleaner, cipher)."))
    for ev in events or []:
        cmd = (ev.get("command_line") or "")
        if WIPER_TOOLS.search(cmd) and not LOG_CLEAR_CMD.search(cmd):
            out.append(_ind("file_wiping", "WIPE-R4", "eventlog:process-creation (record %s)" % ev["record_id"], "Process command line suggests secure deletion: %s" % cmd[:140],
                            0.65, "medium", ts=ev["time_utc"], features={"command_line": cmd[:200]}))
        if SHADOW_CMD.search(cmd):
            out.append(_ind("evidence_destruction", "SHADOW-R1", "eventlog:process-creation (record %s)" % ev["record_id"], "Command removes recovery data (shadow copies/backups/recovery mode): %s" % cmd[:140],
                            0.8, "high", ts=ev["time_utc"], features={"command_line": cmd[:200]}, benign="Storage maintenance; rarely combined with mass file modification."))
    return out


def detect_record_anomalies(entries):
    """Zeroed MFT slots between used records; size inconsistencies."""
    out = []
    used = [e.record_no for e in entries if e.slot_state == "record" and e.has_fn and e.record_no >= 16]
    last_used = max(used) if used else 0
    for e in entries:
        if e.slot_state == "zeroed" and 16 <= e.record_no < last_used:
            out.append(_ind("mft_record_wipe", "MFT-R1", "mft:record slot", "MFT record slot %d is entirely zero although records after it (up to %d) are in use; a wiped/overwritten record." % (e.record_no, last_used),
                            0.5, "medium", e.record_no, e.offset, None, features={"last_used_record": last_used},
                            benign="NTFS leaves holes after file deletion/reuse; unreferenced free records may be zero."))
        elif e.slot_state == "invalid" and 16 <= e.record_no < last_used:
            out.append(_ind("mft_record_wipe", "MFT-R2", "mft:record slot", "MFT record slot %d lacks the FILE signature but is surrounded by valid records." % e.record_no, 0.4, "low", e.record_no, e.offset))
        if e.slot_state == "record" and not e.fixup_ok:
            out.append(_ind("metadata_inconsistency", "MFT-R3", "mft:fixup", "Update-sequence (fixup) verification failed for record %d; record bytes were altered or damaged." % e.record_no, 0.55, "medium", e.record_no, e.offset, e.path))
        if e.slot_state == "record" and e.has_fn and e.has_data and not e.resident and not e.is_dir and e.fn_real_size and e.real_size and abs(e.fn_real_size - e.real_size) > 0 and e.in_use:
            out.append(_ind("metadata_inconsistency", "META-R1", "mft:$FILE_NAME vs $DATA", "$FILE_NAME real size (%d) differs from $DATA real size (%d)." % (e.fn_real_size, e.real_size), 0.2, "low", e.record_no, e.offset, e.path,
                            benign="$FILE_NAME size is updated lazily by NTFS; common benign inconsistency."))
    return out


def detect_content_mismatch(entries, read_data):
    out = []
    for e in entries:
        if e.slot_state != "record" or e.is_dir or e.record_no < 16 or not e.has_data or e.real_size < 16:
            continue
        ext = e.name.rsplit(".", 1)[-1].lower() if "." in e.name else ""
        head = read_data(e, 8)
        if len(head) < 4:
            continue
        for magic, exts in SIG.items():
            if head.startswith(magic):
                if ext and ext not in exts and ext not in ("dat", "bin", "tmp", "bak"):
                    out.append(_ind("metadata_inconsistency", "META-R2", "mft:name vs content signature", "Extension '.%s' does not match content signature (%s)." % (ext, "/".join(sorted(exts))),
                                    0.4, "medium", e.record_no, e.offset, e.path, benign="Renamed legitimate files; ransomware-renamed files are reported separately."))
                break
    return out


def detect_journal(usn_gaps, usn_records):
    out = []
    for g in usn_gaps:
        out.append(_ind("journal_tampering", "USN-R1", "usn-journal:sequence", "USN sequence jumps from %d to %d (%d bytes of journal missing)." % (g["after_usn"], g["next_usn"], g["bytes"]), 0.55, "medium",
                        features=g, benign="Journal wrap-around/truncation by size limits; sparse deallocation by NTFS."))
    return out


def detect_all(entries, read_data, events=None, usn_records=None, usn_gaps=None, acquisition_iso=None):
    res = []
    res += detect_timestamps(entries, acquisition_iso, usn_records)
    res += detect_log_clearing(events or [], entries)
    res += detect_wiping(entries, read_data, usn_records, events)
    res += detect_record_anomalies(entries)
    res += detect_content_mismatch(entries, read_data)
    res += detect_journal(usn_gaps or [], usn_records)
    return res


def anti_forensic_score(indicators):
    """0-100 research score: noisy-or over per-technique max confidence, weighted. NOT a forensic conclusion."""
    w = {"log_clearing": 1.0, "timestamp_manipulation": 0.9, "file_wiping": 1.0, "evidence_destruction": 0.9, "mft_record_wipe": 0.6,
         "journal_tampering": 0.6, "metadata_inconsistency": 0.3}
    best = {}
    for i in indicators:
        if i.get("review_status") == "dismissed":
            continue
        best[i["technique"]] = max(best.get(i["technique"], 0), i["confidence"] * w.get(i["technique"], 0.5))
    return round(100 * noisy_or(list(best.values())), 1) if best else 0.0
