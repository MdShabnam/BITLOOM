"""Integrated timeline: normalises every source to UTC, classifies events, flags anomalies, supports filtering/tz display."""
import datetime
from collections import Counter
from .ntfs import ft_to_iso, iso_to_ft, UTC

MACB = [("created", 0), ("modified", 1), ("mft_changed", 2), ("accessed", 3)]


def build(entries, events=None, usn_records=None, indicators=None, ransomware=None, carved=None, stomped_records=None, prefer_fn_for_stomped=True):
    """Return list of event dicts. Timestamps of records flagged as manipulated are marked unreliable and the $FN time is added as the corroborated alternative."""
    ev = []
    stomped_records = stomped_records or set()

    def add(t, source, etype, cat, desc, ref=None, reliable=True, **kw):
        if t:
            d = {"time_utc": t, "source": source, "event_type": etype, "category": cat, "description": desc, "ref": ref, "reliable": reliable, "anomaly": 0, "anomaly_reason": ""}
            d.update(kw)
            ev.append(d)

    for e in entries:
        if e.slot_state != "record" or not e.has_fn or e.record_no < 16:
            continue
        stomp = e.record_no in stomped_records
        for nm, i in MACB:
            if e.has_si:
                add(ft_to_iso(e.si[i]), "mft_si", nm, "filesystem", "[$SI %s] %s%s" % (nm, e.path, "" if e.in_use else " (deleted)"), "mft:%d" % e.record_no,
                    reliable=not stomp, record_no=e.record_no, path=e.path, deleted=int(not e.in_use))
        if stomp or True:
            for nm, i in MACB[:2]:
                if stomp or ft_to_iso(e.fn[i]) != ft_to_iso(e.si[i]):
                    add(ft_to_iso(e.fn[i]), "mft_fn", nm, "filesystem", "[$FN %s] %s%s" % (nm, e.path, " (SI flagged unreliable)" if stomp else ""), "mft:%d" % e.record_no,
                        reliable=True, record_no=e.record_no, path=e.path, deleted=int(not e.in_use))
        if not e.in_use:
            add(ft_to_iso(e.fn[1]), "mft_fn", "deleted_trace", "deleted", "Deleted file record: %s" % e.path, "mft:%d" % e.record_no, record_no=e.record_no, path=e.path, deleted=1)
    for r in usn_records or []:
        add(r["ts"], "usn", "+".join(r["reasons"]) or "usn", "filesystem", "[USN %d] %s %s" % (r["usn"], r["name"], ",".join(r["reasons"])), "usn:%d" % r["usn"], record_no=r["file_ref"])
    for x in events or []:
        cat = "logs"
        et = "event_%d" % x["event_id"]
        if x["event_id"] in (1102, 104):
            et, cat = "log_cleared", "anti_forensic"
        elif x["event_id"] == 4688:
            et, cat = "process_created", "execution"
        elif x["event_id"] == 7045:
            et, cat = "service_installed", "execution"
        add(x["time_utc"], "eventlog", et, cat, "[EID %d %s] %s" % (x["event_id"], x["channel"], (x.get("command_line") or x.get("message") or "")[:140]), "evt:%s" % x["record_id"])
    for ind in indicators or []:
        t = ind.get("event_time")
        if t:
            add(t, "indicator", "anti_forensic_indicator", "anti_forensic", "[%s] %s" % (ind["rule_id"], ind["reason"][:140]), "ind:%s" % ind.get("id", ""), record_no=ind.get("record_no"))
    for a in (ransomware or {}).get("artifacts", []):
        if a.get("time") and a["type"] in ("ransom_note", "mass_modification", "recovery_inhibition", "execution_trace", "suspicious_executable", "service_install"):
            add(a["time"], "ransomware", a["type"], "ransomware", "[%s] %s" % (a["type"], a["label"]), a["key"], record_no=a.get("record_no"))
    for c in carved or []:
        pass
    ev.sort(key=lambda e: e["time_utc"])
    mark_anomalies(ev)
    return ev


def mark_anomalies(ev, z=3.5, min_events=15):
    """Per-minute event-rate bursts (robust z-score on MAD) and events whose source timestamp was flagged unreliable."""
    fs = [e for e in ev if e["source"] in ("mft_fn",) and e["event_type"] == "modified"]
    bins = Counter(e["time_utc"][:16] for e in fs)
    if len(bins) >= 5:
        vals = sorted(bins.values())
        med = vals[len(vals) // 2]
        mad = sorted(abs(v - med) for v in vals)[len(vals) // 2] or 1
        hot = {k for k, v in bins.items() if v >= min_events and 0.6745 * (v - med) / mad > z}
        for e in fs:
            if e["time_utc"][:16] in hot:
                e["anomaly"] = 1
                e["anomaly_reason"] = "Burst: %d modifications in this minute (robust z > %.1f)" % (bins[e["time_utc"][:16]], z)
    for e in ev:
        if not e["reliable"]:
            e["anomaly"] = 1
            e["anomaly_reason"] = "Timestamp from a record with a timestamp-manipulation indicator"
        elif e["category"] == "anti_forensic":
            e["anomaly"] = 1
            e["anomaly_reason"] = e["anomaly_reason"] or "Anti-forensic event"


def to_tz(iso_utc, tz_name):
    try:
        from zoneinfo import ZoneInfo
        d = datetime.datetime.strptime(iso_utc[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC).astimezone(ZoneInfo(tz_name))
        return d.strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return iso_utc
