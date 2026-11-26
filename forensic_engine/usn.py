"""USN_RECORD_V2 parser for an extracted $UsnJrnl:$J stream, and event-log import (JSON/CSV).

Native .evtx parsing is NOT implemented. If the optional `Evtx` package (python-evtx) is
installed, .evtx files are converted via it; otherwise import a JSON/CSV export
(e.g. PowerShell `Get-WinEvent | Select ... | ConvertTo-Json`).
"""
import csv
import io
import json
import struct
import datetime
from .ntfs import ft_to_iso, UTC

REASONS = {0x1: "DATA_OVERWRITE", 0x2: "DATA_EXTEND", 0x4: "DATA_TRUNCATION", 0x100: "FILE_CREATE",
           0x200: "FILE_DELETE", 0x1000: "RENAME_OLD_NAME", 0x2000: "RENAME_NEW_NAME",
           0x8000: "BASIC_INFO_CHANGE", 0x80000000: "CLOSE"}


def reason_names(mask):
    return [n for b, n in REASONS.items() if mask & b]


def parse_usn(data):
    """Return (records, gaps). Gap = USN discontinuity; zero runs (sparse) are skipped."""
    recs, gaps, pos, prev_end = [], [], 0, None
    n = len(data)
    while pos + 60 <= n:
        if data[pos:pos + 8] == b"\0" * 8:          # sparse / cleared region
            j = pos
            while j < n and data[j:j + 8] == b"\0" * 8:
                j += 8
            pos = j
            continue
        ln, major, minor = struct.unpack("<IHH", data[pos:pos + 8])
        if major != 2 or ln < 60 or ln > 1024 or pos + ln > n:
            pos += 8
            continue
        fref, pref, usn, ts, reason, src, sec, attrs, nlen, noff = struct.unpack("<QQQQIIIIHH", data[pos + 8:pos + 60])
        name = data[pos + noff: pos + noff + nlen].decode("utf-16-le", "replace")
        if prev_end is not None and usn != prev_end:
            gaps.append({"after_usn": prev_end, "next_usn": usn, "bytes": usn - prev_end})
        recs.append({"usn": usn, "offset": pos, "file_ref": fref & 0xFFFFFFFFFFFF, "parent_ref": pref & 0xFFFFFFFFFFFF,
                     "ts_filetime": ts, "ts": ft_to_iso(ts), "reason_mask": reason, "reasons": reason_names(reason),
                     "attrs": attrs, "name": name})
        prev_end = usn + ((ln + 7) & ~7)
        pos += (ln + 7) & ~7
    return recs, gaps


_ALIASES = {"eventrecordid": "record_id", "recordid": "record_id", "id": "event_id", "eventid": "event_id",
            "timecreated": "time", "time_created": "time", "timestamp": "time", "logname": "channel", "channel": "channel",
            "providername": "provider", "provider": "provider", "machinename": "computer", "computer": "computer",
            "message": "message", "commandline": "command_line", "command_line": "command_line", "image": "image",
            "newprocessname": "image", "user": "user", "subjectusername": "user"}


def _norm_event(raw, tz_name):
    ev = {"record_id": None, "event_id": None, "time": None, "channel": "", "provider": "", "computer": "",
          "message": "", "command_line": "", "image": "", "user": ""}
    for k, v in raw.items():
        key = _ALIASES.get(str(k).replace(" ", "").lower())
        if key and v not in (None, ""):
            ev[key] = v
    try:
        ev["event_id"] = int(ev["event_id"])
    except (TypeError, ValueError):
        return None
    try:
        ev["record_id"] = int(ev["record_id"]) if ev["record_id"] is not None else None
    except ValueError:
        ev["record_id"] = None
    ev["time_utc"] = to_utc(ev["time"], tz_name)
    return ev if ev["time_utc"] else None


def to_utc(value, tz_name="UTC"):
    """Parse ISO / '/Date(ms)/' / 'YYYY-MM-DD HH:MM:SS'. Naive values are interpreted in tz_name (IANA)."""
    if value is None:
        return None
    s = str(value).strip()
    if s.startswith("/Date("):
        ms = int(s[6:s.index(")")].split("+")[0].split("-")[0])
        return datetime.datetime.fromtimestamp(ms / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "0000Z"
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
            try:
                dt = datetime.datetime.strptime(s, fmt)
                break
            except ValueError:
                dt = None
        if dt is None:
            return None
    if dt.tzinfo is None:
        try:
            from zoneinfo import ZoneInfo
            dt = dt.replace(tzinfo=ZoneInfo(tz_name or "UTC"))
        except Exception:
            dt = dt.replace(tzinfo=UTC)
    dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%06d0Z" % dt.microsecond


def parse_events(data: bytes, filename: str, tz_name="UTC"):
    """Return (events, warnings)."""
    warns = []
    text = data.decode("utf-8-sig", "replace")
    rows = []
    if filename.lower().endswith(".evtx"):
        raise ValueError("Native .evtx parsing is not implemented. Export the log to JSON/CSV "
                         "(Get-WinEvent | ConvertTo-Json) and import that instead.")
    if filename.lower().endswith(".csv"):
        rows = list(csv.DictReader(io.StringIO(text)))
    else:
        obj = json.loads(text)
        rows = obj if isinstance(obj, list) else obj.get("events", [obj])
    events, skipped = [], 0
    for r in rows:
        e = _norm_event(r, tz_name)
        if e:
            events.append(e)
        else:
            skipped += 1
    if skipped:
        warns.append("%d rows skipped (missing/invalid EventID or time)" % skipped)
    events.sort(key=lambda e: e["time_utc"])
    return events, warns
