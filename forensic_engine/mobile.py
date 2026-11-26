"""Import of ALEAPP/iLEAPP report output (extension module; NOT part of the Windows/NTFS core).

Accepts a ZIP of the report folder. Reads `_TSV Exports/*.tsv` (one per parsing module) and, when present,
`_Timeline/tl.db`. Every file in the report is hashed (SHA-256) into a manifest so later modification is detectable.
VALIDATION STATUS: exercised only against synthetic fixtures that mimic the documented layout; not yet run
against real ALEAPP/iLEAPP output. Column names differ per module, so timestamps are detected heuristically.
"""
import csv, io, hashlib, json, re, sqlite3, zipfile, tempfile, os
from .usn import to_utc

TS_HINT = re.compile(r"(time|date|timestamp|created|modified|accessed)", re.I)


def import_report(zip_path, tz_name="UTC", max_rows=200000):
    manifest, rows_out, warns = [], [], []
    tool = "unknown"
    with zipfile.ZipFile(zip_path) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        for n in names:
            if ".." in n.split("/") or n.startswith("/"):
                warns.append("skipped unsafe path %s" % n)
                continue
            data = z.read(n)
            manifest.append({"path": n, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        low = " ".join(names).lower()
        tool = "iLEAPP" if "ileapp" in low or "ios" in low else "ALEAPP" if "aleapp" in low or "android" in low else "ALEAPP/iLEAPP (unidentified)"
        for n in names:
            if "_tsv exports/" in n.lower() and n.lower().endswith(".tsv"):
                module = os.path.splitext(os.path.basename(n))[0]
                text = z.read(n).decode("utf-8", "replace")
                rd = csv.DictReader(io.StringIO(text), delimiter="\t")
                for r in rd:
                    if len(rows_out) >= max_rows:
                        warns.append("row limit reached"); break
                    t = None
                    for k, v in r.items():
                        if k and TS_HINT.search(k) and v:
                            t = to_utc(v, tz_name)
                            if t:
                                break
                    summ = "; ".join("%s=%s" % (k, (v or "")[:40]) for k, v in list(r.items())[:4] if k)
                    rows_out.append({"module": module, "time_utc": t, "summary": summ[:300], "row": r})
            if n.lower().endswith("_timeline/tl.db"):
                fd, p = tempfile.mkstemp(suffix=".db"); os.write(fd, z.read(n)); os.close(fd)
                try:
                    c = sqlite3.connect("file:%s?mode=ro" % p, uri=True)
                    for key, act, dl in c.execute("select key, activity, datalist from data limit ?", (max_rows,)):
                        rows_out.append({"module": "timeline:" + str(act), "time_utc": to_utc(key, tz_name), "summary": str(dl)[:300], "row": {"key": key, "activity": act, "datalist": str(dl)}})
                except Exception as e:
                    warns.append("tl.db unreadable: %s" % e)
                finally:
                    os.remove(p)
    if not any(m["path"].lower().endswith(".tsv") for m in manifest):
        warns.append("No _TSV Exports/*.tsv found: report layout not recognised")
    mhash = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    return {"tool": tool, "manifest": manifest, "manifest_sha256": mhash, "rows": rows_out, "warnings": warns}


def verify_manifest(zip_path, manifest):
    cur = {}
    with zipfile.ZipFile(zip_path) as z:
        for n in z.namelist():
            if not n.endswith("/"):
                cur[n] = hashlib.sha256(z.read(n)).hexdigest()
    changed = [m["path"] for m in manifest if cur.get(m["path"]) != m["sha256"]]
    added = [p for p in cur if p not in {m["path"] for m in manifest}]
    return {"ok": not changed and not added, "modified_or_missing": changed, "added": added}
