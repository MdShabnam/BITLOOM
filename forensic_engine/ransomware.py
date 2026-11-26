"""Ransomware-specific artefact identification and correlation (graph of artefacts with evidence on every edge).
Findings are indicators for analyst review; 'ransomware likelihood' is a research score, not a verdict."""
import re, math
from collections import Counter
from .ntfs import ft_to_iso, iso_to_ft
from .anti_forensics import SHADOW_CMD, SIG

NOTE_NAME = re.compile(r"(readme|read_me|how_?to|decrypt|restore|recover|_instruction|help_?decrypt|ransom|!!!)", re.I)
NOTE_WORDS = ["bitcoin", "btc", "wallet", "decrypt", "encrypted", "ransom", ".onion", "tor browser", "private key", "your files", "payment", "monero"]
KNOWN_EXT = {"locked", "lock", "encrypted", "crypt", "crypted", "crypto", "enc", "lockbit", "ryk", "ryuk", "conti", "wncry", "wnry", "cerber", "locky", "zepto",
             "wallet", "wcry", "akira", "blackcat", "hive", "royal", "basta", "xcrypt7", "enc_sim"}
COMMON_EXT = {"txt", "docx", "pdf", "jpg", "png", "zip", "db", "xlsx", "pptx", "exe", "dll", "pf", "evtx", "dat", "sqlite", "gif", "log", "tmp", "bak", "ini", "sys"}
SUSP_DIRS = re.compile(r"\\(temp|appdata|downloads|programdata|users\\public)\\", re.I)


def entropy(b):
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def has_signature(head):
    return any(head.startswith(m) for m in SIG)


def analyze(entries, read_data, events=None, burst_window=120, burst_min=10):
    events = events or []
    A, E = [], []          # artefacts, edges
    key = lambda t, i: "%s:%s" % (t, i)

    def art(t, ident, label, time=None, conf=0.5, evidence="", record_no=None, path=None, **kw):
        a = {"key": key(t, ident), "type": t, "label": label, "time": time, "confidence": round(conf, 3), "evidence": evidence,
             "record_no": record_no, "path": path, "review_status": "pending"}
        a.update(kw)
        A.append(a)
        return a["key"]

    def edge(s, d, rel, ev, score):
        E.append({"src": s, "dst": d, "relation": rel, "evidence": ev, "score": round(score, 3)})

    live = [e for e in entries if e.slot_state == "record" and e.has_fn and e.record_no >= 16 and not e.is_dir]
    # ---- notes
    notes = []
    for e in live:
        if e.name.lower().endswith((".txt", ".html", ".hta", ".rtf")) and NOTE_NAME.search(e.name):
            txt = read_data(e, 4096).decode("utf-8", "replace").lower()
            hits = [w for w in NOTE_WORDS if w in txt]
            conf = min(0.95, 0.25 + 0.12 * len(hits)) if hits else 0.15
            if hits or NOTE_NAME.search(e.name):
                notes.append((e, art("ransom_note", e.record_no, e.name, ft_to_iso(e.fn[0]), conf,
                                     "Name matches ransom-note pattern; content keywords: %s" % (", ".join(hits) or "none"), e.record_no, e.path, parent=e.parent, in_use=e.in_use)))
    # ---- extensions
    exts = Counter()
    byext = {}
    for e in live:
        if "." in e.name:
            x = e.name.rsplit(".", 1)[-1].lower()
            exts[x] += 1
            byext.setdefault(x, []).append(e)
    ext_keys = {}
    for x, n in exts.items():
        double = sum(1 for e in byext[x] if re.search(r"\.[a-z0-9]{2,5}\.%s$" % re.escape(x), e.name, re.I))
        if x in COMMON_EXT:
            continue
        if (x in KNOWN_EXT and n >= 2) or (double >= 4 and n >= 4):
            conf = 0.5 + (0.25 if x in KNOWN_EXT else 0) + (0.2 if double >= max(3, n * 0.8) else 0)
            ext_keys[x] = art("suspicious_extension", x, "." + x, None, min(conf, 0.95),
                              "%d files carry '.%s'; %d of them are appended to an existing document extension%s" % (n, x, double, "; extension is in the known-ransomware list" if x in KNOWN_EXT else ""),
                              count=n)
    # ---- encrypted content
    enc_files = []
    for x, k in ext_keys.items():
        for e in byext[x]:
            head = read_data(e, 4096)
            ent = entropy(head)
            conf = 0.85 if ent > 7.5 and not has_signature(head) else 0.4
            ek = art("encrypted_file", e.record_no, e.name, ft_to_iso(e.fn[1]), conf,
                     "Carries suspicious extension; first %d bytes entropy %.2f bits/byte, %s known file signature" % (len(head), ent, "no" if not has_signature(head) else "a"),
                     e.record_no, e.path, entropy=round(ent, 3), parent=e.parent)
            enc_files.append((e, ek))
            edge(ek, k, "has_extension", "name ends with .%s" % x, 0.9)
    # unexplained high-entropy files (no suspicious ext)
    for e in live:
        if e.in_use and e.name.rsplit(".", 1)[-1].lower() not in exts.keys() - set(ext_keys) | set() and False:
            pass
    # deleted originals
    names = {(e.parent, e.name.lower()): e for e in entries if e.slot_state == "record" and e.has_fn and not e.in_use and e.record_no >= 16}
    for e, ek in enc_files:
        base = re.sub(r"\.[^.]+$", "", e.name)
        o = names.get((e.parent, base.lower()))
        if o:
            ok = art("deleted_original", o.record_no, o.name, ft_to_iso(o.fn[1]), 0.7, "Deleted record in same directory with the pre-encryption file name", o.record_no, o.path)
            edge(ok, ek, "deleted_original_of", "same directory, name '%s' + '.%s'" % (base, e.name.rsplit('.', 1)[-1]), 0.8)
    # ---- mass modification
    ts = sorted(((e.fn[1] or e.si[1]), e) for e in live if e.in_use and (e.fn[1] or e.si[1]))
    bursts, cluster = [], []
    gap_max = 30 * 10_000_000        # files modified less than 30 s apart belong to the same burst
    def close(cl):
        if len(cl) >= burst_min:
            members = [e for _, e in cl]
            bursts.append((cl[0][0], cl[-1][0], members, Counter(e.name.rsplit(".", 1)[-1].lower() for e in members if "." in e.name)))
    for t_, e_ in ts:
        if cluster and t_ - cluster[-1][0] > gap_max:
            close(cluster); cluster = []
        cluster.append((t_, e_))
    close(cluster)
    burst_keys = []
    for k, (a, b, mem, xs) in enumerate(bursts):
        top, tn = xs.most_common(1)[0] if xs else ("", 0)
        conf = min(0.9, 0.4 + 0.5 * tn / len(mem)) if top in ext_keys else 0.4
        bk = art("mass_modification", k, "%d files modified in %.0fs" % (len(mem), (b - a) / 1e7), ft_to_iso(a), conf,
                 "%d files have $FILE_NAME modified times in one continuous burst (no gap > %ds; %s - %s); dominant extension .%s (%d)" % (len(mem), gap_max // 10_000_000, ft_to_iso(a)[:19], ft_to_iso(b)[:19], top, tn),
                 count=len(mem), start=ft_to_iso(a), end=ft_to_iso(b))
        burst_keys.append((bk, a, b, {m.record_no for m in mem}))
        for e, ek in enc_files:
            if e.record_no in {m.record_no for m in mem}:
                edge(ek, bk, "member_of_burst", "modified time inside burst window", 0.85)
    # notes <-> directories
    for ne, nk in notes:
        n_in = [ek for e, ek in enc_files if e.parent == ne.parent]
        for ek in n_in:
            edge(nk, ek, "same_directory", "note and encrypted file share directory record %d" % ne.parent, 0.6)
        for bk, a, b, ids in burst_keys:
            if abs((ne.fn[0] or ne.si[0]) - b) < 600 * 10_000_000:
                edge(bk, nk, "followed_by_note", "note created within 10 min of burst end", 0.7)
    # ---- execution traces
    exes = {}
    for e in live:
        if e.has_data and SUSP_DIRS.search(e.path + "\\") and e.name.lower().endswith((".exe", ".dll", ".scr", ".bat", ".ps1")):
            head = read_data(e, 2)
            if head[:2] == b"MZ" or not e.name.lower().endswith((".exe", ".dll")):
                exes[e.name.lower()] = (e, art("suspicious_executable", e.record_no, e.name, ft_to_iso(e.fn[0]), 0.5, "Executable in a user-writable/staging location (%s)" % e.path, e.record_no, e.path))
    pfs = {}
    for e in live:
        m = re.match(r"^(.+\.EXE)-[0-9A-F]{8}\.pf$", e.name, re.I)
        if m:
            pk = art("execution_trace", e.record_no, e.name, ft_to_iso(e.fn[0]), 0.55, "Prefetch file indicates '%s' was executed (creation time approximates first run)" % m.group(1), e.record_no, e.path, exe=m.group(1).lower(), time_ft=e.fn[0])
            pfs[m.group(1).lower()] = (e, pk)
            if m.group(1).lower() in exes:
                edge(pk, exes[m.group(1).lower()][1], "executes", "prefetch executable name equals file name", 0.85)
    cmds = []
    for ev in events:
        cmd = ev.get("command_line") or ""
        if ev["event_id"] == 4688 and cmd:
            img = (ev.get("image") or cmd).lower()
            for nm, (e, ek) in exes.items():
                if nm in img.replace("/", "\\").split("\\")[-1] or nm in img:
                    ck = art("process_event", ev["record_id"], "EID 4688 " + nm, ev["time_utc"], 0.7, "Process creation event for %s" % cmd[:100])
                    edge(ck, ek, "executes", "event image matches file name", 0.85)
        if ev["event_id"] == 4688 and SHADOW_CMD.search(cmd):
            ck = art("recovery_inhibition", ev["record_id"], cmd[:60], ev["time_utc"], 0.8, "Command removes shadow copies/recovery options: %s" % cmd[:100])
            cmds.append((ck, ev))
        if ev["event_id"] == 7045:
            art("service_install", ev["record_id"], "EID 7045", ev["time_utc"], 0.45, (ev.get("message") or "")[:120])
    for ck, ev in cmds:
        t = iso_to_ft(ev["time_utc"])
        for bk, a, b, ids in burst_keys:
            if 0 < a - t < 3600 * 10_000_000:
                edge(ck, bk, "precedes", "%.0fs before burst start" % ((a - t) / 1e7), 0.8)
    for nm, (e, ek) in exes.items():
        for bk, a, b, ids in burst_keys:
            t = e.fn[0]
            if 0 < a - t < 6 * 3600 * 10_000_000:
                edge(ek, bk, "precedes", "created %.0fs before burst start" % ((a - t) / 1e7), 0.6)
    # ---- score
    present = {
        "note": max([a["confidence"] for a in A if a["type"] == "ransom_note"] or [0]),
        "extension": max([a["confidence"] for a in A if a["type"] == "suspicious_extension"] or [0]),
        "burst": max([a["confidence"] for a in A if a["type"] == "mass_modification"] or [0]),
        "content": max([a["confidence"] for a in A if a["type"] == "encrypted_file"] or [0]),
        "inhibit": max([a["confidence"] for a in A if a["type"] == "recovery_inhibition"] or [0]),
        "exec": max([a["confidence"] for a in A if a["type"] in ("execution_trace", "suspicious_executable")] or [0]),
    }
    wts = {"note": 0.2, "extension": 0.2, "burst": 0.2, "content": 0.2, "inhibit": 0.1, "exec": 0.1}
    score = round(100 * sum(wts[k] * v for k, v in present.items()), 1)
    return {"artifacts": A, "edges": E, "score": score, "score_components": present,
            "score_note": "Research indicator combining artefact categories; NOT a determination that ransomware occurred."}
