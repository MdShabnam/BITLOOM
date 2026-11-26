"""Controlled, BENIGN ransomware/anti-forensics scenario generator.

Writes a synthetic NTFS-like raw image (valid boot sector + MFT with proper fixups) plus a
USN journal stream, an exported event log (JSON) and a ground-truth file.

SAFETY: no malware is created or executed. The "ransomware" is a keystream XOR of the
scenario's own synthetic documents (SHA-256 counter mode); the "dropper" is a dummy PE
header with random bytes (never runnable). Everything is synthetic and clearly labelled.
The image is NOT a real Windows volume: it is a research fixture for validating the pipeline.
"""
import datetime
import hashlib
import io
import json
import os
import random
import sqlite3
import struct
import tempfile
import zipfile
import zlib

from .ntfs import dt_to_ft, ft_to_iso, UTC

CLUSTER, REC, SECTOR = 4096, 1024, 512
NOTE_TEXT = ("*** SIMULATED RANSOM NOTE (benign research fixture) ***\r\nYour files have been encrypted.\r\n"
             "To decrypt your files send 0.5 bitcoin to wallet bc1qSIMULATEDEXAMPLE0000 and contact "
             "http://simulatedxyz.onion/recover with your ID.\r\nThis is a synthetic test artefact.\r\n")
WORDS = ("quarterly budget meeting project report customer invoice schedule review plan summary team analysis "
         "department policy contract proposal revenue forecast training document archive memo notes agenda "
         "resource client delivery vendor risk audit compliance strategy roadmap milestone").split()


# ---------------------------------------------------------------- content makers
def _text(rng, n):
    out, size = [], 0
    while size < n:
        w = " ".join(rng.choice(WORDS) for _ in range(rng.randint(6, 14))).capitalize() + ".\n"
        out.append(w)
        size += len(w)
    return "".join(out).encode()[:n]


def _png(rng, w=96, h=64):
    raw = b"".join(b"\0" + bytes((x * 3 + y * 5 + rng.randint(0, 40)) & 255 for x in range(w) for _ in range(3)) for y in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")


def _jpeg(rng, w=160, h=120):
    from PIL import Image
    im = Image.new("RGB", (w, h))
    px = im.load()
    a, b = rng.randint(0, 255), rng.randint(0, 255)
    for x in range(w):
        for y in range(h):
            px[x, y] = ((x * 2 + a + rng.randint(0, 60)) & 255, (y * 2 + b + rng.randint(0, 60)) & 255, (x + y + rng.randint(0, 90)) & 255)
    bio = io.BytesIO()
    im.save(bio, "JPEG", quality=85)
    return bio.getvalue()


def _pdf(rng, n=3000):
    body = _text(rng, n).decode().replace("(", "[").replace(")", "]").replace("\\", "/")
    lines = body.split("\n")[:40]
    stream = "BT /F1 10 Tf 40 780 Td 12 TL " + " ".join("(%s) Tj T*" % l[:90] for l in lines) + " ET"
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(stream) + stream.encode() + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    return bytes(out)


def _docx(rng, n=9000):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'/>")
        z.writestr("word/document.xml", "<w:document><w:body>" + "".join("<w:p><w:t>%s</w:t></w:p>" % l for l in _text(rng, n).decode().split("\n")) + "</w:body></w:document>")
        z.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>alice</dc:creator></cp:coreProperties>")
    return bio.getvalue()


def _sqlite(rng):
    fd, p = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    c = sqlite3.connect(p)
    c.execute("create table t(id integer primary key, a text, b real)")
    c.executemany("insert into t(a,b) values(?,?)", [(rng.choice(WORDS) + str(i), rng.random()) for i in range(rng.randint(150, 400))])
    c.commit()
    c.close()
    d = open(p, "rb").read()
    os.remove(p)
    return d


def _pe(rng, size=0x4000):
    """Dummy, non-executable PE container (valid header layout, random section body)."""
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
    so = 0x80 + 24 + 0xE0
    hdr[so:so + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", hdr, so + 8, size, 0x1000, size, 0x200)
    return bytes(hdr) + bytes(rng.randrange(256) for _ in range(size))


def keystream_xor(data, key):
    out, ctr = bytearray(), 0
    while len(out) < len(data):
        out += hashlib.sha256(key + struct.pack("<Q", ctr)).digest()
        ctr += 1
    return bytes(a ^ b for a, b in zip(data, out))


# ---------------------------------------------------------------- MFT writer
def _attr_res(atype, content, attr_id):
    body = content + b"\0" * (-len(content) % 8)
    h = struct.pack("<IIBBHHHIHBB", atype, 24 + len(body), 0, 0, 24, 0, attr_id, len(content), 24, 0, 0)
    return h + body


def _runlist(runs):
    out, prev = bytearray(), 0
    for lcn, ln in runs:
        ls = max(1, (ln.bit_length() + 7) // 8)
        delta = lcn - prev
        osz = max(1, (delta.bit_length() + 8) // 8)
        out.append(ls | (osz << 4))
        out += ln.to_bytes(ls, "little") + delta.to_bytes(osz, "little", signed=True)
        prev = lcn
    out.append(0)
    return bytes(out)


def _attr_nonres(atype, runs, real, attr_id):
    rl = _runlist(runs)
    rl += b"\0" * (-len(rl) % 8)
    nclu = sum(l for _, l in runs)
    h = struct.pack("<IIBBHHHQQHHIQQQ", atype, 64 + len(rl), 1, 0, 64, 0, attr_id, 0, nclu - 1, 64, 0, 0,
                    nclu * CLUSTER, real, real)
    return h + rl


def build_record(no, in_use, is_dir, si, fn, name, parent, data_attr, seq=1):
    sic = struct.pack("<4QI", *si, 0x20) + b"\0" * 36          # 72-byte NTFS 1.2-style $SI
    nm = name.encode("utf-16-le")
    fnc = struct.pack("<Q4QQQII", (parent | (1 << 48)), *fn, data_attr[1], data_attr[2], 0x10000000 if is_dir else 0x20, 0)
    fnc += bytes([len(name), 1]) + nm
    attrs = _attr_res(0x10, sic, 0) + _attr_res(0x30, fnc, 1)
    if data_attr[0] is not None:
        attrs += data_attr[0]
    attrs += b"\xff\xff\xff\xff" + b"\0" * 4
    rec = bytearray(REC)
    rec[0:4] = b"FILE"
    struct.pack_into("<HH", rec, 4, 48, 3)
    struct.pack_into("<H", rec, 0x10, seq)
    struct.pack_into("<HHHII", rec, 0x12, 1, 56, (1 if in_use else 0) | (2 if is_dir else 0), 56 + len(attrs), REC)
    struct.pack_into("<H", rec, 0x28, 4)
    struct.pack_into("<I", rec, 0x2C, no)
    rec[56:56 + len(attrs)] = attrs
    if 56 + len(attrs) > REC - 4:
        raise ValueError("MFT record overflow for %s" % name)
    usn = b"\x01\x00"
    rec[48:50] = usn
    rec[50:52], rec[52:54] = rec[510:512], rec[1022:1024]
    rec[510:512] = usn
    rec[1022:1024] = usn
    return bytes(rec)


def data_resident(content):
    return (_attr_res(0x80, content, 2), len(content), 0)


class Volume:
    def __init__(self, rng, max_records=1024, total_clusters=3600):
        self.rng, self.max_records, self.total = rng, max_records, total_clusters
        self.mft_lcn = 4
        self.mft_clusters = max_records * REC // CLUSTER
        self.data_start = self.mft_lcn + self.mft_clusters
        self.free = [[self.data_start, total_clusters - self.data_start]]
        self.records = {}            # no -> bytes
        self.writes = []             # (lcn, bytes)
        self.next_no = 16
        self.files = {}              # no -> info

    def alloc(self, n, fragmented=False):
        if fragmented and n >= 4 and len(self.free) >= 1 and self.free[-1][1] > n:
            a = n // 2
            s0 = self.free[0][0]
            self.free[0][0] += a
            self.free[0][1] -= a
            self.free[-1][1] -= (n - a)
            return [(s0, a), (self.free[-1][0] + self.free[-1][1], n - a)]
        ext = self.free[0]
        s = ext[0]
        ext[0] += n
        ext[1] -= n
        if ext[1] < 0:
            raise RuntimeError("image full; increase total_clusters")
        return [(s, n)]

    def put(self, runs, data):
        pos = 0
        for lcn, ln in runs:
            chunk = data[pos:pos + ln * CLUSTER]
            self.writes.append((lcn, chunk.ljust(ln * CLUSTER, b"\0")))
            pos += ln * CLUSTER

    def add(self, name, parent, data=b"", times=None, is_dir=False, deleted=False, fragmented=False,
            fn_times=None, wipe=None, meta=None):
        no = self.next_no
        self.next_no += 1
        si = times
        fn = fn_times or times
        if is_dir or len(data) <= 380:
            da = data_resident(data) if not is_dir else (None, 0, 0)
            runs = []
        else:
            runs = self.alloc((len(data) + CLUSTER - 1) // CLUSTER, fragmented)
            self.put(runs, data)
            da = (_attr_nonres(0x80, runs, len(data), 2), len(runs) and sum(l for _, l in runs) * CLUSTER, len(data))
        self.records[no] = build_record(no, not deleted, is_dir, si, fn, name, parent, da)
        self.files[no] = {"record_no": no, "name": name, "parent": parent, "runs": runs, "size": len(data), "deleted": deleted}
        if meta:
            self.files[no].update(meta)
        return no

    def wipe_runs(self, no, mode, rng):
        runs = self.files[no]["runs"]
        n = sum(l for _, l in runs) * CLUSTER
        if mode == "zero":
            blob = b"\0" * n
        elif mode == "pattern":
            blob = bytes([rng.choice((0xAA, 0x55, 0xFF))]) * n
        elif mode == "random":
            blob = bytes(rng.randrange(256) for _ in range(n))
        else:
            return
        self.put(runs, blob)

    def zero_record(self, no):
        self.records[no] = b"\0" * REC

    def write_image(self, path):
        img = bytearray(self.total * CLUSTER)
        boot = bytearray(512)
        boot[0:3] = b"\xeb\x52\x90"
        boot[3:11] = b"NTFS    "
        struct.pack_into("<HBH", boot, 0x0B, SECTOR, CLUSTER // SECTOR, 0)
        struct.pack_into("<Q", boot, 0x28, self.total * CLUSTER // SECTOR)
        struct.pack_into("<QQ", boot, 0x30, self.mft_lcn, self.mft_lcn)
        struct.pack_into("<b", boot, 0x40, -10)
        boot[510:512] = b"\x55\xaa"
        img[0:512] = boot
        base = self.mft_lcn * CLUSTER
        for no, rec in self.records.items():
            img[base + no * REC: base + (no + 1) * REC] = rec
        for lcn, d in self.writes:
            img[lcn * CLUSTER: lcn * CLUSTER + len(d)] = d
        with open(path, "wb") as f:
            f.write(img)

    def finish_system_records(self, t):
        names = ["$MFT", "$MFTMirr", "$LogFile", "$Volume", "$AttrDef", ".", "$Bitmap", "$Boot", "$BadClus", "$Secure", "$UpCase", "$Extend"]
        for i, n in enumerate(names):
            if i == 0:
                da = (_attr_nonres(0x80, [(self.mft_lcn, self.mft_clusters)], self.max_records * REC, 2), self.mft_clusters * CLUSTER, self.max_records * REC)
            else:
                da = (None, 0, 0)
            self.records[i] = build_record(i, True, i == 5, (t,) * 4, (t,) * 4, n, 5, da)


# ---------------------------------------------------------------- scenario
def build_usn(records):
    out = bytearray()
    for r in records:
        nm = r["name"].encode("utf-16-le")
        ln = 60 + len(nm)
        ln_al = (ln + 7) & ~7
        usn = len(out) if r.get("usn") is None else r["usn"]
        if r.get("usn") is not None and usn > len(out):
            out += b"\0" * (usn - len(out))
        out += struct.pack("<IHHQQQQIIIIHH", ln, 2, 0, r["file_ref"] | (1 << 48), r["parent_ref"] | (1 << 48), len(out),
                           r["ts"], r["reason"], 0, 0, 0x20, len(nm), 60) + nm
        out += b"\0" * (ln_al - ln)
    return bytes(out)


def generate_scenario(outdir, seed=1, n_docs=36, wipe_mix=None, usn_gap=True, log_clear=True, use_wiper=True,
                      tz_offset_hours=5.5, ransomware=True, name="scenario"):
    """Generate image + usn + events + ground truth. Returns dict of file paths."""
    rng = random.Random(seed)
    os.makedirs(outdir, exist_ok=True)
    wipe_mix = wipe_mix or {"intact": 0.55, "zero": 0.15, "pattern": 0.12, "random": 0.18}
    vol = Volume(rng)
    t0 = datetime.datetime(2025, 9, 1, 9, 0, tzinfo=UTC) + datetime.timedelta(days=rng.randint(0, 20))
    t_att = t0 + datetime.timedelta(days=21, hours=rng.randint(0, 6), minutes=rng.randint(0, 59), seconds=rng.randint(0, 59))

    def tk():
        return rng.randint(1, 9_999_999)

    def T(dt, ticks=None):
        return dt_to_ft(dt, ticks if ticks is not None else tk())

    def normal_times(created):
        c = T(created)
        m = T(created + datetime.timedelta(minutes=rng.randint(0, 3000)))
        return (c, m, m, T(created + datetime.timedelta(hours=rng.randint(1, 900)))), (c, m, m, c)

    root = 5
    d_users = vol.add("Users", root, is_dir=True, times=(T(t0),) * 4)
    d_alice = vol.add("alice", d_users, is_dir=True, times=(T(t0),) * 4)
    dirs = {n: vol.add(n, d_alice, is_dir=True, times=(T(t0),) * 4) for n in ("Documents", "Pictures", "Desktop", "Downloads")}
    d_appdata = vol.add("AppData", d_alice, is_dir=True, times=(T(t0),) * 4)
    d_temp = vol.add("Temp", d_appdata, is_dir=True, times=(T(t0),) * 4)
    d_win = vol.add("Windows", root, is_dir=True, times=(T(t0),) * 4)
    d_pf = vol.add("Prefetch", d_win, is_dir=True, times=(T(t0),) * 4)
    d_logs = vol.add("winevt", d_win, is_dir=True, times=(T(t0),) * 4)

    truth = {"seed": seed, "t_attack": t_att.isoformat(), "files": [], "timestomp": [], "wiped": [], "mft_wiped": [],
             "log_cleared": False, "journal_gap": False, "events": [], "notes": [], "encrypted": [],
             "ransom_ext": None, "benign_confounders": [], "deleted_benign": [], "tz_offset_hours": tz_offset_hours,
             "use_wiper": use_wiper, "usn_gap": usn_gap, "log_cleared_flag": log_clear,
             "acquired_utc": (t_att + datetime.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
             "disclaimer": "Synthetic benign fixture. Ground truth authored by the generator."}

    makers = [("docx", _docx, 30), ("txt", lambda r: _text(r, r.randint(2500, 14000)), 20), ("pdf", _pdf, 15),
              ("jpg", _jpeg, 15), ("png", _png, 10), ("sqlite", _sqlite, 5), ("zip", _docx, 5)]
    kinds = [k for k, _, w in makers for _ in range(w)]
    fmap = {k: f for k, f, _ in makers}
    ext_of = {"docx": "docx", "txt": "txt", "pdf": "pdf", "jpg": "jpg", "png": "png", "sqlite": "db", "zip": "zip"}

    targets = []
    for i in range(n_docs):
        k = rng.choice(kinds)
        folder = rng.choice(["Documents", "Documents", "Pictures" if k in ("jpg", "png") else "Desktop"])
        if k in ("jpg", "png"):
            folder = "Pictures"
        created = t0 + datetime.timedelta(days=rng.uniform(0, 19), hours=rng.uniform(0, 8))
        content = fmap[k](rng)
        nm = "%s_%03d.%s" % (rng.choice(WORDS), i, ext_of[k])
        si, fn = normal_times(created)
        frag = len(content) > 3 * CLUSTER and rng.random() < 0.25
        no = vol.add(nm, dirs[folder], content, times=si, fn_times=fn, fragmented=frag,
                     meta={"kind": k, "folder": folder, "created": created.isoformat(), "fragmented": frag})
        vol.files[no]["sha256"] = hashlib.sha256(content).hexdigest()
        targets.append((no, nm, folder, content, k, created, si, fn))

    # benign files outside the encryption scope + confounders
    conf_ts = []
    for j in range(8):
        created = t0 + datetime.timedelta(days=rng.uniform(0, 15))
        content = _text(rng, rng.randint(1500, 6000))
        si, fn = normal_times(created)
        nm = "download_%02d.txt" % j
        if j < 4:       # extracted-from-archive style: SI.created older than FN.created (benign), non-stomped
            fn = tuple(T(created + datetime.timedelta(days=3)) for _ in range(4))
        else:           # whole-second timestamps (archive extraction / FAT origin)
            si = tuple(dt_to_ft(created + datetime.timedelta(minutes=i), 0) for i in range(4))
            fn = tuple(dt_to_ft(created + datetime.timedelta(minutes=i), 0) for i in range(4))
        no = vol.add(nm, dirs["Downloads"], content, times=si, fn_times=fn, meta={"kind": "txt", "benign_confounder": True})
        conf_ts.append(no)
    truth["benign_confounders"] = conf_ts
    for j in range(5):  # legitimately deleted benign files, intact content
        created = t0 + datetime.timedelta(days=rng.uniform(0, 10))
        content = rng.choice([_pdf, _docx])(rng) if j % 2 else _jpeg(rng)
        si, fn = normal_times(created)
        no = vol.add("old_%d.%s" % (j, "pdf" if j % 2 else "jpg"), dirs["Downloads"], content, times=si, fn_times=fn, deleted=True,
                     meta={"kind": "pdf" if j % 2 else "jpg"})
        vol.files[no]["sha256"] = hashlib.sha256(content).hexdigest()
        truth["deleted_benign"].append(no)

    # system placeholders
    for pf in ("CHROME.EXE-3F2A1B9C.pf", "NOTEPAD.EXE-D8C1A42B.pf", "EXPLORER.EXE-A1B2C3D4.pf"):
        c = t0 + datetime.timedelta(days=rng.uniform(0, 18))
        si, fn = normal_times(c)
        vol.add(pf, d_pf, b"SCCA" + bytes(rng.randrange(256) for _ in range(60)), times=si, fn_times=fn)
    for lg in ("Security.evtx", "System.evtx", "Application.evtx"):
        c = t0
        data = b"ElfFile\0" + bytes(rng.randrange(256) for _ in range(3 * CLUSTER))
        si, fn = normal_times(c)
        no = vol.add(lg, d_logs, data, times=si, fn_times=fn, meta={"kind": "evtx"})
        vol.files[no]["sha256"] = hashlib.sha256(data).hexdigest()

    usn, ev = [], []
    rid = [1000]

    def event(dt, eid, ch, cmd="", img="", msg="", prov="Microsoft-Windows-Security-Auditing", gt=None):
        local = dt.astimezone(datetime.timezone(datetime.timedelta(hours=tz_offset_hours)))
        ev.append({"EventRecordID": rid[0], "Id": eid, "TimeCreated": local.isoformat(), "LogName": ch, "ProviderName": prov,
                   "MachineName": "WS-ALICE01", "Message": msg, "CommandLine": cmd, "Image": img, "User": "alice"})
        rid[0] += 1
        if gt:
            truth["events"].append({"key": gt, "time_utc": dt.isoformat(), "source": "eventlog", "event_id": eid})

    for k in range(10):
        event(t0 + datetime.timedelta(days=k * 2, hours=1), 4624, "Security", msg="An account was successfully logged on.")
    if not ransomware:
        _finalize(vol, outdir, name, usn, ev, truth, rng, t_att)
        return _paths(outdir, name)

    # --- attack
    tag = lambda s: t_att + datetime.timedelta(seconds=s)
    dropper = _pe(rng)
    ds, df = (T(tag(0)),) * 4, (T(tag(0)),) * 4
    dno = vol.add("svc_update.exe", d_temp, dropper, times=ds, fn_times=df, meta={"kind": "pe", "role": "dropper"})
    vol.files[dno]["sha256"] = hashlib.sha256(dropper).hexdigest()
    helper = _pe(rng, 0x2000)
    hno = vol.add("svc_helper.dll", d_temp, helper, times=(T(tag(3)),) * 4, fn_times=(T(tag(3)),) * 4, meta={"kind": "pe", "role": "helper"})
    adv = vol.add("update_cache.dat", d_temp, bytes(rng.randrange(256) for _ in range(6000)), times=(T(tag(5)),) * 4,
                  fn_times=(T(tag(5)),) * 4, meta={"kind": "dat", "role": "advanced_stomp"})
    pfs = {}
    for nm_, off in (("SVC_UPDATE.EXE-1A2B3C4D.pf", 8), ("VSSADMIN.EXE-5E6F7A8B.pf", 40), ("WEVTUTIL.EXE-9C0D1E2F.pf", 900)) + \
            ((("SDELETE64.EXE-33445566.pf", 880),) if use_wiper else ()):
        pfs[nm_] = vol.add(nm_, d_pf, b"SCCA" + bytes(rng.randrange(256) for _ in range(60)), times=(T(tag(off)),) * 4, fn_times=(T(tag(off)),) * 4,
                           meta={"kind": "pf", "role": "prefetch"})
    for e_, (s, k) in {"dropper_created": (0, dno), "helper_created": (3, hno)}.items():
        truth["events"].append({"key": e_, "time_utc": tag(s).isoformat(), "source": "mft", "record_no": k})
    event(tag(1), 4688, "Security", cmd="C:\\Users\\alice\\AppData\\Temp\\svc_update.exe", img="C:\\Users\\alice\\AppData\\Temp\\svc_update.exe", gt="dropper_executed")
    event(tag(20), 7045, "System", msg="A service was installed in the system. Service Name: UpdSvc", prov="Service Control Manager", gt="service_installed")
    event(tag(40), 4688, "Security", cmd="vssadmin.exe delete shadows /all /quiet", img="C:\\Windows\\System32\\vssadmin.exe", gt="shadow_copy_deleted")
    event(tag(42), 4688, "Security", cmd="bcdedit /set {default} recoveryenabled no", img="C:\\Windows\\System32\\bcdedit.exe", gt="recovery_disabled")
    usn += [{"file_ref": dno, "parent_ref": d_temp, "name": "svc_update.exe", "ts": ds[0], "reason": 0x100 | 0x2 | 0x80000000}]

    # encryption
    ext = rng.choice([".locked", ".xcrypt7", ".enc_sim"])
    truth["ransom_ext"] = ext
    t_enc = tag(90)
    key = hashlib.sha256(b"scenario-key-%d" % seed).digest()
    kinds_wipe = list(wipe_mix.keys())
    weights = [wipe_mix[k] for k in kinds_wipe]
    folders_used = set()
    for idx, (no, nm, folder, content, k, created, si, fn) in enumerate(targets):
        t = t_enc + datetime.timedelta(seconds=idx * rng.uniform(0.4, 1.3))
        enc = b"SIMENC01" + keystream_xor(content, key)
        tt = (T(t),) * 4
        eno = vol.add(nm + ext, dirs[folder], enc, times=tt, fn_times=tt, meta={"kind": "encrypted", "original_no": no})
        vol.files[eno]["sha256"] = hashlib.sha256(enc).hexdigest()
        folders_used.add(folder)
        # delete original (record keeps runs; clusters may be wiped)
        rec = vol.files[no]
        rec["deleted"] = True
        mode = rng.choices(kinds_wipe, weights)[0]
        rec["wipe_mode"] = mode
        vol.records[no] = build_record(no, False, False, si, fn, nm, dirs[folder],
                                       (_attr_nonres(0x80, rec["runs"], rec["size"], 2), sum(l for _, l in rec["runs"]) * CLUSTER, rec["size"]) if rec["runs"] else data_resident(content))
        if rec["runs"] and mode != "intact":
            vol.wipe_runs(no, mode, rng)
            if mode in ("zero", "pattern", "random"):
                truth["wiped"].append({"record_no": no, "mode": mode, "detectable_by_content": mode in ("zero", "pattern")})
        truth["encrypted"].append({"record_no": eno, "original_no": no, "time_utc": t.isoformat(), "kind": k})
        truth["events"].append({"key": "enc_%d" % eno, "time_utc": t.isoformat(), "source": "mft", "record_no": eno, "class": "encryption"})
        usn.append({"file_ref": eno, "parent_ref": dirs[folder], "name": nm + ext, "ts": tt[0], "reason": 0x100 | 0x2 | 0x80000000})
        usn.append({"file_ref": no, "parent_ref": dirs[folder], "name": nm, "ts": tt[0], "reason": 0x200 | 0x80000000})
        if mode in ("zero", "pattern", "random") and use_wiper and rng.random() < 0.5:
            usn.append({"file_ref": no, "parent_ref": dirs[folder], "name": "AAAAAAAA.AAA", "ts": tt[0], "reason": 0x2000})
    t_end = t_enc + datetime.timedelta(seconds=n_docs * 1.3 + 5)
    for fd in sorted(folders_used):
        nt = T(t_end)
        nno = vol.add("README_DECRYPT.txt", dirs[fd], NOTE_TEXT.encode(), times=(nt,) * 4, fn_times=(nt,) * 4, meta={"kind": "note"})
        truth["notes"].append({"record_no": nno, "folder": fd})
    truth["events"].append({"key": "ransom_note_dropped", "time_utc": t_end.isoformat(), "source": "mft", "record_no": truth["notes"][0]["record_no"]})

    # --- anti-forensics
    t_af = tag(900)
    # timestomp: naive (SI only, whole-second zero ticks), naive nonzero ticks, advanced (SI+FN both), future
    old = datetime.datetime(2019, 3, 14, 10, 22, 11, tzinfo=UTC)
    stomp = [(dno, "naive_zero_ticks", ds, df, tag(0)), (hno, "naive_nonzero_ticks", None, None, tag(3)), (adv, "advanced_si_and_fn", None, None, tag(5))]
    for no, variant, _, _, real in stomp:
        f = vol.files[no]
        if variant == "naive_zero_ticks":
            si_ = tuple(dt_to_ft(old + datetime.timedelta(minutes=i), 0) for i in range(3)) + (T(t_af),)
            fn_ = (T(real),) * 4
        elif variant == "naive_nonzero_ticks":
            si_ = tuple(T(old + datetime.timedelta(hours=7, minutes=i)) for i in range(3)) + (T(t_af),)
            fn_ = (T(real),) * 4
        else:
            si_ = tuple(dt_to_ft(old + datetime.timedelta(days=4, minutes=i), 0) for i in range(3)) + (T(t_af),)
            fn_ = si_
            usn.append({"file_ref": no, "parent_ref": d_temp, "name": f["name"], "ts": T(t_af), "reason": 0x8000 | 0x80000000})
        ref = vol.records[no]
        da = (_attr_nonres(0x80, f["runs"], f["size"], 2), sum(l for _, l in f["runs"]) * CLUSTER, f["size"])
        vol.records[no] = build_record(no, True, False, si_, fn_, f["name"], d_temp, da)
        truth["timestomp"].append({"record_no": no, "variant": variant, "true_time_utc": real.isoformat(),
                                   "detectable_by_si_fn": variant != "advanced_si_and_fn"})
    # future-dated timestamp
    fut_no = truth["notes"][0]["record_no"]
    f = vol.files[fut_no]
    fut = t_att + datetime.timedelta(days=400)
    vol.records[fut_no] = build_record(fut_no, True, False, (T(fut),) * 4, (T(t_end),) * 4, f["name"], dirs[f["folder"]] if "folder" in f else dirs["Desktop"], data_resident(NOTE_TEXT.encode()))
    truth["timestomp"].append({"record_no": fut_no, "variant": "future", "true_time_utc": t_end.isoformat(), "detectable_by_si_fn": True})

    # log clearing + wiper + commands
    if use_wiper:
        event(tag(880), 4688, "Security", cmd="sdelete64.exe -p 3 -s C:\\Users\\alice\\Documents", img="C:\\Tools\\sdelete64.exe", gt="wiper_executed")
    event(tag(899), 4688, "Security", cmd="wevtutil.exe cl Security", img="C:\\Windows\\System32\\wevtutil.exe", gt="wevtutil_clear_cmd")
    if log_clear:
        event(t_af, 1102, "Security", msg="The audit log was cleared.", prov="Microsoft-Windows-Eventlog", gt="log_cleared")
        event(t_af + datetime.timedelta(seconds=2), 104, "System", msg="The System log file was cleared.", prov="Microsoft-Windows-Eventlog", gt="system_log_cleared")
        truth["log_cleared"] = True
        # remove earlier Security events preceding the clear (post-clear export keeps only residual IDs)
        ev[:] = [e for e in ev if not (e["LogName"] == "Security" and e["EventRecordID"] < 1000 + 6 and e["Id"] == 4624)]
    ev.sort(key=lambda e: e["EventRecordID"])
    # journal gap: delete a contiguous block of USN records during encryption window
    if usn_gap and len(usn) > 40:
        a = len(usn) // 3
        truth["journal_gap"] = True
        usn = usn[:a] + [dict(u, usn=None) for u in usn[a + 12:]]
        for u in usn[a:]:
            u["_gap_marker"] = True
    # wipe MFT records of 2 deleted originals + a few legit free slots
    cands = [t_["record_no"] for t_ in truth["encrypted"]][:]
    rng.shuffle(cands)
    for orig in [e["original_no"] for e in truth["encrypted"]][:2]:
        vol.zero_record(orig)
        truth["mft_wiped"].append(orig)
    # legit free slots in the middle (reserved system range) -> benign confounder
    for legit in (13, 14, 15):
        vol.records.pop(legit, None)
    _finalize(vol, outdir, name, usn, ev, truth, rng, t_att, gap=usn_gap)
    return _paths(outdir, name)


def _paths(outdir, name):
    return {k: os.path.join(outdir, "%s.%s" % (name, ext)) for k, ext in
            (("image", "img"), ("usn", "usn.bin"), ("events", "events.json"), ("truth", "truth.json"))}


def _finalize(vol, outdir, name, usn, ev, truth, rng, t_att, gap=False):
    p = _paths(outdir, name)
    vol.finish_system_records(dt_to_ft(t_att - datetime.timedelta(days=30), 1234567))
    for n_ in (13, 14, 15):
        vol.records.pop(n_, None)
    vol.write_image(p["image"])
    # build usn with real gap if flagged
    recs, out, gapped = [], bytearray(), False
    for u in usn:
        if u.get("_gap_marker") and not gapped:
            out += b"\0" * 4096          # missing region -> next record's USN jumps
            out += b"\0" * (-len(out) % 8)
            gapped = True
        nm = u["name"].encode("utf-16-le")
        ln = 60 + len(nm)
        out += struct.pack("<IHHQQQQIIIIHH", ln, 2, 0, u["file_ref"] | (1 << 48), u["parent_ref"] | (1 << 48), len(out),
                           u["ts"], u["reason"], 0, 0, 0x20, len(nm), 60) + nm
        out += b"\0" * (-len(out) % 8)
    open(p["usn"], "wb").write(bytes(out))
    json.dump(ev, open(p["events"], "w"), indent=1)
    truth["files"] = [{k: v for k, v in f.items() if k in ("record_no", "name", "sha256", "kind", "deleted", "wipe_mode", "fragmented", "original_no")}
                      for f in vol.files.values()]
    json.dump(truth, open(p["truth"], "w"), indent=1)
