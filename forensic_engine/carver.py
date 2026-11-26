"""Signature-based file carver with structural validation (the conventional baseline).

Carves contiguous files only. Each carved file gets: offset, length, SHA-256, status
(valid | truncated | damaged) and a validation note. Streams the image in chunks.
"""
import hashlib
import re
import struct
import zipfile
import io
import zlib
import sqlite3
import os
import tempfile

MAX_SIZE = {"jpeg": 32 << 20, "png": 32 << 20, "pdf": 64 << 20, "zip": 128 << 20,
            "gif": 16 << 20, "pe": 64 << 20, "sqlite": 256 << 20, "txt": 4 << 20}
HEADERS = [
    ("jpeg", re.compile(rb"\xff\xd8\xff[\xe0\xe1\xdb\xee\xc0]")),
    ("png", re.compile(rb"\x89PNG\r\n\x1a\n")),
    ("pdf", re.compile(rb"%PDF-1\.\d")),
    ("zip", re.compile(rb"PK\x03\x04")),
    ("gif", re.compile(rb"GIF8[79]a")),
    ("pe", re.compile(rb"MZ[\x00-\xff]{58}[\x00-\xff]{4}")),
    ("sqlite", re.compile(rb"SQLite format 3\x00")),
]
EXT = {"jpeg": "jpg", "png": "png", "pdf": "pdf", "zip": "zip", "gif": "gif", "pe": "exe",
       "sqlite": "sqlite", "txt": "txt"}


def _validate_png(b):
    pos = 8
    seen_iend = False
    while pos + 12 <= len(b):
        ln, typ = struct.unpack(">I4s", b[pos:pos + 8])
        end = pos + 12 + ln
        if end > len(b):
            return "truncated", "chunk %s extends past data" % typ.decode("latin1")
        if zlib.crc32(b[pos + 4:pos + 8 + ln]) & 0xFFFFFFFF != struct.unpack(">I", b[pos + 8 + ln:end])[0]:
            return "damaged", "CRC mismatch in chunk %s" % typ.decode("latin1")
        pos = end
        if typ == b"IEND":
            seen_iend = True
            break
    return ("valid", "all chunk CRCs ok") if seen_iend else ("truncated", "no IEND chunk")


def find_end(kind, data, start):
    """Return (end_offset_exclusive|None, note) for the file starting at data[start:]."""
    seg = data[start:start + MAX_SIZE[kind]]
    if kind == "jpeg":
        i = seg.find(b"\xff\xd9")
        while i != -1:
            # accept first EOI that is followed by zero padding / another header / end
            tail = seg[i + 2:i + 6]
            if not tail or tail[:1] in (b"\x00", b"\xff") or tail == b"\x00\x00\x00\x00":
                return start + i + 2, "EOI marker"
            i = seg.find(b"\xff\xd9", i + 1)
        return None, "no EOI"
    if kind == "png":
        pos = 8
        while pos + 12 <= len(seg):
            ln, typ = struct.unpack(">I4s", seg[pos:pos + 8])
            if ln > len(seg):
                return None, "bad chunk length"
            pos += 12 + ln
            if typ == b"IEND":
                return start + pos, "IEND chunk"
        return None, "no IEND"
    if kind == "pdf":
        i = seg.rfind(b"%%EOF")
        nxt = seg.find(b"%PDF-1.", 8)
        if nxt != -1:
            i = seg.rfind(b"%%EOF", 0, nxt)
        return (start + i + 5, "%%EOF marker") if i != -1 else (None, "no %%EOF")
    if kind == "zip":
        m = seg.rfind(b"PK\x05\x06")
        nxt = seg.find(b"PK\x03\x04", 4)
        # find EOCD belonging to this archive (first EOCD after start whose cd offset fits)
        for mm in re.finditer(rb"PK\x05\x06", seg):
            if mm.start() + 22 > len(seg):
                break
            cd_off = struct.unpack("<I", seg[mm.start() + 16:mm.start() + 20])[0]
            cm_len = struct.unpack("<H", seg[mm.start() + 20:mm.start() + 22])[0]
            if cd_off <= mm.start():
                return start + mm.start() + 22 + cm_len, "EOCD record"
        return None, "no EOCD"
    if kind == "gif":
        i = seg.rfind(b"\x3b")
        return (start + i + 1, "trailer 0x3B") if i != -1 else (None, "no trailer")
    if kind == "pe":
        try:
            pe = struct.unpack("<I", seg[0x3c:0x40])[0]
            if seg[pe:pe + 4] != b"PE\0\0":
                return None, "no PE signature"
            nsec = struct.unpack("<H", seg[pe + 6:pe + 8])[0]
            optsz = struct.unpack("<H", seg[pe + 20:pe + 22])[0]
            end = 0
            for s in range(nsec):
                o = pe + 24 + optsz + 40 * s
                rs, rp = struct.unpack("<II", seg[o + 16:o + 24])
                end = max(end, rp + rs)
            return (start + end, "section table") if end else (None, "no sections")
        except Exception:
            return None, "unparsable PE headers"
    if kind == "sqlite":
        if len(seg) < 100:
            return None, "short"
        ps = struct.unpack(">H", seg[16:18])[0]
        ps = 65536 if ps == 1 else ps
        pages = struct.unpack(">I", seg[28:32])[0]
        return (start + ps * pages, "page_size*page_count") if pages and ps >= 512 else (None, "bad header")
    return None, "unsupported"


def validate(kind, b):
    try:
        if kind == "png":
            return _validate_png(b)
        if kind == "jpeg":
            try:
                from PIL import Image
                Image.open(io.BytesIO(b)).load()
                return "valid", "decoded by Pillow"
            except ImportError:
                return ("valid", "SOI/EOI present (Pillow not installed)") if b.endswith(b"\xff\xd9") else ("truncated", "no EOI")
            except Exception as e:
                return "damaged", "decode failed: %s" % str(e)[:80]
        if kind == "pdf":
            ok = b"%%EOF" in b[-1024:]
            has_x = b"xref" in b or b"/Type/Catalog" in b.replace(b" ", b"")
            return ("valid", "EOF + xref/catalog") if ok and has_x else ("damaged", "missing xref/catalog or EOF")
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                bad = z.testzip()
            return ("valid", "all member CRCs ok") if bad is None else ("damaged", "bad member: %s" % bad)
        if kind == "gif":
            return ("valid", "trailer present") if b.endswith(b"\x3b") else ("truncated", "no trailer")
        if kind == "sqlite":
            fd, p = tempfile.mkstemp(suffix=".db")
            try:
                os.write(fd, b)
                os.close(fd)
                c = sqlite3.connect("file:%s?mode=ro" % p, uri=True)
                r = c.execute("PRAGMA integrity_check").fetchone()[0]
                c.close()
                return ("valid", "integrity_check ok") if r == "ok" else ("damaged", "integrity_check: %s" % r[:60])
            finally:
                os.remove(p)
        if kind == "pe":
            return "valid", "PE section table consistent"
    except Exception as e:
        return "damaged", "validation error: %s" % str(e)[:80]
    return "unvalidated", ""


def carve_stream(path, start=0, end=None, chunk=8 << 20, kinds=None, include_data=False):
    """Yield dicts describing carved files. Offsets are absolute image offsets."""
    size = os.path.getsize(path)
    end = size if end is None else min(end, size)
    overlap = 1 << 20
    found = {}
    with open(path, "rb") as f:
        pos = start
        while pos < end:
            f.seek(pos)
            buf = f.read(min(chunk + overlap, end - pos))
            if not buf:
                break
            for kind, rx in HEADERS:
                if kinds and kind not in kinds:
                    continue
                for m in rx.finditer(buf, 0, chunk if pos + chunk < end else len(buf)):
                    off = pos + m.start()
                    if (kind, off) in found:
                        continue
                    f.seek(off)
                    data = f.read(MAX_SIZE[kind])
                    e, note = find_end(kind, data, 0)
                    if kind == "pe" and e is None:
                        continue
                    status, vnote = None, ""
                    if e is None:
                        # no footer: carve up to next header / zero block, mark truncated
                        e = _fallback_end(data)
                        blob = data[:e]
                        status, vnote = "truncated", "footer not found (%s); carved to next boundary" % note
                    else:
                        blob = data[:e]
                        status, vnote = validate(kind, blob)
                    found[(kind, off)] = 1
                    yield {"kind": kind, "ext": EXT[kind], "offset": off, "length": len(blob),
                           "sha256": hashlib.sha256(blob).hexdigest(), "status": status,
                           "note": "%s; %s" % (note, vnote), "data": blob if include_data else None}
            pos += chunk
    return


def _fallback_end(data):
    n = len(data)
    for i in range(4096, n, 4096):
        blk = data[i:i + 4096]
        if blk.count(0) == len(blk):
            return i
    return min(n, 1 << 20)
