"""Build a labelled fragment corpus from REAL files on this machine (+ clearly-labelled synthetic additions).

Blocks are sampled from the INTERIOR of files (block index >= 1) so signatures at file
starts are not what is being learned. Every block records its source file so train/test
splits can be made BY FILE (avoids fragment leakage between splits).
"""
import os
import random
import hashlib
import sys

CLASSES = ["text", "jpeg", "png", "pdf", "zip", "executable", "sqlite", "gzip", "encrypted"]
EXT = {"text": {".py", ".txt", ".html", ".htm", ".css", ".js", ".json", ".xml", ".md", ".csv", ".log", ".c", ".h", ".rst", ".cfg", ".ini", ".yaml", ".yml", ".sh"},
       "jpeg": {".jpg", ".jpeg"}, "png": {".png"}, "pdf": {".pdf"}, "zip": {".zip", ".whl", ".jar", ".docx", ".xlsx", ".egg"},
       "executable": {".so", ".dll", ".exe", ".pyd", ".dylib", ".sys"}, "sqlite": {".sqlite", ".db", ".sqlite3"}, "gzip": {".gz", ".tgz"}}
MAGIC = {"jpeg": b"\xff\xd8\xff", "png": b"\x89PNG", "pdf": b"%PDF", "zip": b"PK\x03\x04", "sqlite": b"SQLite format 3",
         "gzip": b"\x1f\x8b", "executable": None}
OOD_EXT = {".pyc", ".ttf", ".otf", ".mo", ".npy", ".pkl", ".woff", ".woff2", ".bin"}   # types NOT in CLASSES -> unknown-handling test


def default_roots():
    roots = [sys.prefix, os.path.dirname(os.__file__)]
    if os.name == "nt":
        roots += [os.environ.get("WINDIR", "C:\\Windows") + "\\System32"]
    else:
        roots += ["/usr/share", "/usr/lib", "/opt"]
    return [r for r in dict.fromkeys(roots) if os.path.isdir(r)]


def _label(path, head):
    ext = os.path.splitext(path)[1].lower()
    for cls, exts in EXT.items():
        if ext in exts:
            if cls == "executable":
                return cls if head[:4] == b"\x7fELF" or head[:2] == b"MZ" else None
            m = MAGIC.get(cls)
            if cls == "text":
                try:
                    head.decode("utf-8")
                    return cls
                except UnicodeDecodeError:
                    return None
            return cls if m and head.startswith(m) else None
    return None


def scan(roots, per_class_files=250, seed=7, max_walk=400000):
    rng = random.Random(seed)
    buckets = {c: [] for c in CLASSES if c != "encrypted"}
    ood, seen = [], 0
    for root in roots:
        for dp, dn, fn in os.walk(root):
            dn.sort()
            for f in fn:
                seen += 1
                if seen > max_walk:
                    break
                p = os.path.join(dp, f)
                try:
                    sz = os.path.getsize(p)
                    if sz < 3 * 4096 or sz > 200 << 20:
                        continue
                    ext = os.path.splitext(f)[1].lower()
                    if ext in OOD_EXT:
                        ood.append(p)
                        continue
                    with open(p, "rb") as fh:
                        head = fh.read(64)
                    c = _label(p, head)
                    if c:
                        buckets[c].append(p)
                except OSError:
                    continue
    for c in buckets:
        rng.shuffle(buckets[c])
        buckets[c] = buckets[c][:per_class_files]
    rng.shuffle(ood)
    return buckets, ood[:per_class_files]


def sample_blocks(path, block=4096, k=6, rng=None):
    sz = os.path.getsize(path)
    nblk = sz // block
    if nblk < 2:
        return []
    idx = sorted(rng.sample(range(1, nblk), min(k, nblk - 1)))
    out = []
    with open(path, "rb") as fh:
        for i in idx:
            fh.seek(i * block)
            b = fh.read(block)
            if len(b) == block:
                out.append((b, i * block))
    return out


def synthetic_additions(n_each=40, seed=10001, block=4096, dest_dir=None):
    """Controlled synthetic files for classes scarce on typical machines. Returns [(class, bytes)]."""
    from forensic_engine import simulator as sim
    rng = random.Random(seed)
    out = []
    for _ in range(n_each):
        out.append(("sqlite", sim._sqlite(rng)))
        out.append(("zip", sim._docx(rng, rng.randint(40000, 90000))))
        out.append(("pdf", sim._pdf(rng, rng.randint(9000, 30000))))
    return out


def encrypt_sim(data, seed):
    from forensic_engine.simulator import keystream_xor
    return keystream_xor(data, hashlib.sha256(b"corpus%d" % seed).digest())
