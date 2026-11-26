"""Tamper-evident audit trail: SHA-256 hash chain + sealed blocks with Merkle roots and a small proof-of-work.
This is blockchain-INSPIRED local integrity logging (single node); it is not a distributed ledger."""
import hashlib, json, threading
from . import db, config

_lock = threading.Lock()
GENESIS = "0" * 64


def _canon(ts, actor, action, entity, entity_id, case_id, details):
    return json.dumps([ts, actor, action, entity, entity_id, case_id, details], sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(prev, canon):
    return hashlib.sha256((prev + canon).encode("utf-8")).hexdigest()


def log(actor, action, entity=None, entity_id=None, case_id=None, details=None):
    details = json.dumps(details or {}, sort_keys=True, separators=(",", ":"), default=str)
    with _lock:
        c = db.connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            last = c.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = last[0] if last else GENESIS
            ts = db.now()
            h = entry_hash(prev, _canon(ts, actor, action, entity, str(entity_id) if entity_id is not None else None, case_id, details))
            cur = c.execute("INSERT INTO audit_log(ts,actor,action,entity,entity_id,case_id,details,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?)",
                            (ts, actor, action, entity, str(entity_id) if entity_id is not None else None, case_id, details, prev, h))
            c.commit()
            return cur.lastrowid
        finally:
            c.close()


def verify():
    c = db.connect()
    prev, n = GENESIS, 0
    try:
        for r in c.execute("SELECT * FROM audit_log ORDER BY id"):
            expect = entry_hash(prev, _canon(r["ts"], r["actor"], r["action"], r["entity"], r["entity_id"], r["case_id"], r["details"]))
            if r["prev_hash"] != prev or r["hash"] != expect:
                return {"valid": False, "entries": n, "first_invalid_id": r["id"],
                        "reason": "prev_hash mismatch (entry removed/reordered)" if r["prev_hash"] != prev else "content hash mismatch (entry modified)"}
            prev, n = r["hash"], n + 1
        blocks = verify_blocks(c)
        return {"valid": blocks["valid"], "entries": n, "head": prev, "blocks": blocks}
    finally:
        c.close()


def merkle(hashes):
    if not hashes:
        return GENESIS
    lvl = list(hashes)
    while len(lvl) > 1:
        if len(lvl) % 2:
            lvl.append(lvl[-1])
        lvl = [hashlib.sha256((a + b).encode()).hexdigest() for a, b in zip(lvl[::2], lvl[1::2])]
    return lvl[0]


def _block_hash(prev, root, first, last, ts, nonce):
    return hashlib.sha256(("%s|%s|%s|%s|%s|%s" % (prev, root, first, last, ts, nonce)).encode()).hexdigest()


def seal_block(actor="system"):
    with _lock:
        c = db.connect()
        try:
            lastb = c.execute("SELECT * FROM audit_blocks ORDER BY id DESC LIMIT 1").fetchone()
            start = (lastb["last_entry"] + 1) if lastb else 1
            ents = c.execute("SELECT id,hash FROM audit_log WHERE id>=? ORDER BY id", (start,)).fetchall()
            if not ents:
                return None
            root = merkle([e["hash"] for e in ents])
            prev = lastb["hash"] if lastb else GENESIS
            ts, nonce, diff = db.now(), 0, config.BLOCK_DIFFICULTY
            while True:
                h = _block_hash(prev, root, ents[0]["id"], ents[-1]["id"], ts, nonce)
                if h.startswith("0" * diff):
                    break
                nonce += 1
            cur = c.execute("INSERT INTO audit_blocks(ts,first_entry,last_entry,merkle_root,prev_hash,nonce,difficulty,hash) VALUES(?,?,?,?,?,?,?,?)",
                            (ts, ents[0]["id"], ents[-1]["id"], root, prev, nonce, diff, h))
            c.commit()
            return {"id": cur.lastrowid, "hash": h, "entries": len(ents), "nonce": nonce, "merkle_root": root}
        finally:
            c.close()


def verify_blocks(c):
    prev, n = GENESIS, 0
    for b in c.execute("SELECT * FROM audit_blocks ORDER BY id"):
        ents = [r["hash"] for r in c.execute("SELECT hash FROM audit_log WHERE id BETWEEN ? AND ? ORDER BY id", (b["first_entry"], b["last_entry"]))]
        root = merkle(ents)
        h = _block_hash(prev, root, b["first_entry"], b["last_entry"], b["ts"], b["nonce"])
        if b["prev_hash"] != prev or root != b["merkle_root"] or h != b["hash"] or not h.startswith("0" * b["difficulty"]):
            return {"valid": False, "blocks": n, "first_invalid_block": b["id"]}
        prev, n = b["hash"], n + 1
    return {"valid": True, "blocks": n}
