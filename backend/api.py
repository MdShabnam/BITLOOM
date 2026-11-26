import csv
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import threading
import zipfile

from flask import Blueprint, request, jsonify, g, send_file, Response
from werkzeug.utils import secure_filename

from . import db, audit, config, security
from .security import auth, WRITE
from .services import pipeline, reports

bp = Blueprint("api", __name__)
KINDS = ("disk_image", "memory_dump", "network_pcap", "event_log", "usn_journal", "archive", "file", "mobile_report")


def J(**k):
    return jsonify(**k)


def bad(msg, code=400):
    return jsonify(error=msg), code


def page():
    try:
        return max(1, min(int(request.args.get("limit", 100)), 1000)), max(0, int(request.args.get("offset", 0)))
    except ValueError:
        return 100, 0


def like():
    q = (request.args.get("q") or "").strip()
    return "%" + q.replace("%", "") + "%" if q else None


def actor():
    return g.user["username"]


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ------------------------------------------------------------------ auth
@bp.post("/auth/register")
def register():
    d = request.get_json(force=True, silent=True) or {}
    u, p = (d.get("username") or "").strip(), d.get("password") or ""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", u):
        return bad("Username must be 3-32 characters (letters, digits, _ . -)")
    if len(p) < 8:
        return bad("Password must be at least 8 characters")
    c = db.connect()
    try:
        first = c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        if not first and not config.OPEN_REGISTRATION:
            return bad("Registration is closed; ask an administrator", 403)
        if c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            return bad("Username already exists", 409)
        role = "admin" if first else "analyst"
        cur = c.execute("INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)", (u, d.get("email"), security.hash_pw(p), role, db.now()))
        c.commit()
        uid = cur.lastrowid
    finally:
        c.close()
    audit.log(u, "user.register", "user", uid, None, {"role": role})
    return J(token=security.new_session(uid), user={"id": uid, "username": u, "role": role})


@bp.post("/auth/login")
def login():
    d = request.get_json(force=True, silent=True) or {}
    c = db.connect()
    try:
        r = db.one(c, "SELECT * FROM users WHERE username=?", (d.get("username", ""),))
    finally:
        c.close()
    if not r or not r["active"] or not security.check_pw(r["password_hash"], d.get("password", "")):
        audit.log(d.get("username", "?")[:32], "user.login_failed", "user", None, None, {"ip": request.remote_addr})
        return bad("Invalid credentials", 401)
    audit.log(r["username"], "user.login", "user", r["id"], None, {"ip": request.remote_addr})
    return J(token=security.new_session(r["id"]), user={"id": r["id"], "username": r["username"], "role": r["role"]})


@bp.post("/auth/logout")
@auth()
def logout():
    h = request.headers.get("Authorization", "")[7:]
    c = db.connect()
    c.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(h.encode()).hexdigest(),))
    c.commit(); c.close()
    return J(ok=True)


@bp.get("/auth/me")
@auth()
def me():
    return J(user=g.user)


@bp.get("/users")
@auth("admin")
def users():
    c = db.connect()
    r = db.rows(c, "SELECT id,username,email,role,active,created_at FROM users ORDER BY id")
    c.close()
    return J(items=r)


@bp.patch("/users/<int:uid>")
@auth("admin")
def patch_user(uid):
    d = request.get_json(force=True, silent=True) or {}
    c = db.connect()
    u = db.one(c, "SELECT * FROM users WHERE id=?", (uid,))
    if not u:
        c.close(); return bad("not found", 404)
    if uid == g.user["id"] and (d.get("active") is False or d.get("role", "admin") != "admin"):
        c.close(); return bad("You cannot demote or disable your own account")
    if "role" in d:
        if d["role"] not in security.ROLES:
            c.close(); return bad("invalid role")
        c.execute("UPDATE users SET role=? WHERE id=?", (d["role"], uid))
    if "active" in d:
        c.execute("UPDATE users SET active=? WHERE id=?", (int(bool(d["active"])), uid))
    c.commit(); c.close()
    audit.log(actor(), "user.update", "user", uid, None, d)
    return J(ok=True)


@bp.route("/settings", methods=["GET", "PUT"])
@auth()
def settings():
    c = db.connect()
    if request.method == "PUT":
        if g.user["role"] != "admin":
            c.close(); return bad("admin only", 403)
        d = request.get_json(force=True, silent=True) or {}
        for k in ("default_timezone", "unknown_threshold"):
            if k in d:
                c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, str(d[k])))
        c.commit()
        audit.log(actor(), "settings.update", "settings", None, None, d)
    r = {x["key"]: x["value"] for x in db.rows(c, "SELECT * FROM settings")}
    c.close()
    r.setdefault("default_timezone", "UTC")
    return J(settings=r, block_difficulty=config.BLOCK_DIFFICULTY, max_upload_mb=config.MAX_UPLOAD_MB, open_registration=config.OPEN_REGISTRATION)


# ------------------------------------------------------------------ dashboard
@bp.get("/dashboard")
@auth()
def dashboard():
    case = request.args.get("case_id", type=int)
    c = db.connect()
    cw = " WHERE case_id=%d" % case if case else ""
    ew = " WHERE case_id=%d" % case if case else ""
    run_ids = "(SELECT id FROM analysis_runs WHERE status='completed'%s)" % (" AND case_id=%d" % case if case else "")
    out = {
        "cases": db.one(c, "SELECT COUNT(*) n, SUM(status='open') open FROM cases" + (" WHERE id=%d" % case if case else "")),
        "evidence": db.one(c, "SELECT COUNT(*) n, COALESCE(SUM(size),0) bytes, SUM(last_verified_ok=1) verified_ok, SUM(last_verified_ok=0) verify_failed FROM evidence" + ew),
        "runs": db.rows(c, "SELECT status, COUNT(*) n FROM analysis_runs%s GROUP BY status" % cw),
        "recovered": db.rows(c, "SELECT method, status, COUNT(*) n FROM carved_files WHERE run_id IN %s GROUP BY method, status" % run_ids),
        "fragments_by_label": db.rows(c, "SELECT label, COUNT(*) n, SUM(n_blocks) blocks FROM fragments WHERE run_id IN %s GROUP BY label ORDER BY blocks DESC" % run_ids),
        "indicators_by_technique": db.rows(c, "SELECT technique, COUNT(*) n, ROUND(AVG(confidence),2) avg_conf FROM indicators WHERE run_id IN %s GROUP BY technique ORDER BY n DESC" % run_ids),
        "indicators_by_review": db.rows(c, "SELECT review_status, COUNT(*) n FROM indicators WHERE run_id IN %s GROUP BY review_status" % run_ids),
        "indicators_by_severity": db.rows(c, "SELECT severity, COUNT(*) n FROM indicators WHERE run_id IN %s GROUP BY severity" % run_ids),
        "timeline_events": db.one(c, "SELECT COUNT(*) n, SUM(anomaly) anomalies FROM timeline_events WHERE run_id IN %s" % run_ids),
        "timeline_by_day": db.rows(c, "SELECT substr(time_utc,1,10) day, COUNT(*) n FROM timeline_events WHERE run_id IN %s GROUP BY day ORDER BY day LIMIT 400" % run_ids),
        "ransomware": db.rows(c, "SELECT type, COUNT(*) n FROM rw_artifacts WHERE run_id IN %s GROUP BY type" % run_ids),
        "latest_runs": db.rows(c, "SELECT id, case_id, evidence_id, status, summary, finished_at FROM analysis_runs WHERE status='completed'%s ORDER BY id DESC LIMIT 5" % (" AND case_id=%d" % case if case else "")),
        "recent_activity": db.rows(c, "SELECT id, ts, actor, action, entity, entity_id FROM audit_log ORDER BY id DESC LIMIT 12"),
        "model": db.one(c, "SELECT version, algorithm, block_size FROM models WHERE active=1"),
    }
    c.close()
    out["audit_chain"] = audit.verify()
    for r in out["latest_runs"]:
        r["summary"] = json.loads(r["summary"] or "{}")
    return J(**out)


# ------------------------------------------------------------------ cases
def _case(c, cid):
    return db.one(c, "SELECT * FROM cases WHERE id=?", (cid,))


@bp.get("/cases")
@auth()
def cases():
    c = db.connect()
    q = like()
    sql = ("SELECT c.*, u.username examiner, (SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.id) n_evidence, "
           "(SELECT COUNT(*) FROM analysis_runs r WHERE r.case_id=c.id AND r.status='completed') n_runs FROM cases c LEFT JOIN users u ON u.id=c.examiner_id")
    args = []
    where = []
    if q:
        where.append("(c.title LIKE ? OR c.case_number LIKE ? OR c.description LIKE ?)"); args += [q] * 3
    if request.args.get("status"):
        where.append("c.status=?"); args.append(request.args["status"])
    r = db.rows(c, sql + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY c.id DESC", args)
    c.close()
    return J(items=r)


@bp.post("/cases")
@auth(*WRITE)
def create_case():
    d = request.get_json(force=True, silent=True) or {}
    title = (d.get("title") or "").strip()
    if not title:
        return bad("Title is required")
    c = db.connect()
    n = c.execute("SELECT COALESCE(MAX(id),0)+1 FROM cases").fetchone()[0]
    num = (d.get("case_number") or "RW-%s-%04d" % (db.now()[:4], n)).strip()
    if c.execute("SELECT 1 FROM cases WHERE case_number=?", (num,)).fetchone():
        c.close(); return bad("Case number already exists", 409)
    cur = c.execute("INSERT INTO cases(case_number,title,description,status,priority,examiner_id,timezone,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    (num, title, d.get("description"), "open", d.get("priority", "medium"), g.user["id"], d.get("timezone", "UTC"), db.now(), db.now()))
    c.commit(); cid = cur.lastrowid; c.close()
    audit.log(actor(), "case.create", "case", cid, cid, {"case_number": num, "title": title})
    return J(id=cid, case_number=num)


@bp.get("/cases/<int:cid>")
@auth()
def get_case(cid):
    c = db.connect()
    r = _case(c, cid)
    c.close()
    return (J(**r) if r else bad("not found", 404))


@bp.patch("/cases/<int:cid>")
@auth(*WRITE)
def patch_case(cid):
    d = request.get_json(force=True, silent=True) or {}
    c = db.connect()
    if not _case(c, cid):
        c.close(); return bad("not found", 404)
    for k in ("title", "description", "status", "priority", "timezone"):
        if k in d:
            c.execute("UPDATE cases SET %s=?, updated_at=? WHERE id=?" % k, (d[k], db.now(), cid))
    c.commit(); c.close()
    audit.log(actor(), "case.update", "case", cid, cid, d)
    return J(ok=True)


# ------------------------------------------------------------------ evidence
WORK_DIR = os.path.join(config.EVIDENCE_DIR, "_working")


def _store_evidence(c, case_id, src_path, orig_name, kind, meta, user):
    """Move a staged file into the evidence store read-only, hash it, create a verified working copy, record acquisition."""
    h = sha256_file(src_path)
    d = os.path.join(config.EVIDENCE_DIR, "case_%d" % case_id)
    os.makedirs(d, exist_ok=True)
    os.makedirs(os.path.join(WORK_DIR, "case_%d" % case_id), exist_ok=True)
    name = "%s_%s" % (h[:12], secure_filename(orig_name) or "evidence.bin")
    dst = os.path.join(d, name)
    shutil.move(src_path, dst)
    os.chmod(dst, 0o444)
    wp = os.path.join(WORK_DIR, "case_%d" % case_id, name)
    shutil.copyfile(dst, wp)
    wh = sha256_file(wp)
    os.chmod(wp, 0o444)
    cur = c.execute("INSERT INTO evidence(case_id,kind,original_name,stored_path,working_path,size,sha256,working_sha256,source_description,acquired_by,acquired_at,reference_time,source_timezone,uploaded_by,last_verified_at,last_verified_ok,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (case_id, kind, orig_name, dst, wp, os.path.getsize(dst), h, wh, meta.get("source_description"), meta.get("acquired_by") or user["username"], db.now(),
                     meta.get("reference_time") or None, meta.get("source_timezone") or "UTC", user["id"], db.now(), int(wh == h), meta.get("notes")))
    c.commit()
    return cur.lastrowid, h, wh == h


@bp.post("/cases/<int:cid>/evidence")
@auth(*WRITE)
def upload_evidence(cid):
    c = db.connect()
    if not _case(c, cid):
        c.close(); return bad("case not found", 404)
    f = request.files.get("file")
    kind = request.form.get("kind", "disk_image")
    if not f or not f.filename:
        c.close(); return bad("No file uploaded")
    if kind not in KINDS:
        c.close(); return bad("kind must be one of %s" % ", ".join(KINDS))
    os.makedirs(WORK_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=WORK_DIR, suffix=".upload")
    os.close(fd)
    f.save(tmp)
    if os.path.getsize(tmp) == 0:
        os.remove(tmp); c.close(); return bad("Uploaded file is empty")
    eid, h, ok = _store_evidence(c, cid, tmp, f.filename, kind, request.form, g.user)
    c.close()
    audit.log(actor(), "evidence.acquire", "evidence", eid, cid, {"name": f.filename, "kind": kind, "sha256": h, "working_copy_verified": ok, "method": "web upload"})
    return J(id=eid, sha256=h, working_copy_verified=ok)


@bp.post("/cases/<int:cid>/evidence/sample")
@auth(*WRITE)
def sample_evidence(cid):
    """Generate a controlled BENIGN synthetic scenario (image + USN journal + event log) and register it as evidence."""
    from forensic_engine.simulator import generate_scenario
    d = request.get_json(force=True, silent=True) or {}
    seed = int(d.get("seed", 1))
    c = db.connect()
    if not _case(c, cid):
        c.close(); return bad("case not found", 404)
    tmpd = tempfile.mkdtemp()
    try:
        p = generate_scenario(tmpd, seed=seed, n_docs=int(d.get("n_docs", 36)), name="synthetic_s%d" % seed)
        t = json.load(open(p["truth"]))
        import datetime
        ref = (datetime.datetime.fromisoformat(t["t_attack"]) + datetime.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
        ids = {}
        for kind, key, name, tz in (("disk_image", "image", "synthetic_s%d.img" % seed, "UTC"), ("usn_journal", "usn", "synthetic_s%d.usn.bin" % seed, "UTC"), ("event_log", "events", "synthetic_s%d.events.json" % seed, "UTC")):
            eid, h, ok = _store_evidence(c, cid, p[key], name, kind, {"source_description": "SYNTHETIC benign research fixture (forensic_engine.simulator, seed %d)" % seed, "reference_time": ref, "source_timezone": tz,
                                                                      "notes": "Synthetic data: not a real system."}, g.user)
            ids[kind] = eid
            audit.log(actor(), "evidence.acquire", "evidence", eid, cid, {"name": name, "kind": kind, "sha256": h, "synthetic": True})
        keep = os.path.join(config.DATA_DIR, "ground_truth")
        os.makedirs(keep, exist_ok=True)
        shutil.copy(p["truth"], os.path.join(keep, "case%d_seed%d.truth.json" % (cid, seed)))
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
        c.close()
    return J(ids=ids, note="Synthetic benign scenario created")


@bp.get("/cases/<int:cid>/evidence")
@auth()
def list_evidence(cid):
    c = db.connect()
    r = db.rows(c, "SELECT id,case_id,kind,original_name,size,sha256,working_sha256,source_description,acquired_by,acquired_at,reference_time,source_timezone,last_verified_at,last_verified_ok,read_only,notes FROM evidence WHERE case_id=? ORDER BY id DESC", (cid,))
    for e in r:
        e["runs"] = db.rows(c, "SELECT id,status,stage,progress,started_at,finished_at FROM analysis_runs WHERE evidence_id=? ORDER BY id DESC", (e["id"],))
    c.close()
    return J(items=r)


@bp.get("/evidence")
@auth()
def all_evidence():
    c = db.connect()
    q = like()
    r = db.rows(c, "SELECT e.id,e.case_id,e.kind,e.original_name,e.size,e.sha256,e.acquired_at,e.last_verified_ok,e.last_verified_at,c.case_number FROM evidence e JOIN cases c ON c.id=e.case_id" + (" WHERE e.original_name LIKE ? OR e.sha256 LIKE ?" if q else "") + " ORDER BY e.id DESC LIMIT 500", (q, q) if q else ())
    c.close()
    return J(items=r)


@bp.post("/evidence/<int:eid>/verify")
@auth(*WRITE)
def verify_evidence(eid):
    c = db.connect()
    e = db.one(c, "SELECT * FROM evidence WHERE id=?", (eid,))
    if not e:
        c.close(); return bad("not found", 404)
    res = {}
    for label, p in (("original", e["stored_path"]), ("working_copy", e["working_path"])):
        if p and os.path.exists(p):
            h = sha256_file(p)
            res[label] = {"sha256": h, "match": h == e["sha256"]}
        else:
            res[label] = {"sha256": None, "match": False, "error": "file missing"}
    ok = all(v["match"] for v in res.values())
    c.execute("UPDATE evidence SET last_verified_at=?, last_verified_ok=? WHERE id=?", (db.now(), int(ok), eid))
    c.commit(); c.close()
    audit.log(actor(), "evidence.verify", "evidence", eid, e["case_id"], {"expected": e["sha256"], "result": res, "ok": ok})
    return J(ok=ok, expected=e["sha256"], results=res)


@bp.post("/evidence/<int:eid>/analyze")
@auth(*WRITE)
def analyze(eid):
    c = db.connect()
    e = db.one(c, "SELECT * FROM evidence WHERE id=?", (eid,))
    if not e:
        c.close(); return bad("not found", 404)
    if e["kind"] not in ("disk_image", "memory_dump", "network_pcap", "event_log", "usn_journal", "archive", "file"):
        c.close(); return bad("Unsupported evidence kind '%s' for analysis" % e["kind"])
    if c.execute("SELECT 1 FROM analysis_runs WHERE evidence_id=? AND status IN ('queued','running')", (eid,)).fetchone():
        c.close(); return bad("An analysis is already running for this evidence", 409)
    params = request.get_json(force=True, silent=True) or {}
    cur = c.execute("INSERT INTO analysis_runs(case_id,evidence_id,status,stage,progress,params,started_by) VALUES(?,?,?,?,?,?,?)", (e["case_id"], eid, "queued", "queued", 0, json.dumps(params), g.user["id"]))
    c.commit(); rid = cur.lastrowid; c.close()
    audit.log(actor(), "analysis.queue", "analysis_run", rid, e["case_id"], {"evidence_id": eid, "params": params})
    pipeline.start(rid)
    return J(run_id=rid)


@bp.get("/cases/<int:cid>/runs")
@auth()
def runs(cid):
    c = db.connect()
    r = db.rows(c, "SELECT r.*, e.original_name FROM analysis_runs r JOIN evidence e ON e.id=r.evidence_id WHERE r.case_id=? ORDER BY r.id DESC", (cid,))
    c.close()
    for x in r:
        x["summary"] = json.loads(x["summary"] or "{}")
        x["stage_seconds"] = json.loads(x["stage_seconds"] or "{}")
    return J(items=r)


@bp.get("/runs/<int:rid>")
@auth()
def run(rid):
    c = db.connect()
    r = db.one(c, "SELECT r.*, e.original_name, e.sha256 evidence_sha256 FROM analysis_runs r JOIN evidence e ON e.id=r.evidence_id WHERE r.id=?", (rid,))
    c.close()
    if not r:
        return bad("not found", 404)
    r["summary"] = json.loads(r["summary"] or "{}")
    r["stage_seconds"] = json.loads(r["stage_seconds"] or "{}")
    r["params"] = json.loads(r["params"] or "{}")
    return J(**r)


# ------------------------------------------------------------------ results
def _paged(sql, args, count_sql=None, cnt_args=None):
    lim, off = page()
    c = db.connect()
    total = c.execute(count_sql or "SELECT COUNT(*) FROM (%s)" % sql, cnt_args if cnt_args is not None else args).fetchone()[0]
    r = db.rows(c, sql + " LIMIT ? OFFSET ?", list(args) + [lim, off])
    c.close()
    return r, total


def _order(allowed, default):
    col = request.args.get("sort", default)
    col = col if col in allowed else default
    return " ORDER BY %s %s" % (col, "DESC" if request.args.get("dir", "asc").lower() == "desc" else "ASC")


@bp.get("/runs/<int:rid>/mft")
@auth()
def r_mft(rid):
    from forensic_engine.ntfs import ft_to_iso
    w, a = ["run_id=?"], [rid]
    q = like()
    if q:
        w.append("(path LIKE ? OR name LIKE ?)"); a += [q, q]
    if request.args.get("state") == "deleted":
        w.append("in_use=0 AND slot_state='record' AND record_no>=16 AND is_dir=0")
    elif request.args.get("state") == "active":
        w.append("in_use=1 AND record_no>=16")
    elif request.args.get("state") == "zeroed":
        w.append("slot_state!='record'")
    sql = "SELECT id,record_no,offset,path,name,in_use,is_dir,slot_state,size,signature,content_sha256,si_c,si_m,si_mft,si_a,fn_c,fn_m,fn_mft,fn_a FROM mft_entries WHERE " + " AND ".join(w)
    sql += _order({"record_no", "path", "size", "si_m", "fn_m", "name"}, "record_no")
    r, t = _paged(sql, a)
    for x in r:
        for k in ("si_c", "si_m", "si_mft", "si_a", "fn_c", "fn_m", "fn_mft", "fn_a"):
            x[k] = ft_to_iso(x[k])
    return J(items=r, total=t)


@bp.get("/runs/<int:rid>/carved")
@auth()
def r_carved(rid):
    w, a = ["run_id=?"], [rid]
    for k in ("method", "status", "kind"):
        if request.args.get(k):
            w.append("%s=?" % k); a.append(request.args[k])
    q = like()
    if q:
        w.append("(sha256 LIKE ? OR original_name LIKE ?)"); a += [q, q]
    sql = "SELECT id,method,kind,offset,length,sha256,status,note,record_no,original_name,in_allocated_space,ml_label,ml_confidence,hash_verified FROM carved_files WHERE " + " AND ".join(w) + _order({"offset", "length", "kind", "status", "ml_confidence"}, "offset")
    r, t = _paged(sql, a)
    return J(items=r, total=t)


@bp.get("/carved/<int:fid>/download")
@auth()
def dl_carved(fid):
    c = db.connect()
    r = db.one(c, "SELECT * FROM carved_files WHERE id=?", (fid,))
    c.close()
    if not r or not os.path.exists(r["recovered_path"]):
        return bad("not found", 404)
    audit.log(actor(), "recovered_file.download", "carved_file", fid, None, {"sha256": r["sha256"]})
    return send_file(r["recovered_path"], as_attachment=True, download_name=r["original_name"] or os.path.basename(r["recovered_path"]))


@bp.post("/carved/<int:fid>/verify")
@auth(*WRITE)
def verify_carved(fid):
    c = db.connect()
    r = db.one(c, "SELECT * FROM carved_files WHERE id=?", (fid,))
    if not r:
        c.close(); return bad("not found", 404)
    h = sha256_file(r["recovered_path"]) if os.path.exists(r["recovered_path"]) else None
    ok = h == r["sha256"]
    c.execute("UPDATE carved_files SET hash_verified=? WHERE id=?", (int(ok), fid))
    c.commit(); c.close()
    audit.log(actor(), "recovered_file.verify", "carved_file", fid, None, {"expected": r["sha256"], "actual": h, "ok": ok})
    return J(ok=ok, expected=r["sha256"], actual=h)


@bp.get("/runs/<int:rid>/fragments")
@auth()
def r_frag(rid):
    w, a = ["run_id=?"], [rid]
    if request.args.get("label"):
        w.append("label=?"); a.append(request.args["label"])
    if request.args.get("min_conf"):
        w.append("confidence>=?"); a.append(float(request.args["min_conf"]))
    if request.args.get("damaged") == "1":
        w.append("damaged=1")
    sql = "SELECT * FROM fragments WHERE " + " AND ".join(w) + _order({"offset", "length", "confidence", "label", "n_blocks"}, "offset")
    r, t = _paged(sql, a)
    for x in r:
        x["top3"] = json.loads(x["top3"] or "[]")
    return J(items=r, total=t)


@bp.get("/runs/<int:rid>/indicators")
@auth()
def r_ind(rid):
    w, a = ["run_id=?"], [rid]
    for k in ("technique", "severity", "review_status"):
        if request.args.get(k):
            w.append("%s=?" % k); a.append(request.args[k])
    if request.args.get("min_conf"):
        w.append("confidence>=?"); a.append(float(request.args["min_conf"]))
    q = like()
    if q:
        w.append("(reason LIKE ? OR path LIKE ? OR rule_id LIKE ?)"); a += [q, q, q]
    sql = "SELECT * FROM indicators WHERE " + " AND ".join(w) + _order({"confidence", "severity", "technique", "event_time", "rule_id"}, "confidence")
    r, t = _paged(sql, a)
    for x in r:
        x["features"] = json.loads(x["features"] or "{}")
    return J(items=r, total=t)


@bp.patch("/indicators/<int:iid>")
@auth(*WRITE)
def review_indicator(iid):
    d = request.get_json(force=True, silent=True) or {}
    st = d.get("review_status")
    if st not in ("pending", "needs_review", "confirmed", "dismissed"):
        return bad("review_status must be pending|needs_review|confirmed|dismissed")
    c = db.connect()
    r = db.one(c, "SELECT * FROM indicators WHERE id=?", (iid,))
    if not r:
        c.close(); return bad("not found", 404)
    c.execute("UPDATE indicators SET review_status=?, reviewer_id=?, reviewed_at=?, reviewer_note=? WHERE id=?", (st, g.user["id"], db.now(), d.get("note"), iid))
    c.commit(); c.close()
    audit.log(actor(), "indicator.review", "indicator", iid, None, {"rule_id": r["rule_id"], "from": r["review_status"], "to": st, "note": d.get("note")})
    return J(ok=True)


@bp.get("/runs/<int:rid>/ransomware")
@auth()
def r_rw(rid):
    c = db.connect()
    a = db.rows(c, "SELECT * FROM rw_artifacts WHERE run_id=? ORDER BY confidence DESC", (rid,))
    e = db.rows(c, "SELECT * FROM rw_edges WHERE run_id=? ORDER BY score DESC", (rid,))
    run_ = db.one(c, "SELECT summary FROM analysis_runs WHERE id=?", (rid,))
    c.close()
    for x in a:
        x["extra"] = json.loads(x["extra"] or "{}")
    s = json.loads((run_ or {}).get("summary") or "{}")
    return J(artifacts=a, edges=e, score=s.get("ransomware_score"), components=s.get("ransomware_score_components"),
             note="Research indicator; not a determination that ransomware occurred.")


@bp.patch("/rw_artifacts/<int:aid>")
@auth(*WRITE)
def review_rw(aid):
    d = request.get_json(force=True, silent=True) or {}
    if d.get("review_status") not in ("pending", "needs_review", "confirmed", "dismissed"):
        return bad("invalid review_status")
    c = db.connect()
    c.execute("UPDATE rw_artifacts SET review_status=? WHERE id=?", (d["review_status"], aid))
    c.commit(); c.close()
    audit.log(actor(), "rw_artifact.review", "rw_artifact", aid, None, d)
    return J(ok=True)


@bp.get("/runs/<int:rid>/timeline")
@auth()
def r_tl(rid):
    from forensic_engine.timeline import to_tz
    w, a = ["run_id=?"], [rid]
    for k, col in (("source", "source"), ("category", "category"), ("event_type", "event_type")):
        v = request.args.get(k)
        if v:
            w.append("%s IN (%s)" % (col, ",".join("?" * len(v.split(","))))); a += v.split(",")
    if request.args.get("start"):
        w.append("time_utc>=?"); a.append(request.args["start"])
    if request.args.get("end"):
        w.append("time_utc<=?"); a.append(request.args["end"])
    if request.args.get("anomaly") == "1":
        w.append("anomaly=1")
    if request.args.get("hide_si") == "1":
        w.append("source!='mft_si'")
    q = like()
    if q:
        w.append("description LIKE ?"); a.append(q)
    sql = "SELECT * FROM timeline_events WHERE " + " AND ".join(w) + " ORDER BY time_utc " + ("DESC" if request.args.get("dir") == "desc" else "ASC")
    r, t = _paged(sql, a)
    tz = request.args.get("tz")
    if tz:
        for x in r:
            x["time_local"] = to_tz(x["time_utc"], tz)
    c = db.connect()
    hist = db.rows(c, "SELECT substr(time_utc,1,13) hour, category, COUNT(*) n FROM timeline_events WHERE %s GROUP BY hour, category ORDER BY hour LIMIT 2000" % " AND ".join(w), a)
    facets = {"source": db.rows(c, "SELECT source v, COUNT(*) n FROM timeline_events WHERE run_id=? GROUP BY source", (rid,)),
              "category": db.rows(c, "SELECT category v, COUNT(*) n FROM timeline_events WHERE run_id=? GROUP BY category", (rid,))}
    c.close()
    return J(items=r, total=t, histogram=hist, facets=facets, tz=tz or "UTC")


# ------------------------------------------------------------------ ML
@bp.get("/ml/models")
@auth()
def ml_models():
    c = db.connect()
    r = db.rows(c, "SELECT id,version,algorithm,block_size,model_sha256,active,created_at FROM models ORDER BY id DESC")
    c.close()
    return J(items=r)


@bp.get("/ml/models/<version>/metrics")
@auth()
def ml_metrics(version):
    c = db.connect()
    r = db.one(c, "SELECT metrics FROM models WHERE version=?", (version,))
    c.close()
    return J(**json.loads(r["metrics"])) if r else bad("not found", 404)


@bp.post("/ml/models/<version>/activate")
@auth("admin")
def ml_activate(version):
    c = db.connect()
    if not c.execute("SELECT 1 FROM models WHERE version=?", (version,)).fetchone():
        c.close(); return bad("not found", 404)
    c.execute("UPDATE models SET active=0")
    c.execute("UPDATE models SET active=1 WHERE version=?", (version,))
    c.commit(); c.close()
    audit.log(actor(), "model.activate", "model", version, None, {})
    return J(ok=True)


_train = {"running": False, "log": ""}


@bp.post("/ml/train")
@auth("admin")
def ml_train():
    if _train["running"]:
        return bad("Training already running", 409)
    d = request.get_json(force=True, silent=True) or {}

    def work():
        _train.update(running=True, log="", error=None)
        try:
            from ml import train as T, classifier
            argv = ["--files-per-class", str(int(d.get("files_per_class", 100)))]
            if d.get("roots"):
                argv += ["--roots"] + list(d["roots"])
            v = T.main(argv)
            c = db.connect()
            m = [x for x in classifier.list_models() if x["version"] == v][0]
            c.execute("INSERT OR IGNORE INTO models(version,algorithm,block_size,model_sha256,metrics,active,created_at) VALUES(?,?,?,?,?,0,?)", (v, m["algorithm"], m["block_size"], m["model_sha256"], json.dumps(m), m["created_utc"]))
            c.commit(); c.close()
            audit.log("system", "model.trained", "model", v, None, {"model_sha256": m["model_sha256"], "test_macro_f1": m["selected_test"]["macro_f1"]})
            _train["log"] = "Trained %s" % v
        except Exception as e:
            _train["error"] = str(e)
        finally:
            _train["running"] = False
    threading.Thread(target=work, daemon=True).start()
    audit.log(actor(), "model.train_start", "model", None, None, d)
    return J(started=True)


@bp.get("/ml/train/status")
@auth()
def ml_train_status():
    return J(**_train)


@bp.post("/ml/classify")
@auth(*WRITE)
def ml_classify():
    """Classify an uploaded file/fragment in block-sized pieces; stores prediction history."""
    from ml import classifier
    f = request.files.get("file")
    if not f:
        return bad("No file")
    data = f.read(8 << 20)
    try:
        version, m = classifier.load(request.form.get("model_version") or None)
    except FileNotFoundError as e:
        return bad(str(e), 503)
    bs = m["block"]
    blocks = [data[i:i + bs] for i in range(0, len(data) - bs + 1, bs)] or ([data] if len(data) >= 64 else [])
    if not blocks:
        return bad("Input shorter than 64 bytes")
    v, preds = classifier.predict_blocks(blocks[:2000], version, float(request.form["threshold"]) if request.form.get("threshold") else None)
    c = db.connect()
    sh = hashlib.sha256(data).hexdigest()
    for i, p in enumerate(preds[:200]):
        c.execute("INSERT INTO predictions(user_id,created_at,model_version,block_size,input_sha256,label,confidence,raw_label,top3,source) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (g.user["id"], db.now(), v, bs, sh, p["label"], p["confidence"], p["raw_label"], json.dumps(p["top3"]), "%s#block%d" % (f.filename, i)))
    c.commit(); c.close()
    from collections import Counter
    cnt = Counter(p["label"] for p in preds)
    audit.log(actor(), "ml.classify", "upload", sh, None, {"model_version": v, "blocks": len(preds), "labels": dict(cnt)})
    return J(model_version=v, block_size=bs, input_sha256=sh, n_blocks=len(preds), label_counts=dict(cnt), predictions=preds[:200], majority=cnt.most_common(1)[0][0])


@bp.get("/ml/predictions")
@auth()
def ml_preds():
    r, t = _paged("SELECT * FROM predictions ORDER BY id DESC", [])
    for x in r:
        x["top3"] = json.loads(x["top3"] or "[]")
    return J(items=r, total=t)


# ------------------------------------------------------------------ provenance / audit
@bp.get("/audit")
@auth()
def audit_list():
    w, a = [], []
    if request.args.get("case_id"):
        w.append("case_id=?"); a.append(int(request.args["case_id"]))
    q = like()
    if q:
        w.append("(action LIKE ? OR actor LIKE ? OR details LIKE ?)"); a += [q, q, q]
    r, t = _paged("SELECT * FROM audit_log" + (" WHERE " + " AND ".join(w) if w else "") + " ORDER BY id DESC", a)
    return J(items=r, total=t)


@bp.get("/audit/verify")
@auth()
def audit_verify():
    return J(**audit.verify())


@bp.post("/audit/seal")
@auth(*WRITE)
def audit_seal():
    r = audit.seal_block()
    audit.log(actor(), "audit.seal_block", "audit_block", r["id"] if r else None, None, r or {})
    return J(block=r)


@bp.get("/audit/blocks")
@auth()
def audit_blocks():
    c = db.connect()
    r = db.rows(c, "SELECT * FROM audit_blocks ORDER BY id DESC")
    c.close()
    return J(items=r)


@bp.get("/evidence/<int:eid>/provenance")
@auth()
def provenance(eid):
    c = db.connect()
    e = db.one(c, "SELECT * FROM evidence WHERE id=?", (eid,))
    if not e:
        c.close(); return bad("not found", 404)
    out = {"evidence": {k: e[k] for k in ("id", "case_id", "kind", "original_name", "size", "sha256", "working_sha256", "source_description", "acquired_by", "acquired_at", "reference_time", "source_timezone", "last_verified_at", "last_verified_ok", "read_only")},
           "read_only_mode": oct(os.stat(e["stored_path"]).st_mode & 0o777) if os.path.exists(e["stored_path"]) else None,
           "runs": db.rows(c, "SELECT id,status,started_at,finished_at,model_version,tool_versions FROM analysis_runs WHERE evidence_id=? ORDER BY id", (eid,)),
           "audit": db.rows(c, "SELECT id,ts,actor,action,hash FROM audit_log WHERE (entity='evidence' AND entity_id=?) OR details LIKE ? ORDER BY id", (str(eid), '%%"evidence_id":%d%%' % eid))}
    for r in out["runs"]:
        r["findings"] = {"carved": c.execute("SELECT COUNT(*) FROM carved_files WHERE run_id=?", (r["id"],)).fetchone()[0],
                         "fragments": c.execute("SELECT COUNT(*) FROM fragments WHERE run_id=?", (r["id"],)).fetchone()[0],
                         "indicators": c.execute("SELECT COUNT(*) FROM indicators WHERE run_id=?", (r["id"],)).fetchone()[0],
                         "carved_with_offset_and_hash": c.execute("SELECT COUNT(*) FROM carved_files WHERE run_id=? AND sha256 IS NOT NULL AND offset IS NOT NULL", (r["id"],)).fetchone()[0],
                         "hash_verified": c.execute("SELECT COUNT(*) FROM carved_files WHERE run_id=? AND hash_verified=1", (r["id"],)).fetchone()[0]}
    c.close()
    return J(**out)


# ------------------------------------------------------------------ reports
@bp.post("/runs/<int:rid>/report")
@auth(*WRITE)
def make_report(rid):
    fmt = (request.get_json(force=True, silent=True) or {}).get("fmt", "html")
    if fmt not in ("html", "pdf", "json"):
        return bad("fmt must be html|pdf|json")
    try:
        rep = reports.generate(rid, fmt, g.user)
    except LookupError as e:
        return bad(str(e), 404)
    audit.log(actor(), "report.generate", "report", rep["id"], rep["case_id"], {"run_id": rid, "fmt": fmt, "sha256": rep["sha256"]})
    return J(**rep)


@bp.get("/cases/<int:cid>/reports")
@auth()
def list_reports(cid):
    c = db.connect()
    r = db.rows(c, "SELECT id,case_id,run_id,fmt,sha256,created_at FROM reports WHERE case_id=? ORDER BY id DESC", (cid,))
    c.close()
    return J(items=r)


@bp.get("/reports/<int:rid>/download")
@auth()
def dl_report(rid):
    c = db.connect()
    r = db.one(c, "SELECT * FROM reports WHERE id=?", (rid,))
    c.close()
    if not r or not os.path.exists(r["path"]):
        return bad("not found", 404)
    return send_file(r["path"], as_attachment=request.args.get("inline") != "1", download_name=os.path.basename(r["path"]))


# ------------------------------------------------------------------ csv exports
@bp.get("/runs/<int:rid>/carved/export.csv")
@auth()
def export_carved_csv(rid):
    c = db.connect()
    rows = db.rows(c, "SELECT id,method,kind,offset,length,sha256,status,original_name,ml_label,ml_confidence,hash_verified,note FROM carved_files WHERE run_id=? ORDER BY offset ASC", (rid,))
    c.close()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["FileID", "Method", "Kind", "Offset", "LengthBytes", "SHA256", "Status", "OriginalName", "MLLabel", "MLConfidence", "HashVerified", "ForensicNote"])
    for r in rows:
        w.writerow([r["id"], r["method"], r["kind"], r["offset"], r["length"], r["sha256"], r["status"], r["original_name"] or "", r["ml_label"] or "", r["ml_confidence"] or "", r["hash_verified"], r["note"] or ""])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=run{rid}_carved_files.csv"})


@bp.get("/runs/<int:rid>/timeline/export.csv")
@auth()
def export_timeline_csv(rid):
    c = db.connect()
    rows = db.rows(c, "SELECT time_utc,source,event_type,category,description,ref,reliable,anomaly,anomaly_reason FROM timeline_events WHERE run_id=? ORDER BY time_utc ASC", (rid,))
    c.close()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["TimeUTC", "Source", "EventType", "Category", "Description", "Reference", "Reliable", "AnomalyFlag", "AnomalyReason"])
    for r in rows:
        w.writerow([r["time_utc"], r["source"], r["event_type"], r["category"], r["description"], r["ref"] or "", r["reliable"], r["anomaly"], r["anomaly_reason"] or ""])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=run{rid}_timeline.csv"})


@bp.get("/runs/<int:rid>/indicators/export.csv")
@auth()
def export_indicators_csv(rid):
    c = db.connect()
    rows = db.rows(c, "SELECT technique,rule_id,source,reason,severity,confidence,event_time,path,review_status,reviewer_note FROM indicators WHERE run_id=? ORDER BY confidence DESC", (rid,))
    c.close()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Technique", "RuleID", "Source", "Severity", "Confidence", "EventTimeUTC", "ArtifactPath", "Reason", "ReviewStatus", "ReviewerNote"])
    for r in rows:
        w.writerow([r["technique"], r["rule_id"], r["source"], r["severity"], r["confidence"], r["event_time"] or "", r["path"] or "", r["reason"], r["review_status"], r["reviewer_note"] or ""])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=run{rid}_indicators.csv"})


# ------------------------------------------------------------------ evaluation
@bp.post("/evaluation/run")
@auth("admin", "analyst")
def eval_run():
    d = request.get_json(force=True, silent=True) or {}
    n = max(1, min(int(d.get("n_scenarios", 5)), 30))
    params = {"n_scenarios": n, "n_docs": int(d.get("n_docs", 30)), "seed_start": int(d.get("seed_start", 100))}
    c = db.connect()
    cur = c.execute("INSERT INTO experiments(created_at,status,params,created_by) VALUES(?,?,?,?)", (db.now(), "running", json.dumps(params), g.user["id"]))
    c.commit(); xid = cur.lastrowid; c.close()
    audit.log(actor(), "evaluation.start", "experiment", xid, None, params)

    def work():
        from evaluation import runner
        c = db.connect()
        try:
            res = runner.run_experiment(**params)
            c.execute("UPDATE experiments SET status='completed', results=? WHERE id=?", (json.dumps(res), xid))
            c.commit()
            audit.log("system", "evaluation.completed", "experiment", xid, None, {"results_sha256": hashlib.sha256(json.dumps(res, sort_keys=True).encode()).hexdigest()})
        except Exception as e:
            import traceback
            c.execute("UPDATE experiments SET status='failed', error=? WHERE id=?", (traceback.format_exc()[-1500:], xid))
        c.commit(); c.close()
    threading.Thread(target=work, daemon=True).start()
    return J(id=xid)


@bp.get("/evaluation")
@auth()
def eval_list():
    c = db.connect()
    r = db.rows(c, "SELECT id,created_at,status,params,error FROM experiments ORDER BY id DESC")
    c.close()
    return J(items=r)


@bp.get("/evaluation/<int:xid>")
@auth()
def eval_get(xid):
    c = db.connect()
    r = db.one(c, "SELECT * FROM experiments WHERE id=?", (xid,))
    c.close()
    if not r:
        return bad("not found", 404)
    r["params"] = json.loads(r["params"] or "{}")
    r["results"] = json.loads(r["results"] or "null")
    return J(**r)


@bp.get("/evaluation/<int:xid>/download")
@auth()
def eval_dl(xid):
    from evaluation import runner
    c = db.connect()
    r = db.one(c, "SELECT * FROM experiments WHERE id=?", (xid,))
    c.close()
    if not r or not r["results"]:
        return bad("no results", 404)
    res = json.loads(r["results"])
    fmt = request.args.get("fmt", "json")
    if fmt == "csv":
        body, mime, name = runner.to_csv(res), "text/csv", "evaluation_%d.csv" % xid
    elif fmt == "html":
        body, mime, name = runner.to_html(res, xid), "text/html", "evaluation_%d.html" % xid
    else:
        body, mime, name = json.dumps(res, indent=1), "application/json", "evaluation_%d.json" % xid
    return send_file(io.BytesIO(body.encode("utf-8")), mimetype=mime, as_attachment=True, download_name=name)


# ------------------------------------------------------------------ mobile extension
@bp.post("/cases/<int:cid>/mobile/import")
@auth(*WRITE)
def mobile_import(cid):
    from forensic_engine import mobile
    c = db.connect()
    if not _case(c, cid):
        c.close(); return bad("case not found", 404)
    f = request.files.get("file")
    if not f:
        c.close(); return bad("Upload a ZIP of the ALEAPP/iLEAPP report folder")
    os.makedirs(WORK_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=WORK_DIR, suffix=".upload")
    os.close(fd)
    f.save(tmp)
    if not zipfile.is_zipfile(tmp):
        os.remove(tmp); c.close(); return bad("Not a ZIP archive")
    eid, h, ok = _store_evidence(c, cid, tmp, f.filename, "mobile_report", request.form, g.user)
    ev = db.one(c, "SELECT stored_path FROM evidence WHERE id=?", (eid,))
    res = mobile.import_report(ev["stored_path"], request.form.get("source_timezone", "UTC"))
    cur = c.execute("INSERT INTO mobile_imports(case_id,evidence_id,tool,report_name,imported_at,manifest,manifest_sha256,n_files,n_rows,warnings) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (cid, eid, res["tool"], f.filename, db.now(), json.dumps(res["manifest"]), res["manifest_sha256"], len(res["manifest"]), len(res["rows"]), json.dumps(res["warnings"])))
    iid = cur.lastrowid
    c.executemany("INSERT INTO mobile_artifacts(import_id,module,time_utc,summary,row_json) VALUES(?,?,?,?,?)", [(iid, r["module"], r["time_utc"], r["summary"], json.dumps(r["row"])) for r in res["rows"]])
    c.commit(); c.close()
    audit.log(actor(), "mobile.import", "mobile_import", iid, cid, {"tool": res["tool"], "manifest_sha256": res["manifest_sha256"], "files": len(res["manifest"]), "rows": len(res["rows"]), "archive_sha256": h})
    return J(id=iid, tool=res["tool"], files=len(res["manifest"]), rows=len(res["rows"]), manifest_sha256=res["manifest_sha256"], warnings=res["warnings"])


@bp.get("/cases/<int:cid>/mobile")
@auth()
def mobile_list(cid):
    c = db.connect()
    r = db.rows(c, "SELECT i.id,i.tool,i.report_name,i.imported_at,i.manifest_sha256,i.n_files,i.n_rows,i.warnings,i.evidence_id FROM mobile_imports i WHERE case_id=? ORDER BY id DESC", (cid,))
    c.close()
    for x in r:
        x["warnings"] = json.loads(x["warnings"] or "[]")
    return J(items=r)


@bp.get("/mobile/<int:iid>/artifacts")
@auth()
def mobile_artifacts(iid):
    w, a = ["import_id=?"], [iid]
    if request.args.get("module"):
        w.append("module=?"); a.append(request.args["module"])
    q = like()
    if q:
        w.append("(summary LIKE ? OR row_json LIKE ?)"); a += [q, q]
    r, t = _paged("SELECT id,module,time_utc,summary FROM mobile_artifacts WHERE " + " AND ".join(w) + " ORDER BY time_utc IS NULL, time_utc", a)
    c = db.connect()
    mods = db.rows(c, "SELECT module, COUNT(*) n FROM mobile_artifacts WHERE import_id=? GROUP BY module ORDER BY n DESC", (iid,))
    c.close()
    return J(items=r, total=t, modules=mods)


@bp.post("/mobile/<int:iid>/verify")
@auth(*WRITE)
def mobile_verify(iid):
    from forensic_engine import mobile
    c = db.connect()
    r = db.one(c, "SELECT i.*, e.stored_path, e.sha256 FROM mobile_imports i JOIN evidence e ON e.id=i.evidence_id WHERE i.id=?", (iid,))
    c.close()
    if not r:
        return bad("not found", 404)
    arch = sha256_file(r["stored_path"])
    mv = mobile.verify_manifest(r["stored_path"], json.loads(r["manifest"]))
    ok = mv["ok"] and arch == r["sha256"]
    audit.log(actor(), "mobile.verify", "mobile_import", iid, r["case_id"], {"archive_ok": arch == r["sha256"], "manifest": mv, "ok": ok})
    return J(ok=ok, archive_hash_match=arch == r["sha256"], manifest=mv)
