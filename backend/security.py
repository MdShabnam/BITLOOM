import hashlib, secrets, datetime, functools
from flask import request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash
from . import db, config

ROLES = ("admin", "analyst", "viewer")


def hash_pw(p):
    return generate_password_hash(p, method="pbkdf2:sha256:600000")


def check_pw(h, p):
    return check_password_hash(h, p)


def new_session(user_id):
    tok = secrets.token_urlsafe(32)
    c = db.connect()
    exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=config.SESSION_HOURS)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    c.execute("INSERT INTO sessions VALUES(?,?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), user_id, db.now(), exp))
    c.commit(); c.close()
    return tok


def current_user():
    h = request.headers.get("Authorization", "")
    tok = h[7:] if h.startswith("Bearer ") else request.args.get("token")
    if not tok:
        return None
    c = db.connect()
    try:
        r = db.one(c, "SELECT u.id,u.username,u.role,u.active,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?", (hashlib.sha256(tok.encode()).hexdigest(),))
    finally:
        c.close()
    if not r or not r["active"] or r["expires_at"] < db.now():
        return None
    return r


def auth(*roles):
    def deco(fn):
        @functools.wraps(fn)
        def w(*a, **k):
            u = current_user()
            if not u:
                return jsonify(error="Authentication required"), 401
            if roles and u["role"] not in roles:
                return jsonify(error="Requires role: %s" % "/".join(roles)), 403
            g.user = u
            return fn(*a, **k)
        return w
    return deco


WRITE = ("admin", "analyst")
