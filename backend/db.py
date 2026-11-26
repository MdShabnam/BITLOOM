import sqlite3, os, glob, threading, datetime, json
from . import config

_lock = threading.RLock()


def connect():
    c = sqlite3.connect(config.DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA journal_mode=WAL")
    return c


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def migrate():
    c = connect()
    c.execute("CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY, applied_at TEXT)")
    done = {r[0] for r in c.execute("SELECT name FROM schema_migrations")}
    for f in sorted(glob.glob(os.path.join(config.MIGRATIONS, "*.sql"))):
        n = os.path.basename(f)
        if n not in done:
            c.executescript(open(f, encoding="utf-8").read())
            c.execute("INSERT INTO schema_migrations VALUES(?,?)", (n, now()))
            c.commit()
    c.close()


def rows(c, sql, args=()):
    return [dict(r) for r in c.execute(sql, args).fetchall()]


def one(c, sql, args=()):
    r = c.execute(sql, args).fetchone()
    return dict(r) if r else None
