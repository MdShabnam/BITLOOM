import os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_env():
    """Minimal .env loader (KEY=VALUE lines); real environment variables take precedence."""
    p = os.path.join(ROOT, ".env")
    if os.path.exists(p):
        for line in open(p, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_env()
DATA_DIR = os.environ.get("FORENSIC_DATA_DIR") or (
    "/tmp/bitloom-data" if os.environ.get("VERCEL") == "1"
    else os.path.join(ROOT, "data")
)
DB_PATH = os.environ.get("FORENSIC_DB", os.path.join(DATA_DIR, "forensics.db"))
EVIDENCE_DIR = os.path.join(DATA_DIR, "evidence")
RECOVERY_DIR = os.path.join(DATA_DIR, "recovered")
REPORT_DIR = os.path.join(DATA_DIR, "reports")
SECRET = os.environ.get("FORENSIC_SECRET", "change-me")
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "2048"))
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "12"))
OPEN_REGISTRATION = os.environ.get("OPEN_REGISTRATION", "true").lower() == "true"
BLOCK_DIFFICULTY = int(os.environ.get("BLOCK_DIFFICULTY", "3"))
FRONTEND_DIR = os.path.join(ROOT, "frontend")
MIGRATIONS = os.path.join(ROOT, "database", "migrations")
for d in (DATA_DIR, EVIDENCE_DIR, RECOVERY_DIR, REPORT_DIR):
    os.makedirs(d, exist_ok=True)
