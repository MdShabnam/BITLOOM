import sqlite3, json

con = sqlite3.connect('data/forensics.db')
cur = con.cursor()
tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
print('Tables in data/forensics.db:', tables)
for t in tables:
    count = cur.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
    print(f"  {t}: {count} rows")

print('\nCases:')
for row in cur.execute("SELECT id, case_number, title, created_at FROM cases").fetchall():
    print(" ", row)

print('\nEvidence:')
for row in cur.execute("SELECT id, case_id, original_name, kind, size, sha256 FROM evidence").fetchall():
    print(" ", row)

print('\nAnalysis Runs:')
for row in cur.execute("SELECT id, evidence_id, status, error, started_at, finished_at FROM analysis_runs").fetchall():
    print(" ", row)

print('\nUsers:')
for row in cur.execute("SELECT id, username, role, created_at FROM users").fetchall():
    print(" ", row)
