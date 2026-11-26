import os
import sys
import shutil
import zipfile
import sqlite3
import fnmatch

def clean_database(db_path):
    if not os.path.exists(db_path):
        return
    print(f"[*] Optimizing database: {db_path}")
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    # Update Case 1 title to BITLOOM branding
    cur.execute("UPDATE cases SET title = 'BITLOOM Ransomware Post-Attack Investigation Scenario' WHERE id = 1")
    # Clean up verification test cases (cases > 1) if any
    cur.execute("DELETE FROM reports WHERE case_id > 1")
    cur.execute("DELETE FROM timeline_events WHERE case_id > 1")
    cur.execute("DELETE FROM carved_files WHERE run_id IN (SELECT id FROM analysis_runs WHERE case_id > 1)")
    cur.execute("DELETE FROM mft_entries WHERE run_id IN (SELECT id FROM analysis_runs WHERE case_id > 1)")
    cur.execute("DELETE FROM fragments WHERE run_id IN (SELECT id FROM analysis_runs WHERE case_id > 1)")
    cur.execute("DELETE FROM indicators WHERE run_id IN (SELECT id FROM analysis_runs WHERE case_id > 1)")
    cur.execute("DELETE FROM rw_artifacts WHERE run_id IN (SELECT id FROM analysis_runs WHERE case_id > 1)")
    cur.execute("DELETE FROM rw_edges WHERE run_id IN (SELECT id FROM analysis_runs WHERE case_id > 1)")
    cur.execute("DELETE FROM analysis_runs WHERE case_id > 1")
    cur.execute("DELETE FROM evidence WHERE case_id > 1")
    cur.execute("DELETE FROM cases WHERE id > 1")
    cur.execute("DELETE FROM users WHERE username = 'test_forensic_inv'")
    conn.commit()
    cur.execute("VACUUM")
    conn.commit()
    conn.close()
    print("[+] Database cleaned: only Case 1 (BITLOOM scenario) and primary admin remain.")

def _force_rmtree(d):
    import stat
    if not os.path.exists(d):
        return
    for root, dirs, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            try:
                os.chmod(p, stat.S_IWRITE)
                os.remove(p)
            except Exception:
                pass
    shutil.rmtree(d, ignore_errors=True)

def clean_data_dirs(data_dir):
    print(f"[*] Cleaning transient data in: {data_dir}")
    # Remove transient evidence folders for cases > 1
    evidence_dir = os.path.join(data_dir, "evidence")
    if os.path.exists(evidence_dir):
        for item in os.listdir(evidence_dir):
            if item.startswith("case_") and item != "case_1":
                p = os.path.join(evidence_dir, item)
                print(f"    - Removing transient evidence: {p}")
                _force_rmtree(p)
            elif item == "_working":
                p = os.path.join(evidence_dir, item)
                _force_rmtree(p)
                os.makedirs(p, exist_ok=True)
    # Remove transient recovered folders > 1
    recovered_dir = os.path.join(data_dir, "recovered")
    if os.path.exists(recovered_dir):
        for item in os.listdir(recovered_dir):
            if item not in ("1",):
                p = os.path.join(recovered_dir, item)
                print(f"    - Removing transient recovered dir: {p}")
                _force_rmtree(p)
    # Remove transient reports for cases > 1
    reports_dir = os.path.join(data_dir, "reports")
    if os.path.exists(reports_dir):
        for item in os.listdir(reports_dir):
            if not item.startswith("report_case1_run1_"):
                p = os.path.join(reports_dir, item)
                print(f"    - Removing transient report: {p}")
                try:
                    os.remove(p)
                except Exception:
                    pass

def clean_pycache(root_dir):
    print("[*] Removing __pycache__ and byte code files...")
    count = 0
    for root, dirs, files in os.walk(root_dir):
        for d in list(dirs):
            if d == '__pycache__':
                p = os.path.join(root, d)
                shutil.rmtree(p, ignore_errors=True)
                dirs.remove(d)
                count += 1
        for f in files:
            if f.endswith(('.pyc', '.pyo')):
                try:
                    os.remove(os.path.join(root, f))
                    count += 1
                except Exception:
                    pass
    print(f"[+] Removed {count} cached files/directories.")

def build_zip(source_dir, output_zip_path):
    print(f"[*] Building package: {output_zip_path}")
    excluded_dirs = {
        '.venv',
        'venv',
        '.git',
        'frontend_backup_before_bitloom',
        '__pycache__'
    }
    excluded_files = {
        '.DS_Store',
        'Thumbs.db',
        'BITLOOM_Final_Project.zip'
    }

    total_files = 0
    total_uncompressed_bytes = 0

    with zipfile.ZipFile(output_zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
        for root, dirs, files in os.walk(source_dir):
            # Prune excluded directories
            dirs[:] = [d for d in dirs if d not in excluded_dirs and not d.startswith('.git')]

            for file in files:
                if file in excluded_files or file.endswith(('.pyc', '.pyo')):
                    continue
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, source_dir)
                # Archive with top-level folder 'BITLOOM_Final_Project'
                archive_name = os.path.join("BITLOOM_Final_Project", rel_path).replace("\\", "/")
                zipf.write(full_path, archive_name)
                total_files += 1
                total_uncompressed_bytes += os.path.getsize(full_path)

    zip_size_bytes = os.path.getsize(output_zip_path)
    zip_size_mb = zip_size_bytes / (1024 * 1024)
    raw_size_mb = total_uncompressed_bytes / (1024 * 1024)
    print(f"[+] Successfully archived {total_files} files.")
    print(f"[+] Uncompressed size: {raw_size_mb:.2f} MB")
    print(f"[+] Compressed ZIP size: {zip_size_mb:.2f} MB ({zip_size_bytes:,} bytes)")
    print(f"[+] Archive location: {output_zip_path}")

def main():
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    print(f"[*] Project root: {root_dir}")

    db_path = os.path.join(root_dir, "data", "forensics.db")
    data_dir = os.path.join(root_dir, "data")

    clean_database(db_path)
    clean_data_dirs(data_dir)
    clean_pycache(root_dir)

    output_zip = os.path.join(root_dir, "BITLOOM_Final_Project.zip")
    if os.path.exists(output_zip):
        os.remove(output_zip)

    build_zip(root_dir, output_zip)

    # Also place a copy in parent directory for convenient download/access
    parent_zip = os.path.join(os.path.dirname(root_dir), "BITLOOM_Final_Project.zip")
    try:
        shutil.copy2(output_zip, parent_zip)
        print(f"[+] Copy placed in parent directory: {parent_zip}")
    except Exception as e:
        print(f"[-] Could not copy to parent directory: {e}")

    print("\n==================================================")
    print("PACKAGE BUILD COMPLETE & READY FOR DEPLOYMENT!")
    print("==================================================")

if __name__ == '__main__':
    main()
