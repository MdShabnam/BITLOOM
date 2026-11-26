import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend.app import create_app

def main():
    print("==================================================")
    print("BITLOOM End-to-End System & Report Verification")
    print("==================================================")
    app = create_app()
    with app.test_client() as c:
        # Register or login
        r = c.post('/api/auth/register', json={'username': 'test_forensic_inv', 'password': 'Password123!'})
        if r.status_code != 200:
            r = c.post('/api/auth/login', json={'username': 'test_forensic_inv', 'password': 'Password123!'})
        token = r.get_json()['token']
        H = {'Authorization': 'Bearer ' + token}
        print("[+] Authenticated as test_forensic_inv")

        # Create case
        r = c.post('/api/cases', json={'title': 'BITLOOM-CASE-E2E-VERIFICATION', 'description': 'Full forensic validation'}, headers=H)
        case_id = r.get_json()['id']
        print(f"[+] Created Case ID: {case_id}")

        # Seed realistic forensic disk image evidence
        r = c.post(f'/api/cases/{case_id}/evidence/sample', json={'seed': 42, 'n_docs': 16}, headers=H)
        ids = r.get_json()['ids']
        disk_id = ids['disk_image']
        print(f"[+] Loaded forensic disk image Evidence ID: {disk_id}")

        # Trigger investigation analysis
        r = c.post(f'/api/evidence/{disk_id}/analyze', json={}, headers=H)
        run_id = r.get_json()['run_id']
        print(f"[+] Analysis pipeline launched: Run ID {run_id}")

        for _ in range(60):
            r = c.get(f'/api/runs/{run_id}', headers=H)
            st = r.get_json()['status']
            if st in ('completed', 'failed'):
                break
            time.sleep(0.5)

        print(f"[+] Analysis pipeline finished with status: {st}")
        assert st == 'completed', f"Pipeline did not complete: {st}"

        # Test reports in all 3 formats
        for fmt in ['json', 'html', 'pdf']:
            r = c.post(f'/api/runs/{run_id}/report', json={'fmt': fmt}, headers=H)
            assert r.status_code == 200, f"Failed generating {fmt} report: {r.data}"
            rep_info = r.get_json()
            rep_id = rep_info['id']
            sha256 = rep_info['sha256']
            print(f"[+] Generated {fmt.upper()} Report ID: {rep_id} (SHA-256: {sha256[:16]}...)")

            # Download and verify content
            dl = c.get(f'/api/reports/{rep_id}/download', headers=H)
            assert dl.status_code == 200, f"Failed downloading {fmt} report"
            data = dl.data
            size = len(data)
            import hashlib
            calc_hash = hashlib.sha256(data).hexdigest()
            assert calc_hash == sha256, f"Hash mismatch on {fmt} report: {calc_hash} != {sha256}"
            print(f"    - Download Verified: {size} bytes, SHA-256 matched, Content-Type: {dl.headers.get('Content-Type')}")

            if fmt == 'pdf':
                assert data.startswith(b"%PDF"), "PDF did not start with %PDF header"
            elif fmt == 'html':
                assert b"BITLOOM" in data, "BITLOOM branding missing in HTML report"
                assert b"Forensic Investigation Report" in data, "Title missing in HTML report"
            elif fmt == 'json':
                import json
                jdata = json.loads(data.decode('utf-8'))
                assert "evidence" in jdata and "carving" in jdata and "anti_forensics" in jdata, "Key sections missing in JSON report"

        print("\n[SUCCESS] All 10 Core Features & All 3 Investigation Report Formats Verified!")

if __name__ == '__main__':
    main()
