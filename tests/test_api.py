"""End-to-end API tests using Flask's test client against a temporary database/data dir."""
import os, sys, io, json, time, tempfile, zipfile, unittest, hashlib
os.environ["FORENSIC_DATA_DIR"] = tempfile.mkdtemp(prefix="fx_test_")
os.environ["BLOCK_DIFFICULTY"] = "2"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend.app import create_app


class API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app(); cls.c = cls.app.test_client()
        r = cls.c.post("/api/auth/register", json={"username": "admin1", "password": "password123"}).get_json()
        cls.H = {"Authorization": "Bearer " + r["token"]}
        cls.case = cls.c.post("/api/cases", json={"title": "Test ransomware case"}, headers=cls.H).get_json()["id"]
        cls.ids = cls.c.post("/api/cases/%d/evidence/sample" % cls.case, json={"seed": 5, "n_docs": 24}, headers=cls.H).get_json()["ids"]
        cls.run_id = cls.c.post("/api/evidence/%d/analyze" % cls.ids["disk_image"], json={}, headers=cls.H).get_json()["run_id"]
        for _ in range(120):
            r = cls.c.get("/api/runs/%d" % cls.run_id, headers=cls.H).get_json()
            if r["status"] in ("completed", "failed"):
                break
            time.sleep(1)
        cls.runinfo = r

    def get(self, u): return self.c.get("/api" + u, headers=self.H).get_json()

    def test_00_auth_required(self):
        self.assertEqual(self.c.get("/api/cases").status_code, 401)
        self.assertEqual(self.c.post("/api/auth/login", json={"username": "admin1", "password": "bad"}).status_code, 401)

    def test_01_run_completed(self):
        self.assertEqual(self.runinfo["status"], "completed", self.runinfo.get("error"))
        s = self.runinfo["summary"]
        self.assertGreater(s["mft_records"], 20); self.assertGreater(s["indicators"], 0); self.assertGreater(s["timeline_events"], 100)

    def test_02_evidence_hash_and_readonly(self):
        ev = self.get("/cases/%d/evidence" % self.case)["items"]
        img = [e for e in ev if e["kind"] == "disk_image"][0]
        self.assertEqual(img["sha256"], img["working_sha256"])
        v = self.c.post("/api/evidence/%d/verify" % img["id"], headers=self.H).get_json()
        self.assertTrue(v["ok"])
        prov = self.get("/evidence/%d/provenance" % img["id"])
        self.assertIn(prov["read_only_mode"], ("0o444", None))

    def test_03_upload_and_hash(self):
        data = os.urandom(5000)
        r = self.c.post("/api/cases/%d/evidence" % self.case, data={"file": (io.BytesIO(data), "x.bin"), "kind": "disk_image"}, headers=self.H, content_type="multipart/form-data").get_json()
        self.assertEqual(r["sha256"], hashlib.sha256(data).hexdigest()); self.assertTrue(r["working_copy_verified"])
        rid = self.c.post("/api/evidence/%d/analyze" % r["id"], json={}, headers=self.H).get_json()["run_id"]
        for _ in range(30):
            st = self.get("/runs/%d" % rid)
            if st["status"] in ("failed", "completed"): break
            time.sleep(.5)
        self.assertEqual(st["status"], "failed")           # non-NTFS must fail loudly, not fake success
        self.assertIn("NTFS", st["error"])

    def test_04_results_endpoints(self):
        r = self.run_id
        self.assertGreater(self.get("/runs/%d/mft?state=deleted" % r)["total"], 10)
        carved = self.get("/runs/%d/carved" % r); self.assertGreater(carved["total"], 5)
        self.assertTrue(all(c["sha256"] for c in carved["items"]))
        self.assertGreater(self.get("/runs/%d/fragments" % r)["total"], 0)
        ind = self.get("/runs/%d/indicators" % r)
        self.assertTrue(all(i["review_status"] == "pending" for i in ind["items"]))
        rw = self.get("/runs/%d/ransomware" % r); self.assertTrue(rw["artifacts"] and rw["edges"])
        tl = self.get("/runs/%d/timeline?tz=Asia/Kolkata&limit=5" % r); self.assertIn("IST", tl["items"][0]["time_local"])
        self.assertTrue(self.get("/runs/%d/timeline?category=anti_forensic" % r)["items"])

    def test_05_recovered_file_download_and_verify(self):
        item = [c for c in self.get("/runs/%d/carved?method=mft_deleted_recovery&status=valid" % self.run_id)["items"]][0]
        d = self.c.get("/api/carved/%d/download" % item["id"], headers=self.H)
        self.assertEqual(hashlib.sha256(d.data).hexdigest(), item["sha256"])
        self.assertTrue(self.c.post("/api/carved/%d/verify" % item["id"], headers=self.H).get_json()["ok"])

    def test_06_indicator_review_and_audit(self):
        ind = self.get("/runs/%d/indicators?limit=1" % self.run_id)["items"][0]
        self.assertEqual(self.c.patch("/api/indicators/%d" % ind["id"], json={"review_status": "bogus"}, headers=self.H).status_code, 400)
        self.assertEqual(self.c.patch("/api/indicators/%d" % ind["id"], json={"review_status": "confirmed", "note": "checked"}, headers=self.H).status_code, 200)
        self.assertEqual(self.get("/runs/%d/indicators?review_status=confirmed" % self.run_id)["total"], 1)
        a = self.get("/audit?q=indicator.review")["items"]; self.assertTrue(a)
        self.assertTrue(self.get("/audit/verify")["valid"])
        self.c.post("/api/audit/seal", headers=self.H)
        self.assertTrue(self.get("/audit/verify")["blocks"]["valid"])

    def test_07_reports(self):
        for fmt in ("html", "pdf", "json"):
            r = self.c.post("/api/runs/%d/report" % self.run_id, json={"fmt": fmt}, headers=self.H).get_json()
            d = self.c.get("/api/reports/%d/download" % r["id"], headers=self.H)
            self.assertEqual(hashlib.sha256(d.data).hexdigest(), r["sha256"])
            if fmt == "pdf": self.assertTrue(d.data.startswith(b"%PDF"))
            if fmt == "html": self.assertIn(b"Interpretation notice", d.data)

    def test_08_dashboard_real_numbers(self):
        d = self.get("/dashboard")
        self.assertGreaterEqual(d["cases"]["n"], 1); self.assertGreater(d["timeline_events"]["n"], 100)
        self.assertEqual(sum(x["n"] for x in d["indicators_by_technique"]), self.runinfo["summary"]["indicators"])

    def test_09_ml_classify_and_models(self):
        m = self.get("/ml/models")["items"]; self.assertTrue(m)
        met = self.get("/ml/models/%s/metrics" % m[0]["version"]); self.assertIn("selected_test", met)
        txt = (" ".join(["quarterly budget report meeting"] * 2000)).encode()[:8192]
        r = self.c.post("/api/ml/classify", data={"file": (io.BytesIO(txt), "t.txt")}, headers=self.H, content_type="multipart/form-data").get_json()
        self.assertEqual(r["majority"], "text")

    def test_10_mobile_import_and_tamper(self):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w") as z:
            z.writestr("ALEAPP_Reports/index.html", "<html/>")
            z.writestr("ALEAPP_Reports/_TSV Exports/Calls.tsv", "Timestamp\tNumber\tDuration\n2025-01-02 10:00:00\t+1555\t30\n2025-01-03 11:00:00\t+1666\t5\n")
        bio.seek(0)
        r = self.c.post("/api/cases/%d/mobile/import" % self.case, data={"file": (bio, "ALEAPP_Reports.zip")}, headers=self.H, content_type="multipart/form-data").get_json()
        self.assertEqual(r["rows"], 2)
        a = self.get("/mobile/%d/artifacts" % r["id"]); self.assertEqual(a["items"][0]["time_utc"][:10], "2025-01-02")
        self.assertTrue(self.c.post("/api/mobile/%d/verify" % r["id"], headers=self.H).get_json()["ok"])

    def test_11_roles(self):
        t = self.c.post("/api/auth/register", json={"username": "viewer1", "password": "password123"}).get_json()["token"]
        h = {"Authorization": "Bearer " + t}
        self.assertEqual(self.c.get("/api/users", headers=h).status_code, 403)
        uid = self.get("/users")["items"][1]["id"]
        self.c.patch("/api/users/%d" % uid, json={"role": "viewer"}, headers=self.H)
        self.assertEqual(self.c.post("/api/cases", json={"title": "x"}, headers=h).status_code, 403)

    def test_12_evaluation_small(self):
        r = self.c.post("/api/evaluation/run", json={"n_scenarios": 1, "n_docs": 24}, headers=self.H).get_json()
        for _ in range(120):
            x = self.get("/evaluation/%d" % r["id"])
            if x["status"] != "running": break
            time.sleep(1)
        self.assertEqual(x["status"], "completed", x.get("error"))
        self.assertIn("provenance_completeness", x["results"]["summary"]["C"])
        csv = self.c.get("/api/evaluation/%d/download?fmt=csv" % r["id"], headers=self.H).data
        self.assertIn(b"af.recall", csv)


if __name__ == "__main__":
    unittest.main()
