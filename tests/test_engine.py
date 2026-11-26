import os, sys, json, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from forensic_engine.simulator import generate_scenario
from forensic_engine.ntfs import NTFSImage, ft_to_iso, iso_to_ft, NTFSError
from forensic_engine.usn import parse_usn, parse_events, to_utc
from forensic_engine import carver, anti_forensics as af, ransomware as rw, timeline as tl
from ml.features import block_features


class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.p = generate_scenario(cls.d, seed=11, n_docs=24)
        cls.truth = json.load(open(cls.p["truth"]))
        cls.img = NTFSImage(cls.p["image"])
        cls.entries = cls.img.load_mft()
        cls.usn, cls.gaps = parse_usn(open(cls.p["usn"], "rb").read())
        cls.events, _ = parse_events(open(cls.p["events"], "rb").read(), "e.json")

    def test_timestamp_roundtrip(self):
        self.assertEqual(iso_to_ft(ft_to_iso(132000000012345670)), 132000000012345670)

    def test_read_only_parser_does_not_modify_image(self):
        import hashlib
        h = lambda: hashlib.sha256(open(self.p["image"], "rb").read()).hexdigest()
        a = h(); NTFSImage(self.p["image"]).load_mft(); self.assertEqual(a, h())

    def test_mft_parsing_and_deleted_files(self):
        deleted = [e for e in self.entries if e.slot_state == "record" and not e.in_use and e.record_no >= 16]
        self.assertGreaterEqual(len(deleted), 24)
        names = {e.name for e in self.entries if e.slot_state == "record"}
        self.assertIn("svc_update.exe", names)
        self.assertIn("\\Users\\alice\\AppData\\Temp\\svc_update.exe", {e.path for e in self.entries})

    def test_deleted_data_matches_ground_truth_hash(self):
        import hashlib
        by = {e.record_no: e for e in self.entries}
        ok = 0
        for f in self.truth["files"]:
            if f.get("deleted") and f.get("wipe_mode") in (None, "intact") and f.get("sha256") and f["record_no"] in by and by[f["record_no"]].slot_state == "record":
                ok += hashlib.sha256(self.img.read_data(by[f["record_no"]])).hexdigest() == f["sha256"]
        self.assertGreater(ok, 5)

    def test_not_ntfs_raises(self):
        p = os.path.join(self.d, "junk.bin"); open(p, "wb").write(os.urandom(8192))
        with self.assertRaises(NTFSError):
            NTFSImage(p)

    def test_carver_finds_and_validates(self):
        c = list(carver.carve_stream(self.p["image"]))
        kinds = {x["kind"] for x in c}
        self.assertTrue({"zip", "pdf"} <= kinds)
        self.assertTrue(any(x["status"] == "valid" for x in c))

    def test_usn_gap_detected(self):
        if self.truth["journal_gap"]:
            self.assertTrue(self.gaps)

    def test_event_timezone_normalisation(self):
        self.assertEqual(to_utc("2025-01-01T10:00:00+05:30"), "2025-01-01T04:30:00.0000000Z")
        self.assertEqual(to_utc("2025-01-01 10:00:00", "Asia/Kolkata"), "2025-01-01T04:30:00.0000000Z")

    def test_timestomp_detected_and_benign_flagged_lower(self):
        inds = af.detect_timestamps(self.entries, self.truth["acquired_utc"], self.usn)
        flagged = {i["record_no"] for i in inds if i["confidence"] >= 0.5}
        naive = {t["record_no"] for t in self.truth["timestomp"] if t["variant"].startswith("naive")}
        self.assertTrue(naive <= flagged)
        for i in inds:
            self.assertIn("benign_explanations", i); self.assertEqual(i["review_status"], "pending")

    def test_log_clear_and_wipe(self):
        self.assertTrue(af.detect_log_clearing(self.events, self.entries))
        w = af.detect_wiping(self.entries, self.img.read_data, self.usn, self.events)
        self.assertTrue(any(i["rule_id"] == "WIPE-R1" for i in w))

    def test_ransomware_correlation(self):
        r = rw.analyze(self.entries, self.img.read_data, self.events)
        types = {a["type"] for a in r["artifacts"]}
        self.assertTrue({"ransom_note", "suspicious_extension", "mass_modification", "encrypted_file"} <= types)
        enc = {a["record_no"] for a in r["artifacts"] if a["type"] == "encrypted_file"}
        self.assertEqual(enc, {e["record_no"] for e in self.truth["encrypted"]})
        self.assertTrue(all(e["evidence"] for e in r["edges"]))

    def test_timeline_flags_unreliable(self):
        inds = af.detect_all(self.entries, self.img.read_data, self.events, self.usn, self.gaps, self.truth["acquired_utc"])
        st = {i["record_no"] for i in inds if i["technique"] == "timestamp_manipulation" and i["confidence"] >= .5}
        t = tl.build(self.entries, self.events, self.usn, inds, None, None, st)
        self.assertTrue(any(not e["reliable"] for e in t))
        self.assertEqual(t, sorted(t, key=lambda e: e["time_utc"]))

    def test_features_shape(self):
        self.assertEqual(block_features(os.urandom(4096)).shape[0], 256 + 128 + 10)


class AuditTests(unittest.TestCase):
    def test_chain_detects_tamper(self):
        os.environ["FORENSIC_DATA_DIR"] = tempfile.mkdtemp()
        import importlib
        from backend import config; importlib.reload(config)
        from backend import db, audit
        importlib.reload(db); importlib.reload(audit)
        db.migrate()
        for i in range(6):
            audit.log("t", "x", "e", i, None, {"i": i})
        self.assertTrue(audit.verify()["valid"])
        audit.seal_block()
        self.assertTrue(audit.verify()["valid"])
        c = db.connect(); c.execute("UPDATE audit_log SET details='{}' WHERE id=3"); c.commit(); c.close()
        v = audit.verify()
        self.assertFalse(v["valid"]); self.assertEqual(v["first_invalid_id"], 3)


if __name__ == "__main__":
    unittest.main()
