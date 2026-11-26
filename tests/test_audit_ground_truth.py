"""Automated test validating forensic engine accuracy against synthetic_seed1 ground truth."""
import os, sys, json, hashlib, unittest, tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from forensic_engine.ntfs import NTFSImage
from forensic_engine.usn import parse_usn, parse_events
from forensic_engine import carver, anti_forensics as af, ransomware as rw, timeline as tl
from ml import classifier

class GroundTruthAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img_path = os.path.abspath("sample_data/synthetic_seed1/synthetic_seed1.img")
        cls.usn_path = os.path.abspath("sample_data/synthetic_seed1/synthetic_seed1.usn.bin")
        cls.evt_path = os.path.abspath("sample_data/synthetic_seed1/synthetic_seed1.events.json")
        cls.truth_path = os.path.abspath("sample_data/synthetic_seed1/synthetic_seed1.truth.json")
        with open(cls.truth_path) as f:
            cls.truth = json.load(f)

    def test_01_evidence_immutability(self):
        h1 = hashlib.sha256(open(self.img_path, "rb").read()).hexdigest()
        img = NTFSImage(self.img_path)
        entries = img.load_mft()
        _ = list(carver.carve_stream(self.img_path))
        img.close()
        h2 = hashlib.sha256(open(self.img_path, "rb").read()).hexdigest()
        self.assertEqual(h1, h2, "Evidence file must not be modified during analysis")

    def test_02_ground_truth_recovery_rate(self):
        img = NTFSImage(self.img_path)
        entries = img.load_mft()
        by_rec = {e.record_no: e for e in entries if e.slot_state == "record"}
        intact_matches = 0
        gt_deleted = [f for f in self.truth["files"] if f.get("deleted")]
        for f in gt_deleted:
            rec = f["record_no"]
            if rec in by_rec and f.get("wipe_mode") in (None, "intact") and f.get("sha256"):
                data = img.read_data(by_rec[rec])
                if hashlib.sha256(data).hexdigest() == f["sha256"]:
                    intact_matches += 1
        img.close()
        self.assertGreaterEqual(intact_matches, 20, "Must recover at least 20 intact ground truth deleted files")

    def test_03_anti_forensics_accuracy(self):
        img = NTFSImage(self.img_path)
        entries = img.load_mft()
        usn_recs, usn_gaps = parse_usn(open(self.usn_path, "rb").read())
        events, _ = parse_events(open(self.evt_path, "rb").read(), "e.json")
        inds = af.detect_all(entries, img.read_data, events, usn_recs, usn_gaps, self.truth["acquired_utc"])
        img.close()
        techniques = {i["technique"] for i in inds}
        self.assertIn("timestamp_manipulation", techniques)
        self.assertIn("log_clearing", techniques)
        self.assertIn("file_wiping", techniques)

    def test_04_ml_model_active_and_functional(self):
        ver, model_info = classifier.load()
        self.assertTrue(ver)
        text_block = (b"Digital forensic investigation audit block text data\n" * 80)[:4096]
        _, preds = classifier.predict_blocks([text_block], ver)
        self.assertEqual(preds[0]["label"], "text")

if __name__ == "__main__":
    unittest.main()
