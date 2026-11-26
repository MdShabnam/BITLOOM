import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml import classifier


class MLTests(unittest.TestCase):
    def test_model_available_and_metrics_recorded(self):
        ms = classifier.list_models()
        self.assertTrue(ms, "no trained model: run python -m ml.train")
        m = ms[-1]
        for k in ("accuracy", "macro_f1", "macro_precision", "macro_recall", "confusion_matrix", "macro_fpr"):
            self.assertIn(k, m["selected_test"])

    def test_predictions_and_unknown_handling(self):
        text = (b"quarterly budget report meeting agenda " * 200)[:4096]
        rnd = os.urandom(4096)
        v, p = classifier.predict_blocks([text, bytes(4096), b"\xaa" * 4096, rnd])
        self.assertEqual(p[0]["label"], "text")
        self.assertEqual(p[1]["label"], "empty")          # rule, not ML
        self.assertEqual(p[2]["label"], "uniform_fill")
        self.assertIn(p[3]["label"], ("encrypted", "unknown", "gzip", "zip", "jpeg", "png"))  # random bytes: high-entropy classes only
        _, strict = classifier.predict_blocks([rnd], threshold=0.999)
        self.assertEqual(strict[0]["label"], "unknown")   # threshold forces unknown


if __name__ == "__main__":
    unittest.main()
