import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml import classifier

ver, loaded = classifier.load()
print(f"Active model version loaded: {ver}")
print(f"Model object: {type(loaded['model'])}")
print(f"Algorithm: {loaded.get('algorithm')}")
print(f"Classes/Labels ({len(loaded['labels'])}): {loaded['labels']}")

# Test predicting on 3 distinct byte blocks:
# 1. 0x00 bytes (uniform fill / empty)
# 2. Text block (ASCII text)
# 3. High-entropy random bytes (simulated encrypted)
# 4. Valid PNG header + data
b_zero = b"\x00" * 4096
b_text = (b"The quick brown fox jumps over the lazy dog. Digital forensics artifact analysis.\n" * 55)[:4096]
b_enc = os.urandom(4096)
b_png = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + os.urandom(4080))[:4096]

v, preds = classifier.predict_blocks([b_zero, b_text, b_enc, b_png])
for i, p in enumerate(preds):
    top_str = " · ".join([f"{l}:{c:.2f}" for l, c in p["top3"]]) if p["top3"] else "none"
    print(f"Block {i+1}: label={p['label']:<12} conf={p['confidence']:.3f} top3=[{top_str}] rule={p.get('rule')}")
