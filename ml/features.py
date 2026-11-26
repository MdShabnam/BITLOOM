"""Fragment feature extraction (byte histogram, entropy, bigram hash, structure statistics)."""
import numpy as np

FEATURE_VERSION = "fv1"
N_BIGRAM = 128


def block_features(block: bytes) -> np.ndarray:
    a = np.frombuffer(block, dtype=np.uint8)
    n = max(len(a), 1)
    hist = np.bincount(a, minlength=256).astype(np.float64)
    p = hist / n
    nz = p[p > 0]
    entropy = float(-(nz * np.log2(nz)).sum())
    printable = float(((a >= 32) & (a < 127)).sum() + (a == 10).sum() + (a == 13).sum() + (a == 9).sum()) / n
    zero = float(hist[0]) / n
    high = float((a >= 128).sum()) / n
    expected = n / 256.0
    chi = float(((hist - expected) ** 2 / expected).sum()) / n
    mean, std = float(a.mean()) / 255.0, float(a.std()) / 255.0
    if len(a) > 2:
        x, y = a[:-1].astype(np.float64), a[1:].astype(np.float64)
        sc = float(np.corrcoef(x, y)[0, 1]) if x.std() > 0 and y.std() > 0 else 0.0
        bg = np.bincount(((a[:-1].astype(np.uint32) * 31 + a[1:]) % N_BIGRAM), minlength=N_BIGRAM).astype(np.float64) / (len(a) - 1)
    else:
        sc, bg = 0.0, np.zeros(N_BIGRAM)
    # longest run of identical bytes (normalised)
    if len(a) > 1:
        ch = np.flatnonzero(np.diff(a) != 0)
        runs = np.diff(np.concatenate(([-1], ch, [len(a) - 1])))
        longest = float(runs.max()) / n
    else:
        longest = 1.0
    uniq = float((hist > 0).sum()) / 256.0
    return np.concatenate([p, bg, [entropy / 8.0, printable, zero, high, min(chi, 50) / 50.0, mean, std, sc, longest, uniq]])


def batch_features(blocks):
    return np.vstack([block_features(b) for b in blocks]) if blocks else np.zeros((0, 256 + N_BIGRAM + 10))
