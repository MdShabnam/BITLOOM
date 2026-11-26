# Testing and limitations (everything below was actually run in the build sandbox)

## 1. Automated tests — 29 passing
`python -m unittest discover -s tests -t .` → **Ran 29 tests, OK** (about 8 s).
* `test_engine.py` (14): FILETIME round-trip; parser leaves image bytes unchanged; MFT parsing & deleted records; deleted-file bytes equal ground-truth SHA-256; non-NTFS input rejected; carver finds & validates; USN gap; timezone normalisation (+05:30 and IANA); timestomp detection with benign-explanation fields and `pending` review state; log-clear & wipe rules; ransomware correlation recovers exactly the ground-truth encrypted set with evidence on every edge; timeline marks unreliable events and is sorted; feature vector shape; audit chain detects a modified entry at the exact id and Merkle blocks verify.
* `test_ml.py` (2): bundled model + metrics present; text/empty/uniform/random blocks; strict threshold yields `unknown`.
* `test_api.py` (13): auth required / bad login; analysis completes; evidence hash = working-copy hash and verify endpoint; **upload hashing and a non-NTFS upload fails loudly (no fake success)**; all result endpoints incl. timezone display; recovered-file download hash equals recorded hash; indicator review + audit entries + chain/blocks verify; PDF/HTML/JSON report generation (PDF magic, hash equals recorded); dashboard counts equal DB counts; ML classify upload; mobile ZIP import + manifest verification; role enforcement (viewer cannot create cases); evaluation endpoint end-to-end + CSV download.

## 2. Browser smoke test (headless Chromium via Puppeteer)
Registered through the UI, created a case, generated a synthetic scenario, ran analysis, generated PDF/HTML reports and sealed a block, then loaded **all 14 application views** at 1440 px width and one at 390 px width: **0 JavaScript errors, 0 failed API calls**; ran a 3-scenario experiment from the UI; confirmed an indicator through the review modal (verified in the database). Screenshots were inspected for the dashboard, ransomware graph and evaluation pages. Not tested: Firefox/Safari, drag-and-drop upload, large (GB-scale) uploads, long-running-job robustness.

## 3. ML results (classifier trained in the sandbox)
Model `frag-randomforest-20261101073532-b4096` (random_forest), 3387 blocks of 4 KiB from real sandbox files + synthetic additions; split **by source file** 60/20/20.
Held-out test: accuracy **86.1%**, macro-precision 88.5%, macro-recall 87.0%, macro-F1 **86.9%**, mean per-class FPR 1.76%. Unknown threshold 0.3 (coverage 92.2%, accuracy on accepted 89.4%). Out-of-class file types rejected as unknown: 3.5%. Confusion matrix and per-class tables: Model Evaluation page / `evaluation_results/classifier_training_metrics.json`. Known weak spots visible in the matrix: gzip/zip/png/pdf (compressed) vs. encrypted confusion — inherent to block-level entropy features.

## 4. A/B/C experiment — 10 synthetic scenarios (seeds 200–209, 36 documents each), mean ± 95% CI
| Metric | A baseline | B + anti-forensics | C integrated |
|---|---|---|---|
| Fragment accuracy | 84.9% ±3.3% | 84.9% ±3.3% | 84.9% ±3.3% |
| Fragment macro-F1 | 86.1% ±3.4% | 86.1% ±3.4% | 86.1% ±3.4% |
| File recovery rate (all deleted originals) | 39.5% ±8.2% | 39.5% ±8.2% | 62.2% ±12.5% |
| Recovery rate excluding content-wiped files | 63.1% ±7.1% | 63.1% ±7.1% | 98.1% ±1.6% |
| Anti-forensic precision | N/A | 71.6% ±3.0% | 77.9% ±3.7% |
| Anti-forensic recall | N/A | 49.2% ±7.8% | 72.2% ±7.3% |
| Anti-forensic false-positive rate | N/A | 4.9% ±0.3% | 5.2% ±0.4% |
| Timeline accuracy (all ground-truth events) | 77.8% ±0.9% | 77.8% ±0.9% | 100.0% ±0.0% |
| Timeline accuracy, log-sourced events | 0.0% ±0.0% | 0.0% ±0.0% | 100.0% ±0.0% |
| Unflagged wrong $SI events (count) | 12 ±0 | 12 ±0 | 0 ±0 |
| Encrypted-file identification precision | N/A | N/A | 100.0% ±0.0% |
| Encrypted-file identification recall | N/A | N/A | 100.0% ±0.0% |
| Provenance completeness (conformance check) | 33.3% ±0.0% | 33.3% ±0.0% | 100.0% ±0.0% |
| Processing time per scenario (s) | 1.65 ±1.59 | 1.68 ±1.59 | 4.07 ±1.38 |
| Peak Python-heap memory (MB) | 225 ±44 | 225 ±44 | 225 ±44 |

**Reading it correctly**
* Fragment classification is *identical* for A/B/C — the same classifier; integration does not improve it.
* Recovery: A/B use signature carving only. C's gain comes from **MFT run-list recovery, an established technique**, not from the integration.
* Anti-forensic detection: C > B mainly because C ingests the USN journal and event logs (log clearing, shadow-copy deletion, wiper traces, journal gaps). **C's false-positive rate is not lower than B's** (slightly higher); the benign confounders (archive-extracted files with $SI/$FN differences) are flagged at moderate confidence by design. Remaining misses: random-fill wiping, double-timestomp, and some zeroed MFT slots.
* Timeline: A/B have a $SI-only file-system timeline (no log events; stomped files give wrong, unflagged times). The 100% for C is optimistic: the hardest timestomp variant is not in the timeline ground truth (see limitation in the JSON).
* Provenance: 33% for A/B vs 100% for C is a design-conformance check (A/B emit only offset+hash), not a detection result.
* Generator-authored ground truth and detectors written by the same person ⇒ results are demonstrations on controlled data. Do not cite them as real-world accuracy.

## 5. Not implemented / not tested (explicit)
* FastAPI, SQLAlchemy, React/TypeScript/Tailwind (replaced by Flask, sqlite3, vanilla JS; see README).
* pytsk3 / Sleuth Kit / Autopsy / PhotoRec / Scalpel integration; comparison against those tools.
* CNN, XGBoost; PostgreSQL.
* Native `.evtx`, `$UsnJrnl` extraction from an image, `$LogFile`, `$I30`, Registry, Prefetch *content* parsing (Prefetch is used by file name only), E01/AFF/VMDK, BitLocker/EFS/compressed NTFS, `$ATTRIBUTE_LIST`, alternate data streams, fragmented-file reassembly by carving.
* Real forensic images and public datasets (none were available offline); the 34 PDFs in your ZIP were not read.
* Windows execution (path handling, file-lock behaviour with read-only originals), Python < 3.11, other scikit-learn versions, multi-user concurrency under load.
* Real ALEAPP/iLEAPP output; only synthetic fixtures were imported.
* Security hardening: no CSRF protection needed for bearer tokens, but there is no rate limiting, no TLS, tokens stored in `localStorage`, default `FORENSIC_SECRET` placeholder is unused. Use only on a trusted local machine.
* The audit chain is single-node tamper *evidence*: someone with database write access can rebuild a consistent chain unless the head hash is recorded elsewhere (the UI shows it for that purpose).
