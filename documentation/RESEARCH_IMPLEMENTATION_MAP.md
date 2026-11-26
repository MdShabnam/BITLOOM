# Research-based implementation map

**Basis and its limits (honest scope).** This map is derived from: the project-specification PDF (`Project_Title_-_4633.pdf`), the abstract/architecture PDF (`ARTIFACT.pdf`), and the *research-gap* and *evaluation-design* sections of `Anti_Forensics_Ransomware_Literature_Review_FINAL_AUDITED.docx`. **The 34 research PDFs inside `FINAL_YEAR_PROJECT.zip` were not read**, and the other three literature-review versions were not compared. Statements about prior work below therefore repeat what your own documents say; they were not independently verified. Please check each claim against your cited papers before putting it in a thesis.

## 1. Existing capabilities (as described in your documents) and how they are reflected
| Existing approach (per your abstract) | Reflected in this project as |
|---|---|
| Signature/structure-based carving (PhotoRec, Scalpel, NIST CFTT) | `carver.py` — header/footer + structural validation. No external carver is called; **PhotoRec/Scalpel comparison is not implemented** (integration point only). |
| Disk analysis platforms (Autopsy/TSK) | Built-in read-only NTFS parser. **No Autopsy/TSK/pytsk3 integration** was built. |
| ML ransomware detection/classification | Not reimplemented (it classifies samples, not post-attack artefacts). Ransomware *artefact* correlation is rule-based. |
| CNN/transformer fragment classification | Classical models (RF/SVM/LR) with explainable features. CNN is optional in your brief; not built. |
| Hash-based integrity, chain-of-custody | SHA-256 hashing, read-only originals, hash-chained audit log. |

## 2. Existing features reused / improved
Conventional carving; MFT deleted-file recovery (run lists); $SI/$FN timestamp discordance (well-known technique); entropy-based encrypted-content detection; hash verification; timeline from MACB times.

## 3. Integrated features proposed to address the candidate gap (per audited review)
Candidate gap, quoted in substance: *no evaluated system was identified in the reviewed collection that combines fragment classification, anti-forensic indicators, ransomware correlation, timeline reconstruction and verifiable provenance.* This is a **candidate contribution**, not a worldwide-novelty claim. The five modules are connected in one pipeline (`backend/services/pipeline.py`) and compared against ablations A/B/C (`evaluation/runner.py`), as the review's evaluation design asks (split by source file, benign simulation, measured comparison).

## 4. Optional extensions
ALEAPP/iLEAPP import with manifest hashing; sealed Merkle blocks (blockchain-inspired, single node). Not implemented: CNN, XGBoost, Autopsy/PhotoRec validation, EVTX parser, E01 support.

## 5. What the evaluation can and cannot show
Synthetic scenarios + generator-authored ground truth. Rule detectors and generator were developed by the same author, so recall/precision are **upper-bound demonstrations of the pipeline**, not field estimates. Provenance completeness is a conformance check. See `evaluation_results/` for the 10-scenario run and its limitations list.
