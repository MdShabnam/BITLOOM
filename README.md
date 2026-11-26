# BITLOOM — Digital Forensics & Ransomware Investigation Platform
**Anti-Forensic Technique Detection via Machine Learning-Based File Carving and Artifact Classification Applied to Ransomware Incident Post-Attack Investigation**

BITLOOM is a high-assurance, enterprise-styled digital forensics investigation platform designed for post-attack analysis of NTFS storage volumes and forensic evidence. It integrates cryptographic evidence handling, low-level Master File Table ($MFT) analysis, structural signature file carving, machine learning block-level artifact classification, anti-forensic anomaly detection, ransomware artifact correlation, multi-source timeline reconstruction, tamper-evident hash-chained audit logging, and automated multi-format forensic investigation report generation.

---

## The 10 Core Application Features

1. **Authentication & User Management**: Secure session management, role-based access control (`admin`, `analyst`, `viewer`), user administration, and credential hashing.
2. **Investigation Dashboard**: Real-time investigation statistics computed from actual database records (open cases, stored evidence size, recovered files, classified fragments, detected anomalies, and audit integrity).
3. **Case Management**: Multi-case investigation lifecycle management, case numbers, priority assignment, evidence association, and examiner assignment.
4. **Evidence Upload & Vault**: Cryptographically secured evidence repository (Raw NTFS images, Event Log exports, USN Journals). Read-only original preservation, working copy generation, and SHA-256 computation upon receipt.
5. **Evidence Integrity & Chain of Custody**: Continuous bit-stream verification, working copy verification, acquisition metadata, and a SHA-256 hash-chained tamper-evident audit ledger with sealed Merkle proof blocks.
6. **Evidence Examination**: Deep inspection of raw evidence, header magic byte verification (NTFS boot sector, Event logs, USN records), and interactive $MFT filesystem record exploration ($SI and $FN timestamp comparison, allocation flags, and content SHA-256).
7. **File Carving & Recovery**: Structural signature carving across unallocated clusters and fragmented deleted file reconstruction via MFT cluster run lists. Validates headers/footers, calculates SHA-256 hashes, and detects content wiping.
8. **ML-Based Artifact Classification**: Machine learning classification of 4 KiB unallocated cluster blocks (byte frequency, Shannon entropy, byte transitions) with confidence calibration and out-of-distribution unknown detection.
9. **Investigation Analysis**: Unified tripartite forensic analysis section combining:
   - **Anti-Forensic Technique Detection**: Explainable rule-based detection for timestomping ($SI vs $FN discordance, zero ticks), log clearing (EID 1102/104, wevtutil), file wiping, and MFT slot tampering.
   - **Ransomware Artifact Correlation**: Correlation of attack traces (shadow copy deletion, suspicious extensions, ransom notes, mass modification bursts) with interactive relationship graphing.
   - **Investigation Timeline**: UTC-normalized multi-source event sequence linking filesystem events, logs, USN records, and detected anomaly indicators.
10. **Forensic Investigation Reports (Highest Priority)**: Detailed, academic-grade investigation reports generated directly from real case analysis data across 11 standardized sections in **PDF**, **HTML**, and **JSON** formats with cryptographic signing.

---

## Quick Start & Installation

### Requirements
- **Python 3.11+** (Windows 10/11, Linux, or macOS)
- Standard web browser (Chrome, Edge, Firefox, Safari)

### Automated Launch
```bash
# Windows
start.bat

# Linux / macOS
chmod +x start.sh && ./start.sh
```

### Manual Execution
```bash
# 1. Create and activate virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Initialize environment configuration
cp .env.example .env

# 4. Start the BITLOOM application server
python scripts/run_server.py
```
Access the application at: **<http://127.0.0.1:8000>**

### Workflow
1. Navigate to `http://127.0.0.1:8000` and register an examiner account (the first account created is assigned administrator privileges).
2. Create an investigation case in **Case Management**.
3. In **Evidence Vault**, upload a raw NTFS disk image or click **Generate synthetic test scenario** to load a benign research fixture.
4. Click **Analyse** on the disk image to initiate the automated forensic pipeline.
5. Inspect results in **Evidence Examination**, **File Carving & Recovery**, **ML Classification**, and **Investigation Analysis**.
6. Generate official **PDF**, **HTML**, and **JSON** forensic reports in **Investigation Reports**.

---

## Running the Automated Test Suite

The test suite validates the forensic engine, machine learning models, REST APIs, and multi-format report generation:
```bash
python -m unittest discover -s tests -p "test_*.py"
```

---

## Project Structure
```
backend/            Flask application, REST API endpoints, auth, audit ledger, and reporting services
forensic_engine/    Low-level NTFS parser, file carver, USN journal/event-log parsers, anti-forensics, ransomware correlation, timeline
ml/                 Feature extractor, corpus builder, model training pipeline, classifier, trained model weights
database/           SQLite schemas and SQL migrations
frontend/           BITLOOM single-page application (white-and-green theme, vanilla ES modules, CSS3)
sample_data/        Pre-packaged synthetic benign test scenario
scripts/            Server execution and maintenance scripts
tests/              Comprehensive unit and integration test suite
```
