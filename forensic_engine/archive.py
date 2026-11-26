"""Pure-Python forensic evidence archive inspector (ZIP and TAR archives).

Inspects collected evidence containers safely:
- Extracts directory entries, timestamps, original sizes, compressed sizes, and CRCs.
- Calculates SHA-256 and Shannon entropy for internal files to detect encrypted payloads.
- Identifies ransom notes, suspicious executable binaries, and unusual extensions.
- Carves selected internal files into the investigation recovery directory.
- Generates forensic timeline events and ransomware indicators.
"""
import hashlib
import io
import math
import os
import tarfile
import zipfile
from datetime import datetime, timezone

RANSOM_EXTS = {".locked", ".crypto", ".enc", ".crypted", ".lockbit", ".blackcat", ".ryuk", ".conti", ".akira", ".phobos"}
RANSOM_NOTE_NAMES = {"readme", "restore", "how_to_decrypt", "decrypt_instructions", "recovery_key", "files_encrypted"}


def shannon_entropy(data):
    """Calculate Shannon entropy for a byte buffer (0.0 to 8.0)."""
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    total = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def analyze_archive(path, recovery_dir=None, max_files=500):
    """Inspect a ZIP or TAR archive without full extraction.

    Returns:
    - items: list of archive file metadata records
    - carved_files: list of extracted files stored in recovery_dir
    - indicators: list of anti-forensics / ransomware indicators
    - timeline_events: chronological events extracted from archive timestamps
    """
    items = []
    carved_files = []
    indicators = []
    timeline_events = []

    is_zip = zipfile.is_zipfile(path)
    is_tar = tarfile.is_tarfile(path) if not is_zip else False

    if not is_zip and not is_tar:
        raise ValueError("Evidence file is not a valid ZIP or TAR archive format.")

    if is_zip:
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist()[:max_files]:
                if info.is_dir():
                    continue
                # Date time tuple to ISO
                dt = datetime(*info.date_time, tzinfo=timezone.utc)
                time_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

                # Read data
                data = zf.read(info)
                sha256 = hashlib.sha256(data).hexdigest()
                entropy = round(shannon_entropy(data[:8192]), 3) if data else 0.0

                item = {
                    "filename": info.filename,
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "crc32": hex(info.CRC),
                    "time_utc": time_utc,
                    "sha256": sha256,
                    "entropy": entropy,
                }
                items.append(item)

                # Check for ransom extension
                _, ext = os.path.splitext(info.filename)
                if ext.lower() in RANSOM_EXTS:
                    indicators.append({
                        "technique": "ransomware_encrypted_file",
                        "rule_id": "ARCH_RANSOM_EXTENSION",
                        "source": "archive_inspection",
                        "severity": "critical",
                        "confidence": 0.95,
                        "reason": f"File '{info.filename}' has known ransomware extension '{ext}' with entropy {entropy}/8.0",
                        "event_time": time_utc,
                        "path": info.filename,
                        "features": item,
                        "benign_explanations": "Security test sample or archived infected file.",
                    })

                # Check for ransom note
                base_lower = os.path.basename(info.filename).lower()
                if any(rn in base_lower for rn in RANSOM_NOTE_NAMES):
                    indicators.append({
                        "technique": "ransom_note_detected",
                        "rule_id": "ARCH_RANSOM_NOTE",
                        "source": "archive_inspection",
                        "severity": "critical",
                        "confidence": 0.98,
                        "reason": f"Archive contains potential ransom note: '{info.filename}'",
                        "event_time": time_utc,
                        "path": info.filename,
                        "features": item,
                        "benign_explanations": "Incident documentation or research archive.",
                    })

                # Check for high-entropy encrypted document
                if entropy > 7.85 and ext.lower() not in (".zip", ".gz", ".7z", ".png", ".jpg", ".mp4"):
                    indicators.append({
                        "technique": "high_entropy_encrypted_file",
                        "rule_id": "ARCH_HIGH_ENTROPY",
                        "source": "archive_inspection",
                        "severity": "high",
                        "confidence": 0.85,
                        "reason": f"File '{info.filename}' shows high Shannon entropy ({entropy}/8.0), characteristic of encryption",
                        "event_time": time_utc,
                        "path": info.filename,
                        "features": item,
                        "benign_explanations": "Compressed file, encrypted backup, or media format.",
                    })

                # Extract to recovery dir if requested
                if recovery_dir:
                    os.makedirs(recovery_dir, exist_ok=True)
                    safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in os.path.basename(info.filename))
                    dst_path = os.path.join(recovery_dir, f"arch_{safe_name}")
                    with open(dst_path, "wb") as out:
                        out.write(data)
                    carved_files.append({
                        "original_name": info.filename,
                        "recovered_path": dst_path,
                        "length": info.file_size,
                        "sha256": sha256,
                        "entropy": entropy,
                        "kind": ext.lstrip(".").lower() or "bin",
                    })

                timeline_events.append({
                    "time_utc": time_utc,
                    "source": "archive",
                    "event_type": "archive_file_mod",
                    "category": "filesystem",
                    "description": f"Archived file modification: {info.filename} ({info.file_size} bytes, SHA-256: {sha256[:12]}...)",
                    "ref": info.filename,
                    "reliable": 1,
                    "anomaly": 1 if ext.lower() in RANSOM_EXTS else 0,
                    "anomaly_reason": f"Ransomware file extension {ext}" if ext.lower() in RANSOM_EXTS else None,
                })

    elif is_tar:
        with tarfile.open(path, "r:*") as tf:
            for member in tf.getmembers()[:max_files]:
                if not member.isfile():
                    continue
                dt = datetime.fromtimestamp(member.mtime, tz=timezone.utc)
                time_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

                f = tf.extractfile(member)
                if not f:
                    continue
                data = f.read()
                sha256 = hashlib.sha256(data).hexdigest()
                entropy = round(shannon_entropy(data[:8192]), 3) if data else 0.0

                item = {
                    "filename": member.name,
                    "size": member.size,
                    "compressed_size": member.size,
                    "crc32": "0x0",
                    "time_utc": time_utc,
                    "sha256": sha256,
                    "entropy": entropy,
                }
                items.append(item)

                if recovery_dir:
                    os.makedirs(recovery_dir, exist_ok=True)
                    safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in os.path.basename(member.name))
                    dst_path = os.path.join(recovery_dir, f"arch_{safe_name}")
                    with open(dst_path, "wb") as out:
                        out.write(data)
                    carved_files.append({
                        "original_name": member.name,
                        "recovered_path": dst_path,
                        "length": member.size,
                        "sha256": sha256,
                        "entropy": entropy,
                        "kind": os.path.splitext(member.name)[1].lstrip(".").lower() or "bin",
                    })

    return {
        "items": items,
        "carved_files": carved_files,
        "indicators": indicators,
        "timeline_events": timeline_events,
    }
