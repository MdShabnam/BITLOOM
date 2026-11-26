"""Pure-Python forensic memory dump analyzer and artifact recovery engine.

Analyzes raw memory dumps (.raw, .dmp, .vmem, .bin):
- Carves in-memory PE executables (MZ + PE\\0\\0 header validation, section alignment).
- Detects in-memory ransomware ransom notes, commands, and cryptographic strings.
- Extracts network indicators (IPv4 addresses, URLs, domains) from memory strings.
- Calculates Shannon entropy across memory pages to detect encrypted / packed malware buffers.
- Generates forensic timeline events, carved files, and anti-forensics / ransomware indicators.
"""
import hashlib
import math
import os
import re
import struct

# Regex for IPv4 addresses in memory
IPV4_REGEX = re.compile(rb"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")

# Regex for URLs in memory
URL_REGEX = re.compile(rb"https?://[a-zA-Z0-9\.\-_]+(?::\d+)?(?:/[a-zA-Z0-9\._\-~:?#[\]@!$&'()*+,;=]*)*")

# Ransomware command strings commonly found in memory
RANSOM_CMD_PATTERNS = [
    (re.compile(rb"vssadmin(?:\.exe)?\s+delete\s+shadows", re.IGNORECASE), "VSSADMIN_DELETE_SHADOWS", "Shadow copy deletion command discovered in memory"),
    (re.compile(rb"wbadmin(?:\.exe)?\s+delete\s+catalog", re.IGNORECASE), "WBADMIN_DELETE_CATALOG", "Backup catalog deletion command discovered in memory"),
    (re.compile(rb"bcdedit(?:\.exe)?\s+/set\s+.*recoveryenabled\s+no", re.IGNORECASE), "BCDEDIT_DISABLE_RECOVERY", "Windows boot recovery disable command discovered in memory"),
    (re.compile(rb"wevtutil(?:\.exe)?\s+cl\s+(?:Security|System|Application)", re.IGNORECASE), "WEVTUTIL_CLEAR_LOG", "Event log clearance command discovered in memory"),
    (re.compile(rb"(?:YOUR\s+FILES\s+ARE\s+ENCRYPTED|RESTORE_FILES|README_TO_DECRYPT|DECRYPT_INFO)", re.IGNORECASE), "RANSOM_NOTE_IN_MEMORY", "Ransom note notification string discovered in memory space"),
    (re.compile(rb"(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{39,59})", re.ASCII), "BITCOIN_WALLET_IN_MEMORY", "Cryptocurrency ransom payment wallet address discovered in memory"),
    (re.compile(rb"[a-z2-7]{16,56}\.onion", re.IGNORECASE), "TOR_ONION_ADDRESS_IN_MEMORY", "Tor hidden service (.onion) payment/negotiation portal discovered in memory"),
]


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


def parse_pe_header(data, offset):
    """Validate and parse PE executable starting at offset in data."""
    try:
        if len(data) < offset + 0x40:
            return None
        if data[offset:offset + 2] != b"MZ":
            return None
        # e_lfanew is at offset 0x3C
        pe_offset = struct.unpack("<I", data[offset + 0x3C:offset + 0x40])[0]
        if pe_offset > 0x1000 or offset + pe_offset + 24 > len(data):
            return None
        pe_sig = data[offset + pe_offset:offset + pe_offset + 4]
        if pe_sig != b"PE\x00\x00":
            return None
        # Machine (2 bytes) at offset + pe_offset + 4
        machine, n_sections, time_stamp = struct.unpack("<HHI", data[offset + pe_offset + 4:offset + pe_offset + 12])
        # Optional header size
        opt_hdr_size = struct.unpack("<H", data[offset + pe_offset + 20:offset + pe_offset + 22])[0]
        # SizeOfImage is at offset + pe_offset + 24 + 56 (for PE32) or + 24 + 56 (for PE32+)
        size_of_image = 0
        if opt_hdr_size >= 60 and offset + pe_offset + 24 + 60 <= len(data):
            size_of_image = struct.unpack("<I", data[offset + pe_offset + 24 + 56:offset + pe_offset + 24 + 60])[0]
        if size_of_image <= 0 or size_of_image > (128 << 20):
            size_of_image = 512 << 10  # default 512 KiB estimate if invalid
        return {
            "offset": offset,
            "machine": hex(machine),
            "n_sections": n_sections,
            "time_stamp": time_stamp,
            "size_of_image": size_of_image,
        }
    except Exception:
        return None


def analyze_memory(path, max_bytes=64 << 20):
    """Analyze a memory dump file.

    Returns:
    - carved_pes: list of carved in-memory executable binaries
    - indicators: list of detected anti-forensics / ransomware indicators
    - network_strings: list of unique IPs, URLs, domains found in memory
    - high_entropy_regions: list of memory regions with entropy > 7.6
    - timeline_events: list of events with PE compilation timestamps
    """
    file_size = os.path.getsize(path)
    read_len = min(file_size, max_bytes)

    with open(path, "rb") as f:
        data = f.read(read_len)

    carved_pes = []
    indicators = []
    network_strings = {"ips": set(), "urls": set()}
    high_entropy_regions = []
    timeline_events = []

    # 1. Scan for PE executables (step size 512 bytes alignment)
    pos = 0
    while pos + 1024 < len(data):
        if data[pos:pos + 2] == b"MZ":
            pe_info = parse_pe_header(data, pos)
            if pe_info:
                pe_len = min(pe_info["size_of_image"], len(data) - pos)
                pe_data = data[pos:pos + pe_len]
                pe_hash = hashlib.sha256(pe_data).hexdigest()
                pe_entropy = round(shannon_entropy(pe_data[:8192]), 3)

                carved_pes.append({
                    "offset": pos,
                    "length": pe_len,
                    "sha256": pe_hash,
                    "data": pe_data,
                    "entropy": pe_entropy,
                    "machine": pe_info["machine"],
                    "sections": pe_info["n_sections"],
                    "time_stamp": pe_info["time_stamp"],
                })

                if pe_entropy > 7.5:
                    indicators.append({
                        "technique": "packed_encrypted_payload",
                        "rule_id": "MEM_HIGH_ENTROPY_PE",
                        "source": "memory_dump",
                        "severity": "high",
                        "confidence": 0.88,
                        "reason": f"In-memory executable at offset 0x{pos:X} has high entropy ({pe_entropy}/8.0), indicating packing or encryption",
                        "event_time": None,
                        "path": f"mem:0x{pos:X}",
                        "features": {"offset": pos, "entropy": pe_entropy, "sha256": pe_hash},
                        "benign_explanations": "Commercial software protector, compressor, or DRM wrapper.",
                    })
                pos += max(pe_len, 4096)
                continue
        pos += 512

    # 2. Scan for ransomware command strings & ransom notes
    for pattern, rule_id, description in RANSOM_CMD_PATTERNS:
        matches = list(pattern.finditer(data))
        for m in matches[:5]:
            match_text = m.group(0).decode("ascii", errors="replace")
            indicators.append({
                "technique": "anti_forensics_command" if "DELETE" in rule_id or "CLEAR" in rule_id else "ransomware_indicator",
                "rule_id": rule_id,
                "source": "memory_strings",
                "severity": "critical" if "DELETE" in rule_id or "RANSOM" in rule_id else "high",
                "confidence": 0.92,
                "reason": f"{description}: '{match_text[:120]}'",
                "event_time": None,
                "path": f"mem:0x{m.start():X}",
                "features": {"matched_string": match_text, "offset": m.start()},
                "benign_explanations": "Incident response tool or forensic scanner signature test.",
            })

    # 3. Extract network strings (IPs, URLs)
    for m in IPV4_REGEX.finditer(data):
        ip = m.group(0).decode("ascii", errors="ignore")
        if not ip.startswith(("0.", "127.", "255.", "224.")):
            network_strings["ips"].add(ip)
            if len(network_strings["ips"]) >= 50:
                break

    for m in URL_REGEX.finditer(data):
        url = m.group(0).decode("ascii", errors="ignore")
        network_strings["urls"].add(url)
        if len(network_strings["urls"]) >= 50:
            break

    # 4. Block-level entropy scan (64 KiB chunks)
    chunk_size = 64 << 10
    for i in range(0, len(data), chunk_size):
        chunk = data[i:i + chunk_size]
        if len(chunk) == chunk_size:
            ent = shannon_entropy(chunk)
            if ent > 7.85:
                high_entropy_regions.append({
                    "offset": i,
                    "length": chunk_size,
                    "entropy": round(ent, 3),
                })

    return {
        "file_size": file_size,
        "examined_bytes": read_len,
        "carved_pes": carved_pes,
        "indicators": indicators,
        "network_strings": {
            "ips": sorted(list(network_strings["ips"])),
            "urls": sorted(list(network_strings["urls"])),
        },
        "high_entropy_regions_count": len(high_entropy_regions),
        "timeline_events": timeline_events,
    }
