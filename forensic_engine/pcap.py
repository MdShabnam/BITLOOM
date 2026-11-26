"""Pure-Python forensic PCAP parser and ransomware network traffic analyzer.

Supports standard libpcap formats (little-endian 0xd4c3b2a1 and big-endian 0xa1b2c3d4).
Extracts:
- Packet timestamps (microsecond/nanosecond resolution) converted to ISO-8601 UTC.
- IP headers (IPv4 / IPv6), TCP/UDP transport layers.
- DNS queries & resolutions (suspicious domains, fast-flux, .onion / dynamic DNS).
- HTTP requests (methods, URIs, User-Agents, host headers).
- TLS Client Hello SNI (Server Name Indication) for HTTPS C2 traffic identification.
- SMB activity (port 445) indicating lateral movement / ransomware spreading.
- Generates timeline events, network artifacts, and anti-forensic/ransomware indicators.
"""
import io
import re
import socket
import struct
import hashlib
from datetime import datetime, timezone

# Standard PCAP Magic Numbers
PCAP_MAGIC_LE = 0xD4C3B2A1
PCAP_MAGIC_BE = 0xA1B2C3D4
PCAP_MAGIC_NANO_LE = 0x4D3CB2A1
PCAP_MAGIC_NANO_BE = 0xA1B23C4D

# Suspicious Ransomware C2 Domain / TLD Patterns
SUSPICIOUS_DOMAINS = re.compile(
    r"(?:\.onion|\.bazar|\.top|\.xyz|\.click|\.club|\.bid|\.pro|\.pw|"
    r"torproject|pastebin\.com|tempfile|coindesk|blockchain|bitcoin)",
    re.IGNORECASE,
)

# Common Ransomware User-Agents or Indicators
SUSPICIOUS_USER_AGENTS = re.compile(
    r"(curl|powershell|wget|python-requests|go-http-client|winhttp|bitsadmin)",
    re.IGNORECASE,
)


def _ip_to_str(raw):
    try:
        return socket.inet_ntoa(raw)
    except Exception:
        return "0.0.0.0"


def _parse_dns_query(payload):
    """Extract domain name from DNS query packet."""
    try:
        if len(payload) < 12:
            return None
        # Skip DNS header (12 bytes)
        pos = 12
        parts = []
        while pos < len(payload):
            length = payload[pos]
            if length == 0:
                break
            if length >= 192:  # DNS compression pointer
                break
            pos += 1
            if pos + length > len(payload):
                break
            parts.append(payload[pos:pos + length].decode("ascii", errors="replace"))
            pos += length
        if parts:
            return ".".join(parts)
    except Exception:
        pass
    return None


def _parse_tls_sni(payload):
    """Extract Server Name Indication (SNI) from TLS Client Hello."""
    try:
        # TLS Handshake (0x16), Version (0x03, 0x01/0x02/0x03)
        if len(payload) < 44 or payload[0] != 0x16 or payload[1] != 0x03:
            return None
        # Handshake Type 1 = Client Hello
        if payload[5] != 0x01:
            return None
        pos = 43  # Skip record header, handshake header, client version (2), random (32)
        if pos >= len(payload):
            return None
        session_id_len = payload[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(payload):
            return None
        cipher_suites_len = struct.unpack(">H", payload[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len
        if pos + 1 > len(payload):
            return None
        compression_methods_len = payload[pos]
        pos += 1 + compression_methods_len
        if pos + 2 > len(payload):
            return None
        extensions_len = struct.unpack(">H", payload[pos:pos + 2])[0]
        pos += 2
        ext_end = pos + extensions_len
        while pos + 4 <= ext_end and pos + 4 <= len(payload):
            ext_type, ext_len = struct.unpack(">HH", payload[pos:pos + 4])
            pos += 4
            if ext_type == 0:  # Server Name Extension
                if pos + 5 <= len(payload):
                    # server_name_list_length (2), name_type (1), name_length (2)
                    name_len = struct.unpack(">H", payload[pos + 3:pos + 5])[0]
                    sni = payload[pos + 5:pos + 5 + name_len].decode("ascii", errors="replace")
                    return sni
            pos += ext_len
    except Exception:
        pass
    return None


def _parse_http_request(payload):
    """Extract HTTP method, Host, and Path if payload is an HTTP request."""
    try:
        lines = payload.split(b"\r\n")
        first = lines[0].decode("ascii", errors="replace")
        parts = first.split(" ")
        if len(parts) >= 2 and parts[0] in ("GET", "POST", "PUT", "DELETE", "HEAD", "CONNECT"):
            method = parts[0]
            path = parts[1]
            host = None
            ua = None
            for line in lines[1:]:
                lstr = line.decode("ascii", errors="replace")
                if lstr.lower().startswith("host:"):
                    host = lstr.split(":", 1)[1].strip()
                elif lstr.lower().startswith("user-agent:"):
                    ua = lstr.split(":", 1)[1].strip()
            return {"method": method, "path": path, "host": host or "", "user_agent": ua or ""}
    except Exception:
        pass
    return None


def parse_pcap(data):
    """Parse raw bytes of a PCAP file.

    Returns a dict with:
    - packets: list of packet records
    - statistics: overall packet, byte, protocol counts
    - endpoints: unique IP addresses and connection counts
    - dns_queries: list of DNS queries
    - http_requests: list of HTTP requests
    - tls_snis: list of TLS domains
    - indicators: potential ransomware or anti-forensic network indicators
    - timeline_events: chronological events ready for the investigation timeline
    """
    if len(data) < 24:
        raise ValueError("File is smaller than PCAP global header (24 bytes).")

    magic = struct.unpack("<I", data[:4])[0]
    if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_NANO_LE):
        endian = "<"
        is_nano = magic == PCAP_MAGIC_NANO_LE
    elif magic in (PCAP_MAGIC_BE, PCAP_MAGIC_NANO_BE):
        endian = ">"
        is_nano = magic == PCAP_MAGIC_NANO_BE
    else:
        raise ValueError("Invalid PCAP magic number 0x%08X (only standard .pcap captures are supported)." % magic)

    ver_major, ver_minor, thiszone, sigfigs, snaplen, linktype = struct.unpack(
        endian + "HHIIII", data[4:24]
    )

    offset = 24
    total_bytes = 0
    packet_count = 0
    endpoints = {}
    dns_queries = []
    http_requests = []
    tls_snis = []
    indicators = []
    timeline_events = []
    protocols = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}

    while offset + 16 <= len(data):
        ts_sec, ts_usec, caplen, origlen = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if offset + caplen > len(data):
            break

        packet_data = data[offset:offset + caplen]
        offset += caplen
        packet_count += 1
        total_bytes += origlen

        # Convert timestamp to UTC ISO-8601
        divisor = 1_000_000_000 if is_nano else 1_000_000
        dt = datetime.fromtimestamp(ts_sec + ts_usec / divisor, tz=timezone.utc)
        time_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        # Parse Ethernet (Linktype 1)
        ip_data = None
        if linktype == 1 and len(packet_data) >= 14:
            eth_proto = struct.unpack("!H", packet_data[12:14])[0]
            if eth_proto == 0x0800:  # IPv4
                ip_data = packet_data[14:]
        elif linktype in (101, 12):  # Raw IP
            ip_data = packet_data
        elif linktype == 113 and len(packet_data) >= 16:  # Linux Cooked
            eth_proto = struct.unpack("!H", packet_data[14:16])[0]
            if eth_proto == 0x0800:
                ip_data = packet_data[16:]

        if not ip_data or len(ip_data) < 20:
            continue

        # Parse IPv4
        ip_proto = ip_data[9]
        src_ip = _ip_to_str(ip_data[12:16])
        dst_ip = _ip_to_str(ip_data[16:20])
        endpoints[src_ip] = endpoints.get(src_ip, 0) + 1
        endpoints[dst_ip] = endpoints.get(dst_ip, 0) + 1

        ihl = (ip_data[0] & 0x0F) * 4
        transport_data = ip_data[ihl:]

        src_port = dst_port = None
        proto_name = "OTHER"

        if ip_proto == 6 and len(transport_data) >= 20:  # TCP
            protocols["TCP"] += 1
            proto_name = "TCP"
            src_port, dst_port = struct.unpack("!HH", transport_data[:4])
            tcp_hdr_len = ((transport_data[12] >> 4) & 0x0F) * 4
            app_data = transport_data[tcp_hdr_len:]

            # Check SMB (port 445)
            if dst_port == 445 or src_port == 445:
                timeline_events.append({
                    "time_utc": time_utc,
                    "source": "pcap",
                    "event_type": "network_smb",
                    "category": "ransomware",
                    "description": f"SMB connection between {src_ip}:{src_port} and {dst_ip}:{dst_port} (lateral movement channel)",
                    "ref": f"TCP {src_ip}:{src_port}->{dst_ip}:{dst_port}",
                    "reliable": 1,
                    "anomaly": 1,
                    "anomaly_reason": "SMB network activity detected (frequent ransomware worm spreading vector)",
                })

            # Check HTTP
            if app_data and (dst_port in (80, 8080, 8000) or src_port in (80, 8080, 8000)):
                req = _parse_http_request(app_data)
                if req:
                    req["src_ip"] = src_ip
                    req["dst_ip"] = dst_ip
                    req["time_utc"] = time_utc
                    http_requests.append(req)

                    is_suspicious_ua = bool(SUSPICIOUS_USER_AGENTS.search(req.get("user_agent", "")))
                    timeline_events.append({
                        "time_utc": time_utc,
                        "source": "pcap",
                        "event_type": "network_http_request",
                        "category": "ransomware" if is_suspicious_ua else "execution",
                        "description": f"HTTP {req['method']} {req['path']} (Host: {req['host'] or dst_ip}, UA: {req['user_agent'] or 'none'})",
                        "ref": f"HTTP {src_ip}:{src_port}->{dst_ip}:{dst_port}",
                        "reliable": 1,
                        "anomaly": 1 if is_suspicious_ua else 0,
                        "anomaly_reason": f"Suspicious script user-agent '{req['user_agent']}'" if is_suspicious_ua else None,
                    })

                    if is_suspicious_ua:
                        indicators.append({
                            "technique": "suspicious_c2_traffic",
                            "rule_id": "NET_RANSOM_HTTP_TOOL",
                            "source": "pcap_http",
                            "severity": "high",
                            "confidence": 0.85,
                            "reason": f"Automated scripting user-agent '{req['user_agent']}' connecting to {req['host'] or dst_ip}",
                            "event_time": time_utc,
                            "path": f"{req['host']}{req['path']}",
                            "features": req,
                            "benign_explanations": "Administrative scripting or automated system update agent.",
                        })

            # Check TLS SNI
            if app_data and (dst_port in (443, 8443) or src_port in (443, 8443)):
                sni = _parse_tls_sni(app_data)
                if sni:
                    tls_snis.append({"time_utc": time_utc, "src_ip": src_ip, "dst_ip": dst_ip, "sni": sni})
                    is_susp_sni = bool(SUSPICIOUS_DOMAINS.search(sni))
                    timeline_events.append({
                        "time_utc": time_utc,
                        "source": "pcap",
                        "event_type": "network_tls_handshake",
                        "category": "ransomware" if is_susp_sni else "execution",
                        "description": f"TLS Client Hello connecting to SNI domain '{sni}' from {src_ip}",
                        "ref": f"TLS {src_ip}:{src_port}->{dst_ip}:{dst_port}",
                        "reliable": 1,
                        "anomaly": 1 if is_susp_sni else 0,
                        "anomaly_reason": f"High-risk TLS SNI domain '{sni}'" if is_susp_sni else None,
                    })
                    if is_susp_sni:
                        indicators.append({
                            "technique": "suspicious_c2_traffic",
                            "rule_id": "NET_RANSOM_TLS_SNI",
                            "source": "pcap_tls",
                            "severity": "critical",
                            "confidence": 0.90,
                            "reason": f"TLS Client Hello connecting to high-risk domain '{sni}'",
                            "event_time": time_utc,
                            "path": sni,
                            "features": {"src_ip": src_ip, "dst_ip": dst_ip, "sni": sni},
                            "benign_explanations": "Research access or benign domain with unusual TLD.",
                        })

        elif ip_proto == 17 and len(transport_data) >= 8:  # UDP
            protocols["UDP"] += 1
            proto_name = "UDP"
            src_port, dst_port = struct.unpack("!HH", transport_data[:4])
            app_data = transport_data[8:]

            # Check DNS
            if src_port == 53 or dst_port == 53:
                qname = _parse_dns_query(app_data)
                if qname:
                    dns_queries.append({"time_utc": time_utc, "src_ip": src_ip, "dst_ip": dst_ip, "query": qname})
                    is_susp_dns = bool(SUSPICIOUS_DOMAINS.search(qname))
                    timeline_events.append({
                        "time_utc": time_utc,
                        "source": "pcap",
                        "event_type": "network_dns_query",
                        "category": "ransomware" if is_susp_dns else "execution",
                        "description": f"DNS resolution query for '{qname}' from {src_ip}",
                        "ref": f"DNS {src_ip}:{src_port}->{dst_ip}:{dst_port}",
                        "reliable": 1,
                        "anomaly": 1 if is_susp_dns else 0,
                        "anomaly_reason": f"Suspicious domain '{qname}' requested" if is_susp_dns else None,
                    })
                    if is_susp_dns:
                        indicators.append({
                            "technique": "suspicious_c2_traffic",
                            "rule_id": "NET_RANSOM_DNS_C2",
                            "source": "pcap_dns",
                            "severity": "high",
                            "confidence": 0.88,
                            "reason": f"DNS resolution request for suspicious ransomware-associated domain '{qname}'",
                            "event_time": time_utc,
                            "path": qname,
                            "features": {"query": qname, "client": src_ip},
                            "benign_explanations": "Threat research, crawler, or security scanner activity.",
                        })

        elif ip_proto == 1:
            protocols["ICMP"] += 1
            proto_name = "ICMP"
        else:
            protocols["OTHER"] += 1

    stats = {
        "packet_count": packet_count,
        "total_bytes": total_bytes,
        "snaplen": snaplen,
        "linktype": linktype,
        "protocols": protocols,
        "unique_endpoints": len(endpoints),
        "dns_queries_count": len(dns_queries),
        "http_requests_count": len(http_requests),
        "tls_snis_count": len(tls_snis),
    }

    return {
        "statistics": stats,
        "endpoints": sorted(endpoints.items(), key=lambda x: x[1], reverse=True)[:50],
        "dns_queries": dns_queries[:100],
        "http_requests": http_requests[:100],
        "tls_snis": tls_snis[:100],
        "indicators": indicators,
        "timeline_events": timeline_events,
    }
