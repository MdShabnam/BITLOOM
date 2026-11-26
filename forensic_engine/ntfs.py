"""Read-only NTFS parser (boot sector, $MFT, $STANDARD_INFORMATION, $FILE_NAME, $DATA).

Implemented from the public NTFS on-disk format. It never writes to the image.
Handled: resident/non-resident unnamed $DATA, runlists, fixups, deleted (not-in-use) records.
Not handled: compression, EFS, $ATTRIBUTE_LIST, alternate data streams, $INDEX parsing.
"""
import struct
import datetime
from dataclasses import dataclass, field

UTC = datetime.timezone.utc
EPOCH = datetime.datetime(1601, 1, 1, tzinfo=UTC)


def ft_to_iso(ft):
    """FILETIME (100 ns ticks since 1601) -> ISO-8601 UTC string with 7 fractional digits."""
    if not ft:
        return None
    try:
        secs, ticks = divmod(int(ft), 10_000_000)
        dt = EPOCH + datetime.timedelta(seconds=secs)
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % ticks
    except (OverflowError, ValueError):
        return None


def iso_to_ft(s):
    if not s:
        return 0
    base, _, frac = s.rstrip("Z").partition(".")
    dt = datetime.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    ticks = int((frac + "0000000")[:7]) if frac else 0
    return int((dt - EPOCH).total_seconds()) * 10_000_000 + ticks


def dt_to_ft(dt, ticks=None):
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    secs = int((dt - EPOCH).total_seconds())
    t = (dt.microsecond * 10) if ticks is None else ticks
    return secs * 10_000_000 + t


@dataclass
class MftEntry:
    record_no: int
    offset: int
    seq: int = 0
    in_use: bool = False
    is_dir: bool = False
    fixup_ok: bool = True
    parent: int = 0
    name: str = ""
    namespace: int = 0
    si: tuple = (0, 0, 0, 0)     # created, modified, mft-changed, accessed
    fn: tuple = (0, 0, 0, 0)
    si_flags: int = 0
    real_size: int = 0
    alloc_size: int = 0
    init_size: int = 0
    fn_real_size: int = 0
    fn_alloc_size: int = 0
    resident: bool = True
    runs: list = field(default_factory=list)   # [(lcn|None, length_clusters)]
    resident_data: bytes = b""
    has_si: bool = False
    has_fn: bool = False
    has_data: bool = False
    path: str = ""
    slot_state: str = "record"   # record | zeroed | invalid


def parse_runlist(buf):
    runs, pos, lcn = [], 0, 0
    while pos < len(buf) and buf[pos] != 0:
        h = buf[pos]
        ls, os_ = h & 0xF, h >> 4
        pos += 1
        if ls == 0 or pos + ls + os_ > len(buf):
            break
        length = int.from_bytes(buf[pos:pos + ls], "little")
        pos += ls
        if os_ == 0:
            runs.append((None, length))
        else:
            lcn += int.from_bytes(buf[pos:pos + os_], "little", signed=True)
            runs.append((lcn, length))
        pos += os_
    return runs


class NTFSError(Exception):
    pass


class NTFSImage:
    def __init__(self, path, offset=None):
        self.path = path
        self.f = open(path, "rb")          # read-only handle
        self.f.seek(0, 2)
        self.size = self.f.tell()
        try:
            self.offset = self.detect_offset() if offset is None else offset
            self._parse_boot()
        except Exception:
            self.f.close()
            raise

    def close(self):
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def read_at(self, off, n):
        self.f.seek(off)
        return self.f.read(n)

    def detect_offset(self):
        if self.read_at(3, 8) == b"NTFS    ":
            return 0
        mbr = self.read_at(0, 512)
        if len(mbr) == 512 and mbr[510:512] == b"\x55\xaa":
            for i in range(4):
                e = mbr[446 + 16 * i: 462 + 16 * i]
                if e[4] == 0x07:
                    lba = struct.unpack("<I", e[8:12])[0]
                    if self.read_at(lba * 512 + 3, 8) == b"NTFS    ":
                        return lba * 512
        for off in range(0, min(self.size, 4 << 20), 512):
            if self.read_at(off + 3, 8) == b"NTFS    ":
                return off
        raise NTFSError("No NTFS boot sector found (checked offset 0, MBR partitions, first 4 MiB)")

    def _parse_boot(self):
        b = self.read_at(self.offset, 512)
        if len(b) < 512 or b[3:11] != b"NTFS    ":
            raise NTFSError("Invalid NTFS boot sector")
        self.bytes_per_sector = struct.unpack("<H", b[0x0B:0x0D])[0]
        self.sectors_per_cluster = b[0x0D]
        if self.bytes_per_sector not in (512, 1024, 2048, 4096) or self.sectors_per_cluster == 0:
            raise NTFSError("Implausible NTFS geometry")
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        self.total_sectors = struct.unpack("<Q", b[0x28:0x30])[0]
        self.mft_lcn = struct.unpack("<Q", b[0x30:0x38])[0]
        c = struct.unpack("<b", b[0x40:0x41])[0]
        self.record_size = (1 << -c) if c < 0 else c * self.cluster_size
        if self.record_size < 256 or self.record_size > 65536:
            raise NTFSError("Implausible MFT record size")

    def cluster_offset(self, lcn):
        return self.offset + lcn * self.cluster_size

    # ---- MFT -------------------------------------------------------------
    def parse_record(self, raw, offset, record_no):
        if raw[:4] != b"FILE":
            return None
        e = MftEntry(record_no=record_no, offset=offset)
        raw = bytearray(raw)
        fo, fc = struct.unpack("<HH", raw[4:8])
        e.seq = struct.unpack("<H", raw[0x10:0x12])[0]
        flags = struct.unpack("<H", raw[0x16:0x18])[0]
        e.in_use, e.is_dir = bool(flags & 1), bool(flags & 2)
        usn = bytes(raw[fo:fo + 2])
        for i in range(1, fc):
            end = i * self.bytes_per_sector
            if end > len(raw):
                break
            if bytes(raw[end - 2:end]) != usn:
                e.fixup_ok = False
            raw[end - 2:end] = raw[fo + 2 * i: fo + 2 * i + 2]
        pos = struct.unpack("<H", raw[0x14:0x16])[0]
        best_rank = -1
        while pos + 16 <= len(raw):
            atype, alen = struct.unpack("<II", raw[pos:pos + 8])
            if atype == 0xFFFFFFFF or alen == 0 or pos + alen > len(raw):
                break
            nonres, nlen = raw[pos + 8], raw[pos + 9]
            if atype == 0x10 and not nonres:
                co = struct.unpack("<H", raw[pos + 0x14:pos + 0x16])[0]
                c = raw[pos + co: pos + co + 48]
                if len(c) >= 36:
                    e.si = struct.unpack("<4Q", c[:32])
                    e.si_flags = struct.unpack("<I", c[32:36])[0]
                    e.has_si = True
            elif atype == 0x30 and not nonres:
                co = struct.unpack("<H", raw[pos + 0x14:pos + 0x16])[0]
                c = raw[pos + co: pos + alen]
                if len(c) >= 66:
                    ns = c[65]
                    rank = {1: 3, 3: 3, 0: 2, 2: 1}.get(ns, 0)
                    if rank > best_rank:
                        best_rank = rank
                        e.parent = struct.unpack("<Q", c[:8])[0] & 0xFFFFFFFFFFFF
                        e.fn = struct.unpack("<4Q", c[8:40])
                        e.fn_alloc_size, e.fn_real_size = struct.unpack("<QQ", c[40:56])
                        n = c[64]
                        e.name = c[66:66 + 2 * n].decode("utf-16-le", "replace")
                        e.namespace = ns
                        e.has_fn = True
            elif atype == 0x80 and nlen == 0:
                e.has_data = True
                if not nonres:
                    cs, co = struct.unpack("<IH", raw[pos + 0x10:pos + 0x16])
                    e.resident = True
                    e.resident_data = bytes(raw[pos + co: pos + co + cs])
                    e.real_size = e.init_size = cs
                else:
                    e.resident = False
                    ro = struct.unpack("<H", raw[pos + 0x20:pos + 0x22])[0]
                    e.alloc_size, e.real_size, e.init_size = struct.unpack("<QQQ", raw[pos + 0x28:pos + 0x40])
                    e.runs = parse_runlist(bytes(raw[pos + ro: pos + alen]))
            pos += alen
        return e

    def load_mft(self, max_records=2_000_000):
        """Return list[MftEntry] including zeroed/invalid slots. Extents come from record 0's $DATA."""
        start = self.cluster_offset(self.mft_lcn)
        rec0 = self.parse_record(self.read_at(start, self.record_size), start, 0)
        if rec0 and rec0.has_data and not rec0.resident and rec0.runs:
            extents, total = rec0.runs, rec0.real_size // self.record_size
        else:
            extents, total = [(self.mft_lcn, 1)], None
        entries, n = [], 0
        for lcn, ln in extents:
            nrec = (ln * self.cluster_size) // self.record_size
            if lcn is None:
                n += nrec
                continue
            base = self.cluster_offset(lcn)
            for i in range(nrec):
                if n >= max_records or (total is not None and n >= total):
                    break
                off = base + i * self.record_size
                raw = self.read_at(off, self.record_size)
                if len(raw) < self.record_size:
                    break
                e = self.parse_record(raw, off, n)
                if e is None:
                    e = MftEntry(record_no=n, offset=off)
                    e.slot_state = "zeroed" if raw.count(0) == len(raw) else "invalid"
                entries.append(e)
                n += 1
        self._build_paths(entries)
        return entries

    @staticmethod
    def _build_paths(entries):
        by = {e.record_no: e for e in entries}
        for e in entries:
            if e.slot_state != "record" or not e.has_fn:
                continue
            parts, cur, depth = [e.name], e, 0
            while cur.parent and cur.parent != 5 and depth < 64:
                p = by.get(cur.parent)
                if not p or not p.has_fn:
                    parts.append("<orphan>")
                    break
                parts.append(p.name)
                cur = p
                depth += 1
            e.path = "\\" + "\\".join(reversed(parts))

    # ---- data ------------------------------------------------------------
    def read_data(self, e, limit=None):
        """Content of the unnamed $DATA stream (initialised size). Works for deleted entries."""
        if e.resident:
            return e.resident_data[:limit] if limit else e.resident_data
        want = e.init_size or e.real_size
        if limit:
            want = min(want, limit)
        out = bytearray()
        for lcn, ln in e.runs:
            if len(out) >= want:
                break
            n = min(ln * self.cluster_size, want - len(out))
            out += b"\0" * n if lcn is None else self.read_at(self.cluster_offset(lcn), n)
        return bytes(out[:want])

    def file_extents(self, e):
        """[(abs_byte_offset, length_bytes)] for non-resident data."""
        return [(self.cluster_offset(l), n * self.cluster_size) for l, n in e.runs if l is not None]
