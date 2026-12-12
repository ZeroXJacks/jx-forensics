#!/usr/bin/env python3
"""
jx_forensics.py - deleted-file recovery core for NTFS images (proof of core).

Reads a raw NTFS image, walks $MFT, and reports deleted MFT records with
name, full path, size, data runs, timestamps, a cluster-reuse verdict and a
confidence score. Optionally extracts recoverable content.

This is the reference implementation for the JX Forensics pipeline stage 2
(MFT scan). Pure Python 3, no third-party packages.

Usage:
  jx_forensics.py IMAGE                      scan and list deleted records
  jx_forensics.py IMAGE --json out.json      also write machine-readable results
  jx_forensics.py IMAGE --extract DIR        write recoverable files to DIR
  jx_forensics.py IMAGE --dump-record N      hex/attribute dump of one MFT record
"""
import argparse
import datetime
import hashlib
import json
import os
import struct
import sys

AT_STANDARD_INFORMATION = 0x10
AT_ATTRIBUTE_LIST = 0x20
AT_FILE_NAME = 0x30
AT_DATA = 0x80
AT_INDEX_ROOT = 0x90
AT_BITMAP = 0xB0
AT_END = 0xFFFFFFFF

ATTR_NAMES = {
    0x10: "$STANDARD_INFORMATION", 0x20: "$ATTRIBUTE_LIST", 0x30: "$FILE_NAME",
    0x40: "$OBJECT_ID", 0x50: "$SECURITY_DESCRIPTOR", 0x60: "$VOLUME_NAME",
    0x70: "$VOLUME_INFORMATION", 0x80: "$DATA", 0x90: "$INDEX_ROOT",
    0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP", 0xC0: "$REPARSE_POINT",
    0xD0: "$EA_INFORMATION", 0xE0: "$EA", 0x100: "$LOGGED_UTILITY_STREAM",
}

MFT_RECORD_IN_USE = 0x0001
MFT_RECORD_IS_DIRECTORY = 0x0002

FILE_ATTR_DIRECTORY = 0x10000000

# ---------------------------------------------------------------- primitives


def u8(b, o):
    return b[o]


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def s64(b, o):
    return struct.unpack_from("<q", b, o)[0]


def filetime_to_dt(ft):
    if not ft:
        return None
    try:
        return datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)
    except (OverflowError, ValueError):
        return None


def fmt_dt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "-"


def human(n):
    for unit in ("B", "K", "M", "G"):
        if n < 1024 or unit == "G":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0


class Image:
    """A raw disk image, read-only."""

    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.size = os.path.getsize(path)
        boot = self.read(0, 512)
        if boot[3:11] != b"NTFS    ":
            raise SystemExit(f"{path}: no NTFS OEM id in boot sector")
        self.bytes_per_sector = u16(boot, 0x0B)
        self.sectors_per_cluster = u8(boot, 0x0D)
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        self.total_sectors = u64(boot, 0x28)
        self.mft_lcn = u64(boot, 0x30)
        self.mftmirr_lcn = u64(boot, 0x38)
        cpm = struct.unpack_from("<b", boot, 0x40)[0]
        self.mft_record_size = (1 << -cpm) if cpm < 0 else cpm * self.cluster_size
        self.serial = u64(boot, 0x48)
        self.cluster_count = self.total_sectors // self.sectors_per_cluster

    def read(self, off, n):
        self.f.seek(off)
        d = self.f.read(n)
        if len(d) != n:
            raise IOError(f"short read at {off}: wanted {n}, got {len(d)}")
        return d

    def read_clusters(self, lcn, count):
        return self.read(lcn * self.cluster_size, count * self.cluster_size)

    def read_vcn_runs(self, runs, offset, length, cluster_size=None):
        """Read `length` bytes starting at `offset` of a runlist-addressed stream."""
        cs = cluster_size or self.cluster_size
        out = bytearray()
        pos = 0
        for lcn, count in runs:
            run_start = pos
            run_len = count * cs
            pos += run_len
            if offset >= pos or offset + length <= run_start:
                continue
            lo = max(offset, run_start) - run_start
            hi = min(offset + length, pos) - run_start
            if lcn is None:  # sparse run
                out += b"\x00" * (hi - lo)
            else:
                out += self.read(lcn * cs + lo, hi - lo)
        return bytes(out)


def apply_fixup(rec, sector_size):
    """Undo the update sequence array. Returns None if the record is torn."""
    usa_off = u16(rec, 4)
    usa_count = u16(rec, 6)
    if usa_count < 2 or usa_off + usa_count * 2 > len(rec):
        return None
    usn = rec[usa_off:usa_off + 2]
    for i in range(1, usa_count):
        pos = i * sector_size - 2
        if pos + 2 > len(rec):
            return None
        if rec[pos:pos + 2] != usn:
            return None
        rec[pos:pos + 2] = rec[usa_off + i * 2: usa_off + i * 2 + 2]
    return rec


def decode_runs(buf, pos, end):
    """Decode an NTFS mapping-pairs array into [(lcn_or_None, cluster_count)]."""
    runs = []
    lcn = 0
    while pos < end:
        hdr = buf[pos]
        if hdr == 0:
            break
        len_size = hdr & 0x0F
        off_size = hdr >> 4
        pos += 1
        if pos + len_size + off_size > end:
            break
        count = int.from_bytes(buf[pos:pos + len_size], "little")
        pos += len_size
        if off_size:
            delta = int.from_bytes(buf[pos:pos + off_size], "little", signed=True)
            pos += off_size
            lcn += delta
            runs.append((lcn, count))
        else:
            runs.append((None, count))  # sparse
    return runs


class Attribute:
    __slots__ = ("type", "non_resident", "name", "attr_id", "value", "runs",
                 "alloc_size", "data_size", "init_size", "vcn_start", "vcn_end",
                 "resident", "flags")

    def __repr__(self):
        return f"<{ATTR_NAMES.get(self.type, hex(self.type))} {self.name!r}>"


def parse_attributes(rec, first_off, used_size):
    attrs = []
    pos = first_off
    while pos + 8 <= used_size and pos + 8 <= len(rec):
        atype = u32(rec, pos)
        if atype == AT_END:
            break
        alen = u32(rec, pos + 4)
        if alen < 24 or pos + alen > len(rec):
            break
        a = Attribute()
        a.type = atype
        a.non_resident = u8(rec, pos + 8)
        name_len = u8(rec, pos + 9)
        name_off = u16(rec, pos + 10)
        a.flags = u16(rec, pos + 12)
        a.attr_id = u16(rec, pos + 14)
        a.name = ""
        if name_len:
            raw = rec[pos + name_off: pos + name_off + name_len * 2]
            a.name = raw.decode("utf-16-le", "replace")
        a.runs = []
        a.alloc_size = a.data_size = a.init_size = 0
        a.vcn_start = a.vcn_end = 0
        a.value = b""
        if a.non_resident:
            a.vcn_start = u64(rec, pos + 0x10)
            a.vcn_end = u64(rec, pos + 0x18)
            run_off = u16(rec, pos + 0x20)
            a.alloc_size = u64(rec, pos + 0x28)
            a.data_size = u64(rec, pos + 0x30)
            a.init_size = u64(rec, pos + 0x38)
            a.runs = decode_runs(rec, pos + run_off, pos + alen)
        else:
            vlen = u32(rec, pos + 0x10)
            voff = u16(rec, pos + 0x14)
            a.value = rec[pos + voff: pos + voff + vlen]
            a.data_size = a.init_size = a.alloc_size = vlen
        attrs.append(a)
        pos += alen
    return attrs


class FileName:
    __slots__ = ("parent_ref", "parent_seq", "name", "namespace", "flags",
                 "real_size", "alloc_size", "ctime", "mtime", "atime", "ctime_mft")


def parse_filename(value):
    fn = FileName()
    ref = u64(value, 0)
    fn.parent_ref = ref & 0x0000FFFFFFFFFFFF
    fn.parent_seq = ref >> 48
    fn.ctime = filetime_to_dt(u64(value, 8))
    fn.atime = filetime_to_dt(u64(value, 0x10))
    fn.mtime = filetime_to_dt(u64(value, 0x18))
    fn.ctime_mft = filetime_to_dt(u64(value, 0x20))
    fn.alloc_size = u64(value, 0x28)
    fn.real_size = u64(value, 0x30)
    fn.flags = u32(value, 0x38)
    nlen = u8(value, 0x40)
    fn.namespace = u8(value, 0x41)
    fn.name = value[0x42:0x42 + nlen * 2].decode("utf-16-le", "replace")
    return fn


class MftRecord:
    __slots__ = ("index", "valid", "in_use", "is_dir", "sequence", "link_count",
                 "attrs", "filenames", "data", "si_times", "raw_flags", "error")


def parse_record(img, index, raw):
    r = MftRecord()
    r.index = index
    r.valid = False
    r.error = None
    r.attrs = []
    r.filenames = []
    r.data = None
    r.si_times = None
    r.in_use = False
    r.is_dir = False
    r.sequence = 0
    r.link_count = 0
    r.raw_flags = 0
    if raw[:4] != b"FILE":
        r.error = "no FILE signature"
        return r
    rec = bytearray(raw)
    if apply_fixup(rec, img.bytes_per_sector) is None:
        r.error = "fixup mismatch (torn record)"
        return r
    r.raw_flags = u16(rec, 0x16)
    r.in_use = bool(r.raw_flags & MFT_RECORD_IN_USE)
    r.is_dir = bool(r.raw_flags & MFT_RECORD_IS_DIRECTORY)
    r.sequence = u16(rec, 0x10)
    r.link_count = u16(rec, 0x12)
    first_off = u16(rec, 0x14)
    used_size = u32(rec, 0x18)
    r.attrs = parse_attributes(rec, first_off, used_size)
    for a in r.attrs:
        if a.type == AT_FILE_NAME:
            try:
                r.filenames.append(parse_filename(a.value))
            except (struct.error, IndexError):
                pass
        elif a.type == AT_DATA and a.name == "":
            r.data = a
        elif a.type == AT_STANDARD_INFORMATION and len(a.value) >= 32:
            r.si_times = {
                "created": filetime_to_dt(u64(a.value, 0)),
                "modified": filetime_to_dt(u64(a.value, 8)),
                "mft_changed": filetime_to_dt(u64(a.value, 0x10)),
                "accessed": filetime_to_dt(u64(a.value, 0x18)),
            }
    r.valid = True
    return r


class Volume:
    def __init__(self, path):
        self.img = Image(path)
        self.mft = self._load_mft()
        self.records = {}
        self.bitmap = self._load_bitmap()

    def _mft_runs(self):
        """Runlist of $MFT:$DATA, from MFT record 0."""
        rec = self.img.read(self.img.mft_lcn * self.img.cluster_size,
                            self.img.mft_record_size)
        parsed = parse_record(self.img, 0, rec)
        if not parsed.valid or parsed.data is None:
            raise SystemExit("cannot parse $MFT record 0")
        if parsed.data.non_resident:
            return parsed.data.runs, parsed.data.data_size
        return None, 0

    def _load_mft(self):
        runs, size = self._mft_runs()
        self.mft_runs = runs
        self.mft_bytes = size
        return size // self.img.mft_record_size

    def record_raw(self, index):
        off = index * self.img.mft_record_size
        if off + self.img.mft_record_size > self.mft_bytes:
            return None
        if self.mft_runs is None:
            return self.img.read(self.img.mft_lcn * self.img.cluster_size + off,
                                 self.img.mft_record_size)
        return self.img.read_vcn_runs(self.mft_runs, off, self.img.mft_record_size)

    def record(self, index):
        if index in self.records:
            return self.records[index]
        raw = self.record_raw(index)
        if raw is None:
            return None
        r = parse_record(self.img, index, raw)
        self.records[index] = r
        return r

    def _load_bitmap(self):
        """$Bitmap (record 6) -> set of allocated cluster numbers."""
        rec = self.record(6)
        if rec is None or rec.data is None:
            return None
        a = rec.data
        if a.non_resident:
            n = a.init_size or a.data_size
            data = self.img.read_vcn_runs(a.runs, 0, n)
        else:
            data = a.value
        bits = set()
        for byte_i, byte in enumerate(data):
            if not byte:
                continue
            base = byte_i * 8
            for bit in range(8):
                if byte & (1 << bit):
                    bits.add(base + bit)
        return bits

    def path_of(self, index, depth=0, seen=None):
        """Reconstruct a record's full path by walking parent references.

        Returns (path, notes). Notes describe only problems in the ancestor
        chain, so a caller can tell an uncertain path from a certain one.
        """
        seen = seen or set()
        if depth > 64 or index in seen:
            return "", ["parent chain loops"]
        seen = seen | {index}
        if index == 5:  # root directory
            return "", []
        rec = self.record(index)
        if rec is None or not rec.filenames:
            return "", [f"MFT record {index} unreadable"]
        fn = pick_name(rec)
        prec = self.record(fn.parent_ref)
        notes = []
        if prec is None or not prec.valid or not prec.filenames:
            return "\\" + fn.name, [f"parent MFT record {fn.parent_ref} unreadable"]
        if prec.sequence != fn.parent_seq:
            if prec.in_use:
                # The record now belongs to a different file: the original
                # parent is gone and its name cannot be trusted.
                notes.append(
                    f"parent MFT record {fn.parent_ref} was reused by a later file "
                    f"(sequence {fn.parent_seq} -> {prec.sequence}); the original path is lost")
                return "<?%d>\\%s" % (fn.parent_ref, fn.name), notes
            # A deleted directory keeps its record but has its sequence number
            # bumped, so a mismatch here is expected and the name still stands.
            notes.append(
                "parent directory MFT record %d (%r) is deleted; path rebuilt from "
                "its surviving record (sequence %d -> %d)"
                % (fn.parent_ref, pick_name(prec).name, fn.parent_seq, prec.sequence))
        parent, pnotes = self.path_of(fn.parent_ref, depth + 1, seen)
        notes.extend(pnotes)
        return ((parent.rstrip("\\") + "\\" + fn.name) if parent else "\\" + fn.name), notes


def pick_name(rec):
    """Prefer a Win32/POSIX name over a DOS 8.3 name."""
    best = None
    for fn in rec.filenames:
        if fn.namespace in (1, 3):
            return fn
        if best is None:
            best = fn
    return best or rec.filenames[0]


# ---------------------------------------------------------------- analysis


def analyse(vol, extract_dir=None, include_meta=False):
    results = []
    for idx in range(vol.mft):
        rec = vol.record(idx)
        if rec is None or not rec.valid or rec.in_use or not rec.filenames:
            continue
        if idx < 24 and not include_meta:  # reserved metadata records
            continue
        fn = pick_name(rec)
        is_dir = rec.is_dir
        path, notes = vol.path_of(idx)
        a = rec.data
        runs = []
        size = fn.real_size
        if a is not None:
            runs = a.runs
            if a.non_resident:
                size = a.data_size or fn.real_size
            else:
                size = len(a.value)
        # cluster reuse verdict
        alloc = 0
        total = 0
        if a is not None and a.non_resident:
            for lcn, count in a.runs:
                if lcn is None:
                    continue
                for c in range(lcn, lcn + count):
                    total += 1
                    if vol.bitmap is not None and c in vol.bitmap:
                        alloc += 1
        if is_dir:
            verdict = "directory record (no data stream)"
        elif a is None:
            verdict = "no $DATA attribute left"
        elif not a.non_resident:
            verdict = "resident in MFT record (content survived in the record)"
        elif total == 0:
            verdict = "no data runs"
        elif alloc == 0:
            verdict = "clusters still free (content likely intact)"
        elif alloc == total:
            verdict = "clusters reallocated (content overwritten)"
        else:
            verdict = f"{alloc}/{total} clusters reallocated (partial)"
        conf = confidence(rec, a, notes, alloc, total, fn) if not is_dir else 0.0
        item = {
            "mft_record": idx,
            "sequence": rec.sequence,
            "type": "DIR" if is_dir else "FILE",
            "name": fn.name,
            "path": path,
            "size": size,
            "alloc_size": fn.alloc_size,
            "namespace": fn.namespace,
            "resident": bool(a is not None and not a.non_resident),
            "data_runs": [[lcn, cnt] for lcn, cnt in runs],
            "clusters_total": total,
            "clusters_reallocated": alloc,
            "verdict": verdict,
            "confidence": round(conf, 2),
            "notes": notes,
            "created": fmt_dt(rec.si_times["created"] if rec.si_times else fn.ctime),
            "modified": fmt_dt(rec.si_times["modified"] if rec.si_times else fn.mtime),
            "mft_changed": fmt_dt(rec.si_times["mft_changed"] if rec.si_times else fn.ctime_mft),
            "sha256": None,
            "extracted": None,
        }
        if extract_dir:
            data, note = extract(vol, rec, a)
            if data is not None:
                item["sha256"] = hashlib.sha256(data).hexdigest()
                safe = "".join(ch if ch not in '\\/:*?"<>|' else "_" for ch in fn.name)
                out = os.path.join(extract_dir, f"{idx:05d}_{safe}")
                with open(out, "wb") as f:
                    f.write(data)
                item["extracted"] = out
                if note:
                    item["notes"] = item["notes"] + [note]
        results.append(item)
    return results


def extract(vol, rec, a):
    if a is None:
        return None, None
    if not a.non_resident:
        return bytes(a.value), None
    n = a.init_size or a.data_size
    if n == 0:
        return b"", None
    data = vol.img.read_vcn_runs(a.runs, 0, n)
    note = None
    if len(data) < n:
        note = f"short read: {len(data)} of {n} bytes"
    return data, note


def confidence(rec, a, notes, alloc, total, fn):
    """Deliberately simple, auditable score. Each factor is observable."""
    score = 0.0
    score += 0.20  # record parses and its fixup array verified
    if a is not None:
        score += 0.15
    if a is not None and a.data_size == fn.real_size:
        score += 0.10
    if not notes:
        score += 0.25  # full path resolved with no reuse/loop warnings
    if total:
        score += 0.30 * (1.0 - alloc / total)
    elif a is not None and not a.non_resident:
        score += 0.30  # resident: content is inside the record itself
    return min(score, 1.0)


def dump_record(vol, index):
    raw = vol.record_raw(index)
    if raw is None:
        print(f"record {index}: past end of $MFT")
        return
    rec = bytearray(raw)
    print(f"record {index}: {len(raw)} bytes, sig={raw[:4]!r}")
    print(f"  usa_off={u16(raw,4)} usa_count={u16(raw,6)} "
          f"seq={u16(raw,0x10)} links={u16(raw,0x12)} "
          f"first_attr=0x{u16(raw,0x14):x} flags=0x{u16(raw,0x16):04x} "
          f"used={u32(raw,0x18)} alloc={u32(raw,0x1c)} base_ref={u64(raw,0x20):#x}")
    if apply_fixup(rec, vol.img.bytes_per_sector) is None:
        print("  fixup FAILED")
        return
    for a in parse_attributes(rec, u16(rec, 0x14), u32(rec, 0x18)):
        line = f"  {ATTR_NAMES.get(a.type, hex(a.type))}"
        if a.name:
            line += f" ({a.name})"
        if a.non_resident:
            line += (f" non-resident runs={a.runs} alloc={a.alloc_size} "
                     f"size={a.data_size} init={a.init_size}")
        else:
            line += f" resident len={len(a.value)}"
        print(line)
        if a.type == AT_FILE_NAME:
            fn = parse_filename(a.value)
            print(f"      name={fn.name!r} parent={fn.parent_ref} "
                  f"ns={fn.namespace} size={fn.real_size}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--extract")
    ap.add_argument("--dump-record", type=int)
    ap.add_argument("--all", action="store_true",
                    help="include deleted directories and metadata records")
    args = ap.parse_args()

    vol = Volume(args.image)
    img = vol.img
    print(f"image      : {args.image} ({img.size} bytes)")
    print(f"volume     : {img.bytes_per_sector} B/sector, {img.cluster_size} B/cluster, "
          f"{img.cluster_count} clusters")
    print(f"$MFT       : lcn {img.mft_lcn}, {vol.mft} records x {img.mft_record_size} B, "
          f"{len(vol.mft_runs or [])} run(s)")
    print(f"$Bitmap    : {len(vol.bitmap) if vol.bitmap is not None else 'unreadable'} clusters in use")
    print()

    if args.dump_record is not None:
        dump_record(vol, args.dump_record)
        return

    if args.extract:
        os.makedirs(args.extract, exist_ok=True)
    results = analyse(vol, args.extract, args.all)
    results.sort(key=lambda r: (r["path"], r["mft_record"]))

    hdr = (f"{'MFT':>5} {'seq':>4} {'ty':<3} {'name':<26} {'size':>10} {'runs':<18} "
           f"{'conf':>5}  path")
    print(hdr)
    print("-" * len(hdr))
    for r in results:
        runs = " ".join(f"{lcn if lcn is not None else 'S'}+{c}" for lcn, c in r["data_runs"]) or "-"
        name = r["name"]
        if len(name) > 26:
            name = name[:23] + "..."
        print(f"{r['mft_record']:>5} {r['sequence']:>4} {r['type']:<3} {name:<26} "
              f"{r['size']:>10} {runs[:18]:<18} {r['confidence']:>5.2f}  {r['path']}")
    print()
    for r in results:
        print(f"[{r['mft_record']}] {r['path']}  ({human(r['size'])})")
        print(f"      verdict   : {r['verdict']}")
        print(f"      runs      : {r['data_runs']}")
        print(f"      times     : created {r['created']}  modified {r['modified']}  "
              f"mft-changed {r['mft_changed']}")
        print(f"      confidence: {r['confidence']}")
        if r["sha256"]:
            print(f"      sha256    : {r['sha256']}")
        for n in r["notes"]:
            print(f"      note      : {n}")
    nfiles = sum(1 for r in results if r["type"] == "FILE")
    ndirs = len(results) - nfiles
    dword = "directory" if ndirs == 1 else "directories"
    print(f"\n{len(results)} deleted record(s): {nfiles} file(s), {ndirs} {dword}")

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        print(f"json written to {args.json_out}")


if __name__ == "__main__":
    main()
