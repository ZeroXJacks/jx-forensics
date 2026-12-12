#!/usr/bin/env python3
"""Write a `$J` change-journal stream for the journal fixture volume.

Deliberately a second, independent implementation: it reads the MFT straight out
of the image (boot sector, record 0's runlist, `$FILE_NAME` attributes) instead
of asking the engine where anything is. If the engine and this script disagree
about a record's name, parent or sequence, the fixture test will not line up.

Usage: mkjournal.py <image> <output.bin> <spec.json>

The spec lists what the scenario did, in order:

    {"events": [
       {"op": "create", "path": "/Users"},
       {"op": "create", "path": "/Users/ibrahim/Documents/notes.txt"},
       {"op": "rename_old", "path": "/Users/ibrahim/Documents/photo1.jpg"},
       {"op": "rename_new", "path": "/Users/ibrahim/Archive/photo1-final.jpg",
        "record": "photo1.jpg"},
       {"op": "delete", "path": "/Users/ibrahim/Documents"},
       {"op": "create", "path": "/Users/ibrahim/live.bin"}
    ]}

`record` names an earlier path whose MFT record this event is about, for the
case where the path itself no longer exists under that name: a moved file, or a
directory whose record was reused after it was deleted.
"""
import json
import struct
import sys

FILE_CREATE = 0x00000100
FILE_DELETE = 0x00000200
RENAME_OLD = 0x00001000
RENAME_NEW = 0x00002000
CLOSE = 0x80000000
ROOT_RECORD = 5
MASK = 0xFFFFFFFFFFFF


def u8(b, o):
    return b[o]


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


class Volume:
    def __init__(self, path):
        self.f = open(path, "rb")
        boot = self.read(0, 512)
        if boot[3:11] != b"NTFS    ":
            sys.exit("not an NTFS image")
        self.sector = u16(boot, 0x0B)
        self.cluster = u8(boot, 0x0D) * self.sector
        self.mft_lcn = u64(boot, 0x30)
        self.record_size = self.rec_size(boot)
        rec0 = self.read_record(self.mft_lcn * self.cluster)
        self.mft_runs = self.data_runs(rec0)
        self.records = {}
        self._load()

    def rec_size(self, boot):
        v = boot[0x40]
        return v * self.cluster if v < 128 else 1 << (256 - v)

    def read(self, off, n):
        self.f.seek(off)
        return self.f.read(n)

    def apply_fixup(self, rec):
        rec = bytearray(rec)
        usa_off, usa_count = u16(rec, 4), u16(rec, 6)
        if usa_count == 0 or usa_off + usa_count * 2 > len(rec):
            return bytes(rec)
        for i in range(1, usa_count):
            pos = i * self.sector - 2
            if pos + 2 > len(rec):
                break
            rec[pos:pos + 2] = rec[usa_off + i * 2:usa_off + i * 2 + 2]
        return bytes(rec)

    def read_stream(self, runs, off, n):
        out = bytearray()
        pos = 0
        for lcn, count in runs:
            size = count * self.cluster
            lo, hi = max(off, pos), min(off + n, pos + size)
            if hi > lo:
                if lcn is None:
                    out += b"\x00" * (hi - lo)
                else:
                    out += self.read(lcn * self.cluster + (lo - pos), hi - lo)
            pos += size
        return bytes(out)

    def read_record(self, abs_off):
        raw = self.read(abs_off, self.record_size)
        return self.apply_fixup(raw) if raw[:4] == b"FILE" else raw

    def record(self, index):
        off = index * self.record_size
        if self.mft_runs:
            raw = self.read_stream(self.mft_runs, off, self.record_size)
        else:
            raw = self.read(self.mft_lcn * self.cluster + off, self.record_size)
        return self.apply_fixup(raw) if raw[:4] == b"FILE" else raw

    def attributes(self, rec):
        pos = u16(rec, 0x14)
        used = u32(rec, 0x18)
        while pos + 8 <= used:
            atype = u32(rec, pos)
            if atype == 0xFFFFFFFF:
                return
            alen = u32(rec, pos + 4)
            if alen < 24 or pos + alen > len(rec):
                return
            yield rec[pos:pos + alen]
            pos += alen

    def data_runs(self, rec):
        for attr in self.attributes(rec):
            if u32(attr, 0) != 0x80:
                continue
            if attr[8] == 0:
                return []
            return self.decode_runs(attr, u16(attr, 0x20), len(attr))
        return []

    @staticmethod
    def decode_runs(attr, pos, end):
        runs, lcn = [], 0
        while pos < end:
            header = attr[pos]
            if header == 0:
                break
            len_size, off_size = header & 0x0F, header >> 4
            pos += 1
            count = int.from_bytes(attr[pos:pos + len_size], "little")
            pos += len_size
            if off_size == 0:
                runs.append((None, count))
            else:
                lcn += int.from_bytes(attr[pos:pos + off_size], "little", signed=True)
                pos += off_size
                runs.append((lcn, count))
        return runs

    def filenames(self, rec):
        out = []
        for attr in self.attributes(rec):
            if u32(attr, 0) != 0x30:
                continue
            v = attr[u16(attr, 0x14):]
            out.append((v[66:66 + v[64] * 2].decode("utf-16-le", "replace"),
                        u64(v, 0), v[65]))
        return out

    def _load(self):
        index = 0
        while index <= 4096:
            rec = self.record(index)
            if len(rec) < 48 or rec[:4] != b"FILE":
                break
            self.records[index] = rec
            index += 1

    def seq(self, index):
        return u16(self.records[index], 0x10)

    def by_name(self, name, parent_record=None):
        """Every record, in use or not, that carries this name."""
        hits = []
        for index, rec in self.records.items():
            for fname, parent_ref, ns in self.filenames(rec):
                if ns == 2 or fname != name:
                    continue
                if parent_record is not None and (parent_ref & MASK) != parent_record:
                    continue
                hits.append((index, self.seq(index), parent_ref))
        return hits


def frn(record, seq):
    return ((seq & 0xFFFF) << 48) | (record & MASK)


def filetime(seconds):
    return int((seconds + 11644473600) * 10_000_000)


def record_bytes(frn_value, parent, usn, reason, name, ft):
    units = name.encode("utf-16-le")
    total = (60 + len(units) + 7) & ~7
    b = bytearray(total)
    struct.pack_into("<I", b, 0, total)
    struct.pack_into("<HH", b, 4, 2, 0)
    struct.pack_into("<QQ", b, 8, frn_value, parent)
    struct.pack_into("<q", b, 24, usn)
    struct.pack_into("<Q", b, 32, ft)
    struct.pack_into("<I", b, 40, reason)
    struct.pack_into("<I", b, 48, 0x100)
    struct.pack_into("<I", b, 52, 0x20)
    struct.pack_into("<HH", b, 56, len(units), 60)
    b[60:60 + len(units)] = units
    return bytes(b)


REASONS = {
    "create": FILE_CREATE,
    "delete": FILE_DELETE | CLOSE,
    "rename_old": RENAME_OLD,
    "rename_new": RENAME_NEW,
}


def locate(vol, path, resolved):
    """(record, sequence, parent_ref) for a path, in use or deleted.

    A directory whose record was reused after deletion has no name of its own
    any more, so the path is found the other way round: by a record that still
    carries the name, taking the parent reference out of that record.
    """
    if path in resolved:
        return resolved[path]
    parts = [p for p in path.split("/") if p]
    if not parts:
        return {"index": ROOT_RECORD, "seq": 5, "parent_ref": 0}
    name = parts[-1]
    parent_path = "/" + "/".join(parts[:-1])
    parent = None
    if len(parts) > 1:
        try:
            parent = locate(vol, parent_path, resolved)
        except SystemExit:
            parent = None
    hits = vol.by_name(name, parent["index"]) if parent else []
    if not hits:
        # Name only: the record's own parent reference then tells us where it
        # lived, which is the case that matters when that directory's record
        # has since been taken by another file.
        hits = vol.by_name(name)
        if hits and len(parts) > 1 and parent_path not in resolved:
            pr = hits[0][2]
            resolved[parent_path] = {"index": pr & MASK, "seq": (pr >> 48) & 0xFFFF,
                                     "parent_ref": 0}
    if not hits:
        prefix = path.rstrip("/") + "/"
        for key, entry in list(resolved.items()):
            if key.startswith(prefix) and entry.get("parent_ref"):
                pr = entry["parent_ref"]
                resolved[path] = {"index": pr & MASK, "seq": (pr >> 48) & 0xFFFF,
                                  "parent_ref": 0}
                return resolved[path]
        sys.exit(f"cannot resolve {path}")
    index, seq, parent_ref = hits[0]
    resolved[path] = {"index": index, "seq": seq, "parent_ref": parent_ref}
    return resolved[path]


def main():
    image, out_path, spec_path = sys.argv[1:4]
    spec = json.load(open(spec_path))
    vol = Volume(image)
    resolved = {}
    # The journal is written after the scenario has run, so a directory that was
    # later deleted has no record of its own left to find. Resolve everything
    # that still carries a name first: each file's own $FILE_NAME points at the
    # directory it lived in, which recovers those directories.
    for event in spec["events"]:
        path = event["path"]
        name = event.get("name") or path.rstrip("/").split("/")[-1]
        if vol.by_name(name):
            try:
                locate(vol, path, resolved)
            except SystemExit:
                pass
    events = []
    for event in spec["events"]:
        path = event["path"]
        op = event["op"]
        name = event.get("name") or path.rstrip("/").split("/")[-1]
        target = locate(vol, event["record"], resolved) if "record" in event \
            else locate(vol, path, resolved)
        # The parent is resolved by path when it can be, because a directory
        # whose own record was reused has no parent reference of its own left.
        parent_path = "/" + "/".join([p for p in path.split("/") if p][:-1])
        par = None
        if "parent" in event:
            # the name the file had before a move: the same record, but it
            # lived in a different directory then
            par = locate(vol, event["parent"], resolved)
        elif parent_path != "/":
            try:
                par = locate(vol, parent_path, resolved)
            except SystemExit:
                par = None
        parent_ref = frn(par["index"], par["seq"]) if par else target["parent_ref"]
        events.append((frn(target["index"], target["seq"]), parent_ref,
                       REASONS[op], name))

    base = 1_797_000_000
    out = bytearray()
    for i, (target, parent, reason, name) in enumerate(events):
        out += record_bytes(target, parent, 1000 + i * 100, reason, name,
                            filetime(base + i * 60))
    blob = b"\x00" * 4096 + bytes(out)
    open(out_path, "wb").write(blob)
    print(f"{len(events)} journal records, {len(blob)} bytes -> {out_path}")


if __name__ == "__main__":
    main()
