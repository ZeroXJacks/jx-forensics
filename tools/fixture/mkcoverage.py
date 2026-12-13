#!/usr/bin/env python3
"""Add the record shapes libntfs will not produce on demand to an NTFS image.

mkntfs makes a valid volume, and libntfs-3g can create, write and delete files
through it, but it will not make a fragmented file on purpose, will not leave a
sparse run, will not set the compressed flag, and cannot create an alternate
data stream. Those shapes are what the recovery decoder has to handle, so this
script writes the MFT records for them by hand.

Every record it writes is a deleted record: the in-use flag is clear, the
$FILE_NAME survives, and the parent chain ends at the root record. The data
clusters it points at stay marked free in $Bitmap, which is the state a deleted
file's clusters are in until something else takes them, and the bytes are
written straight into those free clusters.

$MFT itself is grown by two clusters first, because a freshly formatted volume
only has record slots 24..26 free and seven records are needed.

The result is a volume that looks like a disk those files were deleted from. It
is not a disk they were written on: the records are constructed, and
tests/fixtures/README.md says which ones.

Usage: mkcoverage.py IMAGE
"""
import hashlib
import struct
import sys

CLUSTER = 4096
SECTOR = 512
REC = 1024

AT_SI = 0x10
AT_FN = 0x30
AT_DATA = 0x80
AT_END = 0xFFFFFFFF
FLAG_COMPRESSED = 0x0001
FIRST_USER_RECORD = 24


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def decode_runs(buf, pos, end):
    runs = []
    lcn = 0
    while pos < end:
        hdr = buf[pos]
        pos += 1
        if hdr == 0:
            break
        ln = hdr & 0x0F
        on = (hdr >> 4) & 0x0F
        if pos + ln + on > end:
            break
        length = int.from_bytes(buf[pos:pos + ln], "little")
        pos += ln
        if on == 0:
            runs.append((length, None))
            continue
        delta = int.from_bytes(buf[pos:pos + on], "little", signed=True)
        pos += on
        lcn += delta
        runs.append((length, lcn))
    return runs


def encode_runs(runs):
    out = bytearray()
    lcn = 0
    for length, target in runs:
        lb = max(1, (length.bit_length() + 7) // 8)
        if target is None:
            out.append(lb)
            out += length.to_bytes(lb, "little")
            continue
        delta = target - lcn
        lcn = target
        ob = 1
        while not (-(1 << (ob * 8 - 1)) <= delta < (1 << (ob * 8 - 1))):
            ob += 1
        out.append((ob << 4) | lb)
        out += length.to_bytes(lb, "little")
        out += delta.to_bytes(ob, "little", signed=True)
    out.append(0)
    return bytes(out)


def apply_fixup(rec):
    usa_off = u16(rec, 4)
    usa_count = u16(rec, 6)
    usn = rec[usa_off:usa_off + 2]
    for i in range(1, usa_count):
        pos = i * SECTOR
        rec[pos - 2:pos] = rec[usa_off + i * 2:usa_off + i * 2 + 2]
        rec[usa_off + i * 2:usa_off + i * 2 + 2] = usn


def parse_attrs(rec):
    first = u16(rec, 0x14)
    used = u32(rec, 0x18)
    attrs = []
    pos = first
    while pos + 8 <= used:
        atype = u32(rec, pos)
        if atype == AT_END:
            break
        alen = u32(rec, pos + 4)
        if alen < 24:
            break
        non_res = rec[pos + 8] != 0
        name_len = rec[pos + 9]
        name_off = u16(rec, pos + 10)
        name = ""
        if name_len:
            name = rec[pos + name_off:pos + name_off + name_len * 2].decode(
                "utf-16-le", "replace"
            )
        a = {"type": atype, "name": name, "non_resident": non_res, "value": b"",
             "runs": [], "data_size": 0, "alloc_size": 0, "attr_id": u16(rec, pos + 14),
             "raw": bytes(rec[pos:pos + alen])}
        if non_res:
            run_off = u16(rec, pos + 0x20)
            a["alloc_size"] = u64(rec, pos + 0x28)
            a["data_size"] = u64(rec, pos + 0x30)
            a["runs"] = decode_runs(rec, pos + run_off, pos + alen)
        else:
            vlen = u32(rec, pos + 0x10)
            voff = u16(rec, pos + 0x14)
            a["value"] = rec[pos + voff:pos + voff + vlen]
            a["data_size"] = vlen
        attrs.append(a)
        pos += alen
    return attrs


class Volume:
    def __init__(self, path):
        self.path = path
        self.img = bytearray(open(path, "rb").read())
        assert u16(self.img, 0x0B) == SECTOR, "unexpected sector size"
        self.spc = self.img[0x0D]
        assert self.spc * SECTOR == CLUSTER, "unexpected cluster size"
        self.mft_lcn = u64(self.img, 0x30)
        self.mftmirr_lcn = u64(self.img, 0x38)
        self.clusters = (u64(self.img, 0x28) // self.spc)
        self.record_count = 0
        self.bitmap = bytearray()
        self._load()

    def raw_record(self, index):
        off = self.mft_lcn * CLUSTER + index * REC
        raw = bytearray(self.img[off:off + REC])
        if raw[:4] != b"FILE":
            return None
        apply_fixup(raw)
        return raw

    def put_record(self, index, raw):
        off = self.mft_lcn * CLUSTER + index * REC
        self.img[off:off + REC] = raw

    def _load(self):
        rec0 = self.raw_record(0)
        mft = self.data_attr(rec0)
        self.record_count = mft["data_size"] // REC
        self.mft = mft
        bmp = self.data_attr(self.raw_record(6))
        buf = bytearray()
        for length, lcn in bmp["runs"]:
            if lcn is None:
                buf += b"\x00" * (length * CLUSTER)
            else:
                buf += self.img[lcn * CLUSTER:(lcn + length) * CLUSTER]
        self.bitmap = bytearray(buf[:(self.clusters + 7) // 8])

    def data_attr(self, rec):
        return [a for a in parse_attrs(rec) if a["type"] == AT_DATA and a["name"] == ""][0]

    def is_free(self, c):
        return not (self.bitmap[c // 8] >> (c % 8)) & 1

    def take(self, n):
        """Reserve n clusters that are free right now, marking them used."""
        c = 0
        while c + n <= self.clusters:
            if all(self.is_free(c + i) for i in range(n)):
                for i in range(n):
                    self.bitmap[(c + i) // 8] |= 1 << ((c + i) % 8)
                return c
            c += 1
        raise SystemExit("no run of %d free clusters left" % n)

    def save(self):
        open(self.path, "wb").write(bytes(self.img))


def resident_attr(atype, value, attr_id, name=""):
    name_utf16 = name.encode("utf-16-le")
    name_off = 0x18 if name else 0
    val_off = 0x18 + len(name_utf16)
    val_off = (val_off + 7) & ~7
    total = (val_off + len(value) + 7) & ~7
    b = bytearray(total)
    struct.pack_into("<IIBBHHH", b, 0, atype, total, 0, len(name), name_off, 0, attr_id)
    struct.pack_into("<IHB", b, 0x10, len(value), val_off, 0)
    if name:
        b[name_off:name_off + len(name_utf16)] = name_utf16
    b[val_off:val_off + len(value)] = value
    return bytes(b)


def nonresident_attr(atype, runs, data_size, attr_id, flags=0, comp_unit=0):
    mp = encode_runs(runs)
    run_off = 0x40 if flags & FLAG_COMPRESSED else 0x38
    clusters = sum(length for length, _ in runs)
    total = (run_off + len(mp) + 7) & ~7
    b = bytearray(total)
    struct.pack_into("<IIBBHHH", b, 0, atype, total, 1, 0, 0, flags, attr_id)
    struct.pack_into("<qqHHI", b, 0x10, 0, clusters - 1, run_off, comp_unit, 0)
    struct.pack_into("<QQQ", b, 0x28, clusters * CLUSTER, data_size, data_size)
    if flags & FLAG_COMPRESSED:
        struct.pack_into("<Q", b, 0x40, 0)
    b[run_off:run_off + len(mp)] = mp
    return bytes(b)


def si_value(created):
    b = bytearray(72)
    struct.pack_into("<QQQQ", b, 0, created, created, created, created)
    struct.pack_into("<I", b, 0x20, 0x20)
    return bytes(b)


def fn_value(parent_index, parent_seq, name, real_size, created):
    nb = name.encode("utf-16-le")
    b = bytearray(0x42 + len(nb))
    struct.pack_into("<Q", b, 0, (parent_seq << 48) | parent_index)
    struct.pack_into("<QQQQ", b, 0x08, created, created, created, created)
    struct.pack_into("<QQ", b, 0x28, real_size, real_size)
    struct.pack_into("<I", b, 0x38, 0x20)
    b[0x40] = len(name)
    b[0x41] = 1
    b[0x42:] = nb
    return bytes(b)


def build_record(index, sequence, is_dir, attrs):
    body = bytearray()
    for a in attrs:
        body += a
    body += struct.pack("<II", AT_END, 0)
    first = 0x38
    used = first + len(body)
    if used > REC:
        raise SystemExit("record %d does not fit: %d bytes" % (index, used))
    rec = bytearray(REC)
    rec[0:4] = b"FILE"
    struct.pack_into("<HH", rec, 4, 0x30, 3)
    struct.pack_into("<Q", rec, 8, 0)
    struct.pack_into("<HHHH", rec, 0x10, sequence, 1, first, 0x02 if is_dir else 0)
    struct.pack_into("<III", rec, 0x18, used, REC, 0)
    struct.pack_into("<H", rec, 0x28, len(attrs))
    struct.pack_into("<I", rec, 0x2C, index)
    rec[first:first + len(body)] = body
    # The fixup: each sector's last two bytes are replaced by the update
    # sequence number, and the bytes they displace live in the array.
    usn = b"\x07\x00"
    orig = [bytes(rec[SECTOR - 2:SECTOR]), bytes(rec[2 * SECTOR - 2:2 * SECTOR])]
    rec[0x30:0x32] = usn
    rec[0x32:0x34] = orig[0]
    rec[0x34:0x36] = orig[1]
    rec[SECTOR - 2:SECTOR] = usn
    rec[2 * SECTOR - 2:2 * SECTOR] = usn
    return bytes(rec)


def payload(seed, n):
    """Deterministic bytes, so the fixture hashes the same on every build."""
    out = bytearray(n)
    x = seed & 0xFFFFFFFF
    for i in range(n):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out[i] = (x >> 16) & 0xFF
    return bytes(out)


def main():
    path = sys.argv[1]
    v = Volume(path)
    print("volume: %d clusters, %d MFT records" % (v.clusters, v.record_count))

    # ---- grow $MFT by two clusters so there are record slots to use --------
    grow = 2
    new_lcn = v.take(grow)
    runs = list(v.mft["runs"])
    if runs and runs[-1][1] is not None and runs[-1][1] + runs[-1][0] == new_lcn:
        runs[-1] = (runs[-1][0] + grow, runs[-1][1])
    else:
        runs.append((grow, new_lcn))
    records_after = v.record_count + grow * CLUSTER // REC
    rec0 = v.raw_record(0)
    seq0 = u16(rec0, 0x10)
    attrs0 = [a["raw"] for a in parse_attrs(rec0)]
    new_mft = nonresident_attr(AT_DATA, runs, records_after * REC, v.mft["attr_id"])
    out = []
    replaced = False
    for a in parse_attrs(rec0):
        if a["type"] == AT_DATA and a["name"] == "" and not replaced:
            out.append(new_mft)
            replaced = True
        else:
            out.append(a["raw"])
    rec0_new = build_record(0, seq0, False, out)
    v.put_record(0, rec0_new)
    # $MFTMirr holds record 0 as well; keep it in step so ntfsfix is quiet.
    off = v.mftmirr_lcn * CLUSTER
    v.img[off:off + REC] = rec0_new
    for i in range(grow * CLUSTER):
        v.img[new_lcn * CLUSTER + i] = 0
    # The bitmap now really is different: those clusters belong to $MFT.
    bmp = v.data_attr(v.raw_record(6))
    written = 0
    for length, lcn in bmp["runs"]:
        if written >= len(v.bitmap):
            break
        chunk = v.bitmap[written:written + length * CLUSTER]
        v.img[lcn * CLUSTER:lcn * CLUSTER + len(chunk)] = chunk
        written += len(chunk)
    print("MFT grown to %d records, new clusters at %d" % (records_after, new_lcn))

    # ---- slots -------------------------------------------------------------
    slots = []
    for i in range(FIRST_USER_RECORD, records_after):
        raw = v.img[v.mft_lcn * CLUSTER + i * REC:v.mft_lcn * CLUSTER + (i + 1) * REC]
        if raw[:4] != b"FILE" or u16(raw, 0x16) & 1 == 0:
            slots.append(i)
    if len(slots) < 7:
        raise SystemExit("not enough free record slots: %d" % len(slots))
    d_proj, d_year, f_plan, f_multi, f_sparse, f_packed, f_ads = slots[:7]

    # ---- the file shapes ---------------------------------------------------
    seq = 3  # every record below is a deleted record with this sequence
    t = 132000000000000000  # a fixed FILETIME, so builds are reproducible
    written = {}

    # multi-run: three separate runs of two clusters, with a gap between them.
    runs_multi = []
    body_multi = b""
    for length in (2, 2, 2):
        lcn = v.take(length)
        chunk = payload(7, length * CLUSTER)
        v.img[lcn * CLUSTER:(lcn + length) * CLUSTER] = chunk
        body_multi += chunk
        runs_multi.append((length, lcn))
        gap = lcn + length
        if gap < v.clusters:
            v.bitmap[gap // 8] |= 1 << (gap % 8)
    written["photo.bin"] = body_multi

    # sparse: two clusters, a two-cluster hole, two more clusters.
    c1 = v.take(2)
    c2 = v.take(2)
    head = payload(11, 2 * CLUSTER)
    tail = payload(13, 2 * CLUSTER)
    v.img[c1 * CLUSTER:(c1 + 2) * CLUSTER] = head
    v.img[c2 * CLUSTER:(c2 + 2) * CLUSTER] = tail
    runs_sparse = [(2, c1), (2, None), (2, c2)]
    written["sparse.img"] = head + b"\x00" * (2 * CLUSTER) + tail

    # compressed: flagged, with a compression unit; the decoder must refuse it.
    c3 = v.take(2)
    v.img[c3 * CLUSTER:(c3 + 2) * CLUSTER] = payload(17, 2 * CLUSTER)
    runs_packed = [(2, c3)]

    plan = payload(23, 180)
    secret = payload(29, 96)
    notes = b"alternate stream content, stored in the record\n"

    # ---- the records -------------------------------------------------------
    root_seq = u16(v.raw_record(5), 0x10)
    v.put_record(d_proj, build_record(d_proj, seq, True, [
        resident_attr(AT_SI, si_value(t), 0),
        resident_attr(AT_FN, fn_value(5, root_seq, "Projects", 0, t), 1)]))
    v.put_record(d_year, build_record(d_year, seq, True, [
        resident_attr(AT_SI, si_value(t), 0),
        resident_attr(AT_FN, fn_value(d_proj, seq, "2026", 0, t), 1)]))

    def file_record(index, name, extra, real_size):
        attrs = [resident_attr(AT_SI, si_value(t), 0),
                 resident_attr(AT_FN, fn_value(d_year, seq, name, real_size, t), 1)]
        attrs += extra
        return build_record(index, seq, False, attrs)

    v.put_record(f_plan, file_record(f_plan, "plan.md",
                                     [resident_attr(AT_DATA, plan, 2)], len(plan)))
    v.put_record(f_multi, file_record(f_multi, "photo.bin",
                                      [nonresident_attr(AT_DATA, runs_multi,
                                                        len(body_multi), 2)],
                                      len(body_multi)))
    v.put_record(f_sparse, file_record(f_sparse, "sparse.img",
                                       [nonresident_attr(AT_DATA, runs_sparse,
                                                         len(written["sparse.img"]), 2)],
                                       len(written["sparse.img"])))
    v.put_record(f_packed, file_record(f_packed, "packed.bin",
                                       [nonresident_attr(AT_DATA, runs_packed,
                                                         2 * CLUSTER, 2,
                                                         flags=FLAG_COMPRESSED,
                                                         comp_unit=4)],
                                       2 * CLUSTER))
    v.put_record(f_ads, file_record(f_ads, "secret.txt",
                                    [resident_attr(AT_DATA, secret, 2),
                                     resident_attr(AT_DATA, notes, 3, name="notes")],
                                    len(secret)))

    v.save()
    print("records: Projects=%d 2026=%d plan=%d multi=%d sparse=%d packed=%d ads=%d"
          % (d_proj, d_year, f_plan, f_multi, f_sparse, f_packed, f_ads))
    for name in ("photo.bin", "sparse.img"):
        body = written[name]
        print("%s %6d %s" % (hashlib.sha256(body).hexdigest(), len(body), name))
    print("%s %6d %s" % (hashlib.sha256(plan).hexdigest(), len(plan), "plan.md"))
    print("%s %6d %s" % (hashlib.sha256(secret).hexdigest(), len(secret), "secret.txt"))
    print("%s %6d %s" % (hashlib.sha256(notes).hexdigest(), len(notes), "secret.txt:notes"))


if __name__ == "__main__":
    main()
