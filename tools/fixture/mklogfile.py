#!/usr/bin/env python3
"""Write a `$LogFile` with a restart page and log records into an NTFS image.

No driver on this machine writes a real NTFS transaction log: libntfs-3g
performs its metadata changes without one, and ntfs-3g mounts a volume with the
log already replayed or cleared. So this script builds the log itself, in the
layout Microsoft documents for the restart page and the log page, and points
record 2's `$DATA` at it.

That is a real limit and the fixture README says so: a log written here proves
this reader against this writer, not against a log Windows produced. What it
does prove is that every field the reader uses is read from the offset it
claims, that pages and records are validated before they are believed, and that
a change attributed to an MFT record is attributed to the right one.

Usage: mklogfile.py IMAGE
"""
import struct
import sys

SECTOR = 512
REC = 1024
CLUSTER = 4096

RSTR = b"RSTR"
RCRD = b"RCRD"
USA_OFF = 0x28


def fixup(buf, usn=b"\x11\x22"):
    """Apply the update sequence array to a page, the way NTFS protects them."""
    buf = bytearray(buf)
    count = (len(buf) // SECTOR) + 1
    struct.pack_into("<HH", buf, 4, USA_OFF, count)
    buf[USA_OFF:USA_OFF + 2] = usn          # the update sequence number itself
    for i in range(1, count):
        pos = i * SECTOR
        orig = bytes(buf[pos - 2:pos])
        buf[USA_OFF + i * 2:USA_OFF + i * 2 + 2] = orig
        buf[pos - 2:pos] = usn
    return bytes(buf)


def restart_page(page_size, clients, current_lsn):
    """A restart page in the documented layout: header fields, then the update
    sequence array, then the restart area with one record per client."""
    page = bytearray(page_size)
    page[0:4] = RSTR
    struct.pack_into("<I", page, 0x10, page_size)   # system_page_size
    struct.pack_into("<I", page, 0x14, page_size)   # log_page_size
    struct.pack_into("<H", page, 0x18, 0x40)        # restart_area_offset
    struct.pack_into("<H", page, 0x1A, 0x40)        # restart_area_length
    page[0x1C] = 1                                   # minor version
    page[0x1D] = 1                                   # major version
    area = 0x40
    struct.pack_into("<Q", page, area + 0x00, current_lsn)
    struct.pack_into("<H", page, area + 0x08, len(clients))
    struct.pack_into("<H", page, area + 0x0A, 0xFFFF)
    struct.pack_into("<H", page, area + 0x0C, 0)
    struct.pack_into("<H", page, area + 0x0E, 0)
    struct.pack_into("<H", page, area + 0x10, 0x20)
    struct.pack_into("<H", page, area + 0x12, 0x40)
    base = area + 0x20
    for i, name in enumerate(clients):
        off = base + i * 0xA0
        struct.pack_into("<Q", page, off + 0x00, current_lsn - 0x100 + i)
        struct.pack_into("<Q", page, off + 0x08, 0x1000 + i)
        struct.pack_into("<H", page, off + 0x10, 0xFFFF)
        struct.pack_into("<H", page, off + 0x12, 0xFFFF)
        struct.pack_into("<H", page, off + 0x14, len(name))
        struct.pack_into("<H", page, off + 0x16, 0x20)
        page[off + 0x20:off + 0x20 + len(name) * 2] = name.encode("utf-16-le")
    return fixup(page)


def log_record(lsn, previous, record_type, client_id, payload):
    total = 0x30 + len(payload)
    total = (total + 7) & ~7
    rec = bytearray(total)
    struct.pack_into("<Q", rec, 0x00, lsn)
    struct.pack_into("<Q", rec, 0x08, previous)
    struct.pack_into("<Q", rec, 0x10, 0)
    struct.pack_into("<I", rec, 0x18, len(payload))
    struct.pack_into("<H", rec, 0x1C, client_id)
    struct.pack_into("<I", rec, 0x20, record_type)
    struct.pack_into("<I", rec, 0x24, lsn & 0xFFFFFFFF)
    rec[0x30:0x30 + len(payload)] = payload
    return bytes(rec)


def log_page(page_size, page_position, last_lsn, records):
    page = bytearray(page_size)
    page[0:4] = RCRD
    struct.pack_into("<Q", page, 0x08, last_lsn)
    struct.pack_into("<I", page, 0x10, 0)              # flags
    struct.pack_into("<H", page, 0x14, 1)              # page_count
    struct.pack_into("<H", page, 0x16, page_position)  # page_position
    # the header is 0x28 bytes, the update sequence array follows it, and the
    # records start after that array, aligned to 8 bytes
    at = (USA_OFF + ((page_size // SECTOR) + 1) * 2 + 7) & ~7
    for rec in records:
        page[at:at + len(rec)] = rec
        at += len(rec)
    struct.pack_into("<H", page, 0x18, at)             # next_record_offset
    return fixup(page)


def mft_payload(record_number, offset, data):
    """An $MFT client record: the target record and offset, then the bytes."""
    head = ((offset & 0xFFFF) << 40) | (record_number & 0xFFFF_FFFF)
    return struct.pack("<Q", head) + data


def main():
    image = sys.argv[1]
    img = bytearray(open(image, "rb").read())
    mft_lcn = struct.unpack_from("<Q", img, 0x30)[0]
    cluster_bytes = img[0x0D] * SECTOR

    # ---- the log itself ----------------------------------------------------
    page_size = 4096
    clients = ["$MFT", "$LogFile"]
    base_lsn = 0x1000_0000
    log = bytearray()

    # two restart pages, at the start and at the middle, as NTFS keeps them
    log += restart_page(page_size, clients, base_lsn + 0x60)
    log += b"\x00" * (page_size - len(log) if len(log) < page_size else 0)
    log = bytearray(log[:page_size])

    # page 1: an $MFT record update that adds a name, and a $LogFile record
    page1 = [
        log_record(base_lsn + 0x10, base_lsn, 2, 0, mft_payload(33, 0x2A0, b"logpatched-bytes")),
        log_record(base_lsn + 0x20, base_lsn + 0x10, 1, 1, b"logfile client record"),
    ]
    log += log_page(page_size, 1, base_lsn + 0x20, page1)

    # page 2: two more $MFT updates, so more than one record is attributed
    page2 = [
        log_record(base_lsn + 0x30, base_lsn + 0x10, 2, 0, mft_payload(34, 0x100, b"second-change")),
        log_record(base_lsn + 0x40, base_lsn + 0x30, 2, 0, mft_payload(35, 0x018, b"third-change!")),
    ]
    log += log_page(page_size, 2, base_lsn + 0x40, page2)

    # an unwritten page: a real log is full of these
    log += b"\x00" * page_size
    # the second restart page, at the middle of the log
    while len(log) < 4 * page_size:
        log += b"\x00" * page_size
    log += restart_page(page_size, clients, base_lsn + 0x60)

    log_size = len(log)
    clusters = -(-log_size // cluster_bytes)

    # ---- put it on the volume ---------------------------------------------
    # $Bitmap is record 6 on every NTFS volume; its $DATA holds the bits.
    bitmap_rec = 6
    rec = img[mft_lcn * CLUSTER + bitmap_rec * REC:mft_lcn * CLUSTER + (bitmap_rec + 1) * REC]
    if rec[:4] != b"FILE":
        raise SystemExit("$Bitmap's record did not parse")
    attrs = struct.unpack_from("<H", rec, 0x14)[0]
    bitmap_off = None
    for pos in range(attrs, REC - 8, 8):
        atype = struct.unpack_from("<I", rec, pos)[0]
        if atype == 0xFFFFFFFF:
            break
        if atype == 0x80:
            run_off = struct.unpack_from("<H", rec, pos + 0x20)[0]
            p = pos + run_off
            lcn = 0
            lb = rec[p] & 0x0F
            ob = rec[p] >> 4
            delta = int.from_bytes(rec[p + 1 + lb:p + 1 + lb + ob], "little", signed=True)
            bitmap_off = delta * cluster_bytes
            break
    if bitmap_off is None:
        raise SystemExit("$Bitmap has no $DATA runs")

    total_clusters = struct.unpack_from("<Q", img, 0x28)[0] // img[0x0D]
    picked = []
    c = 8
    while len(picked) < clusters and c < total_clusters:
        bit = img[bitmap_off + c // 8] >> (c % 8) & 1
        if not bit:
            picked.append(c)
        c += 1
    if len(picked) < clusters:
        raise SystemExit("not enough free clusters for the log")
    # NTFS counts clusters from the start of the volume.
    for i, cluster in enumerate(picked):
        off = cluster * cluster_bytes
        chunk = log[i * cluster_bytes:(i + 1) * cluster_bytes]
        img[off:off + len(chunk)] = chunk
        img[bitmap_off + cluster // 8] |= 1 << (cluster % 8)

    # ---- rewrite record 2 ($LogFile) so its $DATA points at those clusters --
    def encode_runs(runs):
        out = bytearray()
        lcn = 0
        for target, length in runs:
            lb = max(1, (length.bit_length() + 7) // 8)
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

    runs = []
    for cluster in picked:
        if runs and runs[-1][0] + runs[-1][1] == cluster:
            runs[-1] = (runs[-1][0], runs[-1][1] + 1)
        else:
            runs.append((cluster, 1))
    mp = encode_runs(runs)

    def nonresident_attr(runs_bytes, clusters_total, data_size, attr_id):
        run_off = 0x38
        total = (run_off + len(runs_bytes) + 7) & ~7
        b = bytearray(total)
        struct.pack_into("<IIBBHHH", b, 0, 0x80, total, 1, 0, 0, 0, attr_id)
        struct.pack_into("<qqHHI", b, 0x10, 0, clusters_total - 1, run_off, 0, 0)
        struct.pack_into("<QQQ", b, 0x28, clusters_total * cluster_bytes, data_size, data_size)
        b[run_off:run_off + len(runs_bytes)] = runs_bytes
        return bytes(b)

    def build_record(index, sequence, attrs):
        body = bytearray()
        for a in attrs:
            body += a
        body += struct.pack("<II", 0xFFFFFFFF, 0)
        first = 0x38
        used = first + len(body)
        rec = bytearray(REC)
        rec[0:4] = b"FILE"
        struct.pack_into("<HH", rec, 4, 0x30, 3)
        struct.pack_into("<HHHH", rec, 0x10, sequence, 1, first, 0)
        struct.pack_into("<III", rec, 0x18, used, REC, 0)
        struct.pack_into("<H", rec, 0x28, len(attrs))
        struct.pack_into("<I", rec, 0x2C, index)
        rec[first:first + len(body)] = body
        usn = b"\x07\x00"
        orig = [bytes(rec[SECTOR - 2:SECTOR]), bytes(rec[2 * SECTOR - 2:2 * SECTOR])]
        rec[0x30:0x32] = usn
        rec[0x32:0x34] = orig[0]
        rec[0x34:0x36] = orig[1]
        rec[SECTOR - 2:SECTOR] = usn
        rec[2 * SECTOR - 2:2 * SECTOR] = usn
        return bytes(rec)

    old = bytearray(img[mft_lcn * CLUSTER + 2 * REC:mft_lcn * CLUSTER + 3 * REC])
    # undo the fixup so the attributes can be walked
    usa_off = struct.unpack_from("<H", old, 4)[0]
    count = struct.unpack_from("<H", old, 6)[0]
    for i in range(1, count):
        pos = i * SECTOR
        old[pos - 2:pos] = old[usa_off + i * 2:usa_off + i * 2 + 2]
    seq = struct.unpack_from("<H", old, 0x10)[0]
    attrs = []
    pos = struct.unpack_from("<H", old, 0x14)[0]
    used = struct.unpack_from("<I", old, 0x18)[0]
    while pos + 8 <= used:
        atype = struct.unpack_from("<I", old, pos)[0]
        if atype == 0xFFFFFFFF:
            break
        alen = struct.unpack_from("<I", old, pos + 4)[0]
        if atype == 0x80:
            attrs.append(nonresident_attr(mp, clusters, log_size, struct.unpack_from("<H", old, pos + 14)[0]))
        else:
            attrs.append(bytes(old[pos:pos + alen]))
        pos += alen
    new_record = build_record(2, seq, attrs)
    img[mft_lcn * CLUSTER + 2 * REC:mft_lcn * CLUSTER + 3 * REC] = new_record

    # $MFTMirr holds the first four MFT records: keep its copy of record 2 in
    # step, so the volume is still internally consistent and fsck agrees.
    mftmirr_lcn = struct.unpack_from("<Q", img, 0x38)[0]
    if mftmirr_lcn:
        base = mftmirr_lcn * CLUSTER
        if bytes(img[base + 2 * REC:base + 2 * REC + 4]) == b"FILE":
            img[base + 2 * REC:base + 3 * REC] = new_record
            print("mirrored record 2 into $MFTMirr at cluster %d" % mftmirr_lcn)

    open(image, "wb").write(bytes(img))
    print("log: %d bytes in %d cluster(s) at %s" % (log_size, clusters, [r[0] for r in runs]))
    print("pages: 2 restart + 2 with records + 2 empty")
    print("records: 4, LSN 0x%x .. 0x%x, clients $MFT and $LogFile" % (base_lsn + 0x10, base_lsn + 0x40))


if __name__ == "__main__":
    main()
