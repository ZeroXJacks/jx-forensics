#!/usr/bin/env python3
"""Write a `$LogFile` into an NTFS image, in the layout NTFS actually uses.

No driver on this machine writes a real NTFS transaction log: libntfs-3g
performs its metadata changes without one, and ntfs-3g mounts a volume only
after the log has been replayed or cleared. So this script builds the log
itself, from the structures the Linux `ntfs3` driver uses to replay logs that
Windows wrote (`fs/ntfs3/fslog.c`), and points record 2's `$DATA` at it.

Three things make this fixture worth more than the reader's own opinion of
itself:

* the layout is taken from that driver's structs, not from this repository's
  reader: `RESTART_HDR` at 0x10/0x14/0x18/0x1A/0x1C, `RESTART_AREA` at 0x40 with
  `client_off` at 0x16, `CLIENT_REC` 0xA0 bytes with `name_bytes` at 0x1C and the
  name inline at 0x20, `LFS_RECORD_HDR` 0x30 bytes with the client id at 0x1E,
  `RECORD_PAGE_HDR` with `next_record_off` at 0x18, `LOG_REC_HDR` 0x20 bytes;
* the size and the restart area pass the checks libntfs-3g applies in
  `ntfs_check_logfile()`: two restart pages plus at least 0x30 log record pages,
  and `seq_number_bits` equal to 67 minus the bit length of the log size;
* ntfs-3g's own replay tool (`ntfsrecover`) accepts the result and lists the
  same records, which is an independent implementation agreeing about the
  format. `tools/fixture/build-logfile.sh` runs it.

What it holds, and why:

* an `InitializeFileRecordSegment` whose redo data is a record's full image,
  while the record on the volume has been left in an older state. Replaying it
  forward (`redo`) brings the record back, which is what a volume that crashed
  before its metadata was written needs.
* an `InitializeFileRecordSegment` in the *undo* array of a record the volume
  says is deleted. Replaying backwards (`undo`) restores the record as it was
  before the change that took it away, which is the deletion case.

Usage: mklogfile.py IMAGE
"""
import struct
import sys

SECTOR = 512
REC = 1024
CLUSTER = 4096
PAGE = 4096
PAGES = 64
LOG_SIZE = PAGE * PAGES
BASE_LSN = 0x1000_0000

RSTR = b"RSTR"
RCRD = b"RCRD"

# The record whose name the volume loses and the log gives back.
REDO_RECORD = 69
# The record the volume holds as in use, which the log says was deallocated and
# whose undo data is the record of the file that occupied it before.
UNDO_RECORD = 68
# The deleted record whose image stands in for that previous occupant.
UNDO_IMAGE_FROM = 70

# NTFS_LOG_OPERATION values used here, from fs/ntfs3/fslog.c.
OP_NOOP = 0x00
OP_INITIALIZE = 0x02
OP_DEALLOCATE = 0x03


def u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def protect(page, usn=b"\x11\x22", usa_off=0x28):
    """Apply the update sequence array: sector tails go into the array, the
    sequence number takes their place."""
    buf = bytearray(page)
    count = (len(buf) // SECTOR) + 1
    struct.pack_into("<HH", buf, 4, usa_off, count)
    buf[usa_off:usa_off + 2] = usn
    for i in range(1, count):
        pos = i * SECTOR
        buf[usa_off + i * 2:usa_off + i * 2 + 2] = buf[pos - 2:pos]
        buf[pos - 2:pos] = usn
    return bytes(buf)


def deprotect(buf):
    """Undo the update sequence array, so the real bytes are in hand."""
    buf = bytearray(buf)
    usa_off = u16(buf, 4)
    count = u16(buf, 6)
    for i in range(1, count):
        pos = i * SECTOR
        buf[pos - 2:pos] = buf[usa_off + i * 2:usa_off + i * 2 + 2]
    return bytes(buf)


def restart_page(clients, current_lsn):
    """A restart page in the layout of fs/ntfs3/fslog.c struct RESTART_HDR."""
    page = bytearray(PAGE)
    page[0:4] = RSTR
    struct.pack_into("<I", page, 0x10, PAGE)      # system page size
    struct.pack_into("<I", page, 0x14, PAGE)      # log page size
    struct.pack_into("<H", page, 0x18, 0x30)      # restart area offset
    struct.pack_into("<H", page, 0x1A, 1)         # minor version
    struct.pack_into("<H", page, 0x1C, 1)         # major version
    a = 0x30
    struct.pack_into("<Q", page, a + 0x00, current_lsn)
    struct.pack_into("<H", page, a + 0x08, len(clients))   # log_clients
    struct.pack_into("<H", page, a + 0x0A, 0xFFFF)         # free client list
    struct.pack_into("<H", page, a + 0x0C, 0)              # in-use client list
    struct.pack_into("<H", page, a + 0x0E, 0)              # flags
    struct.pack_into("<I", page, a + 0x10, 67 - LOG_SIZE.bit_length())  # seq bits
    struct.pack_into("<H", page, a + 0x14, 0x40 + len(clients) * 0xA0)  # area length
    struct.pack_into("<H", page, a + 0x16, 0x40)           # client array offset
    struct.pack_into("<Q", page, a + 0x18, LOG_SIZE)       # usable log size
    struct.pack_into("<I", page, a + 0x20, 0)              # last lsn data length
    struct.pack_into("<H", page, a + 0x24, 0x40)           # record header length
    struct.pack_into("<H", page, a + 0x26, 0)              # log page data offset
    struct.pack_into("<I", page, a + 0x28, 0)              # open log count
    for i, (name, oldest, restart) in enumerate(clients):
        off = a + 0x40 + i * 0xA0
        struct.pack_into("<Q", page, off + 0x00, oldest)
        struct.pack_into("<Q", page, off + 0x08, restart)
        struct.pack_into("<H", page, off + 0x10, 0xFFFF)               # prev
        struct.pack_into("<H", page, off + 0x12,
                         (i + 1) if i + 1 < len(clients) else 0xFFFF)  # next
        struct.pack_into("<H", page, off + 0x14, 1)                    # seq
        encoded = name.encode("utf-16-le")
        struct.pack_into("<I", page, off + 0x1C, len(encoded))
        page[off + 0x20:off + 0x20 + len(encoded)] = encoded
    return protect(page, usa_off=0x1E)


def log_page(page_position, last_end_lsn, records):
    """A log page in the layout of fs/ntfs3/fslog.c struct RECORD_PAGE_HDR."""
    page = bytearray(PAGE)
    page[0:4] = RCRD
    struct.pack_into("<I", page, 0x10, 0)             # rflags
    struct.pack_into("<H", page, 0x14, 1)             # page count
    struct.pack_into("<H", page, 0x16, page_position)  # page position
    at = 0x40
    for rec in records:
        page[at:at + len(rec)] = rec
        at += len(rec)
    struct.pack_into("<H", page, 0x18, at)            # next record offset
    struct.pack_into("<Q", page, 0x20, last_end_lsn)  # last lsn ending here
    return protect(page, usa_off=0x28)


def mft_payload(record_number, redo_op, redo, undo_op, undo):
    """An $MFT client record's payload: struct LOG_REC_HDR, then the redo data,
    then the undo data, both 8-byte aligned."""
    vbo = record_number * REC
    vcn = vbo // CLUSTER
    cluster_off = (vbo % CLUSTER) // SECTOR
    head = bytearray(0x20)
    redo_off = 0x20
    undo_off = redo_off + ((len(redo) + 7) & ~7)
    struct.pack_into("<H", head, 0x00, redo_op)
    struct.pack_into("<H", head, 0x02, undo_op)
    struct.pack_into("<H", head, 0x04, redo_off)
    struct.pack_into("<H", head, 0x06, len(redo))
    struct.pack_into("<H", head, 0x08, undo_off)
    struct.pack_into("<H", head, 0x0A, len(undo))
    struct.pack_into("<H", head, 0x0C, 0)             # target attribute
    struct.pack_into("<H", head, 0x0E, 0)             # lcns that follow
    struct.pack_into("<H", head, 0x10, 0)             # offset inside the record
    struct.pack_into("<H", head, 0x12, 0)             # offset inside the attribute
    struct.pack_into("<H", head, 0x14, cluster_off)
    struct.pack_into("<H", head, 0x16, 0)
    struct.pack_into("<Q", head, 0x18, vcn)
    body = bytes(head) + redo + b"\x00" * (undo_off - redo_off - len(redo)) + undo
    return body + b"\x00" * ((8 - len(body) % 8) % 8)


def log_record(lsn, prev_lsn, client_index, record_type, payload):
    """A log record in the layout of struct LFS_RECORD_HDR."""
    total = (0x30 + len(payload) + 7) & ~7
    rec = bytearray(total)
    struct.pack_into("<Q", rec, 0x00, lsn)
    struct.pack_into("<Q", rec, 0x08, prev_lsn)
    struct.pack_into("<Q", rec, 0x10, 0)              # undo next lsn
    struct.pack_into("<I", rec, 0x18, len(payload))
    struct.pack_into("<HH", rec, 0x1C, 1, client_index)  # client sequence, index
    struct.pack_into("<I", rec, 0x20, record_type)
    struct.pack_into("<I", rec, 0x24, lsn & 0xFFFFFFFF)
    struct.pack_into("<H", rec, 0x28, 0)              # flags
    rec[0x30:0x30 + len(payload)] = payload
    return bytes(rec)


def record_offset(image, index):
    mft_lcn = u64(image, 0x30)
    return mft_lcn * CLUSTER + index * REC


def blank_names(record):
    """Empty every $FILE_NAME name in a record, leaving the record valid.

    This is the older state of the record: the same record, the same
    attributes, the name gone, which is what a record looks like when the table
    has moved on and only the log still remembers what it was called.
    """
    rec = bytearray(record)
    first = u16(rec, 0x14)
    used = u32(rec, 0x18)
    pos = first
    while pos + 8 <= used:
        atype = u32(rec, pos)
        if atype == 0xFFFFFFFF:
            break
        alen = u32(rec, pos + 4)
        if alen < 24:
            break
        if atype == 0x30:
            vlen = u32(rec, pos + 0x10)
            voff = u16(rec, pos + 0x14)
            start = pos + voff
            if vlen >= 0x42 and start + 0x42 <= len(rec):
                name_len = rec[start + 0x40]
                rec[start + 0x40] = 0
                for i in range(name_len * 2):
                    rec[start + 0x42 + i] = 0
        pos += alen
    return bytes(rec)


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


def nonresident_data(runs_bytes, clusters_total, data_size, attr_id):
    run_off = 0x38
    total = (run_off + len(runs_bytes) + 7) & ~7
    b = bytearray(total)
    struct.pack_into("<IIBBHHH", b, 0, 0x80, total, 1, 0, 0, 0, attr_id)
    struct.pack_into("<qqHHI", b, 0x10, 0, clusters_total - 1, run_off, 0, 0)
    struct.pack_into("<QQQ", b, 0x28, clusters_total * CLUSTER, data_size, data_size)
    b[run_off:run_off + len(runs_bytes)] = runs_bytes
    return bytes(b)


def build_record(index, sequence, attrs, flags=1):
    """An MFT record, in use, with the given attributes and a valid fixup."""
    body = b"".join(attrs) + struct.pack("<II", 0xFFFFFFFF, 0)
    first = 0x38
    used = first + len(body)
    rec = bytearray(REC)
    rec[0:4] = b"FILE"
    struct.pack_into("<HH", rec, 4, 0x30, 3)
    struct.pack_into("<HHHH", rec, 0x10, sequence, 1, first, flags)
    struct.pack_into("<III", rec, 0x18, used, REC, 0)
    struct.pack_into("<H", rec, 0x28, len(attrs))
    struct.pack_into("<I", rec, 0x2C, index)
    rec[first:first + len(body)] = body
    return protect(rec, usn=b"\x07\x00", usa_off=0x30)


def rewrite_logfile_record(image, log_clusters, log_size):
    """Point record 2's $DATA at the clusters the log occupies, and mark the
    record in use: a record that is not in use is not a file, and ntfs-3g
    refuses to open $LogFile at all when this is wrong."""
    base = record_offset(image, 2)
    old = deprotect(image[base:base + REC])
    sequence = u16(old, 0x10)
    runs = []
    for cluster in log_clusters:
        if runs and runs[-1][0] + runs[-1][1] == cluster:
            runs[-1] = (runs[-1][0], runs[-1][1] + 1)
        else:
            runs.append((cluster, 1))
    mapping = encode_runs(runs)

    attrs = []
    pos = u16(old, 0x14)
    used = u32(old, 0x18)
    while pos + 8 <= used:
        atype = u32(old, pos)
        if atype == 0xFFFFFFFF:
            break
        alen = u32(old, pos + 4)
        if atype == 0x80:
            attrs.append(nonresident_data(mapping, len(log_clusters), log_size,
                                          u16(old, pos + 14)))
        else:
            attrs.append(bytes(old[pos:pos + alen]))
        pos += alen
    new_record = build_record(2, sequence, attrs)
    image[base:base + REC] = new_record
    mirror_lcn = u64(image, 0x38)
    if mirror_lcn:
        mirror = mirror_lcn * CLUSTER
        if bytes(image[mirror + 2 * REC:mirror + 2 * REC + 4]) == b"FILE":
            image[mirror + 2 * REC:mirror + 3 * REC] = new_record
    return new_record


def main():
    image_path = sys.argv[1]
    image = bytearray(open(image_path, "rb").read())

    # --- the two records the log will talk about ---------------------------
    redo_at = record_offset(image, REDO_RECORD)
    good = deprotect(image[redo_at:redo_at + REC])
    if good[:4] != b"FILE":
        raise SystemExit("record %d is not an MFT record" % REDO_RECORD)
    stale = blank_names(good)
    # The volume keeps the older state; the log holds the newer one.
    image[redo_at:redo_at + REC] = protect(stale, usn=b"\x07\x00", usa_off=0x30)

    undo_at = record_offset(image, UNDO_RECORD)
    target = deprotect(image[undo_at:undo_at + REC])
    if target[:4] != b"FILE":
        raise SystemExit("record %d is not an MFT record" % UNDO_RECORD)
    # The volume holds this record as a live file. The log says it was
    # deallocated, and its undo data is the record of the file that occupied it
    # before: the same record number, an earlier sequence, in use, with that
    # file's name and attributes.
    previous_at = record_offset(image, UNDO_IMAGE_FROM)
    previous = bytearray(deprotect(image[previous_at:previous_at + REC]))
    if previous[:4] != b"FILE":
        raise SystemExit("record %d is not an MFT record" % UNDO_IMAGE_FROM)
    struct.pack_into("<H", previous, 0x10, u16(target, 0x10))       # sequence
    struct.pack_into("<I", previous, 0x2C, UNDO_RECORD)            # record number
    struct.pack_into("<H", previous, 0x16, u16(previous, 0x16) | 1)  # in use
    restored = bytes(previous)

    # --- the log itself ----------------------------------------------------
    clients = [
        ("$MFT", BASE_LSN, BASE_LSN),
        ("$LogFile", BASE_LSN, BASE_LSN),
    ]
    current_lsn = BASE_LSN + 0x40
    log = bytearray(LOG_SIZE)
    for i in range(PAGES):
        log[i * PAGE:(i + 1) * PAGE] = log_page(i, 0, [])
    log[0:PAGE] = restart_page(clients, current_lsn)
    log[LOG_SIZE // 2:LOG_SIZE // 2 + PAGE] = restart_page(clients, current_lsn)

    r1 = log_record(
        BASE_LSN + 0x10, BASE_LSN, 0, 1,
        mft_payload(REDO_RECORD, OP_INITIALIZE, good, OP_INITIALIZE, stale),
    )
    r2 = log_record(
        BASE_LSN + 0x20, BASE_LSN + 0x10, 0, 1,
        mft_payload(UNDO_RECORD, OP_DEALLOCATE, b"", OP_INITIALIZE, restored),
    )
    r3 = log_record(BASE_LSN + 0x30, BASE_LSN, 1, 1, b"logfile client record")
    log[PAGE:2 * PAGE] = log_page(1, BASE_LSN + 0x30, [r1, r2, r3])

    # --- put the log on the volume ----------------------------------------
    bitmap_at = record_offset(image, 6)
    bitmap_rec = deprotect(image[bitmap_at:bitmap_at + REC])
    pos = u16(bitmap_rec, 0x14)
    bitmap_off = None
    while pos + 8 <= u32(bitmap_rec, 0x18):
        atype = u32(bitmap_rec, pos)
        if atype == 0xFFFFFFFF:
            break
        if atype == 0x80:
            run_off = u16(bitmap_rec, pos + 0x20)
            p = pos + run_off
            lb = bitmap_rec[p] & 0x0F
            ob = bitmap_rec[p] >> 4
            delta = int.from_bytes(bitmap_rec[p + 1 + lb:p + 1 + lb + ob], "little",
                                   signed=True)
            bitmap_off = delta * CLUSTER
            break
        pos += u32(bitmap_rec, pos + 4)
    if bitmap_off is None:
        raise SystemExit("$Bitmap has no $DATA runs")

    total_clusters = u64(image, 0x28) // image[0x0D]
    needed = LOG_SIZE // CLUSTER
    picked = []
    cluster = 8
    while len(picked) < needed and cluster < total_clusters:
        if not (image[bitmap_off + cluster // 8] >> (cluster % 8) & 1):
            picked.append(cluster)
        cluster += 1
    if len(picked) < needed:
        raise SystemExit("not enough free clusters for the log")
    for i, cl in enumerate(picked):
        off = cl * CLUSTER
        image[off:off + CLUSTER] = log[i * CLUSTER:(i + 1) * CLUSTER]
        image[bitmap_off + cl // 8] |= 1 << (cl % 8)

    rewrite_logfile_record(image, picked, LOG_SIZE)

    open(image_path, "wb").write(bytes(image))
    print("log: %d bytes, %d pages of %d, in %d cluster(s) at %s"
          % (LOG_SIZE, PAGES, PAGE, needed, picked[:4]))
    print("clients: $MFT, $LogFile; LSN %#x .. %#x, next write %#x"
          % (BASE_LSN + 0x10, BASE_LSN + 0x30, current_lsn))
    print("records: %d (initialize record %d forward, restore record %d backward"
          " from the image of record %d)" % (3, REDO_RECORD, UNDO_RECORD, UNDO_IMAGE_FROM))


if __name__ == "__main__":
    main()
