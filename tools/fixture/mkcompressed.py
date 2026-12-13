#!/usr/bin/env python3
"""Add a deleted NTFS file whose stream is really compressed to an NTFS image.

`mkntfs` makes a valid volume and libntfs-3g can write to it, but neither can
compress: LZNT1 is a Windows implementation, and the one attempt recorded in
`docs/compression-notes.md` produced a file that was never compressed at all
while carrying the compressed flag. So this script writes the record and the
compression units itself.

The compressed bytes come from the `lznt1` Python package (you0708/lznt1,
Apache-2.0), which implements the same Microsoft format on its own. That is the
point: a decoder proved only against streams of its own making proves nothing,
so the stream in this image was written by an implementation that shares no code
with the Rust one. What it does not prove is that Windows writes the same shape,
and `tests/fixtures/README.md` says so; the Windows CI test is the one that
covers a stream Windows compressed itself.

Layout: the file is `UNITS * 65536` bytes of plaintext (a compression unit of 16
clusters of 4096 bytes), each unit compressed separately, its clusters written
and the rest of the unit left sparse, which is how NTFS stores a compressed
stream.

Usage: mkcompressed.py IMAGE OUT_MANIFEST.json
"""
import hashlib
import json
import struct
import sys

import lznt1

from mkcoverage import (
    AT_DATA,
    nonresident_attr,
    parse_attrs,
    AT_FN,
    AT_SI,
    CLUSTER,
    FIRST_USER_RECORD,
    FLAG_COMPRESSED,
    REC,
    Volume,
    build_record,
    encode_runs,
    fn_value,
    resident_attr,
    si_value,
    u16,
    u64,
)

UNIT_CLUSTERS = 16  # 2^4, the compression unit Windows writes
UNIT_BYTES = UNIT_CLUSTERS * CLUSTER
NAME = "compressed-report.txt"



def grow_mft(v, clusters):
    """Give $MFT room for more records, the way mkcoverage.py does."""
    new_lcn = v.take(clusters)
    runs = list(v.mft["runs"])
    if runs and runs[-1][1] is not None and runs[-1][1] + runs[-1][0] == new_lcn:
        runs[-1] = (runs[-1][0] + clusters, runs[-1][1])
    else:
        runs.append((clusters, new_lcn))
    records_after = v.record_count + clusters * CLUSTER // REC
    rec0 = v.raw_record(0)
    seq0 = u16(rec0, 0x10)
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
    off = v.mftmirr_lcn * CLUSTER
    v.img[off:off + REC] = rec0_new
    for i in range(clusters * CLUSTER):
        v.img[new_lcn * CLUSTER + i] = 0
    bmp = v.data_attr(v.raw_record(6))
    written = 0
    for length, lcn in bmp["runs"]:
        if written >= len(v.bitmap):
            break
        chunk = v.bitmap[written:written + length * CLUSTER]
        v.img[lcn * CLUSTER:lcn * CLUSTER + len(chunk)] = chunk
        written += len(chunk)
    print("MFT grown to %d records, new clusters at %d" % (records_after, new_lcn))
    return records_after


def plaintext():
    """Compressible, deterministic, and more than one compression unit."""
    out = bytearray()
    for i in range(1400):
        out += b"report line %04d: the quick brown fox jumps over the lazy dog\n" % i
    return bytes(out)


def compressed_attr(runs, data_size, attr_id):
    """A non-resident $DATA carrying the compressed flag and a unit size."""
    mp = encode_runs(runs)
    run_off = 0x40
    clusters = sum(length for length, _ in runs)
    allocated = sum(length for length, target in runs if target is not None)
    total = (run_off + len(mp) + 7) & ~7
    b = bytearray(total)
    struct.pack_into("<IIBBHHH", b, 0, AT_DATA, total, 1, 0, 0, FLAG_COMPRESSED, attr_id)
    struct.pack_into("<qqHHI", b, 0x10, 0, clusters - 1, run_off, 4, 0)
    struct.pack_into("<QQQ", b, 0x28, allocated * CLUSTER, data_size, data_size)
    struct.pack_into("<Q", b, 0x40, allocated * CLUSTER)
    b[run_off:run_off + len(mp)] = mp
    return bytes(b)


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__.strip())
    path, manifest_path = sys.argv[1], sys.argv[2]
    v = Volume(path)
    print("volume: %d clusters, %d MFT records" % (v.clusters, v.record_count))

    records = v.record_count
    if not any(v.img[v.mft_lcn * CLUSTER + i * REC:v.mft_lcn * CLUSTER + i * REC + 4] != b"FILE"
               for i in range(FIRST_USER_RECORD, records)):
        records = grow_mft(v, 1)

    slots = []
    for i in range(FIRST_USER_RECORD, records):
        raw = v.img[v.mft_lcn * CLUSTER + i * REC:v.mft_lcn * CLUSTER + (i + 1) * REC]
        if raw[:4] != b"FILE" or u16(raw, 0x16) & 1 == 0:
            slots.append(i)
    if not slots:
        raise SystemExit("no free record slot")

    body = plaintext()
    runs = []
    units = 0
    at = 0
    while at < len(body):
        chunk = body[at:at + UNIT_BYTES]
        packed = lznt1.compress(chunk)
        if lznt1.decompress(packed) != chunk:
            raise SystemExit("the writer's own round trip failed at unit %d" % units)
        need = max(1, -(-len(packed) // CLUSTER))
        if need >= UNIT_CLUSTERS:
            raise SystemExit("unit %d did not compress: %d clusters" % (units, need))
        lcn = v.take(need)
        v.img[lcn * CLUSTER:(lcn + need) * CLUSTER] = packed + bytes(need * CLUSTER - len(packed))
        runs.append((need, lcn))
        runs.append((UNIT_CLUSTERS - need, None))
        print("unit %d: %6d bytes -> %5d bytes in %d cluster(s) at %d"
              % (units, len(chunk), len(packed), need, lcn))
        at += UNIT_BYTES
        units += 1

    index = slots[0]
    seq = 3
    t = 132000000000000000
    root_seq = u16(v.raw_record(5), 0x10)
    attrs = [
        resident_attr(AT_SI, si_value(t), 0),
        resident_attr(AT_FN, fn_value(5, root_seq, NAME, len(body), t), 1),
        compressed_attr(runs, len(body), 2),
    ]
    v.put_record(index, build_record(index, seq, False, attrs))
    v.save()

    digest = hashlib.sha256(body).hexdigest()
    print("record %d: %s, %d bytes in %d compression unit(s)"
          % (index, NAME, len(body), units))
    print("%s %6d %s" % (digest, len(body), NAME))
    json.dump({NAME: {"size": len(body), "sha256": digest}},
              open(manifest_path, "w"), indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
