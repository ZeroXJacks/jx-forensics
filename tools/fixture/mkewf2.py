#!/usr/bin/env python3
"""A second EWF version 1 writer, built from the specification.

This is not the writer the engine's own fixtures come from. It exists to be an
independent implementation: it was written from the field tables in the EWF
specification and the layouts in libewf's headers, and it deliberately makes
different choices from `mkewf.py`, so that a reader which agrees with both is
reading the format rather than one writer's habits.

Where it differs from `mkewf.py` on purpose:

* it splits an acquisition across several segment files, with a `next` section
  ending every segment but the last and a `done` section ending the last;
* it stores chunks uncompressed when that is what `--store-raw` asks for, with
  the size word's high bit clear;
* it writes all-zero chunks as a size word of zero, which is how the format
  records a sparse chunk, instead of compressing a page of zeros;
* it writes the case-data, hash and digest sections the reader has to skip past;
* it writes a `table2` mirror of every chunk table;
* it writes the `next` and `done` descriptors the way EnCase does, with a size
  of zero and a next offset pointing at themselves;
* it can wrap every segment in the AD encryption FTK Imager uses, which is the
  only EWF encryption a password alone opens.

Usage:
  mkewf2.py RAW OUT.E01 [--segments N] [--sectors-per-chunk N] [--store-raw]
            [--sparse-zeros] [--table2] [--extra-sections]
            [--ad-password PW] [--drop-segment N] [--damage-table-footer]
"""
import argparse
import hashlib
import struct
import zlib

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SIG = b"EVF\x09\x0d\x0a\xff\x00"
SIG_AD = b"ADCRYPT\x00"
DESC = 76
SECTOR = 512
VOLUME_LEN = 1052

# Fixed so that regenerating a fixture produces the same bytes every time.
SET_GUID = bytes.fromhex("6b65776e666978747572657300000004")
AD_SALT = bytes.fromhex("0102030405060708090a0b0c0d0e0f10" "1112131415161718191a1b1c1d1e1f20")
AD_FILE_KEY = bytes.fromhex("f0e0d0c0b0a090807060504030201000" "102030405060708090a0b0c0d0e0f000")


def adler(data: bytes) -> int:
    return zlib.adler32(data) & 0xFFFFFFFF


def descriptor(kind: bytes, next_offset: int, size: int) -> bytes:
    d = bytearray(DESC)
    d[0:16] = kind.ljust(16, b"\0")
    struct.pack_into("<Q", d, 16, next_offset)
    struct.pack_into("<Q", d, 24, size)
    struct.pack_into("<I", d, 72, adler(bytes(d[0:72])))
    return bytes(d)


class Section:
    """A section as it will be laid out: its kind, its body, and the padding to
    round it up to a 16-byte boundary."""

    def __init__(self, kind: str, body: bytes, self_next: bool = False):
        self.kind = kind.encode("ascii")
        self.body = body
        self.self_next = self_next

    def span(self) -> int:
        pad = -(DESC + len(self.body)) % 16
        return DESC + len(self.body) + pad

    def render(self, at: int, next_at: int) -> bytes:
        size = DESC + len(self.body) + (-(DESC + len(self.body)) % 16)
        if self.self_next:
            # EnCase writes a size of zero here and points the next offset at
            # the section itself.
            return descriptor(self.kind, at, 0)
        pad = self.span() - DESC - len(self.body)
        return descriptor(self.kind, next_at, size) + self.body + b"\0" * pad


def case_data_section() -> Section:
    """The `header` section: tab-separated keys and values, the shape the format
    defines for case metadata. The reader does not need it and must skip it."""
    body = b"1\nmain\nc\tn\ta\tm\tu\nfixture\tfixture image\tjx-forensics\t1\t0\n\n"
    return Section("header", body)


def hash_section() -> Section:
    return Section("hash", b"\0" * 16 + b"\0" * 16 + b"\0" * 4)


def digest_section() -> Section:
    return Section("digest", b"\0" * 16 + b"\0" * 16 + b"\0" * 4)


def chunk_table(entries, base_offset: int) -> bytes:
    array = b"".join(struct.pack("<I", entry) for entry in entries)
    head = bytearray(24)
    struct.pack_into("<I", head, 0, len(entries))
    struct.pack_into("<Q", head, 8, base_offset)
    struct.pack_into("<I", head, 20, adler(bytes(head[0:20])))
    return bytes(head) + array + struct.pack("<I", adler(array))


def build_segment(number: int, chunks, sectors_per_chunk: int, total_sectors: int,
                  total_chunks: int, first: bool, last: bool, args) -> bytes:
    """One segment file: its header, its sections and its chunk data."""
    header = SIG + bytes([1]) + struct.pack("<HH", number, 0)

    # A chunk is compressed unless the writer chooses to store it as it is, and a
    # stored chunk carries its own Adler-32 in the four bytes after it.
    stored = []
    for i, chunk in enumerate(chunks):
        packed = zlib.compress(chunk, 9)
        if args.store_raw and (len(packed) >= len(chunk) or i in (0, len(chunks) - 1)):
            stored.append((chunk + struct.pack("<I", adler(chunk)), False))
        else:
            stored.append((packed, True))

    sections = []
    if args.extra_sections:
        sections.append(case_data_section())
    if first:
        volume = bytearray(VOLUME_LEN)
        volume[0] = 0x01  # fixed disk
        struct.pack_into("<I", volume, 4, total_chunks)
        struct.pack_into("<I", volume, 8, sectors_per_chunk)
        struct.pack_into("<I", volume, 12, SECTOR)
        struct.pack_into("<Q", volume, 16, total_sectors)
        volume[36] = 0x03  # image, physical
        volume[64:80] = SET_GUID
        struct.pack_into("<I", volume, VOLUME_LEN - 4, adler(bytes(volume[0:VOLUME_LEN - 4])))
        sections.append(Section("volume", bytes(volume)))

    # Where the sectors section will start, so its table can point into it.
    at = len(header)
    for section in sections:
        at += section.span()
    sectors_at = at
    payload = b"".join(blob for blob, _ in stored)
    sectors = Section("sectors", payload)
    table_at = sectors_at + sectors.span()
    # Four-byte entries: the chunk's offset from the sectors section, with the
    # most significant bit saying it is compressed. The first entry is the
    # descriptor's 76 bytes, because the base is the section's own start.
    entries = []
    cursor = DESC
    for blob, compressed in stored:
        entries.append(cursor | (0x8000_0000 if compressed else 0))
        cursor += len(blob)
    body = chunk_table(entries, sectors_at)
    if args.damage_table_footer:
        body = body[:-4] + struct.pack("<I", (adler(body[24:-4]) ^ 0xFFFF) & 0xFFFFFFFF)
    table = Section("table", body)
    table2_at = table_at + table.span()
    sections.append(sectors)
    sections.append(table)
    if args.table2:
        sections.append(Section("table2", chunk_table(entries, sectors_at)))
    if args.extra_sections:
        sections.append(hash_section())
        sections.append(digest_section())
    if last:
        sections.append(Section("done", b"", self_next=True))
    else:
        sections.append(Section("next", b"", self_next=True))

    out = bytearray(header)
    at = len(header)
    for i, section in enumerate(sections):
        nxt = at + section.span()
        out += section.render(at, nxt)
        at = nxt
    return bytes(out)


def ctr(key: bytes, iv: bytes, data: bytes, order: str) -> bytes:
    """AES-CTR as the AD section of the specification defines it: a 128-bit
    counter, advanced from whichever end `order` names.

    The specification says little-endian, and that is the default here. The
    big-endian form exists because a general-purpose CTR implementation (the
    `cryptography` package among them) increments the block as a big-endian
    number, so a writer built on one of those produces a file the specification's
    reading cannot open. One fixture of each is kept so the reader is tested on
    both.
    """
    blocks = -(-len(data) // 16)
    base = int.from_bytes(iv, order)
    counters = b"".join(
        ((base + i) % (1 << 128)).to_bytes(16, order) for i in range(blocks)
    )
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    stream = encryptor.update(counters) + encryptor.finalize()
    return bytes(a ^ b for a, b in zip(data, stream))


def ad_wrap(plain: bytes, password: str, segment_index: int, with_header: bool,
            order: str = "little") -> bytes:
    """The AD encryption wrapper: a header on the first segment, ciphertext on
    every one of them."""
    key_len = 32
    iv = struct.pack("<QQ", 0, segment_index)
    ciphertext = ctr(AD_FILE_KEY, iv, plain, order)
    if not with_header:
        return ciphertext

    digest = hashlib.sha512(password.encode()).digest()
    pkey = PBKDF2HMAC(
        algorithm=hashes.SHA512(), length=key_len, salt=AD_SALT, iterations=4000
    ).derive(digest)
    ekey = ctr(pkey, b"\0" * 16, AD_FILE_KEY, order)
    mac = hmac.HMAC(pkey, hashes.SHA512())
    mac.update(ekey)
    tag = mac.finalize()

    head = bytearray(512)
    head[0:8] = SIG_AD
    struct.pack_into("<I", head, 8, 0x01000000)
    struct.pack_into("<I", head, 12, 512)
    struct.pack_into("<H", head, 16, 1)       # one password
    struct.pack_into("<H", head, 18, 0xFFFF)  # no raw keys
    struct.pack_into("<H", head, 20, 0xFFFF)  # no certificates
    struct.pack_into("<I", head, 24, 3)       # AES-256
    struct.pack_into("<I", head, 28, 2)       # SHA-512
    struct.pack_into("<I", head, 32, 4000)
    struct.pack_into("<I", head, 36, len(AD_SALT))
    struct.pack_into("<I", head, 40, key_len)
    struct.pack_into("<I", head, 44, len(tag))
    head[48:48 + len(AD_SALT)] = AD_SALT
    head[48 + len(AD_SALT):48 + len(AD_SALT) + key_len] = ekey
    head[48 + len(AD_SALT) + key_len:48 + len(AD_SALT) + key_len + len(tag)] = tag
    return bytes(head) + ciphertext


def build_v2(image: bytes, sectors_per_chunk: int, pattern_fill: bool) -> bytes:
    """An EWF version 2 (Ex01) single-segment image.

    Version 2 keeps its descriptors at the END of each section, pointing
    backwards, and carries an MD5 of every section's data. The geometry lives in
    two serialized text objects rather than a fixed volume layout.
    """
    chunk_bytes = sectors_per_chunk * SECTOR
    chunks = [image[i:i + chunk_bytes] for i in range(0, len(image), chunk_bytes)]
    total_sectors = len(image) // SECTOR

    head = (b"EVF2\r\n\x81\x00" + bytes([2, 1]) + struct.pack("<H", 1)
            + struct.pack("<I", 1) + SET_GUID)

    out = bytearray(head)
    previous = [0]  # offset of the previous section's descriptor

    def emit(type_id: int, data: bytes) -> None:
        pad = -len(data) % 16
        payload = data + b"\0" * pad
        desc = bytearray(64)
        struct.pack_into("<I", desc, 0, type_id)
        struct.pack_into("<I", desc, 4, 1)  # the data integrity hash is set
        struct.pack_into("<Q", desc, 8, previous[0])
        struct.pack_into("<Q", desc, 16, len(payload))
        struct.pack_into("<I", desc, 24, 64)
        struct.pack_into("<I", desc, 28, pad)
        desc[32:48] = hashlib.md5(payload).digest()
        struct.pack_into("<I", desc, 60, adler(bytes(desc[0:60])))
        previous[0] = len(out) + len(payload)
        out.extend(payload)
        out.extend(desc)

    device = (f"1\nmain\nts\tbp\tdt\tsn\tmd\tph\n"
              f"{total_sectors}\t{SECTOR}\tf\tSN-FIXTURE\tDisk\t1\n\n").encode()
    emit(0x01, device)
    case = (f"1\nmain\ntb\tsb\tcp\tgr\n"
            f"{len(chunks)}\t{sectors_per_chunk}\t1\t1\n\n").encode()
    emit(0x02, case)

    # The chunk data: each chunk padded to a 16-byte boundary, and the table
    # records where each one landed.
    data_start = len(out)
    body = bytearray()
    entries = []
    for chunk in chunks:
        offset = data_start + len(body)
        if pattern_fill and not any(chunk):
            # A repeated fill: the entry's offset field is the 8-byte pattern and
            # the size is zero.
            entries.append((0, 0, 0x0000_0001 | 0x0000_0004))
            continue
        packed = zlib.compress(chunk, 9)
        if len(packed) < len(chunk):
            entries.append((offset, len(packed), 0x0000_0001))
            stored = packed
        else:
            entries.append((offset, len(chunk), 0x0000_0002))
            stored = chunk + struct.pack("<I", adler(chunk))
        body.extend(stored)
        body.extend(b"\0" * (-len(stored) % 16))
    emit(0x03, bytes(body))

    header = bytearray(20)
    struct.pack_into("<Q", header, 0, 0)              # first chunk number
    struct.pack_into("<I", header, 8, len(entries))
    struct.pack_into("<I", header, 16, adler(bytes(header[0:16])))
    array = b"".join(struct.pack("<QII", off, size, flags) for off, size, flags in entries)
    table = bytes(header) + b"\0" * 12 + array + struct.pack("<I", adler(array)) + b"\0" * 12
    emit(0x04, table)
    emit(0x0f, b"")  # done
    return bytes(out)


def segment_path(out_path: str, number: int) -> str:
    """Where segment `number` (1-based) is written, by the format's sequence."""
    if number <= 99:
        code = "E%02d" % number
    else:
        n = number - 100
        code = "E" + chr(ord("A") + n // 676) + chr(ord("A") + (n % 676) // 26) + chr(ord("A") + n % 26)
    root, dot, ext = out_path.rpartition(".")
    if not dot:
        raise SystemExit(f"{out_path} has no extension to number the segments with")
    if ext[:1].islower():
        code = code.lower()
    return f"{root}.{code}"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("raw")
    ap.add_argument("out")
    ap.add_argument("--segments", type=int, default=1)
    ap.add_argument("--sectors-per-chunk", type=int, default=64)
    ap.add_argument("--store-raw", action="store_true")
    ap.add_argument("--table2", action="store_true")
    ap.add_argument("--extra-sections", action="store_true")
    ap.add_argument("--ad-password")
    ap.add_argument("--ad-counter", choices=["little", "big"], default="little")
    ap.add_argument("--drop-segment", type=int, default=0)
    ap.add_argument("--damage-table-footer", action="store_true")
    ap.add_argument("--format", choices=["v1", "v2"], default="v1")
    args = ap.parse_args()

    image = open(args.raw, "rb").read()
    if args.format == "v2":
        blob = build_v2(image, args.sectors_per_chunk, pattern_fill=True)
        open(args.out, "wb").write(blob)
        print(f"wrote {args.out}: {len(blob)} bytes, EWF version 2, "
              f"{len(image) // (args.sectors_per_chunk * SECTOR)} chunk(s)")
        return
    if len(image) % SECTOR:
        raise SystemExit(f"{args.raw} is not a whole number of {SECTOR}-byte sectors")
    total_sectors = len(image) // SECTOR
    chunk_bytes = args.sectors_per_chunk * SECTOR
    chunks = [image[i:i + chunk_bytes] for i in range(0, len(image), chunk_bytes)]
    total_chunks = len(chunks)

    # Split the chunks across the segments, as evenly as the count allows.
    per = -(-total_chunks // args.segments)
    groups = [chunks[i:i + per] for i in range(0, total_chunks, per)]
    args.segments = len(groups)

    written = []
    for index, group in enumerate(groups):
        number = index + 1
        plain = build_segment(
            number, group, args.sectors_per_chunk, total_sectors, total_chunks,
            first=(index == 0), last=(index == len(groups) - 1), args=args,
        )
        blob = plain
        if args.ad_password:
            blob = ad_wrap(plain, args.ad_password, index, with_header=(index == 0),
                           order=args.ad_counter)
        path = segment_path(args.out, number)
        if args.drop_segment == number:
            print(f"dropped segment {number} on purpose")
            continue
        open(path, "wb").write(blob)
        written.append((path, len(blob), len(group)))

    for path, size, count in written:
        print(f"wrote {path}: {size} bytes, {count} chunk(s)")
    print(f"image {len(image)} bytes, {total_chunks} chunk(s) of {args.sectors_per_chunk} sectors "
          f"in {args.segments} segment(s)")


if __name__ == "__main__":
    main()
