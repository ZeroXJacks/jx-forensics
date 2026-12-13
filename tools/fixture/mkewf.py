#!/usr/bin/env python3
"""Wrap a raw disk image in an Expert Witness container (.E01).

The container this writes is EWF version 1, one segment, zlib chunks: the
format's default shape and the one the engine's reader implements. It is a real
E01 - section descriptors with Adler-32 checksums, a volume section, compressed
chunks and a chunk table - not a private format with an E01 name.

What it does not write, because the reader does not read it: multiple segments,
EWF version 2, LZ4 chunks, encryption.

Usage: mkewf.py RAW_IMAGE OUT.E01 [sectors-per-chunk]
"""
import struct
import sys
import zlib

SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
SECTION_LEN = 76
SECTOR = 512


def adler32(data: bytes) -> int:
    return zlib.adler32(data) & 0xFFFFFFFF


def section(kind: str, body: bytes, next_offset: int, padded: bool = True) -> bytes:
    """One section descriptor followed by its body.

    The size field counts the descriptor itself plus the body and its padding,
    which is how the format defines it and how a reader bounds a section.
    """
    pad = (-(SECTION_LEN + len(body)) % 16) if padded else 0
    size = SECTION_LEN + len(body) + pad
    head = bytearray(SECTION_LEN)
    head[0:16] = kind.encode("ascii").ljust(16, b"\0")
    struct.pack_into("<Q", head, 16, next_offset)
    struct.pack_into("<Q", head, 24, size)
    struct.pack_into("<I", head, 72, adler32(bytes(head[0:72])))
    return bytes(head) + body + b"\0" * pad


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit(__doc__.strip())
    raw_path, out_path = sys.argv[1], sys.argv[2]
    sectors_per_chunk = int(sys.argv[3]) if len(sys.argv) > 3 else 64

    image = open(raw_path, "rb").read()
    if len(image) % SECTOR:
        raise SystemExit(f"{raw_path} is not a whole number of {SECTOR}-byte sectors")
    sector_count = len(image) // SECTOR
    chunk_bytes = sectors_per_chunk * SECTOR
    chunks = [image[i:i + chunk_bytes] for i in range(0, len(image), chunk_bytes)]

    # The file header: signature, fields_start, segment number, fields_end.
    head = SIGNATURE + bytes([1]) + struct.pack("<HH", 1, 0)

    # "volume": the geometry the reader needs, in the layout FTK Imager and
    # EnCase 1 to 7 write. Media type at 0, chunk count at 4, sectors per chunk
    # at 8, bytes per sector at 12, sector count at 16, media flags at 36, and
    # the Adler-32 of the first 1048 bytes at 1048.
    volume = bytearray(1052)
    volume[0] = 0x01  # fixed disk
    struct.pack_into("<I", volume, 4, len(chunks))
    struct.pack_into("<I", volume, 8, sectors_per_chunk)
    struct.pack_into("<I", volume, 12, SECTOR)
    struct.pack_into("<Q", volume, 16, sector_count)
    volume[36] = 0x03  # an image of physical media
    struct.pack_into("<I", volume, 1048, adler32(bytes(volume[0:1048])))

    # "sectors": the compressed chunks, back to back.
    payload = b"".join(zlib.compress(chunk, 9) for chunk in chunks)

    # "table": one entry per chunk, offset relative to the sectors section.
    table = bytearray()
    cursor = 0
    for chunk in chunks:
        stored = zlib.compress(chunk, 9)
        table += struct.pack("<II", cursor, len(stored) | 0x8000_0000)
        cursor += len(stored)

    # Lay the sections out: header -> volume -> sectors -> table -> done.
    # Every section is padded to a 16-byte boundary and each descriptor's
    # next_offset is the offset the next one really starts at, computed from the
    # padded lengths rather than by aligning an absolute offset.
    def span(body_len: int) -> int:
        return SECTION_LEN + body_len + (-(SECTION_LEN + body_len) % 16)

    volume_at = len(head)
    sectors_at = volume_at + span(len(volume))
    table_at = sectors_at + span(len(payload))
    # The chunk table's entries are relative to the first byte of chunk data,
    # which follows the sectors section's descriptor, so the table is built once
    # that offset is known: its header checksum covers the base offset.
    chunk_data_at = sectors_at + SECTION_LEN
    table_head = bytearray(24)
    struct.pack_into("<I", table_head, 0, len(chunks))
    struct.pack_into("<Q", table_head, 8, chunk_data_at)
    struct.pack_into("<I", table_head, 20, adler32(bytes(table_head[0:20])))
    # The footer is the Adler-32 of the offset array alone, as the format
    # defines it, not of the header and the array together.
    body = bytes(table_head) + bytes(table) + struct.pack("<I", adler32(bytes(table)))
    done_at = table_at + span(len(body))

    blob = head
    blob += section("volume", bytes(volume), sectors_at)
    blob += section("sectors", payload, table_at)
    blob += section("table", bytes(body), done_at)
    blob += section("done", b"", 0, padded=False)

    open(out_path, "wb").write(blob)
    print(f"wrote {out_path}: {len(blob)} bytes, {len(chunks)} chunk(s) of "
          f"{sectors_per_chunk} sectors, image {len(image)} bytes")


if __name__ == "__main__":
    main()
