#!/usr/bin/env python3
"""Write the fragmented carve fixture's source files.

The point of this fixture is a file whose data is in three places. Five filler
files are written first; the first, third and fifth are deleted, leaving three
holes with a live filler still between each pair of them. A JPEG is written into
those holes, so its clusters sit on both sides of two files that are still
there, and it is deleted last. Its bytes are free but no longer contiguous, and
putting it back together means crossing two gaps.

Everything is a multiple of the volume's 4096-byte cluster, so the layout is
predictable: each filler is exactly 15 clusters, and the JPEG is 39, which is
more than two holes and less than three, so it has to use all three holes:
15 clusters, then 15, then the remaining 9.

The fill file takes the rest of the volume, so the three holes are the only free
space big enough for the JPEG: without it the allocator would simply put the
JPEG at the end and the fixture would prove nothing.

Usage: mkfrag.py [out-dir] [fill-bytes]
"""
import os
import random
import struct
import subprocess
import sys
import zlib

OUT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/jx-frag-src"
FILL = int(sys.argv[2]) if len(sys.argv) > 2 else 0

CLUSTER = 4096
# Small enough that the JPEG cannot fit in two holes, big enough that it cannot
# need a fourth.
FILLER_CLUSTERS = 15
FILLER = CLUSTER * FILLER_CLUSTERS


def noise_png(path, width, height, seed=7):
    """A PNG of random pixels, so the JPEG made from it is incompressible."""
    rng = random.Random(seed)
    rows = bytearray()
    for _ in range(height):
        rows.append(0)  # filter: none
        rows.extend(rng.getrandbits(8) for _ in range(width * 3))

    def chunk(kind, body):
        return (struct.pack(">I", len(body)) + kind + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    with open(path, "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n")
        fh.write(chunk(b"IHDR", header))
        fh.write(chunk(b"IDAT", zlib.compress(bytes(rows), 6)))
        fh.write(chunk(b"IEND", b""))


def main():
    os.makedirs(OUT, exist_ok=True)

    png = os.path.join(OUT, "noise.png")
    noise_png(png, 480, 300)
    # A real JPEG, from a real encoder, sized to cross two holes and land in the
    # third one. If the encoder ever changes its output size out of this band
    # the fixture stops proving what it says, so the size is checked here rather
    # than discovered by a failing test later.
    jpeg = os.path.join(OUT, "photo.jpg")
    subprocess.run(
        ["ffmpeg", "-v", "error", "-y", "-i", png, "-q:v", "8", jpeg],
        check=True)
    os.unlink(png)
    clusters = (os.path.getsize(jpeg) + CLUSTER - 1) // CLUSTER
    if not 2 * FILLER_CLUSTERS < clusters <= 3 * FILLER_CLUSTERS:
        sys.exit(
            f"photo.jpg is {clusters} clusters; the fixture needs more than "
            f"{2 * FILLER_CLUSTERS} (two holes) and no more than "
            f"{3 * FILLER_CLUSTERS} (three holes)")

    rng = random.Random(11)
    for name in ("p1.bin", "p2.bin", "p3.bin", "p4.bin", "p5.bin"):
        with open(os.path.join(OUT, name), "wb") as fh:
            fh.write(bytes(rng.getrandbits(8) for _ in range(FILLER)))

    # Zeros on purpose: they take the rest of the volume without putting a
    # signature or a random `FF D9` in it, and the fixture compresses.
    if FILL > 0:
        with open(os.path.join(OUT, "fill.bin"), "wb") as fh:
            fh.truncate(FILL)

    for name in sorted(os.listdir(OUT)):
        path = os.path.join(OUT, name)
        size = os.path.getsize(path)
        print(f"{name:<12} {size:>9} bytes ({(size + CLUSTER - 1) // CLUSTER} clusters)")


if __name__ == "__main__":
    main()
