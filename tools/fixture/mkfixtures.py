#!/usr/bin/env python3
"""Generate the fixture files copied into the test image.

Content is patterned text so the image compresses well, but every file carries
a token derived from its own name, so a recovered file can be proven to be that
file and not residue from another one.

Usage: mkfixtures.py <output-dir>
"""
import hashlib
import os
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.environ.get("TMPDIR", "/tmp"), "jx-forensics-fixture-build", "orig")

FILES = [
    ("keeper.txt", 300),      # never deleted (control), later grown to 100 KB
    ("report.txt", 300),      # deleted, resident in its MFT record
    ("photo.jpg", 100_000),   # deleted, clusters partly reused by a later write
    ("scan.jpg", 400_000),    # deleted, clusters still free
    ("a.txt", 120),           # deleted, inside a directory that is then deleted
    ("victim.bin", 100_000),  # deleted
    ("taker.bin", 100_000),   # appended to keeper.txt, reusing freed clusters
]


def content(name, size):
    tok = hashlib.sha256(name.encode()).hexdigest()[:16]
    block = b"".join(
        b"%s:%08d:JX-FORENSICS-FIXTURE:%s\n" % (tok.encode(), i, name.encode())
        for i in range(64)
    )
    return (block * (size // len(block) + 1))[:size]


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, size in FILES:
        data = content(name, size)
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(data)
        print(f"{name:<14} {size:>8} bytes  sha256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
