#!/usr/bin/env python3
"""Write the carve fixture's source files: real files of four formats.

Carving is tested against files that are what they claim to be, not text with a
signature glued on. The JPEG and PNG come out of ffmpeg, the PDF is written as
the smallest valid PDF, and the ZIP comes from Python's own zipfile.
"""
import os
import subprocess
import sys
import zipfile

OUT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/jx-carve-src"


def main():
    os.makedirs(OUT, exist_ok=True)

    subprocess.run(
        ["ffmpeg", "-v", "error", "-y", "-f", "lavfi",
         "-i", "testsrc=size=320x240:rate=1", "-frames:v", "1",
         os.path.join(OUT, "photo.jpg")],
        check=True)
    subprocess.run(
        ["ffmpeg", "-v", "error", "-y", "-f", "lavfi",
         "-i", "testsrc2=size=240x180:rate=1", "-frames:v", "1",
         os.path.join(OUT, "screen.png")],
        check=True)

    # Non-resident on purpose: a file under about 700 bytes lives inside its
    # own MFT record, where a carve pass has nothing to find. The padding is
    # a PDF comment after the header, so the file still begins with %PDF- and
    # a carved copy is the whole file.
    pdf = (b"%PDF-1.4\n" + b"%" + b"carve fixture padding " * 200 + b"\n"
           + b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
           b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
           b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
           b"trailer<</Root 1 0 R>>\n%%EOF\n")
    open(os.path.join(OUT, "report.pdf"), "wb").write(pdf)

    with zipfile.ZipFile(os.path.join(OUT, "archive.zip"), "w",
                         zipfile.ZIP_DEFLATED) as z:
        z.writestr("readme.txt", "carve fixture\n" * 40)
        # incompressible, so the archive is comfortably non-resident
        z.writestr("blob.bin", os.urandom(4096))

    for name in sorted(os.listdir(OUT)):
        path = os.path.join(OUT, name)
        print(f"{name:<14} {os.path.getsize(path):>8} bytes")


if __name__ == "__main__":
    main()
