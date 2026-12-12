#!/usr/bin/env python3
"""Compare what jx_forensics.py extracted against the original fixture files."""
import hashlib
import json
import os
import sys

scan = json.load(open(sys.argv[1]))
orig_dir = sys.argv[2]

# NTFS name -> fixture file that was copied in to create it
MAP = {
    "a.txt": "a.txt",
    "b.bin": "b.bin",
    "x.txt": "x.txt",
    "notes.txt": "notes.txt",
    "q3-report.pdf": "q3-report.pdf",
    "تقرير-الاجتماع.docx": "taqrir.docx",
    "photo.jpg": "photo.jpg",
    "video.mp4": "video.mp4",
    "fragmented.bin": "fragmented.bin",
    "interleave.bin": "interleave.bin",
    "overwrite-target.bin": "overwrite-target.bin",
    "victim.bin": "victim.bin",
}

print(f"{'name':<26} {'size':>9} {'verdict':<52} {'content'}")
print("-" * 108)
ok = bad = none = 0
for r in sorted(scan, key=lambda x: x["name"]):
    if r["type"] != "FILE":
        continue
    fx = MAP.get(r["name"])
    want = None
    if fx and os.path.exists(os.path.join(orig_dir, fx)):
        want = hashlib.sha256(open(os.path.join(orig_dir, fx), "rb").read()).hexdigest()
    got = r["sha256"]
    if want is None:
        state = "no original to compare"
        none += 1
    elif got == want:
        state = "BYTE-EXACT MATCH"
        ok += 1
    else:
        state = "content does not match the original"
        bad += 1
    print(f"{r['name']:<26} {r['size']:>9} {r['verdict'][:50]:<52} {state}")
print()
print(f"byte-exact: {ok}   wrong content: {bad}   uncomparable: {none}")
