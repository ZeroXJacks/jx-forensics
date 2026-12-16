#!/bin/sh
# Rebuild the fragmented exFAT fixture from nothing.
#
# mkfs.exfat formats a 64 MB volume with 512-byte clusters (16 directory slots
# each, which is what makes a directory spanning two clusters cheap to build),
# then mkexfatfrag.py lays out a fragmented directory whose FAT chain survives
# deletion, a fragmented directory whose chain is cleared, a contiguous
# directory as a control, and a fragmented file in each of those two states.
#
# fsck.exfat -n is the independent check that the result is a valid volume, and
# it has something to say here: a deleted entry set is invisible to it, so the
# only thing it can object to is a volume whose live entries disagree with the
# bitmap. It reports the image clean, which is the evidence that a FAT chain
# left behind on free clusters is a real volume state and not a broken one.
#
# exfatprogs comes from Debian's package, unpacked without root, the same way
# build-exfat.sh gets it.
#
# Usage: tools/fixture/build-exfat-frag.sh [out.img.gz] [out-manifest.json]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-exfat-frag.img.gz"}
MANIFEST=${2:-"$HERE/../../tests/fixtures/exfat-frag-manifest.json"}
WORK=${TMPDIR:-/tmp}/jx-forensics-exfat-frag-build
IMG="$WORK/exfat-frag.img"
DEB=exfatprogs_1.2.0-1+deb12u1_amd64.deb
TOOLS="$WORK/exfatprogs"

mkdir -p "$WORK"
if [ ! -x "$TOOLS/usr/sbin/mkfs.exfat" ]; then
    if [ ! -f "$WORK/$DEB" ]; then
        (cd "$WORK" && curl -fsSLO "http://deb.debian.org/debian/pool/main/e/exfatprogs/$DEB")
    fi
    rm -rf "$TOOLS"
    dpkg-deb -x "$WORK/$DEB" "$TOOLS"
fi
MKFS="$TOOLS/usr/sbin/mkfs.exfat"
FSCK="$TOOLS/usr/sbin/fsck.exfat"

rm -f "$IMG"
truncate -s 64M "$IMG"
"$MKFS" -L JXFRAG -c 512 "$IMG"
python3 "$HERE/mkexfatfrag.py" "$IMG" "$MANIFEST"

echo
"$FSCK" -n "$IMG"

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes) and $MANIFEST"
