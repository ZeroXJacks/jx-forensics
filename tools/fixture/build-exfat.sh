#!/bin/sh
# Rebuild the exFAT fixture from nothing.
#
# mkfs.exfat formats the volume (real exfatprogs), then mkexfat.py writes files
# and deletes them the way an operating system does: allocate clusters in the
# exFAT allocation bitmap, write the entry set (0x85 file entry, 0xC0 stream
# extension, 0xC1 name entries), then delete by clearing the InUse bit on every
# entry of the set, clearing the FAT chain and freeing the bitmap bits. One
# deleted file has its clusters taken by a live file, so it is overwritten.
#
# fsck.exfat -n is the independent check that the result is a valid volume. It
# cannot know the deleted entries were ever there.
#
# exfatprogs comes from Debian's package, unpacked without root, the same way
# build-fat32.sh gets dosfstools.
#
# Usage: tools/fixture/build-exfat.sh [out.img.gz] [out-manifest.json]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-exfat.img.gz"}
MANIFEST=${2:-"$HERE/../../tests/fixtures/exfat-manifest.json"}
WORK=${TMPDIR:-/tmp}/jx-forensics-exfat-build
IMG="$WORK/exfat.img"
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
"$MKFS" -L JXFIXTURE "$IMG"
python3 "$HERE/mkexfat.py" "$IMG" > "$MANIFEST"

echo
"$FSCK" -n "$IMG"

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes) and $MANIFEST"
