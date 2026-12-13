#!/bin/sh
# Rebuild the FAT32 fixture from nothing.
#
# mkfs.vfat formats the volume (real dosfstools, 512-byte clusters so a 64 MB
# image has the 65,525+ clusters FAT32 requires), then mkfat32.py writes files
# and deletes them the way an operating system does: allocate in the FAT, write
# the directory entries including the long-name entries, then mark every entry
# deleted with 0xE5 and clear the cluster chain.
#
# fsck.fat -n is the independent check that the result is a valid volume. It
# prints nothing about errors on this image; the only thing it cannot know is
# that the deleted entries were ever there.
#
# Usage: tools/fixture/build-fat32.sh [out.img.gz] [out-manifest.json]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-fat32.img.gz"}
MANIFEST=${2:-"$HERE/../../tests/fixtures/fat32-manifest.json"}
WORK=${TMPDIR:-/tmp}/jx-forensics-fat32-build
IMG="$WORK/fat32.img"

mkdir -p "$WORK"
rm -f "$IMG"
truncate -s 64M "$IMG"
python3 "$HERE/mkfat32.py" "$IMG" "$MANIFEST"

fsck.fat -n "$IMG"

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes) and $MANIFEST"
