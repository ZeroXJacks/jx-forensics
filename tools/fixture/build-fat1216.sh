#!/bin/sh
# Rebuild the FAT12 and FAT16 fixtures from nothing.
#
# mkfs.fat formats each volume with real dosfstools, at a geometry that puts it
# in the width it is meant to be: a 1.44 MB floppy has 2,847 clusters, which is
# FAT12 by the cluster-count rule, and 16 MB with 512-byte clusters has 32,481,
# which is FAT16. Then mkfat.py writes files and deletes them the way an
# operating system does: allocate in the FAT (12-bit slots packed two to three
# bytes, or 16-bit slots), write the directory entries including the long-name
# entries, then mark every entry deleted with 0xE5 and clear the cluster chain.
#
# fsck.fat -n is the independent check that the result is a valid volume. It
# parses the same boot sector from its own implementation, and it prints
# nothing about errors on these images; the only thing it cannot know is that
# the deleted entries were ever there.
#
# Usage: tools/fixture/build-fat1216.sh [work-dir]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
FIX="$HERE/../../tests/fixtures"
WORK=${1:-${TMPDIR:-/tmp}/jx-forensics-fat1216-build}

mkdir -p "$WORK"

build_one() {
    width=$1
    size=$2
    label=$3
    img="$WORK/fat$width.img"
    gz="$FIX/jx-forensics-fat$width.img.gz"
    manifest="$FIX/fat$width-manifest.json"

    rm -f "$img"
    truncate -s "$size" "$img"
    mkfs.fat -F "$width" -s 1 -n "$label" -i 1a2b3c4d "$img" >/dev/null
    python3 "$HERE/mkfat.py" "$img" "$manifest" "$width"

    fsck.fat -n "$img"

    gzip -9 -c "$img" > "$gz"
    echo "built $img"
    echo "wrote $gz ($(wc -c < "$gz") bytes) and $manifest"
    echo
}

build_one 12 1440K JXFAT12
build_one 16 16M JXFAT16
