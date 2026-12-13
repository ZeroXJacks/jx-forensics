#!/bin/sh
# Rebuild the fragmented carving fixture: a real JPEG whose data is split by two
# files that are still allocated, deleted with its clusters left free.
#
# Usage: tools/fixture/build-frag.sh [out.img.gz] [work-dir]
#
# The fill file has to take the rest of the volume so the three holes are the
# only free space the JPEG can go into. How much that is depends on the volume's
# metadata, so this measures it on a probe image and then shrinks the fill until
# the volume accepts it. The result is checked by the tests: if the JPEG came out
# in one piece, or in two, the fixture proves less than it says and the test that
# reads it fails.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-frag.img.gz"}
WORK=${2:-${TMPDIR:-/tmp}/jx-forensics-fixture-build}
IMG="$WORK/frag.img"
PROBE="$WORK/frag-probe.img"
SIZE=16M
CLUSTER=4096
LEAVE=8 # free clusters to leave at the end of the volume, fewer than the JPEG needs
VERSION=2017.3.23AR.3-4+deb11u4
BASE=https://deb.debian.org/debian/pool/main/n/ntfs-3g

mkdir -p "$WORK/pkgs" "$WORK/root" "$WORK/orig"
cd "$WORK/pkgs"
for pkg in "ntfs-3g_${VERSION}_amd64.deb" "libntfs-3g883_${VERSION}_amd64.deb" "ntfs-3g-dev_${VERSION}_amd64.deb"; do
    [ -f "$pkg" ] || curl -sSLO "$BASE/$pkg"
    dpkg-deb -x "$pkg" "$WORK/root"
done
export LD_LIBRARY_PATH="$WORK/root/lib/x86_64-linux-gnu"
gcc -O2 -I "$WORK/root/usr/include/ntfs-3g" -o "$WORK/ntfsbuild" "$HERE/ntfsbuild.c" \
    -L "$WORK/root/usr/lib/x86_64-linux-gnu" -L "$WORK/root/lib/x86_64-linux-gnu" -lntfs-3g

SRC="$WORK/frag-src"
rm -rf "$SRC"
python3 "$HERE/mkfrag.py" "$SRC" 0
mkdir -p "$HERE/../../tests/fixtures/frag-src"
cp "$SRC/photo.jpg" "$HERE/../../tests/fixtures/frag-src/"

# Probe: the three fillers alone, so the volume's own overhead can be measured.
rm -f "$PROBE"
truncate -s "$SIZE" "$PROBE"
"$WORK/root/sbin/mkntfs" -F -Q -L JXFRAG -c "$CLUSTER" "$PROBE" >/dev/null
printf 'mkdir /Frag\nput %s /Frag/p1.bin\nput %s /Frag/p2.bin\nput %s /Frag/p3.bin\nput %s /Frag/p4.bin\nput %s /Frag/p5.bin\n' \
    "$SRC/p1.bin" "$SRC/p2.bin" "$SRC/p3.bin" "$SRC/p4.bin" "$SRC/p5.bin" \
    | "$WORK/ntfsbuild" "$PROBE" >/dev/null
INFO=$("$WORK/root/sbin/ntfsresize" --info --force "$PROBE" 2>&1)
VOL=$(printf '%s\n' "$INFO" | sed -n 's/^Current volume size: \([0-9]*\) bytes.*/\1/p')
TOP=$(printf '%s\n' "$INFO" | sed -n 's/^You might resize at \([0-9]*\) bytes.*/\1/p')
[ -n "$VOL" ] && [ -n "$TOP" ] || { echo "cannot measure free space on the probe image" >&2; exit 1; }
FREE=$(( VOL - TOP ))
echo "probe: volume $VOL bytes, last used byte $TOP, free $FREE bytes"

# Try the largest fill that fits, shrinking a cluster at a time.
FILL_CLUSTERS=$(( (FREE / CLUSTER) - LEAVE ))
TRIES=0
while [ "$TRIES" -lt 40 ]; do
    python3 "$HERE/mkfrag.py" "$SRC" $(( FILL_CLUSTERS * CLUSTER )) >/dev/null
    rm -f "$IMG"
    truncate -s "$SIZE" "$IMG"
    "$WORK/root/sbin/mkntfs" -F -Q -L JXFRAG -c "$CLUSTER" "$IMG" >/dev/null
    if sed "s#@ORIG@#$SRC#g" "$HERE/scenario-frag.txt" | "$WORK/ntfsbuild" "$IMG" >/dev/null 2>&1; then
        echo "fill: $FILL_CLUSTERS clusters ($(( FILL_CLUSTERS * CLUSTER )) bytes)"
        break
    fi
    FILL_CLUSTERS=$(( FILL_CLUSTERS - 1 ))
    TRIES=$(( TRIES + 1 ))
done
[ "$TRIES" -lt 40 ] || { echo "could not fit a fill that leaves the volume full" >&2; exit 1; }

gzip -9 -c "$IMG" > "$OUT"
echo "wrote $OUT ($(wc -c < "$OUT") bytes)"
