#!/bin/sh
# Rebuild the carving fixture: real JPEG, PNG, PDF and ZIP files, deleted, with
# their clusters left free so carving has something real to find.
#
# Usage: tools/fixture/build-carve.sh [out.img.gz] [work-dir]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-carve.img.gz"}
WORK=${2:-${TMPDIR:-/tmp}/jx-forensics-fixture-build}
IMG="$WORK/carve.img"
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

python3 "$HERE/mkcarve.py" "$WORK/orig"
mkdir -p "$HERE/../../tests/fixtures/carve-src"
cp "$WORK/orig/photo.jpg" "$WORK/orig/screen.png" "$WORK/orig/report.pdf" \
   "$WORK/orig/archive.zip" "$HERE/../../tests/fixtures/carve-src/"

rm -f "$IMG"
truncate -s 16M "$IMG"
"$WORK/root/sbin/mkntfs" -F -Q -L JXCARVE -c 4096 "$IMG" >/dev/null
sed "s#@ORIG@#$WORK/orig#g" "$HERE/scenario-carve.txt" | "$WORK/ntfsbuild" "$IMG"

gzip -9 -c "$IMG" > "$OUT"
echo "wrote $OUT ($(wc -c < "$OUT") bytes)"
