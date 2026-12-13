#!/bin/sh
# Rebuild the record-shape fixture from nothing.
#
# Same ntfs-3g packages as build.sh, one step fewer: mkntfs formats the volume
# and then mkcoverage.py writes the deleted records itself, because libntfs-3g
# will not produce a fragmented file on demand, a sparse run, a compressed
# stream or an alternate data stream.
#
# Usage: tools/fixture/build-coverage.sh [out.img.gz] [work-dir]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-coverage.img.gz"}
WORK=${2:-${TMPDIR:-/tmp}/jx-forensics-fixture-build}
IMG="$WORK/coverage.img"
VERSION=2017.3.23AR.3-4+deb11u4
BASE=https://deb.debian.org/debian/pool/main/n/ntfs-3g

mkdir -p "$WORK/pkgs" "$WORK/root"
cd "$WORK/pkgs"
for pkg in "ntfs-3g_${VERSION}_amd64.deb" "libntfs-3g883_${VERSION}_amd64.deb"; do
    [ -f "$pkg" ] || curl -sSLO "$BASE/$pkg"
    dpkg-deb -x "$pkg" "$WORK/root"
done

export LD_LIBRARY_PATH="$WORK/root/lib/x86_64-linux-gnu"

rm -f "$IMG"
truncate -s 16M "$IMG"
"$WORK/root/sbin/mkntfs" -F -Q -L JXCOVERAGE -c 4096 "$IMG" >/dev/null

python3 "$HERE/mkcoverage.py" "$IMG"

"$WORK/root/bin/ntfsfix" -n "$IMG"

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes)"
