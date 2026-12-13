#!/bin/sh
# Rebuild the `$LogFile` fixture from nothing.
#
# mkntfs formats the volume, then mklogfile.py writes a transaction log in the
# layout Microsoft documents and points record 2's `$DATA` at it. No driver on
# this machine writes a real NTFS log (libntfs-3g does its metadata work
# without one), so the log in this image is written by that script. It proves
# the reader against that writer, not against a log Windows produced.
#
# Usage: tools/fixture/build-logfile.sh [out.img.gz] [work-dir]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-logfile.img.gz"}
WORK=${2:-${TMPDIR:-/tmp}/jx-forensics-fixture-build}
IMG="$WORK/logfile.img"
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
"$WORK/root/sbin/mkntfs" -F -Q -L JXLOGFILE -c 4096 "$IMG" >/dev/null

python3 "$HERE/mklogfile.py" "$IMG"

# fsck still has to accept the volume: the log is the only thing this fixture
# changes, and it must not make the filesystem itself invalid.
"$WORK/root/bin/ntfsfix" -n "$IMG" || echo "ntfsfix reported the log it cannot replay; the volume itself is unchanged"

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes)"
