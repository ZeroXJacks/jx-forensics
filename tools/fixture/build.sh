#!/bin/sh
# Rebuild the committed test image from nothing.
#
# No root and no FUSE required: mkntfs formats the image, then a small C
# program calls libntfs-3g's own ntfs_create()/ntfs_delete() - the same code
# the real ntfs-3g driver runs for create and unlink.
#
# Usage: tools/fixture/build.sh /tmp/fixture.img [work-dir]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-/tmp/fixture.img}
WORK=${2:-${TMPDIR:-/tmp}/jx-forensics-fixture-build}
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

python3 "$HERE/mkfixtures.py" "$WORK/orig"

rm -f "$OUT"
truncate -s 16M "$OUT"
"$WORK/root/sbin/mkntfs" -F -Q -L UNDELFIX -c 4096 "$OUT" >/dev/null

sed "s#@ORIG@#$WORK/orig#g" "$HERE/scenario.txt" | "$WORK/ntfsbuild" "$OUT"

echo
echo "built $OUT"
echo "verify with:"
echo "  ntfsfix -n $OUT"
echo "  ntfsundelete $OUT"
