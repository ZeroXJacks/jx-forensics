#!/bin/sh
# Rebuild the change-journal fixture from nothing.
#
# Same ingredients as build.sh, plus one more step: after the scenario has run,
# mkjournal.py writes a $J stream that describes what the scenario did, and
# ntfsbuild's `usn` command puts it into $Extend\$UsnJrnl as a named $DATA
# stream - which is exactly how the journal exists on a real volume.
#
# Usage: tools/fixture/build-journal.sh [out.img.gz] [work-dir]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-journal.img.gz"}
WORK=${2:-${TMPDIR:-/tmp}/jx-forensics-fixture-build}
IMG="$WORK/journal.img"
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
: > "$WORK/orig/empty.bin"

rm -f "$IMG"
truncate -s 16M "$IMG"
"$WORK/root/sbin/mkntfs" -F -Q -L JXJOURNAL -c 4096 "$IMG" >/dev/null

sed "s#@ORIG@#$WORK/orig#g" "$HERE/scenario-journal.txt" | "$WORK/ntfsbuild" "$IMG"

python3 "$HERE/mkjournal.py" "$IMG" "$WORK/journal.bin" "$HERE/journal-spec.json"
printf 'usn %s /$Extend/$UsnJrnl\n' "$WORK/journal.bin" | "$WORK/ntfsbuild" "$IMG"

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes)"
