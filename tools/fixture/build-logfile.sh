#!/bin/sh
# Rebuild the `$LogFile` fixture, and check it against ntfs-3g's replay tool.
#
# The volume is the committed NTFS fixture (deleted files, reused clusters),
# decompressed; `mklogfile.py` writes a transaction log into it in the
# structures the Linux `ntfs3` driver uses to replay logs Windows wrote. No
# driver on this machine writes a real NTFS log: libntfs-3g does its metadata
# work without one, and ntfs-3g mounts a volume only after the log has been
# replayed or cleared.
#
# The last step is the point of the script. `ntfsrecover` is ntfs-3g's own
# replay tool, a second implementation reading the same bytes. If it will not
# read the log, the log is wrong and this script fails rather than shipping a
# fixture that only this repository's reader can read. It reports the restart
# page it chose, the LSN it syncs from and the last record of the first page as
# uncommitted; those are the LSNs the tests assert.
#
# Usage: tools/fixture/build-logfile.sh [out.img.gz] [work-dir]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-logfile.img.gz"}
WORK=${2:-${TMPDIR:-/tmp}/jx-forensics-logfile-build}
IMG="$WORK/logfile.img"
RECOVER="$WORK/ntfsrecover.txt"
VERSION=2017.3.23AR.3-4+deb11u4
BASE=https://deb.debian.org/debian/pool/main/n/ntfs-3g

mkdir -p "$WORK/pkgs" "$WORK/root"
cd "$WORK/pkgs"
for pkg in "ntfs-3g_${VERSION}_amd64.deb" "libntfs-3g883_${VERSION}_amd64.deb"; do
    [ -f "$pkg" ] || curl -sSLO "$BASE/$pkg"
    dpkg-deb -x "$pkg" "$WORK/root"
done

# The volume the log goes into. Building the base image from nothing is
# build.sh's job; this script starts from the same bytes the tests use.
gunzip -c "$HERE/../../tests/fixtures/jx-forensics-fixture.img.gz" > "$IMG"

python3 "$HERE/mklogfile.py" "$IMG"

LD_LIBRARY_PATH="$WORK/root/lib/x86_64-linux-gnu"
export LD_LIBRARY_PATH
set +e
"$WORK/root/bin/ntfsrecover" -n -f -t "$IMG" > "$RECOVER" 2>&1
set -e

if ! grep -q 'Using initial restart page' "$RECOVER"; then
    echo "ntfsrecover did not accept the log this script wrote:"
    sed -n '1,40p' "$RECOVER"
    exit 1
fi
echo
echo "ntfsrecover accepted the log:"
grep -E 'Using initial restart page|latest|synced|committed|uncommitted' "$RECOVER" | head -12

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes)"
