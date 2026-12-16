#!/bin/sh
# Rebuild the EFS fixture from the committed NTFS fixture.
#
# The volume is the committed fixture, decompressed; `mkefs.py` marks one
# deleted record the way Windows marks an encrypted file - the encrypted flag on
# its $DATA and a $LOGGED_UTILITY_STREAM named $EFS - in the layout
# include/ntfs-3g/layout.h defines.
#
# What this fixture can and cannot show: it shows that the reader finds the
# stream, follows its offsets and names the certificate and the user, which is
# everything the no-key answer needs. It cannot show that a real key would
# decrypt the file, because the key inside it is filler and no Windows machine
# here encrypts anything. That limit is written into the fixtures README rather
# than left for someone to discover.
#
# Usage: tools/fixture/build-efs.sh [out.img.gz] [work-dir]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-efs.img.gz"}
WORK=${2:-${TMPDIR:-/tmp}/jx-forensics-efs-build}
IMG="$WORK/efs.img"

mkdir -p "$WORK"
gunzip -c "$HERE/../../tests/fixtures/jx-forensics-fixture.img.gz" > "$IMG"
python3 "$HERE/mkefs.py" "$IMG" "$IMG.out" \
    --key "$HERE/../../tests/fixtures/efs-test-key.pem" \
    --thumbprint 00112233445566778899aabbccddeeff00112233
mv "$IMG.out" "$IMG"

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes)"
