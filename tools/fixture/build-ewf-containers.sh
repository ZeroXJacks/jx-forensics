#!/bin/sh
# Rebuild every EWF container fixture in tests/fixtures/ewf from nothing.
#
# The containers here are written by libewf's `ewfacquire`, which is the
# reference implementation of the Expert Witness format - the same writer whose
# output EnCase-compatible acquisitions are checked against - and by
# `mkadcrypt.py` for the AD-encrypted one. Nothing here is written by this
# project's own EWF writer, which is the point: a reader that only agrees with
# its own writer has not been tested.
#
# libewf is built from source when `ewfacquire` is not on PATH, because the
# Ubuntu package is too old to write EWF version 2 (`.Ex01`) at all. No root is
# needed: it installs into the work directory.
#
# Usage: tools/fixture/build-ewf-containers.sh [work-dir]
# Env:   LIBEWF_VERSION  release to build (default 20260924)
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT="$REPO/tests/fixtures/ewf"
WORK=${1:-${TMPDIR:-/tmp}/jx-ewf-fixture-build}
LIBEWF_VERSION=${LIBEWF_VERSION:-20260924}
PREFIX="$WORK/prefix"

mkdir -p "$WORK" "$OUT"

# 1. libewf, from source when it is not already installed.
if command -v ewfacquire >/dev/null 2>&1; then
    EWFTools=$(dirname "$(command -v ewfacquire)")
else
    if [ ! -x "$PREFIX/bin/ewfacquire" ]; then
        echo "building libewf $LIBEWF_VERSION in $WORK"
        (
            cd "$WORK"
            tarball="libewf-experimental-$LIBEWF_VERSION.tar.gz"
            [ -f "$tarball" ] || curl -sSLO \
                "https://github.com/libyal/libewf/releases/download/$LIBEWF_VERSION/$tarball"
            tar xzf "$tarball"
            cd "libewf-$LIBEWF_VERSION"
            # zlib is the only dependency the fixtures need; OpenSSL, bzip2 and
            # libxml2 are optional and their headers are often absent.
            ./configure --prefix="$PREFIX" --disable-python --disable-nls \
                --without-openssl --without-bzip2 --without-libxml2 --disable-shared \
                > "$WORK/configure.log" 2>&1
            make -j"$(nproc 2>/dev/null || echo 2)" > "$WORK/make.log" 2>&1
            make install > "$WORK/install.log" 2>&1
        )
    fi
    EWFTools="$PREFIX/bin"
fi
export PATH="$EWFTools:$PATH"
ewfacquire -V

# 2. The 64 MiB FAT32 image the single-segment containers hold.
gunzip -c "$REPO/tests/fixtures/jx-forensics-fat32.img.gz" > "$WORK/fat32.img"
echo "fat32.img  $(sha256sum "$WORK/fat32.img" | cut -d' ' -f1)"

# 3. The pseudo-random image the multi-segment sets hold. It has to be a whole
#    number of 512-byte sectors, or the acquisition truncates the tail and the
#    byte-for-byte comparison in the test is against a different image.
python3 - "$WORK/random.img" <<'PY'
import random
import sys

random.seed(20261216)
with open(sys.argv[1], "wb") as out:
    out.write(bytes(random.getrandbits(8) for _ in range(1_153_024)))
PY
echo "random.img $(sha256sum "$WORK/random.img" | cut -d' ' -f1)"

# 4. EWF version 1, two segments: `-S` is the segment file size and the image is
#    incompressible, so it splits at 1 MiB (libewf's minimum) into E01 and E02.
rm -f "$WORK"/random-e01.E*
ewfacquire -u -q -c none -f encase6 -S 1048576 -t "$WORK/random-e01" "$WORK/random.img" >/dev/null
cp "$WORK"/random-e01.E* "$OUT"/

# 5. EWF version 2, two segments. The second segment's sector table starts at
#    chunk 31, so this is what proves the segments stitch together by chunk
#    number rather than by position.
rm -f "$WORK"/random-ex01.Ex*
ewfacquire -u -q -c none -f encase7-v2 -S 1048576 -t "$WORK/random-ex01" "$WORK/random.img" >/dev/null
cp "$WORK"/random-ex01.Ex* "$OUT"/

# 6. EWF version 2, one segment, over the FAT32 volume: deflate chunks plus the
#    pattern-fill chunks an empty volume produces. The test scans it and compares
#    the records with the raw image.
rm -f "$WORK"/fat32-ex01.Ex*
ewfacquire -u -q -c best -f encase7-v2 -t "$WORK/fat32-ex01" "$WORK/fat32.img" >/dev/null
cp "$WORK"/fat32-ex01.Ex01 "$OUT"/

# 7. AD encryption around the committed single-segment E01 that
#    `tools/fixture/mkewf.py` wrote, with the password the tests use.
python3 "$HERE/mkadcrypt.py" 'jx-fixture-password' "$OUT/fat32-ad" \
    "$REPO/tests/fixtures/jx-forensics-fat32.e01"

echo
echo "fixtures in $OUT:"
ls -l "$OUT"
echo
echo "what the tests assert:"
sha256sum "$WORK/random.img" "$WORK/fat32.img"
