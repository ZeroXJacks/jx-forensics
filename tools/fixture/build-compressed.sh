#!/bin/sh
# Rebuild the compressed-file fixture from nothing.
#
# mkntfs formats a 16 MB volume, then mkcompressed.py writes one deleted file
# whose $DATA really is LZNT1-compressed, in the compression units NTFS uses.
#
# The compressed bytes are produced by the `lznt1` Python package, an
# implementation independent of the Rust decoder, so a pass here says the
# decoder reads a stream it did not write. What it does not say is that Windows
# writes the same shape: `crates/core/tests/windows_lznt1.rs` is the test that
# covers a stream Windows' own driver compressed, and it runs on the Windows
# runner in CI.
#
# ntfsfix -n is the independent check that the volume is well formed.
#
# Usage: tools/fixture/build-compressed.sh [out.img.gz] [out-manifest.json]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/../../tests/fixtures/jx-forensics-compressed.img.gz"}
MANIFEST=${2:-"$HERE/../../tests/fixtures/compressed-manifest.json"}
WORK=${TMPDIR:-/tmp}/jx-forensics-compressed-build
IMG="$WORK/compressed.img"
SDIST=lznt1-0.2.tar.gz

mkdir -p "$WORK"
cd "$WORK"
if [ ! -f "$SDIST" ]; then
    pip download lznt1 --no-deps --no-binary :all: -d "$WORK" >/dev/null
fi
rm -rf "$WORK/lznt1-src"
mkdir -p "$WORK/lznt1-src"
tar xzf "$SDIST" -C "$WORK/lznt1-src" --strip-components=1
echo "compressor: lznt1 $(sed -n 's/^Version: //p' "$WORK/lznt1-src/PKG-INFO") (Apache-2.0, you0708/lznt1)"

# ntfs-3g, unpacked without root, the way build.sh gets it.
VERSION=2017.3.23AR.3-4+deb11u4
BASE=https://deb.debian.org/debian/pool/main/n/ntfs-3g
mkdir -p "$WORK/pkgs" "$WORK/root"
(cd "$WORK/pkgs" && for pkg in "ntfs-3g_${VERSION}_amd64.deb" "libntfs-3g883_${VERSION}_amd64.deb"; do
    [ -f "$pkg" ] || curl -sSLO "$BASE/$pkg"
    dpkg-deb -x "$pkg" "$WORK/root"
done)
LD_LIBRARY_PATH="$WORK/root/lib/x86_64-linux-gnu"

rm -f "$IMG"
truncate -s 16M "$IMG"
LD_LIBRARY_PATH="$LD_LIBRARY_PATH" "$WORK/root/sbin/mkntfs" -F -Q -L JXCOMP -c 4096 "$IMG" >/dev/null
PYTHONPATH="$WORK/lznt1-src:$HERE" python3 "$HERE/mkcompressed.py" "$IMG" "$MANIFEST"

echo
LD_LIBRARY_PATH="$LD_LIBRARY_PATH" "$WORK/root/bin/ntfsfix" -n "$IMG"

gzip -9 -c "$IMG" > "$OUT"
echo
echo "built $IMG"
echo "wrote $OUT ($(wc -c < "$OUT") bytes) and $MANIFEST"
