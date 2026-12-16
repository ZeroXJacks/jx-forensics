#!/usr/bin/env python3
"""JX Forensics app icon: one geometry table -> SVG masters -> every raster size -> .ico.

Concept A, "interrupted cluster chain": four clusters in a row. The first three
are filled teal and joined by short cream connector bars - a file-allocation
chain that still holds together. The fourth is cut off by a gap with no bar and
drawn as an orange outline: the record whose clusters were handed to something
else, so its data cannot be trusted. No checkmark, no X, no badge, and the same
icon for both editions.

Geometry is measured off the approved render and expressed on a 512 grid, which
every power-of-two size divides exactly: at 32 px a cluster is 5 px and a gap
2 px, so nothing lands on a half pixel. 16, 24 and 48 px get their own grid for
the same reason - a 0.5 px gap renders as grey mush.

Run:  python3 generate.py [--out DIR]
Needs ImageMagick 7 built with the rsvg delegate (SVG -> PNG). Nothing else.
"""
from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys

BG = "#111B27"           # tile
FILLED = "#36B6A0"       # a cluster the chain still holds
BAR = "#F2F0E9"          # the link between two clusters
INTERRUPTED = "#E6A34B"  # the interrupted cluster, drawn as an outline

# One grid per size family. `block` is the cluster edge, `gap` the space between
# clusters, `margin` the space to the tile edge, `radius` the cluster corner,
# `stroke` the outline wall, `bar_inset` how far a connector stops short of the
# clusters it joins, `bar_thick` its thickness.
GRIDS = {
    # The master, in the proportions of the approved render: a cluster is 15.6%
    # of the tile, the outline wall 15% of a cluster, a connector 17.5% thick and
    # 81% of the gap long, corners at 16% of a cluster.
    512: dict(size=512, block=80, gap=32, margin=48, radius=13, stroke=12, bar_inset=3, bar_thick=14),
    # Optical variants: whole-pixel geometry at the size it is used at, so no
    # edge lands on a half pixel and the outline stays a clean one or two pixels.
    64: dict(size=64, block=10, gap=4, margin=6, radius=2, stroke=2, bar_inset=0, bar_thick=2),
    48: dict(size=48, block=7, gap=4, margin=4, radius=1, stroke=1, bar_inset=0, bar_thick=1),
    32: dict(size=32, block=5, gap=2, margin=3, radius=1, stroke=1, bar_inset=0, bar_thick=1),
    24: dict(size=24, block=4, gap=2, margin=1, radius=1, stroke=1, bar_inset=0, bar_thick=2),
    16: dict(size=16, block=3, gap=1, margin=0, radius=0, stroke=1, bar_inset=0, bar_thick=1),
}

# Sizes the raster set carries; anything without its own grid is the 512 grid scaled.
SIZES = [16, 24, 32, 48, 64, 128, 256, 512]


def grid(size: int) -> dict:
    if size in GRIDS:
        g = dict(GRIDS[size])
    else:
        m = GRIDS[512]
        k = size / 512.0
        g = dict(size=size, **{key: m[key] * k for key in
                               ("block", "gap", "margin", "radius", "stroke", "bar_inset", "bar_thick")})
    g["y"] = (size - g["block"]) // 2
    return g


def fmt(v: float) -> str:
    if abs(v - round(v)) < 1e-9:
        return str(int(round(v)))
    return f"{v:.4f}".rstrip("0").rstrip(".")


def svg(g: dict, mono: str | None = None) -> str:
    """The icon as SVG. `mono` inks every shape in one colour (the monochrome check)."""
    s, b = g["size"], g["block"]
    gap, m, r, y = g["gap"], g["margin"], g["radius"], g["y"]
    bg = BG if mono is None else None
    teal = mono or FILLED
    bar = mono or BAR
    ring = mono or INTERRUPTED
    xs = [m + i * (b + gap) for i in range(4)]

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{fmt(s)}" height="{fmt(s)}" '
        f'viewBox="0 0 {fmt(s)} {fmt(s)}">',
        '  <title>JX Forensics</title>',
    ]
    if bg is not None:
        out.append(f'  <rect x="0" y="0" width="{fmt(s)}" height="{fmt(s)}" fill="{bg}"/>')

    # The chain: three clusters and the link between each pair. The link stops
    # just short of both clusters, which is what makes it read as a connector
    # rather than as one long bar.
    for i in range(3):
        out.append(
            f'  <rect x="{fmt(xs[i])}" y="{fmt(y)}" width="{fmt(b)}" height="{fmt(b)}" '
            f'rx="{fmt(r)}" ry="{fmt(r)}" fill="{teal}"/>'
        )
        if i < 2:
            x0 = xs[i] + b + g["bar_inset"]
            x1 = xs[i + 1] - g["bar_inset"]
            t = g["bar_thick"]
            out.append(
                f'  <rect x="{fmt(x0)}" y="{fmt(y + (b - t) / 2)}" '
                f'width="{fmt(x1 - x0)}" height="{fmt(t)}" fill="{bar}"/>'
            )

    # The interrupted cluster: same footprint as a filled one, drawn as a wall.
    inset = g["stroke"] / 2.0
    out.append(
        f'  <rect x="{fmt(xs[3] + inset)}" y="{fmt(y + inset)}" '
        f'width="{fmt(b - g["stroke"])}" height="{fmt(b - g["stroke"])}" '
        f'rx="{fmt(max(r - inset, 0))}" ry="{fmt(max(r - inset, 0))}" '
        f'fill="none" stroke="{ring}" stroke-width="{fmt(g["stroke"])}"/>'
    )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def render(svg_path: str, png_path: str, size: int) -> None:
    exe = shutil.which("magick") or shutil.which("convert")
    if not exe:
        sys.exit("no ImageMagick on PATH: cannot rasterise the SVG")
    subprocess.run(
        [exe, "-background", "none", svg_path, "-resize", f"{size}x{size}!", f"png32:{png_path}"],
        check=True, capture_output=True,
    )


def dib_entry(png_path: str, size: int) -> bytes:
    """A 32bpp BITMAPINFOHEADER entry: what older Windows tools expect at small sizes."""
    from PIL import Image

    im = Image.open(png_path).convert("RGBA")
    w = h = size
    hdr = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, w * h * 4, 0, 0, 0, 0)
    px = im.load()
    rows = []
    for yy in range(h - 1, -1, -1):  # bottom-up
        row = bytearray()
        for xx in range(w):
            rr, gg, bb, aa = px[xx, yy]
            row += bytes((bb, gg, rr, aa))
        rows.append(bytes(row))
    stride = ((w + 31) // 32) * 4
    return hdr + b"".join(rows) + b"\x00" * (stride * h)


def write_ico(pngs: dict[int, str], out_path: str) -> None:
    """Multi-size .ico: DIB entries to 64 px, PNG entries above (Vista and later)."""
    entries = []
    for size in sorted(pngs):
        entries.append((size, dib_entry(pngs[size], size) if size <= 64
                        else open(pngs[size], "rb").read()))
    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    directory, body = b"", b""
    for size, data in entries:
        dim = 0 if size >= 256 else size
        directory += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        body += data
    with open(out_path, "wb") as f:
        f.write(header + directory + body)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument("--tmp", default="/tmp/jxicon")
    args = ap.parse_args()
    out, tmp = args.out, args.tmp
    os.makedirs(os.path.join(out, "png"), exist_ok=True)
    os.makedirs(tmp, exist_ok=True)

    # The committed vector masters: the drawing, and each optical variant.
    open(os.path.join(out, "icon.svg"), "w").write(svg(grid(512)))
    for size in (48, 24, 16):
        open(os.path.join(out, f"icon-{size}.svg"), "w").write(svg(grid(size)))

    pngs = {}
    for size in SIZES:
        src = os.path.join(tmp, f"icon-{size}.svg")
        open(src, "w").write(svg(grid(size)))
        png = os.path.join(out, "png", f"app-{size}.png")
        render(src, png, size)
        pngs[size] = png
    # The .ico carries Windows' sizes only: the format tops out at 256.
    write_ico({k: v for k, v in pngs.items() if k <= 256}, os.path.join(out, "app.ico"))

    # Monochrome check: one ink, at 32 px.
    for name, ink in (("mono-white", "#FFFFFF"), ("mono-black", "#000000")):
        p = os.path.join(tmp, f"{name}.svg")
        open(p, "w").write(svg(grid(32), mono=ink))
        render(p, os.path.join(tmp, f"{name}.png"), 32)

    for f in ("icon.svg", "icon-16.svg", "icon-24.svg", "icon-48.svg", "app.ico"):
        p = os.path.join(out, f)
        print(f"{p}  {os.path.getsize(p)} bytes")
    for size in SIZES:
        print(f"{pngs[size]}  {os.path.getsize(pngs[size])} bytes")


if __name__ == "__main__":
    main()
