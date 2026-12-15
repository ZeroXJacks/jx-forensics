# Building

## Rust

```sh
rustup toolchain install stable
cargo build --release
cargo test --workspace
cargo clippy -p jx-forensics-core -p jx-forensics --all-targets -- -D warnings
cargo fmt --all --check
```

The workspace has two crates: `jx-forensics-core` and `jx-forensics`. The engine's
dependencies are serde, serde_json, sha2, hex and thiserror; the CLI adds clap.

## Desktop UI

```sh
dotnet build ui/JxForensics.Ui/JxForensics.Ui.csproj -c Release --disable-build-servers
dotnet test  ui/JxForensics.Ui.Tests/JxForensics.Ui.Tests.csproj -c Release --disable-build-servers
```

The UI test is headless (Avalonia.Headless + Skia): it builds the window,
scans through a stub engine and renders a frame to `ui-smoke.png` in the system temp directory. It
catches XAML and binding breakage without a display. On Linux it needs
`libfontconfig1`.

The UI talks to the CLI. Point it at the binary with `JX_CLI`:

```sh
JX_CLI=$PWD/target/release/jx-forensics dotnet run --project ui/JxForensics.Ui
```

## Test image

`tests/fixtures/jx-forensics-fixture.img.gz` is committed. To rebuild it from
scratch, see `tools/fixture/build.sh`; it needs `gcc`, `python3` and the
ntfs-3g packages, but no root and no FUSE.

## CI

`.github/workflows/ci.yml` runs on every push to `main` and on pull requests.
It has two matrices: Rust (Linux and Windows: fmt, clippy with `-D warnings`,
tests, release build) and the UI (Linux and Windows: build, headless test).

## The app icon

The icon is one drawing, kept as SVG, with the rasters generated from it:

```
assets/icon/icon.svg        the drawing, on a 512 grid
assets/icon/icon-{16,24,48}.svg   optical variants: whole-pixel geometry at those sizes
assets/icon/generate.py     writes the SVGs, every PNG and app.ico
assets/icon/png/            app-16 ... app-512
assets/icon/app.ico         the multi-size Windows icon: 16, 24, 32, 48, 64, 128, 256
```

```sh
cd assets/icon && python3 generate.py     # needs ImageMagick 7 with the rsvg delegate
```

The proportions are measured off the approved render: a cluster is 15.6% of the
tile edge, the outline wall 15% of a cluster, a connector 17.5% thick and 81% of
the gap long, corners at 16% of a cluster. Geometry is on a 512 grid so the
power-of-two sizes land on whole pixels - at 32 px a cluster is 5 px and a gap
2 px. 16, 24, 32, 48 and 64 px have their own grid for the same reason: a 0.5 px
gap, or a connector that straddles two rows at half alpha, renders as grey mush.

The UI project carries `Assets/app.ico` (embedded in the executable by
`ApplicationIcon`, which is what Explorer, the file-properties dialog and a
pinned taskbar icon read) and `Assets/app-256.png` (the window icon). Both are
copies: `generate.py` writes the originals under `assets/icon/`, and
`IconTests` fails if the window icon stops loading.

On Linux the window icon alone is not enough: GNOME and KDE look up a running
window's icon through the `.desktop` file matched by `WM_CLASS`
(`JxForensics.Ui`), so the release tarball should ship `packaging/linux/` - the
desktop entry and `install.sh` - with `assets/icon/png/` copied in as `icons/`.

## Packaging the Linux tarball

What the archive needs, beyond the binaries:

- `JxForensics.Ui`, `jx-forensics`, `libSkiaSharp.so`, `libHarfBuzzSharp.so`,
  all executable or readable as appropriate (the current archive already does
  this).
- `README.md`, `LICENSE`.
- `icons/app-{16,24,32,48,64,128,256,512}.png` from `assets/icon/png/`.
- `jx-forensics.desktop` and `install.sh` from `packaging/linux/`.
