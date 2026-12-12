# Building

## Rust

```sh
rustup toolchain install stable
cargo build --release
cargo test --workspace
cargo clippy -p jx-forensics-core -p jx-forensics-license -p jx-forensics --all-targets -- -D warnings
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
scans through a stub engine and renders a frame to `/tmp/ui-smoke.png`. It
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

`.github/workflows/ci.yml` runs the Rust matrix (Linux, Windows: fmt, clippy
with `-D warnings`, tests, release build) and the UI matrix (Linux, Windows:
build, headless test). It has not been run: there is no repository to push to
yet.
