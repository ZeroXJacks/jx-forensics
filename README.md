<p align="center">
  <img src="assets/icon/png/app-256.png" width="112" alt="JX Forensics icon: three filled clusters joined by connector bars, a fourth cut off by a gap">
</p>

<h1 align="center">JX Forensics</h1>

<p align="center">
  Recovers deleted files from a disk image and tells you, before extraction,<br>
  whether each file's data is still intact or already overwritten.
</p>

<p align="center">
  <a href="https://github.com/ZeroXJacks/jx-forensics/releases/latest"><img alt="version" src="https://img.shields.io/github/v/release/ZeroXJacks/jx-forensics?style=flat&label=version&labelColor=2b2b2b&color=e8722a"></a>
  <a href="https://github.com/ZeroXJacks/jx-forensics/stargazers"><img alt="stars" src="https://img.shields.io/github/stars/ZeroXJacks/jx-forensics?style=flat&label=stars&labelColor=2b2b2b&color=e8722a"></a>
  <img alt="platform" src="https://img.shields.io/badge/platform-Windows%2010%2F11%20%C2%B7%20Linux%20x64-3b6ea5?style=flat&labelColor=2b2b2b">
  <img alt="stack" src="https://img.shields.io/badge/stack-Rust%20%C2%B7%20Avalonia-2f2f2f?style=flat&labelColor=2b2b2b">
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/github/license/ZeroXJacks/jx-forensics?style=flat&label=license&labelColor=2b2b2b&color=2ea44f"></a>
</p>

<p align="center">
  <img src="docs/screenshots/results.png" width="100%" alt="The JX Forensics results screen: six deleted records, each with a verdict and a confidence figure, with photo.jpg selected to show that all 25 of its clusters are now owned by another file">
</p>

JX Forensics reads a disk image and rebuilds what was deleted from it: the name,
the path, the size, the deletion time, and a verdict on the data itself, so you
know what is worth recovering before you recover anything. The free desktop and
command-line downloads are on the
[releases page](https://github.com/ZeroXJacks/jx-forensics/releases); the product
page is [jx-forensics.pages.dev](https://jx-forensics.pages.dev). The
capabilities below are in v1.0.4.

## What it does

- **Reads the image, never writes it.** `Image` has no write method, and
  extraction refuses a destination inside the image path. Everything recovered
  goes to a separate directory.
- **Gives a verdict per deleted file before extraction.** Each record is marked
  *data still free* (the clusters are unallocated and can be recovered),
  *sectors partly taken*, *written over* (the clusters now belong to another
  file, so the data is gone), or *resident* (the record holds the bytes itself).
- **Computes the confidence.** Five observable factors per record, not a
  percentage typed into a slide.
- **Verifies what it extracts.** Each extracted file is hashed, so you can check
  it against the record.
- **Ships a CLI and a desktop app.** The desktop app runs the bundled CLI and
  shows the same records, verdicts and hashes.

It opens raw images (`dd`, `.img`, `.raw`) and E01/Ex01 sets. It does not touch a
live disk: take an image first.

## What it does not do

- It does not recover overwritten data. When the clusters have been handed to
  another file, the tool says so instead of writing out another file's bytes.
- On FAT12, FAT16 and FAT32, a deleted file is read as contiguous from its first
  cluster because FAT clears the chain on delete. The record describes the
  assumption. A file that was fragmented before deletion may come back short.
- Nothing is promised on an SSD with TRIM enabled. The drive may erase the data
  before an image is ever taken.

## What's in v1.0.4

| Part | State |
|---|---|
| NTFS | Reads deleted MFT records and uses the allocation bitmap to report cluster reuse. The committed deletion and coverage fixtures check names, paths, extraction and hashes. |
| FAT12, FAT16 and FAT32 | Reads all three widths, selected by cluster count. The fixtures cover recovery from each width and refusal when a live file took the clusters. The FAT12 and FAT16 root directory is read from its fixed region. |
| exFAT | Reads deleted files and directories. A fragmented directory whose FAT chain survives deletion is read through that chain. When the chain is gone, it reports truncation rather than guessing. Contiguous streams use the extent recorded on disk. |
| NTFS compression | Extracts LZNT1 streams and trims the last unit to the recorded size. The scan verdict describes cluster allocation, not whether decompression will succeed. If extraction encounters malformed LZNT1 data, it refuses the stream and writes no recovered file. |
| NTFS EFS | Use CLI `--efs-key <file>` with the matching PKCS#8 or PKCS#1 key (PEM or DER), or a Windows PFX with `--efs-password-file`. Supported file ciphers are AES-256-CBC and 3DES. Without the matching key or necessary EFS metadata, extraction is refused. EFS does not authenticate the decrypted bytes. |
| NTFS `$LogFile` | CLI `--replay-logfile redo` or `undo` replays retained changes in memory without modifying the image. Replay refuses a log it cannot apply whole. The test fixture was cross-checked with `ntfsrecover`; no Windows-written log has been tested. |
| E01 and Ex01 | Opens single- and multi-segment E01 and Ex01 sets starting at the first segment; use CLI `--password-file` for a supported AD-encrypted set. Logical evidence files (`.L01`, `.Lx01`), bzip2 chunks, EnCase's unpublished EWF v2 encryption and certificate-sealed AD sets are refused. EnCase- and FTK-written containers have not been tested; see [the fixture notes](tests/fixtures/README.md). |
| MBR and GPT | Scans the only readable partition automatically, including MBR logical partitions. The CLI lists candidates when several are readable; choose one with `--partition <n>`. GPT header and table CRCs are checked. |
| CLI | Scans, extracts and writes JSONL. Use it for EFS keys and passwords, AD passwords, explicit partition selection and `$LogFile` replay. |
| Avalonia desktop | Runs the bundled CLI, shows deleted records and verifies extracted files by hashing them on disk. The desktop opens raw images and unencrypted E01/Ex01 sets, starting at the first segment. It does not expose AD passwords, EFS keys, explicit partition selection or `$LogFile` replay. |
| Paid capabilities | `$UsnJrnl` reconstruction, free-space carving and shadow-copy recovery are not in these downloads. |

## Quickstart

```sh
cargo build --release

# the committed fixture is gzipped to keep the repository small
gunzip -c tests/fixtures/jx-forensics-fixture.img.gz > /tmp/fixture.img
./target/release/jx-forensics scan /tmp/fixture.img
./target/release/jx-forensics scan /tmp/fixture.img --extract /tmp/recovered --jsonl /tmp/scan.jsonl
```

Output, one row per deleted record, then one JSON object per line in the JSONL
file (contract in `docs/jsonl-contract.md`):

```
  MFT  seq ty  name                             size runs                conf  path
-----------------------------------------------------------------------------------
   66    2 DIR Old                                 0 -                   0.00  \Docs\Old
   72    2 FILE a.txt                             120 -                   0.75  \Docs\Old\a.txt
   70    2 FILE photo.jpg                      100000 2560+25             0.70  \Docs\photo.jpg
   69    2 FILE report.txt                        300 -                   1.00  \Docs\report.txt
   73    2 FILE victim.bin                     100000 617+25              1.00  \Docs\victim.bin
   71    2 FILE scan.jpg                       400000 2585+98             1.00  \Photos\scan.jpg
```

## Running a release build

The downloads are self-contained: no .NET install, no Python, no network. What
each archive still needs:

| Download | Needs |
|---|---|
| `jx-forensics-windows.zip` (desktop) | Windows 10 or 11, 64-bit. Nothing else: the .NET runtime and SkiaSharp are inside the executable. It is unsigned, so the first run shows a SmartScreen warning: "More info", then "Run anyway". |
| `jx-forensics-cli-windows.zip` (command line) | Windows 10 or 11, 64-bit. The C runtime is linked statically; no Microsoft Visual C++ redistributable is required. |
| `jx-forensics-linux-x64.tar.gz` (desktop) | A 64-bit Linux with glibc 2.34 or newer (Ubuntu 22.04+, Debian 12+, Fedora 35+), an X11 session, and the desktop libraries: libX11, libxcb, fontconfig, freetype and ICU. |
| `jx-forensics-cli-linux-x64.tar.gz` (command line) | glibc 2.34 or newer. Beyond libc and libgcc_s it links nothing. |

The desktop app runs the CLI, and finds it beside itself, so the two binaries
travel together. On Linux, `packaging/linux/install.sh` puts the app, the icon
and a menu entry in `~/.local` for the current user, with no root and nothing
written outside the home folder:

```sh
mkdir -p jx-forensics
tar xzf jx-forensics-linux-x64.tar.gz -C jx-forensics
cd jx-forensics && ./install.sh
```

The icon is the interrupted cluster chain: three filled clusters joined by short
connector bars, and a fourth cut off by a gap and drawn as an outline. It is the
same icon in both editions, and it is generated from `assets/icon/icon.svg` -
see `docs/build.md`.

## Languages

The desktop app is translated into eight languages: Arabic (right-to-left),
English, French, Spanish, German, Russian, Simplified Chinese and Turkish. The
CLI prints English.

## Layout

```
crates/core      engine: NTFS ($MFT, $Bitmap, runlists), FAT12/FAT16/FAT32 and exFAT (directory entries), extraction
crates/cli       `jx-forensics` binary
ui/              Avalonia desktop app (source, results, extraction, about; Arabic RTL + English)
tests/fixtures   real NTFS images with real deletions, and what each test expects
tools/fixture    how that image was built, reproducibly, without root
legacy           the Python reference implementation, kept for parity checks
docs             architecture, output contract, build notes
```

## The rules the code follows

1. **The source is never written.** `Image` has no write method; extraction
   refuses a destination inside the image path.
2. **A guess is worse than an unknown.** A path whose parent record was reused
   is printed as `<?66>\a.txt`, not invented. A file whose clusters were
   reused is flagged before extraction, not silently written out.
3. **Every number is computed.** Confidence is five observable factors, not a
   percentage someone typed into a slide.

## Free and paid

This is the free edition, and it is the whole engine: `$MFT` record scanning,
path rebuild from parent references, cluster verdicts, extraction and the CLI,
with no licence file and no network.

The paid capabilities - `$UsnJrnl` path reconstruction and free-space carving -
are not in this tree in any form: no module, no flag that reaches code, no
feature that would compile them in. They live in a separate component that
depends on this crate and is built outside this repository; the seam is
`crates/core/src/pro.rs`, and the free binary implements nothing there.

A build without that component reports the journal and carve sections as
unavailable, with the reason, and exits 2 if you explicitly ask for carving. It
never lets an empty section pass for "the volume had nothing".

The free build is not a demo. Gating the recovery core would make the free
edition useless, and the free edition is what earns trust.

## Regenerating the test image

See `tools/fixture/build.sh` and `tests/fixtures/README.md`. The image was
formatted with `mkntfs` and populated/deleted through libntfs-3g's own
`ntfs_create`/`ntfs_delete`, which is what the real driver runs. `ntfsfix -n`
reports the volume clean and `ntfsundelete` agrees with our results.

## License

Apache-2.0. See `LICENSE`.
