# JX Forensics

It recovers deleted files from a disk image, and tells you before extraction
whether their data has been overwritten. Read-only, image-first, no network.
Rust engine, command line, Avalonia desktop app.

This repository is the skeleton plus a working core: the engine finds deleted
MFT records on a real NTFS image, tells you whether their data clusters have
been reused, and extracts what is still there. It is not a finished product.

## What it does not do

- It does not recover overwritten data. When the clusters have been handed to
  another file, the tool says so instead of writing out another file's bytes.
- No live-disk support in the first release. Images only: raw `.dd`/`.img`, or a whole-disk image with an MBR or GPT table.
- On any FAT width, a deleted file's clusters are read as contiguous from its
  first cluster, because FAT clears the chain on delete. A file that was
  fragmented before deletion can come back short, and every record says so.
- Nothing is promised on an SSD with TRIM enabled. TRIM plus garbage
  collection can erase the data before an image is ever taken, and no software
  undoes that.

## Status, honestly

| Part | State |
|---|---|
| `crates/core` (engine), NTFS | builds, 24 tests pass; on a 14-file deletion test it finds 12 records and writes 11 of them byte-exact, 1 partial, 2 lost to reused records |
| `crates/core` (engine), FAT32 | 5 tests pass on a real 64 MB `mkfs.vfat` volume: 5 deleted entries found, 4 files written byte-exact, the fifth refused because a live file took its clusters |
| `crates/core` (engine), FAT12 and FAT16 | 5 tests each on real `mkfs.fat` volumes (`fsck.fat -n` clean): a 1.44 MB floppy at 2,847 clusters for FAT12 and a 16 MB volume at 32,481 for FAT16. 5 deleted entries found on each, 4 files written byte-exact, the fifth refused because a live file took its clusters. The 12-bit slots and the fixed root directory region are read from the volume, not assumed |
| `crates/core` (engine), exFAT | 5 tests pass on a real 64 MB `mkfs.exfat` volume (`fsck.exfat -n` clean): 4 deleted files found, 3 written byte-exact, the fourth refused because a live file took its clusters. Each record carries the limit on what was read: a contiguous stream's extent comes from the record, a fragmented one's is an assumption |
| `crates/core` (engine), exFAT fragmentation | 7 tests on a second 64 MB `mkfs.exfat` volume with 512-byte clusters, where a deleted directory and a deleted file are really fragmented and the gaps between their pieces are live files. A fragmented directory whose FAT chain survived deletion is read through the chain and all seven of its children come back byte-exact, including the three in the second cluster; a fragmented directory whose chain was cleared reports `1 of 2 clusters readable` and lists only what the first cluster held. `fsck.exfat -n` is clean on both delete shapes |
| `crates/cli` (`jx-forensics`) | builds, scans, extracts, writes JSONL; the paid capabilities are not in this tree |
| `ui/` (Avalonia) | builds on Linux, 5 tests pass (headless render + extraction verification); lists every record with name, path, size, three timestamps and confidence, and saves through a destination picker whose result is re-hashed on disk |
| CI | green on GitHub: fmt, clippy, tests and the release build on Linux and Windows |
| `$UsnJrnl`, carving | built, in the paid component, not in this repository |
| NTFS compression | decoded: the stream's compression units are LZNT1, and `crates/core/src/lznt1.rs` decompresses them unit by unit. The last unit is a whole frame and the record's data size says where the file ends inside it, so a unit that decodes past the file is trimmed, not refused. Two fixtures prove it, and they are not equal: `windows_lznt1.rs` compresses a file with Windows' own driver on the Windows runner and compares the bytes that come back, and `compressed_scan.rs` reads a stream written by the `lznt1` Python package on every platform. A stream carrying the compressed flag that was never compressed is refused, with the reason |
| EFS | read, and decrypted **when given the key**: the `$EFS` stream is parsed into its DDF and DRF entries (user, SID, certificate thumbprint, container, provider), and `--efs-key <private key>` unwraps the file key and decrypts the stream with AES-256-CBC or 3DES, one 512-byte sector at a time with the IV the format derives from each sector's offset. Without a key the record is refused with the certificate it needs and the `certutil -exportPFX` command that produces the key file; a record whose `$EFS` stream is gone says so instead, because no key brings that file back. The key file is a PKCS#8 or PKCS#1 private key (PEM or DER), or the `.pfx` Windows exports, whose MAC is verified before anything is decrypted so a wrong password or a damaged file refuses instead of decrypting garbage; its password comes from `--efs-password-file`, never from the command line, and a `.pfx` also converts with the one `openssl pkcs12` command the refusal spells out. EFS stores no integrity tag, so the decrypted bytes are what the key produced and the record says so |
| `$LogFile` | read and replayed, in memory: 12 tests on a 64-page log written by `tools/fixture/mklogfile.py` in the structures `fs/ntfs3/fslog.c` defines. `--replay-logfile redo` brings a record forward to the state the log recorded; `--replay-logfile undo` puts it back the way it was before the logged change, which is how a record reused after a deletion gives up the name of its previous occupant. A replay that cannot account for every record refuses, naming the LSN and the operation. **Scope, honestly: what replay recovers is records whose changes are still in the log.** The log is a ring that wraps at 64 MiB, so a change older than the ring is gone, and a record whose `$EFS` or attributes went with it is gone with it. **No log written by Windows has been tested.** What has been tested is that ntfs-3g's own replay tool, `ntfsrecover`, accepts this fixture and agrees with our reader about its LSNs and its uncommitted record; `tests/fixtures/README.md` says what that does and does not establish |
| E01, Ex01 (Expert Witness) | read: 12 tests on containers written by libewf's `ewfacquire` and by `tools/fixture/mkadcrypt.py`, in `tests/fixtures/ewf`. A two-segment E01 set and a two-segment Ex01 set each rebuild to the image that went in, byte for byte (SHA-256); an Ex01 container of the FAT32 volume reports the same records, hashes and states as the raw image; an AD-encrypted container opens with its password and refuses without one. Refused by name, with the reason: logical evidence files (`.L01`, `.Lx01`), bzip2 chunks, any unknown compression-method number, EnCase's unpublished EWF2 encryption, and AD sets sealed to a certificate. No EnCase- or FTK-written container has been tested; `tests/fixtures/README.md` says what that leaves unproven |
| Partition tables | read: MBR with its extended chain, and GPT with both of its CRCs checked before an entry is believed. A whole-disk image is scanned at the volume the table names; a disk holding more than one readable volume is refused, with the list, unless `--partition <n>` chooses one. 6 tests |
| VSS | paid edition, **not in this build**: shadow copy reading is not part of the free engine, and this repository contains none of it |
| FAT width | decided by the cluster count, as Microsoft defines it: under 4,085 clusters is FAT12, under 65,525 is FAT16, above is FAT32. A boot sector whose geometry and shape disagree is refused, not guessed at |
| exFAT gaps | a fragmented deleted stream whose FAT chain was cleared cannot be recovered: the bitmap says the clusters are free, the record says how many there were, and nothing on the volume says which. The record reports the truncation rather than guessing. No `$ATTRIBUTE_LIST` equivalent, no carving of fragmented files. Deleted names beyond the first 15 characters are read from the remaining name entries when they are still there |

The one thing this repository has that a design document does not: a scan of a
real NTFS volume, with real deletions, that returns real files.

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
| `jx-forensics-cli-windows.zip` (command line) | Windows 10 or 11, 64-bit, **and the Microsoft Visual C++ 2015-2022 redistributable**. The CLI links the C runtime dynamically: without `VCRUNTIME140.dll` it does not start, and a clean Windows install does not have that file. |
| `jx-forensics-linux-x64.tar.gz` (desktop) | A 64-bit Linux with glibc 2.34 or newer (Ubuntu 22.04+, Debian 12+, Fedora 35+), an X11 session, and the desktop libraries: libX11, libxcb, fontconfig, freetype and ICU. |
| `jx-forensics-cli-linux-x64.tar.gz` (command line) | glibc 2.34 or newer. Beyond libc and libgcc_s it links nothing. |

The desktop app runs the CLI, and finds it beside itself, so the two binaries
travel together. On Linux, `packaging/linux/install.sh` puts the app, the icon
and a menu entry in `~/.local` for the current user, with no root and nothing
written outside the home folder:

```sh
tar xzf jx-forensics-linux-x64.tar.gz -C jx-forensics
cd jx-forensics && ./install.sh
```

The icon is the interrupted cluster chain: three filled clusters joined by short
connector bars, and a fourth cut off by a gap and drawn as an outline. It is the
same icon in both editions, and it is generated from `assets/icon/icon.svg` -
see `docs/build.md`.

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

## Edition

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
