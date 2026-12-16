# Test fixtures

`jx-forensics-fixture.img.gz` is a 16 MB NTFS volume, gzip-compressed, with real
deletions on it. `expected.jsonl` is the recorded scan result.

Ten images live here. The sections below cover the ones this repository's
tests read; two of them are built for the paid component, which is not in this
tree - nothing here reads those two, and the note in their sections says so.

| Image | Read by a test in this repository? |
|---|---|
| `jx-forensics-fixture.img.gz` | yes, `crates/core/tests/fixture_scan.rs` |
| `jx-forensics-coverage.img.gz` | yes, `crates/core/tests/coverage_scan.rs` |
| `jx-forensics-fat32.img.gz` | yes, `crates/core/tests/fat32_scan.rs` |
| `jx-forensics-fat12.img.gz` | yes, `crates/core/tests/fat12_scan.rs` and `fat_probe.rs` |
| `jx-forensics-fat16.img.gz` | yes, `crates/core/tests/fat16_scan.rs` and `fat_probe.rs` |
| `jx-forensics-exfat.img.gz` | yes, `crates/core/tests/exfat_scan.rs` |
| `jx-forensics-exfat-frag.img.gz` | yes, `crates/core/tests/exfat_frag.rs` |
| `jx-forensics-compressed.img.gz` | yes, `crates/core/tests/compressed_scan.rs` |
| `jx-forensics-chunk.img.gz` | yes, `crates/core/tests/chunk_extract.rs` |
| `expected-stream.jsonl` | yes: `fixture_scan.rs` compares the whole stream byte for byte |
| `jx-forensics-logfile.img.gz` | yes, `crates/core/tests/logfile_scan.rs` |
| `jx-forensics-journal.img.gz` | no: its tests live with the paid journal reader |
| `jx-forensics-carve.img.gz` | no: its tests live with the paid carver |
| `jx-forensics-frag.img.gz` | yes, `crates/core/tests/frag_fixture.rs` (the fixture's own geometry; the stitching test is the carver's) |
| `efs-test-key.pfx` | yes, `crates/core/tests/efs_scan.rs` and the `efs::pfx` unit tests |

## What is on the volume

| Path | State |
|---|---|
| `\Keep\keeper.txt` | live (control), later grown to 100 KB |
| `\Docs\report.txt` | deleted, resident in its MFT record |
| `\Docs\photo.jpg` | deleted, 100 KB, clusters partly reused by a later write |
| `\Photos\scan.jpg` | deleted, 400 KB, clusters still free |
| `\Docs\Old` | deleted directory whose record survives |
| `\Docs\Old\a.txt` | deleted, resident, path only reachable through the deleted parent |
| `\Docs\victim.bin` | deleted, 100 KB |

Six deleted records come back: five files and one directory.

## How it was made

No root and no FUSE: the image was formatted with `mkntfs` and then populated
and deleted through `libntfs-3g`'s own `ntfs_create()` / `ntfs_delete()`, which
is the same code the real `ntfs-3g` driver runs. `tools/fixture/` holds the
builder (`ntfsbuild.c`), the exact command list (`scenario.txt`) and the
fixture-content generator (`mkfixtures.py`); `tools/fixture/build.sh` runs the
whole thing.

Two independent tools agree that the result is a valid NTFS volume with those
deletions:

- `ntfsfix -n` reports the volume clean;
- `ntfsundelete` lists the same records with the same recoverability;
- the Python reference implementation (`legacy/jx_forensics.py`, kept for parity
  checks) produces the identical six records.

## Regenerating

Rebuild only if you intend to change the fixture: timestamps are baked into
`expected.jsonl`, so a rebuild requires regenerating it.

```sh
tools/fixture/build.sh /tmp/fixture.img
jx-forensics scan /tmp/fixture.img --jsonl tests/fixtures/expected.jsonl
gzip -9 -c /tmp/fixture.img > tests/fixtures/jx-forensics-fixture.img.gz
```

The test compares a projection of the output (record number, name, path, size,
runs, cluster reuse, verdict, confidence, notes) and ignores the timestamps and
extraction paths.

# The change-journal fixture

Not read by any test in this repository. It exists for the paid component's
journal reader, whose tests live with that component; the builder is kept here
so the image can be rebuilt from its committed sources.

`jx-forensics-journal.img.gz` is a second 16 MB NTFS volume, built for one
question: what can the engine say about a deleted file when the table has
forgotten where it lived?

## What is on the volume

| Path | State |
|---|---|
| `\Users\ibrahim\Documents\notes.txt` | deleted, resident |
| `\Users\ibrahim\Documents\report.docx` | deleted, resident |
| `\Users\ibrahim\Documents\contract.docx` | deleted, resident |
| `\Users\ibrahim\Documents\photo1.jpg` | moved to `\Users\ibrahim\Archive\photo1-final.jpg`, then deleted |
| `\Users\ibrahim\Documents` | deleted as a directory, then its MFT record was taken by `\Users\ibrahim\live.bin` |
| `\Users\ibrahim\live.bin` | live, holds the record the Documents directory had |
| `\$Extend\$UsnJrnl` | the journal: 16 change records, 5 deletions |

Because the directory's record was reused, the table can only report
`<?67>\notes.txt` and its siblings. With the journal, the same records come back
as `\Users\ibrahim\Documents\notes.txt`, and the moved file comes back with both
of its names.

## How it was made

`tools/fixture/build-journal.sh` runs `scenario-journal.txt` through the same
builder as the first fixture, then `mkjournal.py` reads the finished volume -
boot sector, `$MFT` runlist, `$FILE_NAME` attributes, all parsed by that script
rather than by the engine - and writes a `$J` stream describing what the scenario
did. The `usn` command in `ntfsbuild` puts those bytes into `$Extend\$UsnJrnl`
as the named `$DATA` stream, which is where a real journal lives.

`mkjournal.py` is deliberately a second implementation of the parts the engine
also implements: if the two disagree about a record's name, parent or sequence,
the fixture test will not line up.

## Regenerating

```sh
tools/fixture/build-journal.sh          # writes tests/fixtures/jx-forensics-journal.img.gz
```

# The record-shape fixture

`jx-forensics-coverage.img.gz` is a third 16 MB NTFS volume, built for the
shapes a decoder has to get right and libntfs-3g will not produce on demand:
a fragmented file, a sparse file, a compressed stream and an alternate data
stream, all inside deleted directories.

## What is on the volume

| Path | State |
|---|---|
| `\Projects` | deleted directory, record survives |
| `\Projects\2026` | deleted directory, record survives |
| `\Projects\2026\plan.md` | deleted, 180 bytes resident in its MFT record |
| `\Projects\2026\photo.bin` | deleted, 24 KB in three separate runs of two clusters |
| `\Projects\2026\sparse.img` | deleted, 24 KB: two clusters, a two-cluster hole, two more |
| `\Projects\2026\packed.bin` | deleted, compressed flag set, 8 KB: refused, not decoded |
| `\Projects\2026\secret.txt` | deleted, 96 bytes resident, plus a 47-byte stream named `notes` |

Seven records come back. Five files are written and their SHA-256 hashes equal
the bytes the builder put in the image; the compressed one is refused with its
reason and no file is created for it.

## How it was made, and what that proves

`tools/fixture/build-coverage.sh` formats the volume with `mkntfs`, then
`tools/fixture/mkcoverage.py` writes the deleted records itself: it grows `$MFT`
by two clusters so there are record slots, builds each record with its own
`$STANDARD_INFORMATION`, `$FILE_NAME` and `$DATA` attributes, applies the
update-sequence fixup the way NTFS does, and writes the file bytes into free
clusters that it leaves marked free in `$Bitmap`.

So this image proves the decoder against record shapes, not against a Windows
disk. The records are constructed, not created by an operating system; the
first two fixtures are the ones that cover real `ntfs_create`/`ntfs_delete`
records. `ntfsfix -n` accepts the result as a valid volume, which is the check
that the records are well formed rather than merely readable by this engine.

The builder prints the SHA-256 of every file it writes, and the test asserts
those same hashes, so a change in the decoder that alters one byte fails the
test with the file's name on it.

## Regenerating

```sh
tools/fixture/build-coverage.sh         # writes tests/fixtures/jx-forensics-coverage.img.gz
```

# The FAT32 fixture

`jx-forensics-fat32.img.gz` is a 64 MB FAT32 volume formatted by `mkfs.vfat`,
with files written and then deleted the way an operating system does it. FAT
has no record table, so this image tests a different decoder from the NTFS
ones.

## What is on the volume

| Path | State |
|---|---|
| `\HELLO.TXT` | deleted, 300 bytes, one cluster |
| `\DATA\BIG.BIN` | deleted, 2,500 bytes across five clusters |
| `\DATA\SUB\NESTED.TXT` | deleted, 700 bytes, inside a nested directory |
| `\holiday-photo-2026.jpg` | deleted, 1,200 bytes, long name rebuilt from its orphaned long-name entries |
| `\VICTIM.DAT` | deleted, 900 bytes, then a live file took its clusters |
| `\KEEP.TXT` | live: must never be reported as deleted |
| `\TAKER.BIN` | live: holds the clusters `VICTIM.DAT` used |

Five deleted entries come back. Four files are written and their SHA-256s equal
the bytes that went in, listed in `fat32-manifest.json`. `VICTIM.DAT` is
reported as overwritten with nothing written, because the clusters now belong
to `TAKER.BIN`.

## How it was made

`tools/fixture/build-fat32.sh` formats the volume and runs `mkfat32.py`, which
does what the operating system does: allocate clusters in the FAT, write the
data, write the directory entry and the long-name entries Windows writes, then
delete by setting the first byte of every entry to 0xE5 and clearing the chain.

`fsck.fat -n` is the independent check. It reports no errors on this image,
which is the evidence that the volume is well formed rather than merely
readable by this decoder.

## Regenerating

```sh
tools/fixture/build-fat32.sh           # writes the image and fat32-manifest.json
```

## What this image does not prove

The decoder assumes a deleted file's clusters are contiguous from its first
cluster, because FAT clears the chain on delete. That assumption is stated in
every record's notes and it is wrong for a file that was fragmented before
deletion; this image has no fragmented deleted file, so nothing here tests that
case either way.

# The FAT12 and FAT16 fixtures

`jx-forensics-fat12.img.gz` is a 1.44 MB volume formatted by `mkfs.fat -F 12`
and `jx-forensics-fat16.img.gz` is a 16 MB volume formatted by `mkfs.fat -F 16`
(dosfstools 4.2, 512-byte clusters). They exist because the two widths are not
FAT32 with a smaller table: the 12-bit slot packs two entries into three bytes,
the root directory is a fixed region between the FATs and the data area instead
of a cluster chain, and the width itself is decided by the cluster count.

| Image | Geometry | Root directory |
|---|---|---|
| `jx-forensics-fat12.img.gz` | 2,847 clusters of 512 B | 224 entries in 14 sectors |
| `jx-forensics-fat16.img.gz` | 32,481 clusters of 512 B | 512 entries in 32 sectors |

Both carry the same scenario as the FAT32 image: `HELLO.TXT` (300 bytes),
`DATA\BIG.BIN` (2,500), `DATA\SUB\NESTED.TXT` (700) and
`holiday-photo-2026.jpg` (1,200, a long name rebuilt from its orphaned
long-name entries) are deleted, `VICTIM.DAT` (900) is deleted and then a live
`TAKER.BIN` takes its clusters, and `KEEP.TXT` stays live. Five deleted entries
come back on each, four are written byte-exact against the manifests, and the
taken one is reported overwritten with nothing written.

## How they were made

`tools/fixture/build-fat1216.sh` formats each volume and runs
`tools/fixture/mkfat.py`, which does what the operating system does: allocate
clusters in the FAT at that width, write the data, write the directory entry
and the long-name entries, then delete by setting the first byte of every entry
to 0xE5 and clearing the chain. The script reads the width back out of the boot
sector and refuses to build if the volume is not the width it was asked for.

`fsck.fat -n` is the independent check, and it reads the same boot sector from
its own implementation. It reports no errors on either image.

## What these images do not prove

The contiguous assumption is the same as on FAT32 and is stated the same way in
every record: neither image has a fragmented deleted file. Nothing here tests a
FAT12 or FAT16 volume written by Windows, by a camera, or by anything other than
`mkfs.fat`; the deleted-entry shapes are the ones dosfstools leaves.

Nothing here tests the probe against a boot sector that lies about its own
geometry. That is covered by the unit tests in `crates/core/src/fat.rs` and by
`crates/core/tests/fat_probe.rs`, which build such sectors by hand rather than
committing an image that is deliberately malformed.

# The exFAT fixture

`jx-forensics-exfat.img.gz` is a 64 MB exFAT volume formatted by `mkfs.exfat`
(exfatprogs 1.2.0, 512-byte sectors, 4096-byte clusters, 15,872 clusters), with
four files written and then deleted the way a device deletes them: the InUse bit
cleared on every entry of the set, the FAT chain cleared, and the cluster bits
freed in the volume's allocation bitmap.

`KEEP.TXT` and `TAKER.BIN` stay live. `TAKER.BIN` is given the clusters that
`VICTIM.DAT` had, so that record points at another file's data.

The deleted files are `HELLO.TXT` (300 bytes), `BIG.BIN` (40,000),
`holiday-photo-2026.jpg` (120,000) and `VICTIM.DAT` (90,000). Their SHA-256s
before deletion are in `exfat-manifest.json`. Three come back byte-exact;
`VICTIM.DAT` is reported as overwritten with nothing written.

## How it was made

`tools/fixture/build-exfat.sh` fetches the exfatprogs Debian package (unpacked
without root, the way `build-fat32.sh` gets dosfstools), formats the volume and
runs `mkexfat.py`, which sets the allocation bitmap, writes the data and the
entry set the way a device does, then deletes by clearing the InUse bit on every
entry of the set.

`fsck.exfat -n` is the independent check. On this image it reports
`clean. directories 1, files 2` - the two live files, with the deleted sets
invisible to it because they are correctly deleted. The name hash in each stream
extension is the one exfatprogs computes; an earlier draft used the wrong one and
`fsck.exfat` caught it, which is why it is worth running.

## Regenerating

```sh
tools/fixture/build-exfat.sh           # writes the image and exfat-manifest.json
```

## What this image does not prove

Every file here was written in one contiguous extent, so the fixture proves the
`NoFatChain` path and the bitmap check, not the fragmented path: the fragmented
cases have their own image, below.

It also proves nothing about names longer than the entries still on disk, or
about exFAT on a device that writes its metadata differently from exfatprogs. No
volume formatted by Windows or macOS has been tested. The fragmented cases have
their own image, below.

# The fragmented exFAT fixture

`jx-forensics-exfat-frag.img.gz` is a second 64 MB `mkfs.exfat` volume, with
512-byte clusters so a directory cluster holds 16 entry slots, which is what
makes a directory that spans two clusters cheap to build and easy to inspect.
Every piece of every fragmented stream is separated by a live file, so no
cluster in the image is marked allocated without an owner.

| Path | State |
|---|---|
| `\Archive` | fragmented directory (clusters 46 and 48), deleted with its FAT chain left in place |
| `\Lost` | fragmented directory (clusters 49 and 51), deleted with its FAT chain cleared |
| `\Photos` | contiguous directory, deleted normally: the control |
| `\frag-video.mp4` | fragmented file (clusters 53, 55, 57), chain left in place |
| `\frag-lost.bin` | fragmented file (clusters 58 and 60), chain cleared |

`\Archive`'s first cluster is filled to its last slot with entry sets, so there
is no end-of-directory marker in it and the directory provably continues into
the second cluster. Three of its children live there, and those three are what a
decoder that assumed a contiguous extent could never reach.

`\Lost` is the same shape deleted the other way. Its first cluster's four
children are still readable; the child in the second cluster is not, and the
record says how much of the directory could not be read rather than returning a
short listing.

## How it was made

`tools/fixture/build-exfat-frag.sh` formats the volume and runs
`tools/fixture/mkexfatfrag.py`. The builder asserts its own premises before it
writes the image and refuses to build otherwise: the two clusters of each
fragmented stream are not adjacent, the FAT says what the delete shape requires,
and no non-final directory cluster ends in a marker.

## What this image does not prove

The two delete shapes are both real volume states, and `fsck.exfat -n` reports
the image clean: a FAT entry on a cluster the bitmap says is free is not an
inconsistency, because no live entry claims it. Which shape Windows leaves
behind on a given delete is not something this image can settle - it was written
by a script, not by Windows - so the decoder supports both and says in each
record which one it found.

Nothing here tests a fragmented directory more than two clusters long, a
fragmented stream whose chain survives only in part, or a volume whose clusters
were reused between the delete and the image being taken.

## The compressed-file fixture

`jx-forensics-compressed.img.gz` is a 16 MB `mkntfs` volume with two deleted
records whose `$DATA` carries the compressed flag and holds genuine LZNT1
compression units: 86,800 bytes of plaintext in two units of 16 clusters, the
compressed bytes in one or two clusters, the rest of each unit sparse. That is
the layout NTFS writes for a compressed stream.

The two records differ in their last unit, which is the shape that decides
whether the decoder is right:

| record | last unit | what it holds |
| --- | --- | --- |
| `compressed-report.txt` | only the bytes that are left in it | the stream decodes to exactly what the record's data size asks for |
| `compressed-frame.txt` | the whole 65,536-byte frame, tail padded with zeros | the stream decodes past the file's size, which is what Windows writes: a writer compresses the frame, not the file |

The compressed bytes were produced by the `lznt1` Python package
(you0708/lznt1 0.2, Apache-2.0), which implements the same Microsoft format and
shares no code with the Rust decoder. `compressed-manifest.json` holds the
SHA-256 of both plaintexts.

## How it was made

`tools/fixture/build-compressed.sh` formats the volume, unpacks the Python
package, and runs `tools/fixture/mkcompressed.py`, which grows `$MFT` for two
record slots, compresses each unit, writes its clusters, and builds the records
with their runlists and their compression unit. The script refuses to build if
the writer's own round trip does not match, and it prints the compression ratio
of each unit, so a fixture that stopped compressing would be visible in the build
log rather than silently proving nothing.

The MFT it grows is two extents on this volume, so the script maps record
offsets through the MFT's own runlist. A linear `mft_lcn * cluster + index *
record` offset writes the second record over another file's clusters, and the
scan of the image then reports exactly that.

`ntfsfix -n` reports the volume processed successfully.

## What this image does not prove

That Windows writes the same shape. These streams were written by a Python
implementation of the same document, so a pass here says the decoder reads a
stream it did not write, and nothing more. `crates/core/tests/windows_lznt1.rs`
is the test that covers a stream Windows' own driver compressed; it runs on the
Windows runner in CI and builds its VHD there, so no Windows-produced image is
committed here. That test is also where the whole-frame last unit was first
seen: this image now carries that shape because the Windows job produced it, not
because Windows was asked whether it would.

Nothing here covers a sparse unit (a run of zeros stored as a hole), a
non-default compression unit size, a compressed alternate data stream, a unit
whose clusters were partially reused, or a frame whose stream stops short of the
frame (a run of zeros written as no chunks), which is the one case where the
decoder fills bytes the image does not hold.

# `jx-forensics-logfile.img.gz`: a transaction log

The committed NTFS fixture, with a `$LogFile` written into it by
`tools/fixture/mklogfile.py` in the structures the Linux `ntfs3` driver uses to
replay logs Windows wrote (`fs/ntfs3/fslog.c`): `RESTART_HDR`, `RESTART_AREA`,
`CLIENT_REC`, `LFS_RECORD_HDR`, `RECORD_PAGE_HDR`, `LOG_REC_HDR`. Record 2's
`$DATA` is pointed at the clusters the log occupies, `$Bitmap` marks them used,
`$MFTMirr` gets the same record 2, and record 2 is marked in use.

64 pages of 4096 B, 200 KiB of ring, which is the floor libntfs-3g enforces
(two restart pages plus at least `0x30` log record pages). Every page is
formatted, because the log is read as a ring and a page with no magic is a hole.
Two restart pages, at the start and at the middle. Clients `$MFT` and `$LogFile`.
Three log records, LSN `0x10000010` .. `0x10000030`, next write at
`0x10000040`, `seq_number_bits` 48 for a 256 KiB log.

### What it holds

| Record | On the volume | In the log |
|---|---|---|
| 69 `Docs/report.txt` | deleted, and its `$FILE_NAME` name blanked, which is the state a record is in when the table has moved on | an `InitializeFileRecordSegment` whose redo data is the record's full image, so replaying forward gives the name back |
| 68 `Keep/keeper.txt` | in use, a live file | a `DeallocateFileRecordSegment` whose undo data is the record of the file that occupied this record before, so replaying backward recovers that previous occupant |

### What the tests read from it

`crates/core/tests/logfile_scan.rs`, 12 tests: the restart page and both client
names, 62 pages walked and 3 records decoded with their LSNs in order, the
target record and both operations per record decoded from `LOG_REC_HDR`, the
volume's copy of record 69 having lost its name, `redo` restoring `report.txt`
with its LSN and operation recorded in the JSONL, `undo` recovering record 68 as
`photo.jpg` when the plain scan does not report that record at all, the image's
SHA-256 and modification time unchanged across both replays, and three refusals:
a torn page, an operation outside the implemented set (named in the message),
and a broken client LSN chain.

### What this image does and does not prove

It proves the reader against a writer built from the same format definition, and
it proves the replay end to end on bytes that are on disk in the fixture.

The independent check is `ntfsrecover`, ntfs-3g's own replay tool, run by
`tools/fixture/build-logfile.sh`. On this image it reports the restart page it
chose, the LSN it syncs from, the latest LSN in the restart area, and the last
record of the first page as uncommitted - the same LSNs this repository's reader
reports. That is a second implementation, written by somebody else, reading the
same bytes and agreeing. The previous version of this fixture could not be
checked that way at all: `ntfsrecover` refused it, first because record 2 was not
marked in use, then because a 5-page log is smaller than the format's floor.

What none of that proves is agreement with Microsoft's writer. No log written by
Windows has been tested: no tool on this machine produces one, and `ntfs-3g`
mounts a volume only after the log has been replayed or cleared. A log Windows
wrote would carry record types, client payloads and LSN wrap behaviour this image
does not contain, and the replay refuses the operations it does not implement
rather than guessing at them - which is the right failure, but it is a failure,
not a pass. The evidence that would settle it is a `$LogFile` taken from a
Windows volume.

## `jx-forensics-efs.img.gz`: an encrypted record, and the key that opens it

The committed NTFS fixture with one deleted record encrypted the way Windows
encrypts a file: the encrypted flag on its `$DATA`, the data itself encrypted
with AES-256-CBC one 512-byte sector at a time with the IV the format derives
from each sector's offset, and a `$LOGGED_UTILITY_STREAM` named `$EFS` holding
the file key wrapped with RSA for a certificate. `tools/fixture/mkefs.py` writes
it in the layout `include/ntfs-3g/layout.h` defines, and `build-efs.sh` rebuilds
it from the committed volume.

Record 73 (`Docs/victim.bin`) carries one DDF entry: user `JX-LAB\ibrahim`,
certificate thumbprint `00112233...2233`, a 256-byte wrapped AES-256 key, no
recovery agent. The plaintext is 100000 bytes of a deterministic pattern (byte
`i` is `(i * 31 + 7) & 0xFF`), padded to 100352 so the stream is a whole number
of sectors, which is why the record reports a stream size larger than the file.

Two keys are committed beside it: `efs-test-key.pem` is the private key that
opens the file, and `efs-other-key.pem` is one that does not. They are test keys
for this fixture and nothing else.

`efs-test-key.pfx` is that same key exported the way Windows hands it over: a
PKCS#12 file written by `openssl pkcs12 -export` with a SHA-256 MAC, PBES2
inside, and the export password in `efs-test-key.pfx.password` (`secret`). It is
also the independent check on the `.pfx` reader's key derivation: RFC 7292 states
the construction but publishes no worked example, so matching a MAC that openssl
computed is the evidence, and a vector of our own would only show that the code
agrees with itself.

What the tests read from it: without a key, the record is refused and the refusal
names that certificate, that user and the `certutil -exportPFX` command, and
nothing is written; with `efs-test-key.pem`, the file decrypts and the bytes
written equal the plaintext that was encrypted, trimmed to the file's own size,
with the digest in the record matching; the same holds for `efs-test-key.pfx`
with its password, byte for byte; a `.pfx` given a wrong password is refused at
the integrity check before anything is decrypted; with `efs-other-key.pem`, the
unwrap fails, the refusal names the key file and the certificates the stream
lists, and nothing is written; a record whose `$EFS` attribute has been retyped
away says the key went with the attribute.

The builder also round-trips the first sector through `openssl enc` with the same
key and IV, so the cipher is checked against a second implementation rather than
against the same code twice.

A rebuild does not reproduce this image byte for byte, and that is expected: RSA
PKCS#1 v1.5 padding contains random non-zero bytes, so the wrapped key inside the
`$EFS` stream differs every time. Every other fixture here rebuilds to the same
bytes; this one rebuilds to an equivalent image, which the tests check by
decrypting rather than by comparing.

What none of this shows is that a file encrypted by Windows behaves the same way.
No Windows machine is available, so the fixture's writer and this repository's
reader both follow the documented format and agree with each other and with
`openssl` about the cipher; they have not been checked against Microsoft's
writer. That is the same gap the `$LogFile` fixture has, and it is stated here
rather than left for someone to discover.

## `jx-forensics-fat32.e01`: the FAT32 volume in an Expert Witness container

The committed FAT32 image, wrapped by `tools/fixture/mkewf.py` in a real EWF
version 1 container: the `EVF` signature, section descriptors with Adler-32
checksums, a `volume` section carrying the geometry, the image split into 2048
compressed chunks of 64 sectors, a `table` section pointing at them, and a `done`
section. 130,989 bytes for 64 MiB of volume.

`crates/core/tests/ewf_scan.rs` scans this container and the raw image and
compares what comes back record for record: the same five deleted entries, the
same SHA-256 per record, the same states. It also checks the geometry the reader
takes from the volume section, that a raw image is not mistaken for a container,
and that a container with one damaged chunk fails loudly instead of being read as
zeros.

### What this image does not prove

This particular container was written by this repository's own script, so on its
own it proves only that the reader agrees with our writer. The containers under
`tests/fixtures/ewf`, described below, are what answer that: they were written by
libewf's `ewfacquire` and carry the section types this image does not (`header2`,
`digest`, `hash`, `data`, `table2`, `next` with segment numbering).

What none of the fixtures here settle is a container written by EnCase or FTK
Imager itself. `ewfacquire` is the reference implementation of the format and
writes the same layout, but "same layout according to the specification" is not
the same claim as "this file came out of EnCase". The evidence that would settle
it is an E01 or Ex01 produced by one of those tools.

# EWF containers: `tests/fixtures/ewf`

Every container here was written by a tool other than this project's writer, and
`tools/fixture/build-ewf-containers.sh` rebuilds all of them from nothing (it
builds libewf from source when `ewfacquire` is not installed, because the Ubuntu
package cannot write EWF version 2 at all).

| File | Written by | What it is |
|---|---|---|
| `random-e01.E01`, `random-e01.E02` | `ewfacquire -c none -f encase6 -S 1048576` | EWF version 1 split across two segments; holds a 1,153,024-byte pseudo-random image, which does not compress, so the split is real |
| `random-ex01.Ex01`, `random-ex01.Ex02` | `ewfacquire -c none -f encase7-v2 -S 1048576` | EWF version 2 split across two segments, same image; the second segment's sector table starts at chunk 31 |
| `fat32-ex01.Ex01` | `ewfacquire -c best -f encase7-v2` | EWF version 2, one segment, holding the 64 MiB FAT32 volume above: deflate chunks plus the pattern-fill chunks an empty volume produces |
| `fat32-ad.e01` | `tools/fixture/mkadcrypt.py` | AccessData AD encryption around `jx-forensics-fat32.e01`, password `jx-fixture-password`, AES-256 and SHA-512 with 4000 PBKDF2 iterations |

`crates/core/tests/ewf_containers.rs` asserts, for the two split sets, that the
image rebuilt from the segments hashes to
`4744131e49692ec9d9211c261507e49d6a54bfc49d907d4d00a5789fca91a537` - the SHA-256
of the image that went in - and for `fat32-ex01.Ex01` that the scan returns the
same records, hashes and states as the raw image. It also checks the refusals:
a logical evidence signature, bzip2 chunks, an unknown compression-method number,
an EWF2 section marked encrypted, and a set with its second segment missing.

## The AD-encrypted container, and how far its evidence goes

AD encryption is not part of EWF. FTK Imager writes the EWF bytes and then
encrypts the whole file, prepending a header that holds the image key wrapped
with a key derived from the password. `mkadcrypt.py` writes that header from the
layout libewf's format description documents, so the reader is tested against an
implementation that shares no code with it.

It was checked before it was committed by reading it with `ewfprobe`, an
independent reader that opens FTK Imager's own encrypted images: that reader
decrypted it, read the EWF inside it and recomputed the acquisition's MD5
(`39ad5885e9986de3802d7dde8cad0139`) over the 64 MiB volume. The Rust reader
agrees with both.

What that still does not prove: that an image FTK Imager encrypted with a
password reads the same way. The header layout, the key derivation
(PBKDF2-HMAC-SHA1 over the password's SHA-512 digest) and the counter layout
(AES-CTR, 128-bit little-endian counter, `segment index << 64`) are implemented
from the published description and checked against a second implementation, not
against FTK Imager itself. A set sealed to a certificate is refused by name: it
needs the certificate's private key, which this build cannot take.

## LZ4

EWF has no LZ4 chunk compression. Version 1 compresses with zlib; version 2
defines three methods - none, deflate and bzip2 - and no producer or published
implementation adds a fourth. A container whose file header names a method this
build does not know is refused with the method's number in the message, which is
the honest answer to "does it read LZ4 E01s": there are none to read.

# The large-file fixture

`jx-forensics-chunk.img.gz` is a 64 MB NTFS volume with one 12,000,000 byte file
written to it and then deleted. Its SHA-256 before deletion was
`89a6480caea26e4a4deda0dce2145940dc676739a5c9ed6a66c63aadfd6e3b5d`.

It exists because extraction used to read a whole file into memory before
hashing and writing it, which peaked at about twice the file size: a 400 MB
deleted file cost 822 MB of memory. Extraction now reads, hashes and writes in
8 MB chunks, and this file is well over that buffer, so the chunked path is
covered by a test rather than only by a measurement. The record for it carries
the `ntfs.extract_chunked` note, so a user can see that a large file was written
in pieces.

The file is made of a repeating pattern, which is why a 12 MB file compresses to
232 KB here. It is still the exact bytes that were written, and the test hashes
what came back.

# The fragmented carving fixture

`jx-forensics-frag.img.gz` is a 16 MB NTFS volume with one deleted JPEG whose
data is in three pieces. Five filler files of 15 clusters each are written, the
first, third and fifth are deleted, and a fill takes the rest of the volume so
the three holes are the only free space there is. The JPEG is 158,647 bytes, 39
clusters: more than two holes and fewer than three, so the allocator has to use
all of them, with `p2.bin` and `p4.bin` still allocated between the pieces. The
JPEG is deleted last. Its bytes are free, they are not contiguous, and putting
them back together means crossing two gaps.

The record survives, so the free engine reads the runlist and gets the file back
(`crates/core/tests/frag_fixture.rs` checks exactly that, byte for byte). The
image exists for the paid carver, which has no record to ask: the signature is
in one free run and the end marker is two runs later.

## What a carver has to report on it

These are the numbers `crates/core/tests/frag_fixture.rs` asserts from the
image, so the paid test cannot disagree with the fixture it reads:

| | |
|---|---|
| the item's `size` | 158,647 |
| the item's `sha256` | the SHA-256 of `frag-src/photo.jpg` |
| `stitched_gaps` | 2 |
| `gap_bytes` | 122,880 (two gaps of 15 clusters of 4096 bytes) |
| `complete` | false: joined bytes are never called whole |
| `CarveSummary.found` / `.complete` / `.stitched` | 1 / 0 / 1 |
| the bytes written by extraction | equal to `frag-src/photo.jpg`, and to the item's own hash |

A carver that reads one free run at a time finds the signature in the first run
and reports the item unfinished, with no gaps and no gap bytes. That is the
failure this fixture is built to catch.

## How it was made, and regenerating

No root and no FUSE: `mkntfs` formats the image, and the files are written and
deleted through `libntfs-3g`'s own `ntfs_create()` / `ntfs_delete()` by
`tools/fixture/ntfsbuild.c`. `tools/fixture/mkfrag.py` writes the sources, and
refuses to build if the JPEG stops being the right number of clusters for the
three holes. `tools/fixture/build-frag.sh` measures the volume's own overhead on
a probe image and shrinks the fill until the layout fits.

```sh
tools/fixture/build-frag.sh          # rewrites tests/fixtures/jx-forensics-frag.img.gz
```

The build is deterministic apart from the volume serial and timestamps, and
nothing here compares a recorded stream, so a rebuild does not invalidate
`expected.jsonl` or `expected-stream.jsonl`.
