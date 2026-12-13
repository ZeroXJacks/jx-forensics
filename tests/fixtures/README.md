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

A 16 MB NTFS volume formatted by `mkntfs`, with a `$LogFile` written into it by
`tools/fixture/mklogfile.py` in the layout Microsoft documents: a restart page
naming two clients (`$MFT`, `$LogFile`) and carrying the current LSN, two pages
of log records, pages that were never written, and the second restart page the
format keeps in the middle of the log. Record 2's `$DATA` is rewritten to point
at the clusters the log occupies, `$Bitmap` marks those clusters used, and
`$MFTMirr` gets the same record 2 so the volume stays consistent. `ntfsfix -n`
reports the volume as processed successfully.

What the tests read from it: 5 pages of 4096 B in the stream, 2 pages of records
walked, 4 records decoded, LSN 0x10000010 .. 0x10000040, both clients named, and
three `$MFT` records attributed to MFT records 33, 34 and 35 at offsets 0x2A0,
0x100 and 0x018. One test breaks the update sequence number at the end of a
sector and asserts the page is counted as rejected rather than decoded. Another
scans the plain `mkntfs` image, whose log is all zeros, and asserts the reader
says "no restart page validated" instead of reporting a clean empty log.

### What this image does not prove

The log was written by this repository's own script, not by Windows. No tool on
this machine produces a real NTFS transaction log: libntfs-3g does its metadata
changes without one, and `ntfs-3g` mounts a volume only after the log has been
replayed or cleared. So a pass here proves the reader against that writer, at the
offsets Microsoft documents, and nothing more.

A log Windows wrote would carry record types and client payloads this image does
not contain - redo and undo arrays for several clients, the client restart and
end-of-record entries, and LSNs that wrap - and the reader could still be wrong
about any of them. The evidence that would settle it is a `$LogFile` taken from a
Windows volume, which needs the same Windows machine the VSS work is waiting on.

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

The container was written by this repository's own script. No tool here writes
E01 otherwise: `ewfacquire` is not installed, and the point of the test is the
reader, not the writer.

A container written by EnCase, FTK Imager or `ewfacquire` carries section types
and options this image does not: `header2`, `digest`, `hash`, `error2`, `data`
and, for a split set, `next` with the segment numbering. The reader walks the
section chain and only looks at the sections it needs, so it should survive those
- but "should" is not a test, and none of them is in this image. The evidence
that would settle it is an E01 produced by one of those tools.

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
