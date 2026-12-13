# Size and speed

Measured on this machine, on images this repository's tooling builds, with the
release binary. Nothing here is a projection: every number is a run.

Machine: 1 vCPU, 2 GB RAM, Linux, the engine built with
`cargo build --release`. Peak RSS is the kernel's own figure for the child
process (`RUSAGE_CHILDREN.ru_maxrss`), because `/usr/bin/time` is not installed
here.

## What was measured

Images are 4 GB NTFS volumes made with `mkntfs -F -Q` on a sparse file, filled
by `tools/fixture/ntfsbuild.c` from a generated scenario: N files of 8 KB in 40
directories, then every second one deleted. The large-file case is one 400 MB
file written and deleted on the same kind of volume.

| Image | Files | Deleted records | Scan wall | Scan peak RSS | Scan + extract wall | Extract peak RSS |
|---|---|---|---|---|---|---|
| 4 GB | 660 | 331 | 0.016 s | 45 MB | - | - |
| 4 GB | 40,000 | 20,000 | 0.255 s | 116 MB | 0.688 s | 121 MB |
| 4 GB | 80,000 | 40,000 | 0.476 s | 187 MB | 2.021 s | 197 MB |
| 4 GB | 1 | 1 (400 MB file) | - | - | 0.586 s | 822 MB |

## After the chunked extraction change

Same fixtures, same machine, same release profile, after extraction stopped
holding a whole file in memory (`extract_to_file` reads, hashes and writes in
8 MB chunks):

| Image | Deleted records | Scan wall | Scan peak RSS | Scan + extract wall | Extract peak RSS |
|---|---|---|---|---|---|
| 4 GB | 20,000 | 0.226 s (was 0.255 s) | 116 MB (was 116 MB) | 0.838 s (was 0.688 s) | 121 MB (was 121 MB) |
| 4 GB | 40,000 | 0.535 s (was 0.476 s) | 187 MB (was 187 MB) | 1.953 s (was 2.021 s) | 197 MB (was 197 MB) |
| 4 GB, one 400 MB file | 1 | - | - | 0.524 s (was 0.586 s) | **53 MB** (was 822 MB) |

## After the streaming record path

Same fixtures again, after the scan stopped keeping every record: the output
order is learned in a first pass that holds only paths and record numbers, and
the second pass emits each record as it is built (`--stream --jsonl`).

| Image | Deleted records | Mode | Wall | Peak RSS |
|---|---|---|---|---|
| 4 GB | 20,000 | retained | 0.288 s | 117 MB |
| 4 GB | 20,000 | streamed | 0.219 s | 90 MB |
| 4 GB | 40,000 | retained | 0.597 s | 189 MB |
| 4 GB | 40,000 | streamed | 0.530 s | 135 MB |

The streamed output is byte-identical to the retained output: the same diff that
guards the contract (`tests/fixtures/expected-stream.jsonl`) is checked on the
fixture, and on these two images `diff` between the two modes' files is empty.

Streaming removes the growth that came from holding records: 189 MB to 135 MB at
40,000 records, and 117 MB to 90 MB at 20,000. What is left still grows, from
about 90 MB at 20,000 records to 135 MB at 40,000, which is roughly 1.1 KB per
MFT record. That is the reader's own record cache, not the record list: the
engine still asks the reader for every record and the reader keeps what it has
read. Streaming the reader is the next step if that growth matters; it does not
grow with the size of the image, only with the number of MFT records.

The 400 MB file's SHA-256 after extraction is still the source's
(`674916e8...`), and its record now carries the `ntfs.extract_chunked` note.
The row-to-row scan memory is unchanged because the scan still collects every
record before writing: that is the next change, not this one.

The 20,000-record extraction wrote 20,000 files (157 MB) and the 40,000-record
one wrote 40,000 files (314 MB). The 400 MB file was written back byte-exact:
its SHA-256 in the JSONL equals the source's
(`674916e83a884fc5ac3389650e66c75e88c02332bb50621906e3da12c8011be4`).

## What the numbers say

**Time is fine.** Scan cost tracks the number of MFT records, not the size of
the image: 20,000 records in 0.26 s and 40,000 in 0.48 s is linear, about 12
microseconds per record. Extraction is about 50 microseconds per 8 KB file. A
4 GB image with 40,000 records is scanned in under half a second.

**Memory is not fine, in two separate places.**

1. The scan collects every record into one `Vec` before anything is written.
   Peak RSS grows with the number of deleted records: 45 MB at 331 records,
   116 MB at 20,000, 187 MB at 40,000. That is roughly 3.5 KB per deleted
   record, which extrapolates to about 1.8 GB at 500,000 records and 3.5 GB at
   1,000,000. A disk that has been in use for years can hold that many deleted
   records, and this machine has 2 GB.
2. Extraction reads a whole file into memory before hashing and writing it.
   One 400 MB deleted file peaked at 822 MB: about twice the file size, because
   the bytes are assembled in one buffer and then hashed. A 2 GB deleted video
   would not extract on a 2 GB machine at all.

Both are fixable without changing the output contract: the JSONL writer can
stream each record as it is finished (the CLI already has a `RecordSink` for
the interface), and extraction can read, hash and write in bounded chunks
instead of one buffer.

## What this does not measure

- The carver, which reads free space: it lives in the paid component and is
  measured there.
- `$LogFile` replay and `$UsnJrnl`, which are not part of a free-edition scan.
- The desktop interface, which shells out to the same engine, so it inherits
  the same numbers.
- Any image larger than 4 GB. Image size alone did not move the scan time,
  because the scan reads the MFT and `$Bitmap` rather than the whole volume,
  but that is a claim from the 4 GB runs and not from a 500 GB disk.
