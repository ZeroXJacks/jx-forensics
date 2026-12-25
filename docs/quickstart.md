# From an image to recovered files

For someone who has never run this tool. Five steps, the same five in the
desktop app and on the command line. Every sentence here describes what the
code does; where it refuses something, that is stated as a refusal, not as a
limitation to be discovered later.

## Before you start

You need an **image** of the volume, not the volume itself. JX Forensics opens
an image read-only and never writes to it, so the evidence stays as it was
taken. It reads:

- a raw image: `.dd`, `.img`, `.raw`, `.bin`;
- an E01 or Ex01 set, including a multi-segment set, from its first segment;
- an MBR or GPT whole-disk image, with `--partition N` when the disk holds more
  than one volume.

If you do not have an image yet, take one before doing anything else. On Linux:

```sh
dd if=/dev/sdX of=disk.img bs=4M status=progress
```

An image taken after the file was deleted is the only kind this tool can work
from. Nothing here recovers from a live disk, and nothing here can undo a
deletion that happened after the image was taken.

## 1. Choose the evidence

**App:** the opening screen takes the image path. The volume's own facts — the
filesystem, its size, whether the allocation map is readable — are shown before
anything is scanned.

**CLI:**

```sh
jx-forensics info disk.img          # what the image is, without scanning
```

## 2. Scan

**App:** *Start scan*. **CLI:**

```sh
jx-forensics scan disk.img --jsonl scan.jsonl
```

The scan reads the table of records (the MFT on NTFS, the directory entries on
FAT and exFAT) and rebuilds each deleted file's path from the parent
references it still carries. A record whose parent was reused cannot be rebuilt
from the table, and its path is reported as `<?N>\name`. The paid edition can
read the change journal instead, which also survives a reused record; the free
build says the journal reader is not in it and carries on with the table's
paths.

## 3. Review, before you extract anything

Every record comes back with a state, and the state is the point of the tool:

| State | What it means |
|---|---|
| **intact** | The record parsed, its clusters are free, and nothing else claims them. |
| **partial** | Some of its clusters were taken by another file. What is still there is read; the rest is not invented. |
| **overwritten** | Its clusters belong to another file now. The bytes there are that file's, so nothing is written. |
| **unknown** | The allocation map does not cover these clusters, so the tool cannot say whether the data survived. It says so rather than guessing. |
| **refused** | The stream could not be decoded or decrypted: malformed compression, a missing key, or a tail whose head is elsewhere. Nothing is written. |

The confidence number beside each record is made of named parts — the record
parsed, the size agreed, no caveat raised, the clusters free — and the detail
panel shows them, so a low score can be read rather than guessed at.

The **audit** tab shows the record exactly as the engine wrote it, in the
engine's own words, above the translated sentence. When a note says the path
came from a deleted parent, or that a cluster is claimed by a live file, that
is where it came from.

## 4. Extract

**App:** choose a destination, then *Start extraction*. **CLI:**

```sh
jx-forensics scan disk.img --extract /recovered --on-conflict rename --jsonl scan.jsonl
```

Three things worth knowing before you press it:

- **A recovered file is never written over an existing one.** The choice is
  rename (the default), skip, or stop the run. Overwriting is not offered.
- **The screen counts the files already at the destination first**, so the
  choice is made with the number in front of you.
- **Clusters whose allocation state is unknown are not read unless you ask.**
  The switch that reads them is off by default, and it says what turning it on
  means: those bytes may belong to another file.

Extraction verifies as it writes: each file is read back and hashed, and the
summary counts the ones whose hash matched, the ones that did not, the ones
refused, and the ones the tool could not judge.

## 5. Verify what came out

The run leaves its report in the destination folder as
`jx-extraction-report-<date-time>.jsonl`, one line per record, with the state,
the hash and the confidence the engine reported. A second run never replaces
the first run's report. **Save a copy** puts it wherever you want, and **Save a
CSV list** writes the same records as a spreadsheet, one row per file.

To check a file yourself:

```sh
sha256sum /recovered/Docs/report.txt
```

Compare it with the `sha256` in the report. If they differ, the file on disk is
not the file the run described.

## What it will not do

- Recover data that was overwritten. When another file owns the clusters, the
  tool says so and writes nothing.
- Promise anything on an SSD with TRIM enabled. The drive may erase the data
  before an image is ever taken.
- Read a FAT file's chain after deletion. FAT clears the chain, so a deleted
  file is read as contiguous from its first cluster, and a file that was
  fragmented before deletion may come back short. The record says so.
- Decrypt EFS without the matching key, or decode compression units when the
  allocation map that bounds them is unreadable.

## Where to go next

- [The JSONL contract](jsonl-contract.md) — every field of the output.
- [How the engine works](architecture.md) — the scan, the verdict, the
  confidence parts.
- [What a run costs](performance.md) — measured wall time and memory.
- [Building from source](build.md) — the engine, the CLI and the app.
