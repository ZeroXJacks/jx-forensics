# Test fixtures

`jx-forensics-fixture.img.gz` is a 16 MB NTFS volume, gzip-compressed, with real
deletions on it. `expected.jsonl` is the recorded scan result.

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
