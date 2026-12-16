# JX Forensics 1.0.1

A first-run pass over 1.0.0: the app and the command line now say what happened
instead of leaving the user to guess.

## What changed

- **A whole-disk image is named as one.** Pointing 1.0.0 at an image of a whole
  disk (an MBR or GPT partition table at sector 0) failed with `not an NTFS
  volume: OEM id is not "NTFS    "`, which reads as a corrupt image. It now says
  it is a whole-disk image, how many partitions the table holds and where the
  first one starts, and that this build reads one volume at a time.
- **The command line names the files it did not write.** The record table has a
  `state` column (`free`, `partial`, `overwritten`, `resident`, `refused`,
  `no data`, `dir`), and an extraction run ends with one line per file left
  behind and the engine's reason, then `extraction: N file(s) written, M not
  written`. Before, the only way to learn that a file was skipped was to read
  the JSONL.
- **`conf` is explained.** It scores how sure the rebuilt path is, not the
  data; the table now says so under itself.
- **E01, stated correctly.** The source screen said container formats such as
  E01 and AFF4 are not read in this build. Single-segment E01 is read (and was
  read by 1.0.0 for containers its own writer produced); AFF4 is not. The note
  now says that.
- **Six languages finished.** French, Spanish, German, Russian, Chinese
  (Simplified) and Turkish each gained the 18 licensing strings they were
  missing and were falling back to English for. 365 keys each.
- **The extraction screen stopped listing options it does not have.** "Mark
  outputs read-only" and "write a manifest" are gone; "keep the folder
  structure" now says it is always on, because the engine always keeps it.
- **The results strip adds up.** It shows the fourth count (resident, no data
  and directories) and says the bar covers only the three data states. The
  filter and the rows use one word for the same state.
- **The source screen says how to get an image**, and the licence screen says
  the paid edition is not on sale yet.

## Also in this release

This release includes changes already on `main` after v1.0.0: the E01
chunk-table offset fix (PR #3), licence screen updates, and locale work.

The six separate work areas are not included: VSS, `$LogFile` replay, EFS,
the expanded filesystem support, expanded EWF format support, and the
separate note-code strings branch. The E01 correction above is not the
expanded EWF format work.

## Still true

- Overwritten data is not recovered. The verdict says so before extraction.
- Images only, never a live disk, never a write to the source.
- No promise on a TRIM-enabled SSD.
- Compression and EFS are detected and refused, never decoded.

## Editions

The downloads on this release are the free edition: NTFS, FAT32 and exFAT
recovery from an image, the MFT pass, extraction with hashes. No account, no
key, no network. The paid edition (the `$UsnJrnl` change-journal pass and
carving) is not in these files and is not on sale yet.

## Downloading

The Windows builds are self-contained: they need no .NET install. They are
unsigned, so Windows shows a SmartScreen warning the first time one is run;
choose "More info" then "Run anyway".
