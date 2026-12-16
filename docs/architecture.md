# Architecture

## Shape

```
Avalonia UI (.NET 9)      one screen today: pick image, scan, list, extract
        |  IScanEngine
        |  (today: subprocess -> `jx-forensics scan --jsonl -`)
Rust core                 $MFT, $Bitmap, runlists, path rebuild, extraction
        |  JSONL
any script                the same stream the UI reads
```

The UI does not parse NTFS and does not open the image. It asks `IScanEngine`,
and the only implementation shells out to the CLI and reads JSONL. That is a
deliberate placeholder: when the FFI layer exists (`cdylib` + `csbindgen`), it
becomes a second implementation of the same interface and the UI does not
change. One engine, one place where recovery logic lives.

## The engine, stage by stage

0. **Partition table** (`partition::read_table`). Only when the image does not
   start with a filesystem. MBR entries are read from the table at 0x1be and the
   extended chain is followed; a protective entry sends the reader to the GPT,
   whose header and entry array must both match their own CRC-32 before an entry
   is used. The chosen volume becomes a window of the image (`Image::open_window`),
   so every offset above this stage is a volume offset, which is what NTFS and
   FAT record. One readable volume is scanned and named; more
   than one is refused with the list, because picking one quietly would be a claim
   the image does not support.
1. **Boot sector** (`ntfs::BootSector::parse`). Bytes per sector, sectors per
   cluster, `$MFT` LCN, record size (signed: negative means "2^n bytes"),
   volume serial. Anything implausible is an error, not a guess.
2. **`$MFT` navigation** (`mft::MftReader`). Record 0 describes `$MFT` itself,
   so it is read from the boot sector's LCN, its unnamed `$DATA` runlist is
   decoded, and every later record is read through that runlist. A fragmented
   `$MFT` therefore works the same as a contiguous one.
3. **Record parsing** (`ntfs::parse_record`). Signature, update sequence array
   (fixup), flags, then attributes walked from `first_attribute_offset`. A
   torn record is reported as torn, never as a file.
4. **`$Bitmap`** (`mft::ClusterBitmap`). One bit per cluster, LSB first. This
   is the file that decides whether a deleted file's content still exists.
5. **Path rebuild** (`scan::path_of`). Walks `$FILE_NAME.parent_ref` upward,
   with three outcomes that are kept distinct on purpose:
   - parent in use, sequence matches: normal path;
   - parent deleted, sequence one higher: path still valid, note added;
   - parent record reused by another file: path lost, printed as `<?N>\name`.
6. **Verdict and confidence** (`scan::verdict_of`, `scan::confidence`).
7. **Extraction** (`scan::extract`). Enumerates every `$DATA` attribute, reads
the runlist of each, hashes with SHA-256 and writes under the record's own
folder path inside the destination. A sparse run is written as zeros. A
compressed stream is decoded unit by unit (`lznt1::decompress`) and written
only if every unit decodes; an encrypted stream is refused with its reason,
because EFS is not decrypted in this build. Extraction never targets the image
path.

## Confidence

| Factor | Weight |
|---|---|
| record parses, fixup verifies | 0.20 |
| `$DATA` attribute present | 0.15 |
| `$DATA` size equals `$FILE_NAME` size | 0.10 |
| path resolved with no warnings | 0.25 |
| clusters still free in `$Bitmap` | 0.30 × free fraction |

Resident data scores the full 0.30 cluster weight, because content inside the
MFT record cannot be overwritten without the record itself being reused.

## What is deliberately absent

- No `$UsnJrnl` reader and no carver. Both exist in the paid component, which
  this crate does not depend on; `crate::pro` is the seam they plug into. The
  free build reports those sections as unavailable rather than empty.
- No repair, and no replay to disk. `crate::logfile` reads the restart page and
  decodes the log records it can validate, and `crate::logfile::replay` applies
  them **in memory**: the record bytes it produces live in a map that the
  `MftReader` serves in place of the image's, and nothing writes to the source.
  Two directions are implemented, `redo` (the state the log says the volume
  should be in) and `undo` (the state before the logged change). The replay is
  all or nothing: a torn page, a broken client LSN chain, a target record that
  does not hold what the log says, or an operation outside the implemented set
  refuses the whole replay with the LSN and the operation named. The operations
  implemented are the ones whose effect on a record is defined byte for byte
  (`InitializeFileRecordSegment`, `DeallocateFileRecordSegment`,
  `CreateAttribute`, `DeleteAttribute`, `ZeroEndOfFileRecord`); the rest refuse
  by name rather than being approximated. Replay is evidence about record
  content, not a repaired volume: what it recovers is records whose changes are
  still inside the log's 64 MiB ring.
- No partition table *repair*, and no partition discovery beyond MBR and GPT:
  no Apple Partition Map, no BSD disklabel, no LVM or dynamic-disk reassembly. A
  disk whose table is one of those says so rather than guessing at offsets.
- No shadow copy reading in this build. Shadow copies are part of the paid
  edition, in a component this crate does not depend on and does not contain;
  the free build says so in `pro.vss` instead of leaving the question open.
- No container format beyond the shapes `crate::ewf` reads: EWF version 1
  (`.E01`) and version 2 (`.Ex01`), one segment or a set, with zlib/deflate and
  stored chunks, and AccessData AD encryption with a password. bzip2 chunks,
  EnCase's own EWF2 encryption, logical evidence files (`.L01`, `.Lx01`) and
  AD sets sealed to a certificate are refused with the reason, not partially
  read. There is no LZ4 chunk compression to read: EWF defines none.
- EFS is read, and decrypted only when the caller brings a key. `crate::efs`
  parses the `$EFS` stream of an encrypted record - the header, then each data
  decryption field and data recovery field with its user, SID, certificate
  thumbprint, container and provider - and `crate::efs::key` takes a PKCS#8 or
  PKCS#1 private key, unwraps the file's key with RSA PKCS#1 v1.5 (the wrapped
  key is stored little-endian, so it is reversed first), checks the key's own
  size and algorithm, and decrypts the stream with AES-256-CBC or 3DES in
  512-byte sectors, each with the IV the format derives from its offset. Without
  a key the record is refused with the certificate it needs and the command that
  exports it. A `.pfx` is not read: the one `openssl pkcs12` conversion is given
  in the refusal, because a half-implemented PKCS#12 decryptor would be worse
  than a conversion the user runs. EFS carries no integrity tag, so the decrypted
  bytes cannot be checked against the file; the record says so rather than
  implying verification.
- No repair. When it exists it will be deterministic container repair
  (headers, `moov`, zip), never generated content passed off as evidence.
- No licensing code. This is the free edition; the paid features and their
  gate are a separate, private module.

## Performance notes

The MFT scan is sequential and allocation-free per record apart from the
record buffer; the `$Bitmap` check is O(clusters in the runlist). On the
reference image (16 MB, 4095 clusters) a scan is instant; the 64 MB image used
during development scans in well under a second in a debug build. A real 1 TB
volume has roughly 250 million MFT records and needs the streaming JSONL
writer and a resumable cursor that are already part of the contract, plus
parallel per-record parsing (the records are independent).
