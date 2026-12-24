# The JSONL output contract

One JSON object per line, one line per deleted record. This is the contract
between the engine, the CLI, the desktop app and any script a user writes. The
Python reference implementation in `legacy/` emits the same objects, and the
two are checked against each other on the same image.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `mft_record` | integer | MFT record number (the file's identity inside the volume) |
| `sequence` | integer | record sequence number; it increments every time the record is reused |
| `type` | `"FILE"` or `"DIR"` | record kind |
| `name` | string | the file name as stored, UTF-16 decoded (Arabic, CJK and emoji survive) |
| `path` | string | full path rebuilt from parent references; `<?N>\name` means the parent record was reused and the original path is lost. When `path_source` is `usn`, the path comes from the change journal instead |
| `parent_record` | integer | MFT record number of the parent directory, as the record names it |
| `parent_sequence` | integer | sequence of that parent reference; a mismatch is how a reused parent is detected rather than guessed at |
| `size` | integer | data size from `$DATA`; for resident data, the value length |
| `alloc_size` | integer | allocated size from `$FILE_NAME` |
| `namespace` | integer | `$FILE_NAME` namespace: 0 POSIX, 1 Win32, 2 DOS, 3 Win32+DOS |
| `resident` | boolean | true when the content lives inside the MFT record |
| `data_runs` | array | `[[lcn, clusters], ...]`, `lcn` null for a sparse run |
| `clusters_total` | integer | clusters covered by the runs |
| `clusters_reallocated` | integer | how many of those clusters `$Bitmap` now marks allocated to something else |
| `verdict` | string | one of the fixed phrases below |
| `confidence` | number | 0.00 - 1.00, computed from the factors in `docs/architecture.md` |
| `confidence_parts` | object | what that number is made of: `record` (the record parsed), `size` (a $DATA is there and its size agrees), `notes` (no caveat was raised), `allocation` (the clusters are free and unclaimed). `confidence` is their sum, less any evidence against the file, and never above 0.85 without a content hash. Added 2026-12-24; the baselines were regenerated with it. |
| `notes` | array of strings | why the path or the verdict is uncertain; empty when nothing is wrong |
| `created`, `modified`, `mft_changed` | string or null | UTC `YYYY-MM-DD HH:MM:SS` from `$STANDARD_INFORMATION` |
| `sha256` | string or null | hash of the extracted bytes, when extraction ran |
| `extracted` | string or null | path the bytes were written to |
| `target_rel` | string or null | where this record's own stream would be written, relative to the extraction destination and `/`-separated, with the same safe-path rules the write itself uses (`..` becomes `_`, a reserved device name is prefixed, a long name is truncated). Present whether or not extraction ran, so a screen can count how many files a run would collide with before it starts. `null` for a record with no name to write. Added 2026-12-24; the baselines were regenerated with it. |
| `state` | string | the verdict as a machine value: `intact`, `partial`, `overwritten`, `unknown`, `resident`, `refused`, `no_data`, `directory` |
| `streams` | array | every `$DATA` attribute on the record: `name` (empty for the file's own stream, otherwise an alternate stream), `size`, `resident`, `clusters_total`, `clusters_reallocated`, `compressed`, `encrypted`, `sha256`, `extracted` |
| `compressed` | boolean | true when the file's own stream is NTFS-compressed; the flag alone does not indicate a refusal |
| `extract_refused` | string or null | why extraction refused the stream, when applicable; for example malformed LZNT1 or a missing EFS key |
| `path_source` | string or null | `mft` (parent references in the table), `usn` (the change journal, which also survives a reused record), `usn-partial` (the journal knew only part of the chain), `fat` (a FAT12, FAT16 or FAT32 directory entry) or `exfat` (an exFAT entry set) |
| `journal` | object or null | the change journal's account of this file: `record`, `sequence`, `usn`, `deleted_at`, `reasons` (words), `names` (every distinct name it had, oldest first, each with `parent_frn` and `timestamp`), `path_complete` |

The scan header also says how far its allocation judgement reaches:
`bitmap_clusters` (clusters the volume's `$Bitmap` can speak for; absent when it
could not be read at all), `bitmap_complete` (true only when it covers every
cluster of the volume) and `bitmap_state` (`complete`, `truncated`, `missing`,
or `fat_table` / `exfat_bitmap` for the filesystems whose allocation table is
their own structure). A `truncated` or `missing` bitmap means every state in the
record list is `unknown` or `partial` at best for the clusters it does not cover.

The scan header also says where the volume came from: `partition_offset` (bytes
from the start of the image, 0 for a volume image), `partition_index` (1-based
position in the image's table, 0 when there is no table) and `partition_scheme`
(`mbr` or `gpt`, absent for a volume image). A whole-disk image therefore reports
the volume's own geometry, not the disk's, and says which slice of the disk that
was.

## Verdict phrases

Fixed strings, so a script can match on them:

- `clusters still free (content likely intact)`
- `clusters reallocated (content overwritten)`
- `<n>/<m> clusters reallocated (partial)`
- `<n>/<m> clusters reallocated, <k> unverifiable (partial)`
- `allocation state unknown: $Bitmap does not cover these <n> cluster(s), so nothing says whether the content survived`
- `allocation state unknown: <n>/<m> clusters are outside $Bitmap, <f> are free`
- `allocation state unknown: the record's attribute list is incomplete (<reason>)`
- `allocation state unknown: <n>/<m> clusters of the assumed chain are past the end of the FAT table` (FAT)
- `allocation state unknown: <n>/<m> clusters are past the end of the allocation bitmap` (exFAT)

`unknown` is not a weaker kind of `intact`. It means the scan could not judge:
`$Bitmap` (or the FAT or the exFAT bitmap) does not cover the record's clusters,
or the record's own attribute walk stopped early. A consumer must never draw it
as recoverable without saying so.
- `resident in MFT record (content survived in the record)`
- `no data runs`
- `no $DATA attribute left`
- `directory record (no data stream)`
- `EFS-encrypted: the file's key is encrypted to certificate <thumbprint> for <user>. ... certutil -exportPFX ...` (the sentence is built from the record's own `$EFS` stream, so the thumbprint and the user are the file's, not a template)

## What extraction writes, and what it refuses

A record's `$DATA` attributes are all enumerated. The unnamed one is the file
itself; each named one is an alternate data stream and is written beside the
file as `<name>_<stream>`, because `:` is not a legal character in a file name
on Windows.

Content is written only when the bytes can be stated honestly:

- a cluster `$Bitmap` marks as another file's is never read into the output;
- a cluster `$Bitmap` does not cover is not read either, unless the caller asked
  with `--extract-unknown`: the bytes may belong to another file. A record that
  needed such a cluster is refused with `ntfs.refused.unknown_allocation`;
- an existing destination file is never replaced. `--on-conflict` chooses
  `rename` (default: `<stem> (mft-<record>-seq-<sequence>)<ext>`, deterministic
  from the record's own identity), `skip` (the record is reported and nothing is
  written) or `cancel` (the run stops). Every write uses create-new semantics;
- a record's own name cannot choose where the file lands: `.`, `..`,
  separators, reserved device names and trailing dots or spaces are neutralised,
  and a symlink anywhere under the destination is refused rather than followed;
- a sparse run is written as zeros, which is what the stream says it is;
- a compressed stream is decoded from its compression units and the plaintext
  is written; a unit that does not decode, or that sits on a cluster another
  file now owns, refuses the whole record with the reason in `extract_refused`
  and removes anything already written for it;
- an EFS-encrypted stream is decrypted when the CLI has the matching key and
  the necessary metadata; otherwise it is refused with the reason in
  `extract_refused`. A successful decryption does not authenticate the data.

## The efs section

An EFS-encrypted record carries `efs` when its `$EFS` stream could be read:

| Field | Type | Meaning |
|---|---|---|
| `efs.version` | number | EFS version the stream declares (2 on every file seen so far) |
| `efs.crypto_api_version` | number | CryptoAPI version the stream declares |
| `efs.ddf` | array | one entry per user who may open the file |
| `efs.drf` | array | one entry per recovery agent |
| `efs.notes` | array | anything about the stream a reader should know before trusting it |

Each entry has `kind` (`ddf` or `drf`), `thumbprint` (SHA-1 of the certificate the
file's key was encrypted to, hex), and, when the stream carries them,
`user_name`, `sid`, `container` and `provider`, plus `encrypted_key_bytes`.

Without a key the section says what the file needs, not that it was decrypted:
the bytes are not written, `state` is `refused`, and `extract_refused` carries
the same sentence. A record whose `$EFS` attribute is gone has no `efs` section,
and its refusal says the key went with the attribute.

When a key file opens the stream, the record carries `efs_decrypted` as well:

| Field | Type | Meaning |
|---|---|---|
| `efs_decrypted.certificate` | string | the certificate whose private key unwrapped the file's key |
| `efs_decrypted.algorithm` | string | `AES-256-CBC` or `3DES-CBC`, as the stream named it |
| `efs_decrypted.plaintext_sha256` | string | SHA-256 of the bytes written, at the file's own size |
| `efs_decrypted.bytes` | number | bytes written |

`sha256` carries the same digest. EFS has no integrity tag, so the record also
gets a `ntfs.efs_no_integrity` note: the bytes are what the key produced, and
nothing in the format can confirm them against the file. A key that belongs to a
different certificate unwraps nothing, and the record is refused with the key
file's name (never its contents) and the certificates the stream lists.

## The journal fields

`$UsnJrnl:$J` is read once per scan, and it is what makes two cases honest
instead of guessed:

- a file renamed or moved before it was deleted: the table holds only the last
  name, the journal holds every name and every parent, so `journal.names` is the
  rename and move history and `path` is the path at the moment of deletion;
- a file whose parent record was later reused: the table can only say
  `<?N>\name`, the journal still resolves the whole chain, so `path` is the real
  path and `path_source` is `usn`.

When the volume has no journal, `path_source` is `mft` on every record and the
scan prints `$UsnJrnl : none on this volume`.

`info --json` also carries a `pro` object next to `journal`, saying whether the
change-journal reader, the carver and the shadow copy reader ran in this build
and, when they did not, why: `{"journal": {"available": false, "reason": "..."},
"carve": {...}, "vss": {...}}`. All three are part of the paid edition and none
of them is in this repository; `vss` also reports `not requested (--shadow)` when
the licence covers it and the scan did not ask for a copy. A
build without the paid component says "not in this build"; a paid build without
a licence says which check failed. Read it before concluding that a volume has
no journal or no carved files. A journal read is capped at 64 MiB (67,108,864 bytes)
by default (`--no-journal` turns it off, `journal_max_bytes` in `ScanOptions`
raises the cap); the header reports `capped` when the cap cut it short.

`info --json` on a whole-disk image also carries a `partitions` array, present
only when the image has a table: `index` (1-based), `scheme`, `offset`, `length`,
`type_id` (an MBR type byte as `0x07`, or a GPT type GUID), `type_name`,
`bootable` and `label` (the GPT entry's name, empty for MBR).

## When the bytes came from a shadow copy

`--shadow` reads a copy of the volume instead of the volume as it is now. That is
a different volume with the same geometry, so a report has to say which one it
read or a reader will take yesterday's state for today's. `info --json` carries
`volume_source` in its header, absent when the image itself was read, and the
scan prints the same facts above its table. The JSONL stream is records only and
has no header line, so a consumer that needs the volume a record came from reads
`info --json` first:

| Field | Type | Meaning |
|---|---|---|
| `kind` | string | what supplied the bytes: `shadow_copy` today |
| `index` | integer or null | 1-based position in the catalogue the volume keeps |
| `identifier` | string or null | the copy's identifier, as the volume states it |
| `created` | string or null | when it was taken, UTC |
| `notes` | array | what could not be applied, in the same shape as a record's notes |

The records below it are the state of the volume at that moment. A file deleted
after the copy was taken is still an in-use record there, so it is not in the
deleted-record list: this stream reports what the volume it read holds, and
`volume_source` is what tells a consumer which volume that was.

## Carved files are a separate stream

Carving finds files in free clusters when no record is left to name them. Those
items are not records: they have no name, no owner, no date and no path, and a
consumer that counts records must not count them. So `--carve` reports them in
their own JSONL stream (`--carve-jsonl <path>`), one object per file:

| Field | Type | Meaning |
|---|---|---|
| `offset` | integer | byte offset in the image where the signature was found |
| `kind` | string | `jpeg`, `png`, `pdf` or `zip` |
| `size` | integer | bytes from the signature to the format's end marker; 0 when unfinished |
| `clusters` | integer | clusters the file covers, rounded up |
| `complete` | boolean | false when no end marker was found inside the read window, and false when the item was joined across a gap |
| `sha256` | string or null | hash of the carved bytes, null when unfinished |
| `extracted` | string or null | path the bytes were written to |
| `stitched_gaps` | integer, absent when 0 | the gaps the bytes crossed, in disk order: one less than the number of free runs they came from |
| `gap_bytes` | integer, absent when 0 | bytes of allocated data between those pieces |

Free clusters are read as one stream in disk order, not one run at a time, so a
signature found in one run can be followed to its end marker in another. That is
how a file whose middle was handed to another file is still recovered. Such an
item carries `stitched_gaps` and `gap_bytes`: its bytes are the free clusters on
each side of the gap, joined in disk order, and another file's data sits between
them. Whether anything of the file itself was lost cannot be told from free
space alone, which is why the count is reported rather than assumed to be zero.
A joined item is `complete: false`. Its bytes are still written out when
extraction runs, but nothing in this stream calls it whole: the end marker was
found, and that is all that was proved.
Both fields are left out when they are 0, so a contiguous carve reads exactly as
it did before they existed.

The scan header reports what the pass covered (`free_bytes`, `bytes_scanned`,
`runs_scanned`, `capped`, and `stitched`, the number of joined items), so "found
nothing" and "did not look there" are different statements. Only clusters
`$Bitmap` marks free are read: a cluster another file owns is that file's, and a
joined item skips it rather than reading it.

## `$LogFile` is not in this stream

The log summary is not a recovered record, so it is not written to JSONL. The
CLI prints it (`$LogFile   : ...`) and a library caller reads it from
`ScanReport.logfile`: stream size, page size, pages walked, pages and records
rejected, the LSN range, the current LSN, the client names, and up to 64 decoded
records with their LSN, previous LSN, type, client, payload length and - for an
`$MFT` record - the target record number and the byte offset inside it.

A log that does not validate is reported with a `note` and zero records. It is
never reported as an empty log, because "empty" and "torn" mean different
things to whoever is reading the report.

## Why not one JSON document

A scan of a large volume produces hundreds of thousands of records. JSONL
streams, appends and resumes; a JSON array has to be rewritten whole. The CLI
writes JSONL to a file or to stdout with `--jsonl -`, and the desktop app reads
the same stream from the CLI process.

## Stability

Field names and verdict phrases are the contract. New fields may be added
(consumers must ignore unknown keys); existing fields will not be renamed
without a major version bump. The `type` field is named `type` in JSON even
though the Rust struct field is `kind`, because `type` is what the first
implementation emitted.

## FAT records (FAT12, FAT16, FAT32)

The same object carries a FAT deleted entry, with these differences, all of
them visible in the fields rather than implied:

- `path_source` is `fat`, and `volume.filesystem` is `fat12`, `fat16` or
  `fat32`. The width comes from the cluster count, by Microsoft's rule, not
  from the advisory filesystem-type string in the boot sector;
- the note codes carry the same width in their prefix (`fat12.`, `fat16.`,
  `fat32.`), so a consumer that localizes by code does not have to look at the
  volume to know which sentences apply;
- `mft_record` holds the directory-entry index inside its directory, because
  FAT has no record table and inventing one would be a fiction;
- `sequence` is 0: FAT entries have no sequence number;
- `resident` is false: FAT stores no content inside a directory entry;
- `created` and `modified` come from the entry's own date and time fields;
- `notes` always carries the sentence that says the chain was taken as
  contiguous from the first cluster, because FAT clears the chain on delete and
  the extent list is an assumption, not a record. A decoder that reported the
  runs without that sentence would be claiming more than the volume says.

`clusters_reallocated` is computed against the clusters that live files and
directories own, so a deleted entry whose first cluster was handed to a later
file comes back as `overwritten` with nothing written for it.

## Note codes

`notes` holds the engine's own English sentences and is unchanged. Beside it,
`note_codes` maps a position in `notes` to a stable code and the values that
sentence needs:

```json
"notes": ["the record says the stream was one contiguous extent, ..."],
"note_codes": [{"index": 0, "code": "exfat.extent_recorded_contiguous"}]
```

The desktop app shows the localized sentence for a code, substituting `{name}`
with the value from `params`, and falls back to the sentence in `notes` when a
record has no code for that position or the app has no string for the code. A
new note therefore renders as written rather than rendering blank.

Codes in this version, all lowercase with a dotted namespace:

| Code | Meaning |
|---|---|
| `exfat.extent_recorded_contiguous` | the stream extension says the file was one contiguous extent, so the extent is the record's, not a guess |
| `exfat.extent_from_fat_chain` | the file was fragmented and the FAT still held its chain, so the extent is the volume's record of it, not a guess |
| `exfat.extent_assumed_fragmented` | the file was fragmented, its chain was cleared on deletion, and the extent is an assumption that may be wrong |
| `exfat.dir_extent_recorded_contiguous` | the directory's stream extension says it was one contiguous extent |
| `exfat.dir_extent_from_fat_chain` | the directory was fragmented and the FAT still held its chain, so its entries were read through the chain |
| `exfat.dir_chain_truncated` | the directory's record names more clusters than could be read; `params` carry `wanted` and `read` |
| `exfat.dir_chain_ends` | the directory's chain ended before an end-of-directory marker and the record does not say how many clusters it had; `params` carry `read` |
| `exfat.stream_missing` | the stream extension is gone, so first cluster and size are unknown |
| `exfat.no_first_cluster` | the record names no first cluster |
| `exfat.empty` | the record says the file held no data |
| `ntfs.compression_decoded` | the stream was stored in NTFS compression units and decoded from them; `params` carry `units`, and the sentence says how many bytes were filled with zeros when a unit's stream ended before its frame did |
| `ntfs.refused.compression` | a compressed stream could not be decoded, and nothing was written for it; the sentence names the unit and the reason |
| `volume.not_clean` | the volume was not cleanly unmounted |
| `fat32.name_lost` | the long name was lost on deletion; the 8.3 name is shown |
| `fat32.no_first_cluster` | the entry names no first cluster |
| `fat32.no_size` | the entry records no size |
| `fat32.chain_assumed_contiguous` | FAT cleared the chain on deletion, so the extent is an assumption |
| `fat12.*`, `fat16.*` | the same four codes for the other two widths, so a consumer can tell a FAT12 record from a FAT32 one without reading `volume.filesystem` |

A note from the paid stage is free text with no code, which is why the field is
a list of positions rather than one code per record.

## exFAT records

The same object carries an exFAT deleted entry set (the 0x85 file entry, 0xC0
stream extension and 0xC1 name entries, with the InUse bit cleared):

- `path_source` is `exfat`, and `volume.filesystem` is `exfat`;
- `mft_record` is a 1-based count of the deleted entries reported, in walk
  order: exFAT has no record table either;
- `sequence` is 0 and `resident` is false, for the same reasons as FAT32;
- `modified` is the file entry's own packed timestamp;
- `clusters_reallocated` is computed against the volume's allocation bitmap,
  which is the only authoritative record of what is free.

`notes` always carries the limit on what was read, and which limit depends on
the record:

- when the stream extension has `NoFatChain` set, the record itself says the
  stream was one contiguous extent, so the extent is read from the record and
  the note says so, adding that the clusters were freed on deletion and may have
  been reused;
- when it is clear and the FAT still holds the whole chain, the extent is read
  through the chain: the note says the extent is the volume's record of it
  rather than a guess. A delete that freed the bitmap bits but did not clear the
  FAT leaves this state, and it is a valid volume: `fsck.exfat` does not object
  to a FAT entry on a cluster no live entry claims;
- when it is clear and the chain is gone, the extent is taken as contiguous from
  the first cluster, and the note says that it may be wrong.

A directory is read the same way, and the same three cases apply, with the
`exfat.dir_` codes. What a directory has that a file does not is a listing: the
number of clusters it held survives in its own stream extension, so a walk that
could not reach all of them says so in the record - `exfat.dir_chain_truncated`
carries the number of clusters the record names and the number that were
readable - instead of returning a short listing as if it were the whole
directory. Entries in the clusters that could not be read are not reported at
all: a directory that was fragmented and whose chain was cleared cannot be
walked, and no cluster is scanned looking for a plausible continuation.

A dirty volume (`VolumeDirty` or `MediaFailure` in the boot sector's flags) adds
a third note: the directory tree may be mid-update. A record whose stream
extension is missing is reported with no first cluster and no size rather than
guessed at.
