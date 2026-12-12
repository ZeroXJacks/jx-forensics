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
| `path` | string | full path rebuilt from parent references; `<?N>\name` means the parent record was reused and the original path is lost |
| `size` | integer | data size from `$DATA`; for resident data, the value length |
| `alloc_size` | integer | allocated size from `$FILE_NAME` |
| `namespace` | integer | `$FILE_NAME` namespace: 0 POSIX, 1 Win32, 2 DOS, 3 Win32+DOS |
| `resident` | boolean | true when the content lives inside the MFT record |
| `data_runs` | array | `[[lcn, clusters], ...]`, `lcn` null for a sparse run |
| `clusters_total` | integer | clusters covered by the runs |
| `clusters_reallocated` | integer | how many of those clusters `$Bitmap` now marks allocated to something else |
| `verdict` | string | one of the fixed phrases below |
| `confidence` | number | 0.00 - 1.00, computed from the factors in `docs/architecture.md` |
| `notes` | array of strings | why the path or the verdict is uncertain; empty when nothing is wrong |
| `created`, `modified`, `mft_changed` | string or null | UTC `YYYY-MM-DD HH:MM:SS` from `$STANDARD_INFORMATION` |
| `sha256` | string or null | hash of the extracted bytes, when extraction ran |
| `extracted` | string or null | path the bytes were written to |

## Verdict phrases

Fixed strings, so a script can match on them:

- `clusters still free (content likely intact)`
- `clusters reallocated (content overwritten)`
- `<n>/<m> clusters reallocated (partial)`
- `resident in MFT record (content survived in the record)`
- `no data runs`
- `no $DATA attribute left`
- `directory record (no data stream)`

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
