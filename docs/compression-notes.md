# NTFS compression: what it took to decode it, and what is still unproven

This note used to be the record of a refusal. The engine detected a compressed
`$DATA` stream, said so, and wrote nothing, because a decompressor proved only
against streams of its own making proves nothing, and no stream written by
something other than this project was available. That has changed, and this is
the record of what changed it.

## What the format is

A compressed NTFS stream is a run of compression units. Each unit is
`2^compression_unit` clusters of the stream, and the record says how many: the
field at offset 0x22 of a non-resident attribute, which Windows writes as 4, so
16 clusters. A unit's bytes are an LZNT1 stream of at most that many bytes of
plaintext. A unit that holds nothing but zeros is stored as a hole: its clusters
are sparse in the runlist and read back as zeros.

LZNT1 itself is a series of chunks of at most 4096 bytes of plaintext. A chunk
starts with a 16-bit header: bit 15 says compressed, bits 12 and 13 are always
set, and bits 0..11 are the chunk's stored size minus one, in both the
compressed and the stored case. Inside a compressed chunk a flag byte introduces
up to eight tokens, least significant bit first: a clear bit is one literal
byte, a set bit is a two-byte back-reference whose length and offset fields
change width as the chunk's own output grows past each power of two above 16
bytes.

A chunk's plaintext is one 4096-byte slot of the unit, and the slots sit in
order. A chunk that stops short leaves zeros to the end of its slot and the next
chunk starts at the next boundary, which is how a stretch of zeros is written:
as no bytes at all. Both readers that ship in an operating system do that
padding - ntfs-3g's `ntfs_decompress` fills the rest of the sub-block, and the
Linux ntfs3 driver's `decompress_lznt` zeroes the gap - and a decoder that
appends each chunk where the last one ended writes every later byte of the unit
in the wrong place.

The last unit is a whole frame too. A writer compresses the frame, not the file,
so the last unit's stream decodes past the bytes the file has, and the record's
data size - not the stream - says where the file ends inside it. Both of those
readers decode the frame and copy only what the data size asks for.

## The rule the work is held to

A decompressor proved only against streams of its own making proves nothing. If
the reading of LZNT1 were wrong, the tool would write garbage and call it
recovered bytes, which is the one failure this project cannot have.

So there are two tests, and they are not equal:

1. **`crates/core/tests/windows_lznt1.rs`, on the Windows runner in CI, is the
   proof.** It builds a VHD, writes a file, compresses it with `compact /c`,
   checks the file's attributes really say compressed before deleting anything,
   deletes it, detaches, and scans the volume. The plaintext was built by the
   test, so the SHA-256 comparison at the end is against bytes that never passed
   through the decoder. This is the evidence the previous version of this note
   said would settle the question, and nothing less would have.
2. **`crates/core/tests/compressed_scan.rs`, on every platform, is the
   regression.** Its stream was written by the `lznt1` Python package
   (you0708/lznt1, Apache-2.0), an implementation that shares no code with the
   Rust decoder. It proves the decoder reads a stream it did not write. It does
   **not** prove that Windows writes the same shape, and it is not claimed to:
   the Python writer is one more implementation of the same document, not a
   Windows disk.

## Why the second fixture exists, in one example

The first draft of `lznt1::decompress` computed the back-reference field widths
from the stream's output length instead of the chunk's. It decoded the first
sixteen bytes of every chunk correctly and then drifted, which is the shape of
failure that looks like success: the right length came back, most of the bytes
were right, and nothing errored. The independent vector failed on its first run,
because the Python writer and the Rust reader disagreed about a rule neither of
them could check on its own.

A decoder tested only against its own writer would have passed. A matching bug
on both sides is invisible, and the product would have shipped writing plausible
garbage with a matching hash beside it. That is the argument for the Python
fixture, and for keeping the Windows test as the one that outranks it: the first
catches this class of bug on every platform, the second is the only one that
speaks for the format Windows actually writes.

## The second bug the Windows job caught

The first run of `windows_lznt1.rs` failed, and it failed on a rule this note did
not have:

```
compression unit 3 decoded to 65536 bytes and the stream needs exactly 27562
there, so these are not this stream's units
```

The arithmetic was right and the conclusion was wrong. The test's file is 224,170
bytes: three whole frames and 27,562 bytes. The last unit is a whole 65,536-byte
frame, Windows compressed the frame, and 27,562 of its bytes are the file's. The
decoder read a decode longer than the remaining data as proof that it had the
wrong clusters, and refused a file it had decoded correctly. Every file whose
size is not a whole number of frames would have been refused.

What settled it was the two implementations that mount NTFS for a living.
ntfs-3g's `ntfs_compressed_attr_pread` decompresses the frame into a frame-sized
buffer and copies `min(count, cb_size - ofs)` bytes out of it; the Linux ntfs3
driver's `ni_read_frame` decompresses into a frame-sized buffer and zeroes
everything past the initialized size. Neither compares the decoded length with
what the data size asks for. The decoder now does what they do: decode the unit,
take the bytes the data size asks for, and fill with zeros when a stream ends
before the frame does.

Reading them also turned up the slot rule above, which the first draft did not
have either. Without it, a stream with a short chunk anywhere but last decodes to
the right length and the wrong bytes.

`jx-forensics-compressed.img.gz` now holds both shapes: `compressed-report.txt`,
whose last unit holds only the bytes that are left, and `compressed-frame.txt`,
whose last unit is a whole frame. The second is the shape the Windows job
produced, written by the Python writer, so the regression runs on every platform
and not only on the Windows runner.

## The trap, and how it is caught now

An early attempt produced a file the engine "recovered" with a matching SHA-256
and it looked like proof. It was not: `ntfsinfo` showed the stream had never
been compressed - the allocated size equalled the data size - so the engine had
taken the stored path and the match meant nothing. `crates/core/tests/coverage_scan.rs`
keeps a record of exactly that shape, `packed.bin`, and it is refused today, but
for a better reason than a size comparison.

What catches it is the format's own signature. Every LZNT1 chunk header carries
`0x3000` in bits 12 and 13. A stream carrying the compressed flag whose first
two bytes are not that is not an LZNT1 stream, whatever the flag says, and the
record says so:

```
compression unit 0 does not decode as LZNT1: chunk header 0xa82b is missing
the 0x3000 signature, so these bytes are not an LZNT1 stream
```

A size comparison would have been the wrong test to keep: a compressed stream
whose data does not compress is stored as *stored chunks*, which are still
LZNT1, and its allocated size still equals its data size. The signature check
accepts that file and refuses the one that was never compressed.

## What is refused, and why the refusal is still true

- A unit whose clusters a live file now owns is not decoded: those bytes are
  another file's. The record says which cluster.
- A unit that does not decode cleanly is refused, and anything already written
  for that file is removed. A half-decoded file under the deleted file's name is
  the failure this project exists to prevent.
- A unit whose stream ends before its frame does is filled with zeros to the end
  of the frame, because that is what this format means by a run of zeros, and
  the record says how many bytes were filled. It is the one place the decoder
  writes bytes the image does not hold, so it is said out loud rather than
  assumed.
- A record whose compression unit field is outside 1..=16 is refused rather than
  guessed at.
- EFS encryption is separate from LZNT1 compression. To decrypt EFS, use the CLI
  with `--efs-key` and the matching private key. Without the matching key or
  the necessary EFS metadata, nothing is written for that stream.

## What is still unproven

Only one Windows-produced compressed stream is tested, and it is produced by one
`compact /c` on one runner, on a file of one size. A stream with a sparse unit (a
run of zeros stored as a hole), a unit whose clusters were partially reused, a
non-default compression unit size, a compressed alternate data stream, and a
frame whose stream stops short of the frame (a run of zeros written as no chunks,
which is the one case the decoder fills) are all decoded by the same code and
none of them is in the Windows test. The Python-written fixture covers the
two-unit layout, the multi-chunk decode, and both shapes of last unit; the rest
is handled and untested, which is worth knowing before trusting it on a real
disk.
