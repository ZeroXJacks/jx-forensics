# NTFS compression: what was tried, and why it is still refused

The engine reports a compressed `$DATA` stream as refused, with the reason, and
writes nothing for it. This note records the attempt to change that honestly and
what it found, so the next person does not repeat it.

## The rule this is held to

A decompressor proved only against streams of its own making proves nothing. If
the reading of LZNT1 were wrong, the tool would write garbage and call it
recovered bytes, which is the one failure this project cannot have. So the work
stops unless a stream produced by an implementation that is not ours can be
decompressed and compared, byte for byte, with a plaintext that is known
independently.

## What was tried

**libntfs-3g as the independent compressor.** It exports `ntfs_compressed_pwrite`
and its FUSE driver compresses files on a volume where the attribute carries the
compressed flag and a compression unit. Driving it directly from a small C
program (`ntfs_create`, `ntfs_attr_set_flags(ATTR_IS_COMPRESSED)`,
`compression_unit = 4` on the attribute record, then `ntfs_attr_pwrite`) writes
the file, but the volume comes out with **attribute flags 0x0000, compression
unit 0, and allocated size equal to data size**: the data was stored, not
compressed. The compressor is only reached through the driver's own write path,
which needs `/dev/fuse` and root, and neither is available here.

**The other tools in the package.** `mkntfs`, `ntfscp`, `ntfsclone` and
`ntfsfix` have no compression option; `ntfsclone` compresses its image stream
with gzip, which is a different thing.

**Public images with Windows-authored compressed files.**

- `msuhanov/ntfs-samples`, `ntfs-ramslack.raw`: a Windows 10 volume formatted
  with the compression feature enabled, and its files carry the COMPRESSED file
  attribute - but the only files on it are small and resident (`1.txt` is 72
  bytes), and a resident stream is not compressed at all. No compressed stream
  to test against.
- `dfirlabs/ntfs-specimens`, `lznt1.bin`: 16,384 bytes of LZNT1 data that
  originated on Windows (CC-BY-4.0). It is a real compressed stream, but the
  repository does not document the plaintext it came from, so it cannot settle
  the question on its own.

## The trap that was avoided

An early attempt produced a file that the engine "recovered" with a matching
SHA-256, and it looked like proof. It was not: `ntfsinfo` showed the stream had
never been compressed - the allocated size equalled the data size - so the
engine had taken the stored path and the match meant nothing. Checking the
volume's own attribute flags, not the match, is what caught it. Any future
attempt should do the same before believing a pass.

## What would settle it

Either of these, and nothing less:

1. A file compressed by Windows (`compact /c` on a volume, then an image of it),
   together with the plaintext.
2. `lznt1.bin`'s plaintext, documented by whoever produced it, or any published
   LZNT1 stream with its input.

With one of those, the decompressor is a day's work and the test is a SHA-256
comparison. Without one, the honest state is what the engine does now: detect
the stream, refuse it, and say why.
