#!/usr/bin/env python3
"""Write, delete and overwrite files on an exFAT volume, the way a device does.

The volume itself comes from `mkfs.exfat`; this script does what an operating
system does to it: set the allocation bitmap, write the data, write the entry set
(the 0x85 file entry, the 0xC0 stream extension and the 0xC1 name entries), and
delete by clearing the InUse bit of every entry in the set, clearing the FAT
chain and freeing the bitmap bits.

`fsck.exfat -n` is the independent check that the result is a well formed volume
and not merely something this script can read back.

Usage: mkexfat.py IMAGE
Prints a manifest: one line per file, `<sha256> <name>` for the deleted files,
and writes it to stdout.
"""
import hashlib
import struct
import sys

BYTE = 1


class Volume:
    def __init__(self, path):
        self.data = bytearray(open(path, "rb").read())
        boot = self.data[0:512]
        if boot[3:11] != b"EXFAT   ":
            raise SystemExit("not an exFAT volume")
        self.partition_offset = struct.unpack_from("<Q", boot, 0x40)[0]
        self.volume_length = struct.unpack_from("<Q", boot, 0x48)[0]
        self.fat_offset = struct.unpack_from("<I", boot, 0x50)[0]
        self.fat_length = struct.unpack_from("<I", boot, 0x54)[0]
        self.heap_offset = struct.unpack_from("<I", boot, 0x58)[0]
        self.cluster_count = struct.unpack_from("<I", boot, 0x5C)[0]
        self.root_cluster = struct.unpack_from("<I", boot, 0x60)[0]
        self.serial = struct.unpack_from("<I", boot, 0x64)[0]
        self.bytes_per_sector = 1 << boot[0x6C]
        self.sectors_per_cluster = 1 << boot[0x6D]
        self.cluster_bytes = self.bytes_per_sector * self.sectors_per_cluster
        self.fat = self.fat_offset * self.bytes_per_sector
        self.bitmap_cluster = None
        self.bitmap_len = 0
        self._read_root_bitmap()

    # ---- addressing -------------------------------------------------------
    def cluster_offset(self, cluster):
        return (self.heap_offset + (cluster - 2) * self.sectors_per_cluster) * self.bytes_per_sector

    def cluster(self, n):
        at = self.cluster_offset(n)
        return self.data[at:at + self.cluster_bytes]

    def put_cluster(self, n, payload):
        at = self.cluster_offset(n)
        self.data[at:at + len(payload)] = payload

    # ---- allocation -------------------------------------------------------
    def _read_root_bitmap(self):
        for entry in self.root_entries():
            if entry[0] == 0x81:
                self.bitmap_cluster = struct.unpack_from("<I", entry, 20)[0]
                self.bitmap_len = struct.unpack_from("<Q", entry, 24)[0]
                return
        raise SystemExit("the root directory has no allocation bitmap")

    def bitmap(self):
        out = bytearray()
        cluster = self.bitmap_cluster
        remaining = self.bitmap_len
        while remaining > 0:
            chunk = self.cluster(cluster)
            out += chunk[:remaining]
            remaining -= len(chunk)
            cluster = self.fat_next(cluster)
        return bytearray(out)

    def put_bitmap(self, bits):
        cluster = self.bitmap_cluster
        at = 0
        while at < len(bits):
            chunk = bytes(bits[at:at + self.cluster_bytes])
            self.put_cluster(cluster, chunk)
            at += len(chunk)
            cluster = self.fat_next(cluster)

    def allocated(self, bits, cluster):
        index = cluster - 2
        return bits[index // 8] >> (index % 8) & 1 == 1

    def set_allocated(self, bits, cluster, value=True):
        index = cluster - 2
        mask = 1 << (index % 8)
        if value:
            bits[index // 8] |= mask
        else:
            bits[index // 8] &= ~mask & 0xFF

    def free_clusters(self, bits, count):
        out = []
        cluster = 2
        while len(out) < count and cluster < self.cluster_count + 2:
            if not self.allocated(bits, cluster):
                out.append(cluster)
            cluster += 1
        if len(out) < count:
            raise SystemExit("not enough free clusters")
        return out

    # ---- FAT --------------------------------------------------------------
    def fat_next(self, cluster):
        return struct.unpack_from("<I", self.data, self.fat + cluster * 4)[0]

    def fat_set(self, cluster, value):
        struct.pack_into("<I", self.data, self.fat + cluster * 4, value)

    # ---- directory entries ------------------------------------------------
    def root_entries(self):
        out = []
        cluster = self.root_cluster
        while cluster >= 2 and cluster < 0xFFFFFFF7:
            chunk = self.cluster(cluster)
            for at in range(0, len(chunk), 32):
                out.append(chunk[at:at + 32])
            cluster = self.fat_next(cluster)
        return out

    def put_root_entries(self, entries):
        cluster = self.root_cluster
        at = 0
        for entry in entries:
            if at >= self.cluster_bytes:
                cluster = self.fat_next(cluster)
                at = 0
            base = self.cluster_offset(cluster) + at
            self.data[base:base + 32] = entry
            at += 32


def set_checksum(entries):
    """The exFAT set checksum over every byte of the set but its own field."""
    checksum = 0
    for i, entry in enumerate(entries):
        for j, byte in enumerate(entry):
            if i == 0 and j in (2, 3):
                continue
            checksum = (((checksum << 15) & 0xFFFF) | (checksum >> 1)) + byte
            checksum &= 0xFFFF
    return checksum


def name_hash(name):
    """The exFAT name hash: over the upcased UTF-16 code units, low byte first.

    exfatprogs folds both bytes of each upcased unit into the same rotate, which
    for an ASCII name is the same as hashing the UTF-16LE bytes. Checked against
    fsck.exfat, which recomputes it and reports a mismatch.
    """
    checksum = 0
    for byte in name.upper().encode("utf-16-le"):
        checksum = (((checksum << 15) & 0xFFFF) | (checksum >> 1)) + byte
        checksum &= 0xFFFF
    return checksum


def entry_set(name, first_cluster, length, contiguous, attributes=0x20):
    """The 0x85 + 0xC0 + 0xC1 entries an exFAT volume holds for one file."""
    name_units = name.encode("utf-16-le")
    name_length = len(name_units) // 2
    name_entries = (name_length + 14) // 15

    file_entry = bytearray(32)
    file_entry[0] = 0x85
    file_entry[1] = 1 + name_entries  # secondary count
    struct.pack_into("<H", file_entry, 4, attributes)
    # timestamps: 2026-12-13 05:00:00, in the DOS-like exFAT form
    stamp = ((2026 - 1980) << 25) | (12 << 21) | (13 << 16) | (5 << 11)
    struct.pack_into("<I", file_entry, 8, stamp)
    struct.pack_into("<I", file_entry, 12, stamp)
    struct.pack_into("<I", file_entry, 16, stamp)

    stream = bytearray(32)
    stream[0] = 0xC0
    stream[1] = 0x03 if contiguous else 0x01  # AllocationPossible | NoFatChain
    stream[3] = name_length
    struct.pack_into("<H", stream, 4, name_hash(name))
    struct.pack_into("<Q", stream, 8, length)   # valid data length
    struct.pack_into("<I", stream, 20, first_cluster)
    struct.pack_into("<Q", stream, 24, length)  # data length

    entries = [file_entry, stream]
    at = 0
    while at < name_length:
        chunk = bytearray(32)
        chunk[0] = 0xC1
        piece = name_units[at * 2:(at + 15) * 2]
        chunk[2:2 + len(piece)] = piece
        entries.append(chunk)
        at += 15

    checksum = set_checksum(entries)
    struct.pack_into("<H", entries[0], 2, checksum)
    return entries


def payload(name, size):
    """Deterministic content: a header line and repeated rows."""
    token = hashlib.sha256(name.encode()).hexdigest()[:16]
    block = b"".join(b"%s:%08d:%s\n" % (token.encode(), i, name.encode()) for i in range(64))
    return (block * (size // len(block) + 1))[:size]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__.strip())
    vol = Volume(sys.argv[1])
    bits = vol.bitmap()

    entries = vol.root_entries()
    # Keep the system entries (bitmap 0x81, upcase 0x82, label 0x83) and the
    # end-of-directory marker; append our file sets where the marker is.
    system = []
    marker_at = len(entries)
    for i, entry in enumerate(entries):
        if entry[0] == 0x00:
            marker_at = i
            break
        system.append(entry)
    del entries

    plan = [
        # (name, size, keep) - the last one is overwritten by a live file.
        ("HELLO.TXT", 300, False),
        ("BIG.BIN", 40_000, False),
        ("holiday-photo-2026.jpg", 120_000, False),
        ("VICTIM.DAT", 90_000, False),
        ("KEEP.TXT", 500, True),
    ]

    written = []
    for name, size, keep in plan:
        content = payload(name, size)
        clusters = size // vol.cluster_bytes + (1 if size % vol.cluster_bytes else 0)
        chain = vol.free_clusters(bits, clusters)
        for i, cluster in enumerate(chain):
            vol.put_cluster(cluster, content[i * vol.cluster_bytes:(i + 1) * vol.cluster_bytes])
            vol.set_allocated(bits, cluster)
            vol.fat_set(cluster, 0xFFFFFFFF if i == len(chain) - 1 else chain[i + 1])
        entries_set = entry_set(name, chain[0], size, contiguous=True)
        written.append((name, size, keep, chain, entries_set, hashlib.sha256(content).hexdigest()))

    # Lay the sets out in the root directory: the deleted ones first, then the
    # live ones, with the end marker after them.
    out = list(system)
    manifest = []

    # Delete first, the way a device does: clear InUse on every entry of the set,
    # free the bitmap bits and clear the FAT chain.
    victim = next(w for w in written if w[0] == "VICTIM.DAT")
    for name, size, keep, chain, entries_set, digest in written:
        if keep:
            continue
        for entry in entries_set:
            entry[0] &= 0x7F
        for cluster in chain:
            vol.set_allocated(bits, cluster, False)
            vol.fat_set(cluster, 0)
        out.extend(entries_set)
        manifest.append((digest, name, size))

    # Then a live file takes the clusters the deleted VICTIM.DAT had, so that
    # record now points at another file's data.
    taker_name = "TAKER.BIN"
    taker_content = payload(taker_name, victim[1])
    for i, cluster in enumerate(victim[3]):
        vol.put_cluster(cluster, taker_content[i * vol.cluster_bytes:(i + 1) * vol.cluster_bytes])
        vol.set_allocated(bits, cluster)
        vol.fat_set(cluster, 0xFFFFFFFF if i == len(victim[3]) - 1 else victim[3][i + 1])
    taker_entries = entry_set(taker_name, victim[3][0], victim[1], contiguous=True)

    for name, size, keep, chain, entries_set, digest in written:
        if keep:
            out.extend(entries_set)
    out.extend(taker_entries)

    marker = bytearray(32)
    marker[0] = 0x00
    out.append(marker)

    # The sets were built before deletion, so their checksums cover the pre-delete
    # bytes; recompute over the final entries so the volume is consistent.
    for group in (out[len(system):],):
        at = 0
        while at < len(group):
            if group[at][0] in (0x85, 0x05):
                count = group[at][1] + 1
                checksum = set_checksum(group[at:at + count])
                struct.pack_into("<H", group[at], 2, checksum)
                at += count
            else:
                at += 1

    vol.put_bitmap(bits)
    vol.put_root_entries(out)
    open(sys.argv[1], "wb").write(bytes(vol.data))

    print("# deleted files, newest first")
    for digest, name, size in manifest:
        print(f"{digest} {name} {size}")


if __name__ == "__main__":
    main()
