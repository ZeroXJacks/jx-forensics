#!/usr/bin/env python3
"""Build a FAT32 image with real files, then delete some of them properly.

mkfs.vfat formats the volume, and this script does what an operating system
does on create and delete: it allocates clusters in the FAT, writes the data,
adds a directory entry (with the long-name entries Windows writes), and on
delete it sets the first name byte of every entry to 0xE5 and clears the
cluster chain in the FAT. Nothing about the deletion is faked for the decoder's
benefit.

It also builds the two cases that matter for honesty:

* a file whose clusters were later handed to a live file, so a decoder must not
  read them;
* a file whose long name survives only as the orphaned long-name entries in
  front of the deleted short entry.

The script prints the SHA-256 of every file it wrote, so a test can check the
recovered bytes against the bytes that went in.

Usage: mkfat32.py IMAGE OUT_MANIFEST.json
"""
import hashlib
import json
import struct
import subprocess
import sys

SECTOR = 512
ENTRY = 32
ATTR_ARCHIVE = 0x20
ATTR_DIRECTORY = 0x10
ATTR_LFN = 0x0F
DELETED = 0xE5

# 2026-12-13 02:00:00, the fixed time every entry carries
FAT_DATE = ((2026 - 1980) << 9) | (12 << 5) | 13
FAT_TIME = (2 << 11) | (0 << 5) | 0


def payload(seed, n):
    out = bytearray(n)
    x = seed & 0xFFFFFFFF
    for i in range(n):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out[i] = (x >> 16) & 0xFF
    return bytes(out)


class Fat32:
    def __init__(self, path):
        self.path = path
        self.img = bytearray(open(path, "rb").read())
        bps = struct.unpack_from("<H", self.img, 0x0B)[0]
        spc = self.img[0x0D]
        assert bps == SECTOR and spc == 1, "expected 512-byte clusters"
        self.reserved = struct.unpack_from("<H", self.img, 0x0E)[0]
        self.fat_count = self.img[0x10]
        self.total = struct.unpack_from("<I", self.img, 0x20)[0]
        self.fat_sectors = struct.unpack_from("<I", self.img, 0x24)[0]
        self.root = struct.unpack_from("<I", self.img, 0x2C)[0]
        self.cluster_bytes = bps * spc
        self.clusters = (
            self.total - self.reserved - self.fat_sectors * self.fat_count
        ) // spc
        self.fat_off = self.reserved * bps
        self.data_off = (self.reserved + self.fat_sectors * self.fat_count) * bps
        self.next_free = 3  # 2 is the root directory
        self.fsinfo_sector = struct.unpack_from("<H", self.img, 0x30)[0]

    # ---- FAT ---------------------------------------------------------------
    def set_fat(self, cluster, value):
        for copy in range(self.fat_count):
            off = self.fat_off + copy * self.fat_sectors * SECTOR + cluster * 4
            cur = struct.unpack_from("<I", self.img, off)[0]
            cur = (cur & 0xF0000000) | (value & 0x0FFFFFFF)
            struct.pack_into("<I", self.img, off, cur)

    def get_fat(self, cluster):
        off = self.fat_off + cluster * 4
        return struct.unpack_from("<I", self.img, off)[0] & 0x0FFFFFFF

    def allocate(self, count, at=None):
        """Reserve `count` clusters, contiguous unless `at` pins the first."""
        if at is not None:
            start = at
            for c in range(start, start + count):
                assert self.get_fat(c) == 0, "cluster %d is not free" % c
        else:
            start = self.next_free
            while True:
                if all(self.get_fat(start + i) == 0 for i in range(count)):
                    break
                start += 1
            self.next_free = start + count
        for i in range(count):
            last = i == count - 1
            self.set_fat(start + i, 0x0FFFFFFF if last else start + i + 1)
        return start

    def free_chain(self, start):
        c = start
        while 2 <= c < self.clusters + 2:
            nxt = self.get_fat(c)
            self.set_fat(c, 0)
            if nxt >= 0x0FFFFFF8 or nxt < 2:
                break
            c = nxt

    def cluster_offset(self, cluster):
        return self.data_off + (cluster - 2) * self.cluster_bytes

    def update_fsinfo(self):
        """The free-cluster summary fsck compares against the FAT."""
        if not self.fsinfo_sector:
            return
        off = self.fsinfo_sector * SECTOR
        free = sum(1 for c in range(2, self.clusters + 2) if self.get_fat(c) == 0)
        struct.pack_into("<I", self.img, off + 0x1E8, free)
        nxt = next((c for c in range(2, self.clusters + 2) if self.get_fat(c) == 0), 0xFFFFFFFF)
        struct.pack_into("<I", self.img, off + 0x1EC, nxt)

    def write_cluster(self, cluster, data):
        off = self.cluster_offset(cluster)
        assert len(data) <= self.cluster_bytes
        self.img[off:off + len(data)] = data

    def read_cluster(self, cluster):
        off = self.cluster_offset(cluster)
        return bytes(self.img[off:off + self.cluster_bytes])

    # ---- directory entries -------------------------------------------------
    @staticmethod
    def short_name(name):
        base, _, ext = name.partition(".")
        base = (base[:8]).ljust(8)
        ext = (ext[:3]).ljust(3)
        return (base + ext).upper().encode("ascii")

    @staticmethod
    def lfn_checksum(short11):
        s = 0
        for b in short11:
            s = ((s >> 1) | (s << 7)) & 0xFF
            s = (s + b) & 0xFF
        return s

    def dir_entry(self, short11, attr, first_cluster, size):
        e = bytearray(ENTRY)
        e[0:11] = short11
        e[0x0B] = attr
        struct.pack_into("<H", e, 0x0E, FAT_TIME)
        struct.pack_into("<H", e, 0x10, FAT_DATE)
        struct.pack_into("<H", e, 0x12, FAT_DATE)
        struct.pack_into("<H", e, 0x16, FAT_TIME)
        struct.pack_into("<H", e, 0x18, FAT_DATE)
        struct.pack_into("<H", e, 0x14, (first_cluster >> 16) & 0xFFFF)
        struct.pack_into("<H", e, 0x1A, first_cluster & 0xFFFF)
        struct.pack_into("<I", e, 0x1C, size)
        return bytes(e)

    def lfn_entries(self, name, short11):
        chars = list(name)
        while len(chars) % 13:
            chars.append("\x00")
        parts = [chars[i:i + 13] for i in range(0, len(chars), 13)]
        check = self.lfn_checksum(short11)
        out = []
        for seq, part in enumerate(reversed(parts), start=1):
            e = bytearray(ENTRY)
            e[0] = seq | (0x40 if seq == len(parts) else 0)
            e[0x0B] = ATTR_LFN
            e[0x0D] = check
            e[0x1A] = 0
            e[0x1C] = 0
            # the 13 UTF-16 character slots of a long-name entry
            positions = [0x01, 0x03, 0x05, 0x07, 0x09,
                         0x0E, 0x10, 0x12, 0x14, 0x16, 0x18,
                         0x1C, 0x1E]
            for ch, pos in zip(part, positions):
                u = ord(ch)
                struct.pack_into("<H", e, pos, u)
            out.append(bytes(e))
        return list(reversed(out))

    def add_entry(self, dir_cluster, name, attr, first_cluster, size, long_name=None):
        """Append an entry (with its long name, if any) to a directory."""
        entries = []
        short11 = self.short_name(name)
        if long_name:
            entries.extend(self.lfn_entries(long_name, short11))
        entries.append(self.dir_entry(short11, attr, first_cluster, size))
        self.append_entries(dir_cluster, entries)

    def append_entries(self, dir_cluster, entries):
        chain = []
        c = dir_cluster
        while True:
            chain.append(c)
            nxt = self.get_fat(c)
            if nxt >= 0x0FFFFFF8 or nxt < 2:
                break
            c = nxt
        for e in entries:
            for cluster in chain:
                off = self.cluster_offset(cluster)
                block = self.img[off:off + self.cluster_bytes]
                for i in range(0, self.cluster_bytes, ENTRY):
                    if block[i] == 0:
                        self.img[off + i:off + i + ENTRY] = e
                        break
                else:
                    continue
                break
            else:
                raise SystemExit("directory cluster %d is full" % dir_cluster)

    def make_dir(self, parent_cluster, name, long_name=None):
        cluster = self.allocate(1)
        self.write_cluster(cluster, b"")
        dot = self.dir_entry(b"." + b" " * 10, ATTR_DIRECTORY, cluster, 0)
        dotdot = self.dir_entry(b".." + b" " * 9, ATTR_DIRECTORY,
                                0 if parent_cluster == self.root else parent_cluster, 0)
        self.append_entries(cluster, [dot, dotdot])
        self.add_entry(parent_cluster, name, ATTR_DIRECTORY, cluster, 0, long_name)
        return cluster

    def write_file(self, dir_cluster, name, data, long_name=None, at=None):
        count = max(1, -(-len(data) // self.cluster_bytes))
        first = self.allocate(count, at=at)
        for i in range(count):
            chunk = data[i * self.cluster_bytes:(i + 1) * self.cluster_bytes]
            self.write_cluster(first + i, chunk)
        self.add_entry(dir_cluster, name, ATTR_ARCHIVE, first, len(data), long_name)
        return first

    def delete_entry(self, dir_cluster, name):
        """Mark the entry and its long-name entries deleted, free the chain."""
        short11 = self.short_name(name)
        chain = []
        c = dir_cluster
        while True:
            chain.append(c)
            nxt = self.get_fat(c)
            if nxt >= 0x0FFFFFF8 or nxt < 2:
                break
            c = nxt
        for cluster in chain:
            off = self.cluster_offset(cluster)
            for i in range(0, self.cluster_bytes, ENTRY):
                here = self.img[off + i:off + i + ENTRY]
                if here[0] == 0:
                    continue
                if here[0:11] == short11:
                    first = (struct.unpack_from("<H", here, 0x14)[0] << 16) | \
                        struct.unpack_from("<H", here, 0x1A)[0]
                    self.img[off + i] = DELETED
                    # the long-name entries in front of it go the same way
                    j = i - ENTRY
                    while j >= 0:
                        prev = self.img[off + j:off + j + ENTRY]
                        if prev[0x0B] != ATTR_LFN:
                            break
                        self.img[off + j] = DELETED
                        j -= ENTRY
                    if first >= 2:
                        self.free_chain(first)
                    return first
        raise SystemExit("entry %r not found" % name)


def main():
    image, manifest_path = sys.argv[1], sys.argv[2]
    subprocess.run(
        ["mkfs.vfat", "-F", "32", "-s", "1", "-n", "JXFAT32", "-i", "1a2b3c4d", image],
        check=True, stdout=subprocess.DEVNULL,
    )
    fs = Fat32(image)
    print("volume: %d clusters of %d bytes, root at %d" % (fs.clusters, fs.cluster_bytes, fs.root))

    written = {}

    def record(name, data):
        written[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    # ---- the files that will be deleted ------------------------------------
    hello = payload(3, 300)
    record("HELLO.TXT", hello)
    fs.write_file(fs.root, "HELLO.TXT", hello)

    data_dir = fs.make_dir(fs.root, "DATA")

    big = payload(5, 2500)  # five 512-byte clusters
    record("BIG.BIN", big)
    fs.write_file(data_dir, "BIG.BIN", big)

    sub_dir = fs.make_dir(data_dir, "SUB")
    nested = payload(7, 700)
    record("NESTED.TXT", nested)
    fs.write_file(sub_dir, "NESTED.TXT", nested)

    photo = payload(11, 1200)
    record("PHOTO.JPG", photo)
    fs.write_file(fs.root, "PHOTO.JPG", photo, long_name="holiday-photo-2026.jpg")

    victim = payload(13, 900)
    record("VICTIM.DAT", victim)
    victim_first = fs.write_file(fs.root, "VICTIM.DAT", victim)

    # a live file, so the scan has something that must not be reported
    keep = payload(17, 400)
    record("KEEP.TXT", keep)
    fs.write_file(fs.root, "KEEP.TXT", keep)

    # ---- delete them -------------------------------------------------------
    fs.delete_entry(fs.root, "HELLO.TXT")
    fs.delete_entry(data_dir, "BIG.BIN")
    fs.delete_entry(sub_dir, "NESTED.TXT")
    fs.delete_entry(fs.root, "PHOTO.JPG")
    fs.delete_entry(fs.root, "VICTIM.DAT")

    # ---- then let a live file take the victim's clusters -------------------
    taker = payload(19, 900)
    record("TAKER.BIN", taker)
    fs.write_file(fs.root, "TAKER.BIN", taker, at=victim_first)

    fs.update_fsinfo()
    open(image, "wb").write(bytes(fs.img))
    json.dump(written, open(manifest_path, "w"), indent=1, sort_keys=True)
    for name in sorted(written):
        print("%s %6d %s" % (written[name]["sha256"], written[name]["size"], name))


if __name__ == "__main__":
    main()
