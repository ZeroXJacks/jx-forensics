#!/usr/bin/env python3
"""Write, delete and overwrite files on a FAT12 or FAT16 volume, the way an
operating system does.

`mkfs.fat` formats the volume (and is what decides that it really is FAT12 or
FAT16: this script reads the width back out of the boot sector and refuses to
go on if it disagrees). Then this script does what an operating system does on
create and delete: allocate clusters in the FAT, write the data, add a
directory entry with the long-name entries Windows writes, and on delete set the
first name byte of every entry to 0xE5 and clear the cluster chain.

The three FAT widths differ in three places and this script implements all
three of them where they matter here: the 12-bit slot that two entries share,
the 16-bit slot, and the fixed root directory region that FAT12 and FAT16 keep
between the FATs and the data area instead of a root cluster chain.

`fsck.fat -n` is the independent check that the result is a well formed volume,
and it knows the difference between the widths: it reads the same BPB fields
this script does, from its own implementation.

Usage: mkfat.py IMAGE OUT_MANIFEST.json WIDTH
  WIDTH is 12 or 16, and must match what mkfs.fat produced.
"""
import hashlib
import json
import struct
import sys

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


class Fat:
    def __init__(self, path, want_width):
        self.path = path
        self.img = bytearray(open(path, "rb").read())
        self.bps = struct.unpack_from("<H", self.img, 0x0B)[0]
        self.spc = self.img[0x0D]
        self.reserved = struct.unpack_from("<H", self.img, 0x0E)[0]
        self.fat_count = self.img[0x10]
        self.root_entries = struct.unpack_from("<H", self.img, 0x11)[0]
        self.total = struct.unpack_from("<H", self.img, 0x13)[0] or \
            struct.unpack_from("<I", self.img, 0x20)[0]
        self.fat_sectors = struct.unpack_from("<H", self.img, 0x16)[0]
        if not self.fat_sectors or not self.root_entries:
            raise SystemExit("this is not a FAT12/16 boot sector")
        self.cluster_bytes = self.bps * self.spc
        self.root_dir_sectors = (self.root_entries * ENTRY + self.bps - 1) // self.bps
        self.fat_off = self.reserved * self.bps
        self.root_off = (self.reserved + self.fat_count * self.fat_sectors) * self.bps
        self.data_off = self.root_off + self.root_dir_sectors * self.bps
        self.clusters = (self.total - self.reserved
                         - self.fat_count * self.fat_sectors
                         - self.root_dir_sectors) // self.spc
        # The width is decided by the cluster count, the same rule the decoder
        # uses, and then checked against what was asked for.
        width = 12 if self.clusters < 4085 else 16
        if width != want_width:
            raise SystemExit(
                "%s is FAT%d by its cluster count (%d), not FAT%d"
                % (path, width, self.clusters, want_width))
        self.width = width
        self.eoc = 0x0FFF if width == 12 else 0xFFFF
        self.next_free = 2

    # ---- FAT ---------------------------------------------------------------
    def _fat_base(self, copy):
        return self.fat_off + copy * self.fat_sectors * self.bps

    def get_fat(self, cluster):
        if self.width == 12:
            off = self._fat_base(0) + (cluster * 3) // 2
            v = struct.unpack_from("<H", self.img, off)[0]
            return (v >> 4) if cluster & 1 else (v & 0x0FFF)
        off = self._fat_base(0) + cluster * 2
        return struct.unpack_from("<H", self.img, off)[0]

    def set_fat(self, cluster, value):
        for copy in range(self.fat_count):
            base = self._fat_base(copy)
            if self.width == 12:
                off = base + (cluster * 3) // 2
                v = struct.unpack_from("<H", self.img, off)[0]
                if cluster & 1:
                    v = (v & 0x000F) | ((value & 0x0FFF) << 4)
                else:
                    v = (v & 0xF000) | (value & 0x0FFF)
                struct.pack_into("<H", self.img, off, v)
            else:
                struct.pack_into("<H", self.img, base + cluster * 2, value & 0xFFFF)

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
            self.set_fat(start + i, self.eoc if last else start + i + 1)
        return start

    def free_chain(self, start):
        c = start
        seen = 0
        while 2 <= c < self.clusters + 2 and seen < self.clusters:
            nxt = self.get_fat(c)
            self.set_fat(c, 0)
            if nxt >= self.eoc or nxt < 2:
                break
            c = nxt
            seen += 1

    # ---- addressing --------------------------------------------------------
    def cluster_offset(self, cluster):
        return self.data_off + (cluster - 2) * self.cluster_bytes

    def write_cluster(self, cluster, data):
        off = self.cluster_offset(cluster)
        assert len(data) <= self.cluster_bytes
        self.img[off:off + len(data)] = data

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
            positions = [0x01, 0x03, 0x05, 0x07, 0x09,
                         0x0E, 0x10, 0x12, 0x14, 0x16, 0x18,
                         0x1C, 0x1E]
            for ch, pos in zip(part, positions):
                struct.pack_into("<H", e, pos, ord(ch))
            out.append(bytes(e))
        return list(reversed(out))

    # ---- where a directory's entries live ----------------------------------
    def dir_slots(self, where):
        """The byte offsets of a directory's 32-byte slots, in order.

        `where` is None for the fixed root region, or the first cluster of a
        subdirectory (which is followed through the FAT like any chain).
        """
        if where is None:
            return [self.root_off + i * ENTRY for i in range(self.root_entries)]
        out = []
        c = where
        seen = 0
        while 2 <= c < self.clusters + 2 and seen < self.clusters:
            base = self.cluster_offset(c)
            out.extend(base + i * ENTRY for i in range(self.cluster_bytes // ENTRY))
            nxt = self.get_fat(c)
            if nxt >= self.eoc or nxt < 2:
                break
            c = nxt
            seen += 1
        return out

    def append_entries(self, where, entries):
        slots = self.dir_slots(where)
        for e in entries:
            for off in slots:
                if self.img[off] == 0:
                    self.img[off:off + ENTRY] = e
                    break
            else:
                raise SystemExit("directory is full")
            # The next entry must not reuse the slot just written.
            slots = slots[slots.index(off) + 1:]

    def add_entry(self, where, name, attr, first_cluster, size, long_name=None):
        short11 = self.short_name(name)
        entries = []
        if long_name:
            entries.extend(self.lfn_entries(long_name, short11))
        entries.append(self.dir_entry(short11, attr, first_cluster, size))
        self.append_entries(where, entries)

    def make_dir(self, where, name, long_name=None):
        cluster = self.allocate(1)
        self.write_cluster(cluster, b"")
        dot = self.dir_entry(b"." + b" " * 10, ATTR_DIRECTORY, cluster, 0)
        dotdot = self.dir_entry(b".." + b" " * 9, ATTR_DIRECTORY,
                                0 if where is None else where, 0)
        self.append_entries(cluster, [dot, dotdot])
        self.add_entry(where, name, ATTR_DIRECTORY, cluster, 0, long_name)
        return cluster

    def write_file(self, where, name, data, long_name=None, at=None):
        count = max(1, -(-len(data) // self.cluster_bytes))
        first = self.allocate(count, at=at)
        for i in range(count):
            self.write_cluster(first + i, data[i * self.cluster_bytes:(i + 1) * self.cluster_bytes])
        self.add_entry(where, name, ATTR_ARCHIVE, first, len(data), long_name)
        return first

    def delete_entry(self, where, name):
        """Mark the entry and its long-name entries deleted, free the chain."""
        short11 = self.short_name(name)
        slots = self.dir_slots(where)
        for at, off in enumerate(slots):
            here = self.img[off:off + ENTRY]
            if here[0] == 0:
                break
            if here[0:11] == short11:
                first = (struct.unpack_from("<H", here, 0x14)[0] << 16) | \
                    struct.unpack_from("<H", here, 0x1A)[0]
                self.img[off] = DELETED
                # the long-name entries in front of it go the same way
                for prev in reversed(slots[:at]):
                    if self.img[prev + 0x0B] != ATTR_LFN:
                        break
                    self.img[prev] = DELETED
                if first >= 2:
                    self.free_chain(first)
                return first
        raise SystemExit("entry %r not found" % name)


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__.strip())
    image, manifest_path, width = sys.argv[1], sys.argv[2], int(sys.argv[3])
    fs = Fat(image, width)
    print("volume: FAT%d, %d clusters of %d bytes, root %d entries in %d sectors"
          % (fs.width, fs.clusters, fs.cluster_bytes, fs.root_entries, fs.root_dir_sectors))

    written = {}

    def record(name, data):
        written[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    # ---- the files that will be deleted ------------------------------------
    hello = payload(3, 300)
    record("HELLO.TXT", hello)
    fs.write_file(None, "HELLO.TXT", hello)

    data_dir = fs.make_dir(None, "DATA")

    big = payload(5, 2500)  # five 512-byte clusters
    record("BIG.BIN", big)
    fs.write_file(data_dir, "BIG.BIN", big)

    sub_dir = fs.make_dir(data_dir, "SUB")
    nested = payload(7, 700)
    record("NESTED.TXT", nested)
    fs.write_file(sub_dir, "NESTED.TXT", nested)

    photo = payload(11, 1200)
    record("PHOTO.JPG", photo)
    fs.write_file(None, "PHOTO.JPG", photo, long_name="holiday-photo-2026.jpg")

    victim = payload(13, 900)
    record("VICTIM.DAT", victim)
    victim_first = fs.write_file(None, "VICTIM.DAT", victim)

    # a live file, so the scan has something that must not be reported
    keep = payload(17, 400)
    record("KEEP.TXT", keep)
    fs.write_file(None, "KEEP.TXT", keep)

    # ---- delete them -------------------------------------------------------
    fs.delete_entry(None, "HELLO.TXT")
    fs.delete_entry(data_dir, "BIG.BIN")
    fs.delete_entry(sub_dir, "NESTED.TXT")
    fs.delete_entry(None, "PHOTO.JPG")
    fs.delete_entry(None, "VICTIM.DAT")

    # ---- then let a live file take the victim's clusters -------------------
    taker = payload(19, 900)
    record("TAKER.BIN", taker)
    fs.write_file(None, "TAKER.BIN", taker, at=victim_first)

    open(image, "wb").write(bytes(fs.img))
    json.dump(written, open(manifest_path, "w"), indent=1, sort_keys=True)
    for name in sorted(written):
        print("%s %6d %s" % (written[name]["sha256"], written[name]["size"], name))


if __name__ == "__main__":
    main()
