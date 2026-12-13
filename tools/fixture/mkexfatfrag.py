#!/usr/bin/env python3
"""Build an exFAT volume whose deleted directories and files are genuinely
fragmented, and whose deletion happened in two different ways.

`mkfs.exfat` formats the volume. This script then does what a device does:
allocate clusters in the allocation bitmap, write the data, write the entry sets
(the 0x85 file entry, the 0xC0 stream extension, the 0xC1 name entries), set the
FAT chain for every stream that is not one contiguous extent, and delete by
clearing the InUse bit of every entry in the set and freeing the bitmap bits.

Two kinds of deletion, because they leave different evidence behind:

* **finished** - the bitmap bits are freed *and* the FAT chain is cleared, which
  is what Windows and exfatprogs do. A fragmented stream's extent is gone.
* **unfinished** - the bitmap bits are freed and the FAT chain is left in place,
  which is what an interrupted delete, or a tool that only clears the InUse
  bits, leaves behind. `fsck.exfat -n` reports that state clean: a FAT entry on
  a cluster the bitmap says is free is not an inconsistency, because no live
  entry claims it.

So the image holds one fragmented directory deleted each way, one contiguous
directory as a control, one fragmented file whose chain survived, and one
fragmented file whose chain did not. The gaps between the pieces are live files,
so no cluster in this image is marked allocated without an owner.

Every fragmentation is asserted before the image is written, the way
`mkfrag.py` refuses to build when its JPEG stops fitting the holes: the
clusters are not adjacent, the FAT says what it should, and a directory's first
cluster has no end-of-directory marker in it, so the directory provably
continues into the second.

Usage: mkexfatfrag.py IMAGE OUT_MANIFEST.json
Prints the volume's geometry, the layout and the premise checks, and writes a
manifest of `<sha256> <name> <size>` for every file it wrote.
"""
import hashlib
import json
import struct
import sys

ENTRY = 32


class Volume:
    def __init__(self, path):
        self.data = bytearray(open(path, "rb").read())
        boot = self.data[0:512]
        if boot[3:11] != b"EXFAT   ":
            raise SystemExit("not an exFAT volume")
        self.fat_offset = struct.unpack_from("<I", boot, 0x50)[0]
        self.fat_length = struct.unpack_from("<I", boot, 0x54)[0]
        self.heap_offset = struct.unpack_from("<I", boot, 0x58)[0]
        self.cluster_count = struct.unpack_from("<I", boot, 0x5C)[0]
        self.root_cluster = struct.unpack_from("<I", boot, 0x60)[0]
        self.bytes_per_sector = 1 << boot[0x6C]
        self.sectors_per_cluster = 1 << boot[0x6D]
        self.cluster_bytes = self.bytes_per_sector * self.sectors_per_cluster
        self.fat = self.fat_offset * self.bytes_per_sector
        self.bitmap_cluster = None
        self.bitmap_len = 0
        self._read_root_bitmap()
        self.bits = self.bitmap()

    # ---- addressing -------------------------------------------------------
    def cluster_offset(self, cluster):
        return (self.heap_offset + (cluster - 2) * self.sectors_per_cluster) * self.bytes_per_sector

    def cluster(self, n):
        at = self.cluster_offset(n)
        return self.data[at:at + self.cluster_bytes]

    def put_cluster(self, n, payload):
        if len(payload) > self.cluster_bytes:
            raise SystemExit("cluster %d: %d bytes do not fit in %d"
                             % (n, len(payload), self.cluster_bytes))
        at = self.cluster_offset(n)
        self.data[at:at + self.cluster_bytes] = payload + bytes(self.cluster_bytes - len(payload))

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

    def allocated(self, cluster):
        index = cluster - 2
        return self.bits[index // 8] >> (index % 8) & 1 == 1

    def set_allocated(self, cluster, value=True):
        index = cluster - 2
        mask = 1 << (index % 8)
        if value:
            self.bits[index // 8] |= mask
        else:
            self.bits[index // 8] &= ~mask & 0xFF

    def take(self, count):
        """Reserve the next `count` free clusters, in cluster order."""
        out = []
        cluster = 2
        while len(out) < count and cluster < self.cluster_count + 2:
            if not self.allocated(cluster):
                out.append(cluster)
                self.set_allocated(cluster, True)
            cluster += 1
        if len(out) < count:
            raise SystemExit("not enough free clusters")
        return out

    # ---- FAT --------------------------------------------------------------
    def fat_next(self, cluster):
        return struct.unpack_from("<I", self.data, self.fat + cluster * 4)[0]

    def fat_set(self, cluster, value):
        struct.pack_into("<I", self.data, self.fat + cluster * 4, value)

    def chain(self, clusters):
        """Write a FAT chain through `clusters`, ending in the EOC marker."""
        for i, cluster in enumerate(clusters):
            last = i == len(clusters) - 1
            self.fat_set(cluster, 0xFFFFFFFF if last else clusters[i + 1])

    # ---- directory entries ------------------------------------------------
    def root_entries(self):
        out = []
        cluster = self.root_cluster
        seen = 0
        while cluster >= 2 and cluster < 0xFFFFFFF7 and seen < 1024:
            chunk = self.cluster(cluster)
            for at in range(0, len(chunk), 32):
                out.append(chunk[at:at + 32])
            cluster = self.fat_next(cluster)
            seen += 1
        return out

    def reserve_root(self, entries):
        """Reserve the extra clusters the root directory will need.

        This has to happen before anything is deleted: a delete frees clusters,
        and a root extension that took one of them would land on a stream the
        scan is meant to read. The clusters are taken in order, past everything
        this script has already allocated.
        """
        per = self.cluster_bytes // ENTRY
        need = max(1, -(-len(entries) // per))
        return self.take(need - 1) if need > 1 else []

    def put_root_entries(self, entries, extra):
        """Write the root directory over the clusters `reserve_root` reserved."""
        per = self.cluster_bytes // ENTRY
        chain = [self.root_cluster] + list(extra)
        if len(entries) > len(chain) * per:
            raise SystemExit("the root needs more clusters than were reserved")
        self.chain(chain)
        for i, cluster in enumerate(chain):
            chunk = entries[i * per:(i + 1) * per]
            self.put_cluster(cluster, b"".join(chunk))
        return chain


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
    """The exFAT name hash: over the upcased UTF-16 code units, low byte first."""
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


def pack(vol, sets, final):
    """Pack entry sets into one cluster. Only the final cluster may be padded.

    Padding is zeros, and a zero type byte is the end-of-directory marker, so a
    cluster that is not the last one must be full to the byte. That is the
    property this fixture depends on, and this is where it is enforced.
    """
    out = bytearray()
    for entries in sets:
        if len(entries) * ENTRY > vol.cluster_bytes:
            raise SystemExit("an entry set of %d slots does not fit a %d-byte cluster"
                             % (len(entries), vol.cluster_bytes))
        out += b"".join(entries)
    if len(out) > vol.cluster_bytes:
        raise SystemExit("cluster overfull: %d bytes" % len(out))
    if not final and len(out) != vol.cluster_bytes:
        raise SystemExit("a non-final cluster holds %d of %d bytes, so the directory "
                         "would end there" % (len(out), vol.cluster_bytes))
    return bytes(out) + bytes(vol.cluster_bytes - len(out))


def delete(entries, vol, clusters, clear_fat):
    """Clear the InUse bit on every entry of the set, and free the clusters."""
    for entry in entries:
        entry[0] &= 0x7F
    for cluster in clusters:
        vol.set_allocated(cluster, False)
        if clear_fat:
            vol.fat_set(cluster, 0)
    struct.pack_into("<H", entries[0], 2, set_checksum(entries))


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__.strip())
    path, manifest_path = sys.argv[1], sys.argv[2]
    vol = Volume(path)
    if vol.cluster_bytes != 512:
        raise SystemExit("this fixture is built for 512-byte clusters, not %d" % vol.cluster_bytes)
    print("volume: %d clusters of %d bytes, root at %d"
          % (vol.cluster_count, vol.cluster_bytes, vol.root_cluster))

    # The formatter's own root entries (allocation bitmap, upcase table, label),
    # which stay where they are.
    system = []
    for entry in vol.root_entries():
        if entry[0] == 0x00:
            break
        system.append(entry)

    written = {}

    def record(name, data):
        written[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def clusters_for(size):
        return max(1, -(-size // vol.cluster_bytes))

    def write_file(clusters, data):
        for i, cluster in enumerate(clusters):
            vol.put_cluster(cluster, data[i * vol.cluster_bytes:(i + 1) * vol.cluster_bytes])
        vol.chain(clusters)

    def live_file(name, size):
        """A live file of `size` bytes, which takes the next free clusters."""
        clusters = vol.take(clusters_for(size))
        data = payload(name, size)
        write_file(clusters, data)
        record(name, data)
        return entry_set(name, clusters[0], size, contiguous=True)

    # ---- the fragmented directory whose chain survives deletion ------------
    # A and D are two apart, with a live file between them, so the directory is
    # genuinely not contiguous.
    archive_a = vol.take(1)[0]
    archive_gap = live_file("g1.bin", 200)
    archive_d = vol.take(1)[0]
    if archive_d == archive_a + 1:
        raise SystemExit("the archive directory came out contiguous")

    # ---- the fragmented directory whose chain is cleared on deletion -------
    lost_a = vol.take(1)[0]
    lost_gap = live_file("g2.bin", 200)
    lost_d = vol.take(1)[0]
    if lost_d == lost_a + 1:
        raise SystemExit("the lost directory came out contiguous")

    # ---- the contiguous control directory ---------------------------------
    photos = vol.take(1)[0]

    # ---- the fragmented file whose chain survives deletion -----------------
    video = [vol.take(1)[0]]
    video_gap_a = live_file("g3.bin", 200)
    video.append(vol.take(1)[0])
    video_gap_b = live_file("g4.bin", 200)
    video.append(vol.take(1)[0])
    if any(b == a + 1 for a, b in zip(video, video[1:])):
        raise SystemExit("the fragmented file came out contiguous: %s" % video)

    # ---- the fragmented file whose chain is cleared on deletion ------------
    lostfile = [vol.take(1)[0]]
    lostfile_gap = live_file("g5.bin", 200)
    lostfile.append(vol.take(1)[0])
    if lostfile[1] == lostfile[0] + 1:
        raise SystemExit("the lost file came out contiguous")

    # ---- the children's own clusters --------------------------------------
    def child(name, size):
        """A file inside one of the deleted directories: it is deleted too."""
        clusters = vol.take(clusters_for(size))
        data = payload(name, size)
        write_file(clusters, data)
        record(name, data)
        return entry_set(name, clusters[0], size, contiguous=True), clusters

    # Cluster A of the archive directory is filled to the last byte with entry
    # sets, so there is no end-of-directory marker in it: the directory provably
    # continues into cluster D.
    archive_a_children = [child("archive-filler-a%d.txt" % i, 100) for i in range(1, 5)]
    archive_d_children = [
        child("archive-final-report.txt", 220),
        child("archive-notes.md", 140),
        child("archive-end.log", 60),
    ]

    # The lost directory's second cluster holds one child that a walk of the
    # first cluster alone cannot reach.
    lost_a_children = [child("lost-filler-b%d.txt" % i, 100) for i in range(1, 5)]
    lost_d_children = [child("lost-second-child.txt", 180)]

    photos_children = [
        child("holiday-photo-2026.jpg", 300),
        child("trip-log.txt", 120),
    ]

    video_data = payload("frag-video.mp4", 1500)
    record("frag-video.mp4", video_data)
    if len(video) * vol.cluster_bytes < len(video_data):
        raise SystemExit("the video needs %d clusters, not %d"
                         % (clusters_for(len(video_data)), len(video)))
    write_file(video, video_data)

    lostfile_data = payload("frag-lost.bin", 900)
    record("frag-lost.bin", lostfile_data)
    write_file(lostfile, lostfile_data)

    # ---- the root directory ------------------------------------------------
    def dir_set(name, first, clusters, contiguous):
        return entry_set(name, first, clusters * vol.cluster_bytes, contiguous, attributes=0x10)

    archive_set = dir_set("Archive", archive_a, 2, contiguous=False)
    lost_set = dir_set("Lost", lost_a, 2, contiguous=False)
    photos_set = dir_set("Photos", photos, 1, contiguous=True)
    video_set = entry_set("frag-video.mp4", video[0], len(video_data), contiguous=False)
    lostfile_set = entry_set("frag-lost.bin", lostfile[0], len(lostfile_data), contiguous=False)

    root = list(system)
    root += archive_set + lost_set + photos_set + video_set + lostfile_set
    root += archive_gap + lost_gap + video_gap_a + video_gap_b + lostfile_gap
    root.append(bytearray(32))  # end-of-directory marker

    # The root directory needs more clusters than the formatter gave it, and they
    # are reserved here - after every allocation, before any deletion - because a
    # delete frees clusters and a root extension that took one of them would land
    # on a stream this scan is meant to read.
    root_extra = vol.reserve_root(root)

    # ---- write the directories' own clusters -------------------------------
    # Everything inside a deleted directory is deleted too, so the sets are
    # marked deleted before they are packed into the directory's clusters.
    for entries, clusters in (archive_a_children + archive_d_children
                              + lost_a_children + lost_d_children
                              + photos_children):
        delete(entries, vol, clusters, clear_fat=True)

    vol.put_cluster(archive_a, pack(vol, [e for e, _ in archive_a_children], final=False))
    vol.put_cluster(archive_d, pack(vol, [e for e, _ in archive_d_children], final=True))
    vol.chain([archive_a, archive_d])

    vol.put_cluster(lost_a, pack(vol, [e for e, _ in lost_a_children], final=False))
    vol.put_cluster(lost_d, pack(vol, [e for e, _ in lost_d_children], final=True))
    vol.chain([lost_a, lost_d])

    vol.put_cluster(photos, pack(vol, [e for e, _ in photos_children], final=True))

    # The premises, checked against the bytes rather than assumed. What matters
    # is the type byte of the cluster's last 32-byte slot: if it were 0x00 the
    # decoder would read that as the end-of-directory marker and stop, and the
    # directory would not be fragmented in any way a reader could tell.
    for label, cluster in (("archive", archive_a), ("lost", lost_a)):
        if vol.cluster(cluster)[-ENTRY] == 0x00:
            raise SystemExit("the %s directory's first cluster ends with a marker" % label)

    # ---- delete them -------------------------------------------------------
    # Archive: the chain stays in the FAT, which is what an unfinished delete
    # leaves and what fsck.exfat still calls clean.
    delete(archive_set, vol, [archive_a, archive_d], clear_fat=False)
    # Lost: the chain is cleared with the bitmap bits, the way Windows does it.
    delete(lost_set, vol, [lost_a, lost_d], clear_fat=True)
    delete(photos_set, vol, [photos], clear_fat=True)
    delete(video_set, vol, video, clear_fat=False)
    delete(lostfile_set, vol, lostfile, clear_fat=True)

    if vol.fat_next(archive_a) != archive_d:
        raise SystemExit("the archive's chain did not survive")
    if vol.fat_next(lost_a) == lost_d:
        raise SystemExit("the lost directory's chain was not cleared")
    if vol.fat_next(video[0]) != video[1]:
        raise SystemExit("the video's chain did not survive")
    if vol.fat_next(lostfile[0]) == lostfile[1]:
        raise SystemExit("the lost file's chain was not cleared")

    chain = vol.put_root_entries(root, root_extra)
    vol.put_bitmap(vol.bits)
    open(path, "wb").write(bytes(vol.data))

    print("archive : clusters %d -> %d (not adjacent), chain kept on delete" % (archive_a, archive_d))
    print("lost    : clusters %d -> %d (not adjacent), chain cleared on delete" % (lost_a, lost_d))
    print("photos  : cluster %d, contiguous" % photos)
    print("video   : clusters %s, chain kept on delete" % video)
    print("lostfile: clusters %s, chain cleared on delete" % lostfile)
    print("root    : clusters %s, %d entries" % (chain, len(root)))
    print("# files, with the sha256 of what went in")
    for name in sorted(written):
        print("%s %6d %s" % (written[name]["sha256"], written[name]["size"], name))
    json.dump(written, open(manifest_path, "w"), indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
