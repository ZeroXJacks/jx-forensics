//! FAT deleted-entry recovery: FAT12, FAT16 and FAT32.
//!
//! FAT has no record table. A deleted file is a directory entry whose first
//! name byte was overwritten with 0xE5, and the clusters it used were marked
//! free in the FAT. Two consequences shape everything below:
//!
//! * the cluster chain is gone, so the only defensible reading of a deleted
//!   entry is "this many clusters, starting here, contiguous" - and the report
//!   says that is an assumption rather than a fact;
//! * a cluster that a live file now owns is not the deleted file's any more, so
//!   every candidate cluster is checked against an allocation map built from
//!   the live entries first.
//!
//! The three FAT widths differ in three places and nowhere else: how a FAT
//! entry is packed (12 bits shared between two entries, 16 bits, 28 of 32
//! bits), where the root directory lives (a fixed region between the FATs and
//! the data area for FAT12/16, a cluster chain for FAT32), and the cluster
//! count that decides which of the three a volume is. Directory entries, long
//! names, the deleted-entry walk, the verdicts and the notes are the same code
//! for all three.
//!
//! Long names survive deletion better than the chain does: Windows marks the
//! long-name entries deleted too, but their characters are still in the record
//! and their checksum byte still identifies which short entry they belonged to.
//! That checksum is used to put a name back together, and the short name is
//! always reported beside it so nothing is hidden.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::mft::AllocState;
use crate::report::{Notes, RecordKind, RecoveredRecord, RecoveryState, RunDetail, VolumeInfo};
use crate::scan::{Location, ScanOptions, ScanReport};
use crate::Image;

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LONG_NAME: u8 = 0x0F;
const DELETED: u8 = 0xE5;
const ENTRY_SIZE: usize = 32;

/// Which of the three FAT widths a volume is.
///
/// The decision is Microsoft's own: the cluster count decides, at 4,085 and
/// 65,525. It is not taken from the advisory "FAT12   " / "FAT16   " /
/// "FAT32   " string, which a formatter is free to leave wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

impl FatKind {
    /// The name the report carries in `volume.filesystem`.
    pub fn name(self) -> &'static str {
        match self {
            FatKind::Fat12 => "fat12",
            FatKind::Fat16 => "fat16",
            FatKind::Fat32 => "fat32",
        }
    }

    /// The note-code prefix, so a FAT12 record's notes do not arrive under a
    /// FAT32 name. The codes are part of the JSONL contract.
    fn code_prefix(self) -> &'static str {
        match self {
            FatKind::Fat12 => "fat12",
            FatKind::Fat16 => "fat16",
            FatKind::Fat32 => "fat32",
        }
    }

    /// Values at or above this end a chain (0xFF8, 0xFFF8, 0x0FFFFFF8).
    fn end_of_chain(self) -> u32 {
        match self {
            FatKind::Fat12 => 0x0FF8,
            FatKind::Fat16 => 0xFFF8,
            FatKind::Fat32 => 0x0FFF_FFF8,
        }
    }

    /// The reserved "this cluster is bad" value, which ends a chain too.
    fn bad_cluster(self) -> u32 {
        match self {
            FatKind::Fat12 => 0x0FF7,
            FatKind::Fat16 => 0xFFF7,
            FatKind::Fat32 => 0x0FFF_FFF7,
        }
    }

    /// The bits of a FAT slot that carry the cluster number.
    fn mask(self) -> u32 {
        match self {
            FatKind::Fat12 => 0x0FFF,
            FatKind::Fat16 => 0xFFFF,
            FatKind::Fat32 => 0x0FFF_FFFF,
        }
    }

    /// The most clusters a volume of this width can have, by the same rule that
    /// decided the width in the first place.
    fn max_clusters(self) -> u64 {
        match self {
            FatKind::Fat12 => 4_084,
            FatKind::Fat16 => 65_524,
            FatKind::Fat32 => u32::MAX as u64 - 2,
        }
    }
}

/// The fields of a FAT boot sector this decoder needs.
#[derive(Debug, Clone)]
pub struct Boot {
    pub kind: FatKind,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub fat_count: u8,
    pub total_sectors: u32,
    pub fat_sectors: u32,
    /// Entries in the fixed root directory. Zero on FAT32, whose root is a
    /// cluster chain.
    pub root_entries: u16,
    /// The root directory's first cluster. Zero on FAT12/16, whose root is a
    /// fixed region rather than a chain.
    pub root_cluster: u32,
    pub cluster_count: u64,
    pub serial: u32,
    pub label: String,
}

impl Boot {
    pub fn cluster_bytes(&self) -> u64 {
        self.bytes_per_sector as u64 * self.sectors_per_cluster as u64
    }

    /// Sectors the fixed root directory occupies. Zero on FAT32.
    fn root_dir_sectors(&self) -> u64 {
        (self.root_entries as u64 * ENTRY_SIZE as u64).div_ceil(self.bytes_per_sector as u64)
    }

    fn fat_offset(&self) -> u64 {
        self.reserved_sectors as u64 * self.bytes_per_sector as u64
    }

    /// Where the fixed root directory starts: straight after the last FAT copy.
    fn root_dir_offset(&self) -> u64 {
        (self.reserved_sectors as u64 + self.fat_sectors as u64 * self.fat_count as u64)
            * self.bytes_per_sector as u64
    }

    fn data_offset(&self) -> u64 {
        self.root_dir_offset() + self.root_dir_sectors() * self.bytes_per_sector as u64
    }

    pub fn cluster_offset(&self, cluster: u32) -> u64 {
        self.data_offset() + (cluster as u64 - 2) * self.cluster_bytes()
    }

    /// Where this volume keeps its root directory.
    fn root_source(&self) -> DirSource {
        match self.kind {
            FatKind::Fat32 => DirSource::Chain(self.root_cluster),
            FatKind::Fat12 | FatKind::Fat16 => DirSource::Region,
        }
    }

    /// Is this the boot sector of a FAT volume, and which width?
    ///
    /// The filesystem-type string at 0x36 and 0x52 is advisory, so the decision
    /// is made on the geometry. A FAT32 BPB has a 32-bit FAT size at 0x24, no
    /// fixed root directory and a root cluster at 0x2C; a FAT12/16 BPB has a
    /// 16-bit FAT size at 0x16, a root entry count at 0x11 and no root cluster.
    /// Those two shapes do not overlap, and a volume whose cluster count
    /// disagrees with the shape it declares is refused rather than decoded.
    ///
    /// Every subtraction is checked: a boot sector whose fields do not describe
    /// a volume large enough to hold the filesystem it claims is not a volume
    /// this decoder can read, and saying so is the whole job.
    pub fn probe(raw: &[u8]) -> Option<Boot> {
        if raw.len() < 512 {
            return None;
        }
        let bps = u16::from_le_bytes([raw[0x0B], raw[0x0C]]);
        if !(512..=4096).contains(&bps) || !bps.is_power_of_two() {
            return None;
        }
        let spc = raw[0x0D];
        if spc == 0 || !spc.is_power_of_two() {
            return None;
        }
        let reserved = u16::from_le_bytes([raw[0x0E], raw[0x0F]]);
        let fat_count = raw[0x10];
        if fat_count == 0 {
            return None;
        }
        let root_entries = u16::from_le_bytes([raw[0x11], raw[0x12]]);
        let total_16 = u16::from_le_bytes([raw[0x13], raw[0x14]]);
        let total_32 = u32::from_le_bytes([raw[0x20], raw[0x21], raw[0x22], raw[0x23]]);
        let total_sectors = if total_16 != 0 {
            total_16 as u32
        } else {
            total_32
        };
        if total_sectors == 0 {
            return None;
        }

        let fat_16 = u16::from_le_bytes([raw[0x16], raw[0x17]]);
        let fat_32 = u32::from_le_bytes([raw[0x24], raw[0x25], raw[0x26], raw[0x27]]);
        let (fat_sectors, root_cluster) = if fat_16 != 0 && root_entries != 0 {
            (fat_16 as u32, 0u32)
        } else if fat_16 == 0 && root_entries == 0 && fat_32 != 0 {
            let root = u32::from_le_bytes([raw[0x2C], raw[0x2D], raw[0x2E], raw[0x2F]]);
            if root < 2 {
                return None;
            }
            (fat_32, root)
        } else {
            // A BPB carrying both shapes, or neither, is not one of these.
            return None;
        };

        let root_dir_sectors = (root_entries as u64 * ENTRY_SIZE as u64).div_ceil(bps as u64);
        let data_sectors = (total_sectors as u64)
            .checked_sub(reserved as u64)?
            .checked_sub(fat_count as u64 * fat_sectors as u64)?
            .checked_sub(root_dir_sectors)?;
        let cluster_count = data_sectors / spc as u64;
        if cluster_count == 0 {
            return None;
        }

        let kind = if cluster_count < 4_085 {
            FatKind::Fat12
        } else if cluster_count < 65_525 {
            FatKind::Fat16
        } else {
            FatKind::Fat32
        };
        // The cluster count has to agree with the shape the BPB declares. A
        // FAT32-shaped BPB on a volume too small to be FAT32 is a formatter
        // mistake or a damaged sector, not a volume to guess about.
        if kind == FatKind::Fat32 {
            if root_cluster < 2 || cluster_count > FatKind::Fat32.max_clusters() {
                return None;
            }
        } else if root_cluster != 0 {
            return None;
        }
        if cluster_count > kind.max_clusters() {
            return None;
        }
        // Cluster numbers have to fit the fields that carry them.
        if cluster_count + 2 > u32::MAX as u64 {
            return None;
        }

        let (serial, label_at) = match kind {
            FatKind::Fat32 => (
                u32::from_le_bytes([raw[0x43], raw[0x44], raw[0x45], raw[0x46]]),
                0x47,
            ),
            FatKind::Fat12 | FatKind::Fat16 => (
                u32::from_le_bytes([raw[0x27], raw[0x28], raw[0x29], raw[0x2A]]),
                0x2B,
            ),
        };

        Some(Boot {
            kind,
            bytes_per_sector: bps,
            sectors_per_cluster: spc,
            reserved_sectors: reserved,
            fat_count,
            total_sectors,
            fat_sectors,
            root_entries,
            root_cluster,
            cluster_count,
            serial,
            label: String::from_utf8_lossy(&raw[label_at..label_at + 11])
                .trim()
                .to_string(),
        })
    }
}

/// Where a directory's entries come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirSource {
    /// The fixed root directory region a FAT12/16 volume keeps between its FATs
    /// and its data area. There is only ever one, so the value carries nothing.
    Region,
    /// A cluster chain, followed through the FAT.
    Chain(u32),
}

/// One 32-byte directory entry, as it sits on disk.
#[derive(Debug, Clone)]
struct Entry {
    /// Byte offset of the entry inside the directory's cluster run.
    index: usize,
    raw: [u8; ENTRY_SIZE],
}

impl Entry {
    fn first_byte(&self) -> u8 {
        self.raw[0]
    }

    fn attr(&self) -> u8 {
        self.raw[0x0B]
    }

    fn deleted(&self) -> bool {
        self.first_byte() == DELETED
    }

    fn is_long_name(&self) -> bool {
        self.attr() & ATTR_LONG_NAME == ATTR_LONG_NAME
    }

    fn is_directory(&self) -> bool {
        self.attr() & ATTR_DIRECTORY != 0 && !self.is_long_name()
    }

    fn is_volume_label(&self) -> bool {
        self.attr() & ATTR_VOLUME_ID != 0 && !self.is_long_name()
    }

    /// "." and ".." are real directory entries, and neither is ever a file.
    fn is_dot(&self) -> bool {
        self.raw[0] == b'.'
    }

    fn first_cluster(&self) -> u32 {
        let hi = u16::from_le_bytes([self.raw[0x14], self.raw[0x15]]) as u32;
        let lo = u16::from_le_bytes([self.raw[0x1A], self.raw[0x1B]]) as u32;
        (hi << 16) | lo
    }

    fn size(&self) -> u32 {
        u32::from_le_bytes([
            self.raw[0x1C],
            self.raw[0x1D],
            self.raw[0x1E],
            self.raw[0x1F],
        ])
    }

    /// The 8.3 name. A deleted entry's first character is gone, so it is
    /// reported as `?`, which is what it is: unknown, not a guess.
    fn short_name(&self) -> String {
        let decode = |bytes: &[u8]| -> String {
            bytes
                .iter()
                .filter(|b| **b != 0)
                .map(|b| {
                    if (0x20..0x7F).contains(b) {
                        *b as char
                    } else {
                        '?'
                    }
                })
                .collect::<String>()
                .trim_end()
                .to_string()
        };
        let mut base_bytes = self.raw[0..8].to_vec();
        if self.deleted() {
            // The first character was overwritten by the delete flag. `?` says
            // it is unknown, which is the truth; guessing a letter is not.
            base_bytes[0] = b'?';
        }
        let base = decode(&base_bytes);
        let ext = decode(&self.raw[8..11]);
        if ext.is_empty() {
            base
        } else {
            format!("{base}.{ext}")
        }
    }

    /// The characters of one long-name entry, in order.
    fn long_name_part(&self) -> String {
        let mut units: Vec<u16> = Vec::with_capacity(13);
        for range in [0x01..0x0B, 0x0E..0x1A, 0x1C..0x20] {
            for pair in self.raw[range].chunks_exact(2) {
                let u = u16::from_le_bytes([pair[0], pair[1]]);
                if u == 0 || u == 0xFFFF {
                    continue;
                }
                units.push(u);
            }
        }
        String::from_utf16_lossy(&units)
    }

    /// The checksum that ties a long-name entry to its short entry.
    fn long_name_checksum(&self) -> u8 {
        self.raw[0x0D]
    }
}

/// The raw value in one FAT12 slot. Two entries share three bytes: the even one
/// takes the low 12 bits, the odd one the high 12.
fn fat12_slot(fat: &[u8], cluster: u32) -> Option<u32> {
    let off = (cluster as usize * 3) / 2;
    let pair = fat.get(off..off + 2)?;
    let v = u16::from_le_bytes([pair[0], pair[1]]);
    Some(if cluster & 1 == 1 {
        (v >> 4) as u32
    } else {
        (v & 0x0FFF) as u32
    })
}

/// The checksum Windows stores in every long-name entry for a short name.
fn checksum(short: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for b in short {
        sum = sum.rotate_right(1).wrapping_add(*b);
    }
    sum
}

struct Reader {
    image: Image,
    boot: Boot,
    fat: Vec<u8>,
}

impl Reader {
    fn open(path: &Path, at: &Location, password: Option<&str>) -> Result<Self> {
        let mut image = Image::open_window_with_password(path, at.offset, at.length, password)?;
        let raw = image.read_at(0, 512)?;
        let boot = Boot::probe(&raw).ok_or_else(|| {
            Error::Malformed(
                "not a FAT12, FAT16 or FAT32 volume: the boot sector's geometry does not \
                 describe one"
                    .to_string(),
            )
        })?;
        let fat_len = boot.fat_sectors as u64 * boot.bytes_per_sector as u64;
        if boot.fat_offset().saturating_add(fat_len) > image.len() {
            return Err(Error::Malformed(
                "the FAT runs past the end of the image".to_string(),
            ));
        }
        let fat = image.read_at(boot.fat_offset(), fat_len as usize)?;
        Ok(Self { image, boot, fat })
    }

    /// The raw value in one FAT slot, whatever the width.
    fn slot(&self, cluster: u32) -> Option<u32> {
        let at = match self.boot.kind {
            FatKind::Fat12 => return fat12_slot(&self.fat, cluster),
            FatKind::Fat16 => cluster as usize * 2,
            FatKind::Fat32 => cluster as usize * 4,
        };
        let width = match self.boot.kind {
            FatKind::Fat16 => 2,
            _ => 4,
        };
        let bytes = self.fat.get(at..at + width)?;
        let raw = match width {
            2 => u16::from_le_bytes([bytes[0], bytes[1]]) as u32,
            _ => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        };
        Some(raw & self.boot.kind.mask())
    }

    fn next_cluster(&self, cluster: u32) -> Option<u32> {
        let raw = self.slot(cluster)?;
        if raw >= 2 && raw < self.boot.kind.end_of_chain() && raw != self.boot.kind.bad_cluster() {
            Some(raw)
        } else {
            None
        }
    }

    /// What the FAT says about one cluster.
    ///
    /// `slot` returns `None` past the end of the table, and a truncated FAT is
    /// exactly what a partial acquisition produces. That case is Unknown: the
    /// table does not say the cluster is taken, and it does not say it is free
    /// either, so neither claim is made on its behalf.
    fn slot_state(&self, cluster: u32) -> AllocState {
        match self.slot(cluster) {
            Some(0) => AllocState::Free,
            Some(_) => AllocState::Allocated,
            None => AllocState::Unknown,
        }
    }

    /// The clusters of a live chain, following the FAT.
    fn chain(&self, start: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cluster = start;
        while cluster >= 2 && (cluster as u64) < self.boot.cluster_count + 2 {
            if out.contains(&cluster) || out.len() > 1_000_000 {
                break;
            }
            out.push(cluster);
            match self.next_cluster(cluster) {
                Some(next) => cluster = next,
                None => break,
            }
        }
        out
    }

    /// Every cluster a live file or directory owns, so a deleted entry's
    /// candidate clusters can be judged against it.
    fn live_clusters(&mut self) -> Result<Vec<u32>> {
        let mut owned = Vec::new();
        let mut stack: Vec<DirSource> = vec![self.boot.root_source()];
        let mut seen: Vec<DirSource> = Vec::new();
        while let Some(src) = stack.pop() {
            if seen.contains(&src) || seen.len() > 100_000 {
                continue;
            }
            seen.push(src);
            let entries = self.read_dir(src)?;
            for e in &entries {
                if e.first_byte() == 0
                    || e.deleted()
                    || e.is_long_name()
                    || e.is_volume_label()
                    || e.is_dot()
                {
                    continue;
                }
                let first = e.first_cluster();
                if first < 2 {
                    continue;
                }
                for c in self.chain(first) {
                    owned.push(c);
                }
                if e.is_directory() {
                    stack.push(DirSource::Chain(first));
                }
            }
        }
        Ok(owned)
    }

    /// Read from the volume through the range gate.
    fn read_checked(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut gate = crate::gate::Gate::new(
            &mut self.image,
            self.boot.cluster_bytes(),
            self.boot.cluster_count,
        );
        gate.read_at(offset, len)
    }

    /// Every 32-byte entry of one directory, in on-disk order.
    fn read_dir(&mut self, src: DirSource) -> Result<Vec<Entry>> {
        let cluster_bytes = self.boot.cluster_bytes() as usize;
        let mut entries = Vec::new();
        let mut index = 0usize;
        match src {
            DirSource::Region => {
                let off = self.boot.root_dir_offset();
                let want = self.boot.root_dir_sectors() * self.boot.bytes_per_sector as u64;
                // This clamp stays, and it is not a range check: it is a
                // decision about a truncated image. A root region the image
                // holds only part of still lists the entries it does hold, and
                // the scan reports the shortfall elsewhere. Refusing the read
                // instead would throw away every entry for a cut at the end of
                // the volume. The gate below is what guarantees the read itself
                // is inside the image.
                let len = want.min(self.image.len().saturating_sub(off)) as usize;
                if len == 0 {
                    return Ok(entries);
                }
                // The length was clamped to what the image holds above, so this
                // read is inside it by construction; the gate is the check that
                // says so rather than a comment that claims it.
                let bytes = self.read_checked(off, len)?;
                for chunk in bytes.chunks_exact(ENTRY_SIZE) {
                    if chunk[0] == 0 {
                        // 0x00 means "never used": nothing after it exists.
                        return Ok(entries);
                    }
                    let mut raw = [0u8; ENTRY_SIZE];
                    raw.copy_from_slice(chunk);
                    entries.push(Entry { index, raw });
                    index += 1;
                }
            }
            DirSource::Chain(start) => {
                for cluster in self.chain(start) {
                    let off = self.boot.cluster_offset(cluster);
                    let bytes = self.read_checked(off, cluster_bytes)?;
                    for chunk in bytes.chunks_exact(ENTRY_SIZE) {
                        if chunk[0] == 0 {
                            return Ok(entries);
                        }
                        let mut raw = [0u8; ENTRY_SIZE];
                        raw.copy_from_slice(chunk);
                        entries.push(Entry { index, raw });
                        index += 1;
                    }
                }
            }
        }
        Ok(entries)
    }

    /// Rebuild a long name from the orphaned long-name entries in front of a
    /// deleted short entry.
    ///
    /// Windows marks those entries deleted too, which destroys their sequence
    /// numbers, so the order has to come from where they sit: they are written
    /// in front of the short entry, last part first. What survives untouched is
    /// the checksum byte, and that is what proves which short entry they belong
    /// to. The short name's first character was overwritten, so every possible
    /// byte is tried against that checksum rather than assumed.
    fn long_name_for(entries: &[Entry], at: usize) -> Option<String> {
        if at == 0 {
            return None;
        }
        let mut checksums: Vec<u8> = Vec::new();
        let mut i = at;
        while i > 0 {
            i -= 1;
            let e = &entries[i];
            if !e.is_long_name() {
                break;
            }
            checksums.push(e.long_name_checksum());
        }
        if checksums.is_empty() {
            return None;
        }
        let short = &entries[at];
        let mut short_bytes = [0u8; 11];
        short_bytes.copy_from_slice(&short.raw[0..11]);
        let mut matched: Option<u8> = None;
        for byte in 0..=0xFFu8 {
            short_bytes[0] = byte;
            let want = checksum(&short_bytes);
            if checksums.iter().all(|c| *c == want) {
                matched = Some(want);
                break;
            }
        }
        let want = matched?;
        if want == 0 {
            return None;
        }
        let mut parts: Vec<String> = Vec::new();
        let mut i = at;
        while i > 0 {
            i -= 1;
            let e = &entries[i];
            if !e.is_long_name() || e.long_name_checksum() != want {
                break;
            }
            parts.push(e.long_name_part());
        }
        // Collected from the short entry backwards, so the parts are in reverse:
        // the entry nearest the short name holds its last 13 characters.
        parts.reverse();
        let name: String = parts.concat();
        let name = name.trim_matches(char::from(0)).trim().to_string();
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    }
}

/// FAT date and time, as the two 16-bit fields the entry carries.
fn fat_timestamp(date: u16, time: u16) -> Option<String> {
    if date == 0 {
        return None;
    }
    let year = 1980 + ((date >> 9) & 0x7F) as u32;
    let month = ((date >> 5) & 0x0F) as u32;
    let day = (date & 0x1F) as u32;
    let hour = ((time >> 11) & 0x1F) as u32;
    let minute = ((time >> 5) & 0x3F) as u32;
    let second = ((time & 0x1F) * 2) as u32;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"
    ))
}

/// Which FAT width, if any, this image is.
pub fn probe(path: &Path) -> Result<Option<FatKind>> {
    probe_with(path, None)
}

/// [`probe`], with the password an AD-encrypted container needs.
pub fn probe_with(path: &Path, password: Option<&str>) -> Result<Option<FatKind>> {
    let mut image = Image::open_with_password(path, password)?;
    if image.len() < 512 {
        return Ok(None);
    }
    let raw = image.read_at(0, 512)?;
    Ok(Boot::probe(&raw).map(|b| b.kind))
}

/// Is this the boot sector of a FAT volume of any width?
pub fn is_fat(path: &Path) -> Result<bool> {
    Ok(probe(path)?.is_some())
}

/// Is this specifically a FAT32 volume? Kept because it was the public name of
/// this check before FAT12 and FAT16 were read.
pub fn is_fat32(path: &Path) -> Result<bool> {
    Ok(probe(path)? == Some(FatKind::Fat32))
}

/// Scan a FAT volume for deleted directory entries.
pub fn scan(path: &Path, at: &Location, opts: &ScanOptions) -> Result<ScanReport> {
    let mut reader = Reader::open(path, at, opts.ewf_password.as_deref())?;
    let boot = reader.boot.clone();
    let kind = boot.kind;
    let prefix = kind.code_prefix();
    let live = reader.live_clusters()?;
    let cluster_bytes = boot.cluster_bytes();
    // The size of the volume the engine sees: for an image inside an E01
    // container that is the disk it holds, not the container file's size.
    let image_size = reader.image.len();

    let volume = VolumeInfo {
        path: path.display().to_string(),
        mft_source: String::new(),
        image_size,
        bytes_per_sector: boot.bytes_per_sector,
        cluster_size: cluster_bytes as u32,
        cluster_count: boot.cluster_count,
        mft_lcn: 0,
        mft_record_size: 0,
        mft_records: 0,
        mft_runs: 0,
        volume_serial: boot.serial as u64,
        clusters_allocated: Some(live.len() as u64),
        filesystem: kind.name().to_string(),
        partition_offset: at.offset,
        partition_index: at.partition_index,
        partition_scheme: at.partition_scheme.to_string(),
            bitmap_clusters: None,
        // The allocation map of this filesystem is its own table, and the
        // tri-state audit of that table is not done yet: the scan says so
        // rather than borrowing the NTFS wording for a different structure.
        bitmap_complete: false,
        bitmap_state: "fat_table".to_string(),
};

    let mut records: Vec<RecoveredRecord> = Vec::new();
    let mut dirs: Vec<(DirSource, String)> = vec![(boot.root_source(), String::new())];
    let mut visited: Vec<DirSource> = Vec::new();

    while let Some((src, parent)) = dirs.pop() {
        if visited.contains(&src) || visited.len() > 10_000 {
            continue;
        }
        visited.push(src);
        let entries = reader.read_dir(src)?;
        for (i, e) in entries.iter().enumerate() {
            if e.is_long_name() || e.is_volume_label() || e.is_dot() {
                continue;
            }
            if e.first_byte() == 0 {
                break;
            }
            let long = Reader::long_name_for(&entries, i);
            let short = e.short_name();
            let name = long.clone().unwrap_or_else(|| short.clone());
            let path_str = if parent.is_empty() {
                format!("\\{name}")
            } else {
                format!("{parent}\\{name}")
            };

            if !e.deleted() {
                if e.is_directory() && e.first_cluster() >= 2 {
                    dirs.push((DirSource::Chain(e.first_cluster()), path_str));
                }
                continue;
            }

            let first = e.first_cluster();
            let size = e.size() as u64;
            let mut notes = Notes::new();
            if long.is_none() {
                notes.coded(
                    &format!("{prefix}.name_lost"),
                    "long name lost on deletion; the 8.3 name is shown, with its first \
                     character unknown",
                );
            }
            if first < 2 {
                notes.coded(
                    &format!("{prefix}.no_first_cluster"),
                    "the entry names no first cluster; nothing to read",
                );
            } else if size == 0 {
                notes.coded(
                    &format!("{prefix}.no_size"),
                    "the entry records no size; nothing to read",
                );
            } else {
                notes.coded(
                    &format!("{prefix}.chain_assumed_contiguous"),
                    "FAT was cleared on deletion, so the chain is taken as contiguous from \
                     the first cluster",
                );
            }

            // The entry's size is attacker-controlled like its name: a deleted
            // entry can claim four gigabytes on a sixty-megabyte volume. The
            // claim is bounded by the volume before anything is allocated or
            // read, and what it asked for is reported.
            let mut size_bounded = false;
            let claimed = if first >= 2 && size > 0 {
                size.div_ceil(cluster_bytes) as u32
            } else {
                0
            };
            let available = if first >= 2 && u64::from(first) < boot.cluster_count + 2 {
                (boot.cluster_count + 2 - u64::from(first)) as u32
            } else {
                0
            };
            let needed = if claimed > available {
                size_bounded = true;
                available
            } else {
                claimed
            };
            if first >= 2 && available == 0 {
                notes.coded(
                    &format!("{prefix}.first_cluster_past_end"),
                    "the entry's first cluster is past the end of the volume, so it points at no \
                     data this image holds",
                );
            } else if size_bounded {
                notes.coded(
                    &format!("{prefix}.size_past_end"),
                    &format!(
                        "the entry claims {claimed} cluster(s) of {size} byte(s), but the volume \
                         holds only {available} cluster(s) from its first cluster; the claim is \
                         bounded to what the volume has"
                    ),
                );
            }
            let mut taken = 0u32;
            let mut unknown = 0u32;
            let mut run_details: Vec<RunDetail> = Vec::new();
            for c in 0..needed {
                let cluster = first + c;
                let slot = reader.slot_state(cluster);
                let reused = live.contains(&cluster) || matches!(slot, AllocState::Allocated);
                if reused {
                    taken += 1;
                } else if matches!(slot, AllocState::Unknown) {
                    unknown += 1;
                }
                run_details.push(RunDetail {
                    offset: c as u64 * cluster_bytes,
                    lcn: Some(cluster as i64),
                    clusters: 1,
                    clusters_reallocated: if reused { 1 } else { 0 },
                });
            }

            let state = if e.is_directory() {
                RecoveryState::Directory
            } else if needed == 0 {
                RecoveryState::NoData
            } else if taken >= needed {
                RecoveryState::Overwritten
            } else if unknown > 0 {
                // Part of the chain is past the end of the FAT: no claim about
                // whether those clusters still hold this file's bytes.
                RecoveryState::Unknown
            } else if taken == 0 {
                RecoveryState::Intact
            } else {
                RecoveryState::Partial
            };
            let verdict = match state {
                RecoveryState::Directory => "directory entry (no data stream)".to_string(),
                RecoveryState::NoData => "no clusters or no size left to read".to_string(),
                RecoveryState::Intact => {
                    "clusters still free (content likely intact, chain assumed contiguous)"
                        .to_string()
                }
                RecoveryState::Overwritten => {
                    "clusters now owned by a live file (content overwritten)".to_string()
                }
                RecoveryState::Partial => {
                    format!("{taken}/{needed} clusters now owned by a live file (partial)")
                }
                RecoveryState::Resident | RecoveryState::Refused => String::new(),
                RecoveryState::Unknown => format!(
                    "allocation state unknown: {unknown}/{needed} clusters of the assumed chain \
                     are past the end of the FAT table"
                ),
            };
            let mut confidence = 0.20; // the entry parsed
            if size > 0 {
                confidence += 0.15;
                let judged = needed.saturating_sub(unknown);
                if judged > 0 {
                    confidence += 0.30 * (1.0 - taken as f64 / judged as f64);
                }
                // The chain is an assumption, not a record: it never scores the
                // way an intact NTFS runlist does.
                confidence += 0.10;
            }
            if long.is_some() {
                confidence += 0.10;
            }

            let mut sha256 = None;
            let mut extracted = None;
            if let Some(dir) = opts.extract_dir.as_ref() {
                if !e.is_directory()
                    && needed > 0
                    && taken == 0
                    && (unknown == 0 || opts.extract_unknown)
                {
                    // What can actually be read: the entry's own size, bounded
                    // by the clusters the volume has.
                    let want = (size as usize).min((needed as u64 * cluster_bytes) as usize);
                    let mut bytes = Vec::with_capacity(want);
                    for c in 0..needed {
                        let off = boot.cluster_offset(first + c);
                        let chunk = reader.read_checked(off, cluster_bytes as usize)?;
                        bytes.extend_from_slice(&chunk);
                    }
                    bytes.truncate(want);
                    let digest = hex::encode(Sha256::digest(&bytes));
                    sha256 = Some(digest);
                    let safe = crate::safeio::safe_path(&path_str, &short);
                    if let Some(out) = crate::safeio::resolve(
                        dir,
                        &safe.parts,
                        e.index as u32,
                        0,
                        opts.on_conflict,
                    )? {
                        crate::safeio::write_new(&out, &bytes)?;
                        extracted = Some(out.display().to_string());
                    }
                }
            }

            let create_time = fat_timestamp(
                u16::from_le_bytes([e.raw[0x10], e.raw[0x11]]),
                u16::from_le_bytes([e.raw[0x0E], e.raw[0x0F]]),
            );
            let write_time = fat_timestamp(
                u16::from_le_bytes([e.raw[0x18], e.raw[0x19]]),
                u16::from_le_bytes([e.raw[0x16], e.raw[0x17]]),
            );

            let (note_texts, note_codes) = notes.into_parts();
            records.push(RecoveredRecord {
                mft_record: e.index as u32,
                sequence: 0,
                kind: if e.is_directory() {
                    RecordKind::Dir
                } else {
                    RecordKind::File
                },
                name,
                parent_record: 0,
                parent_sequence: 0,
                path: path_str.clone(),
                size,
                alloc_size: needed as u64 * cluster_bytes,
                namespace: 0,
                resident: false,
                data_runs: (0..needed)
                    .map(|c| (Some((first + c) as i64), 1u64))
                    .collect(),
                clusters_total: needed as u64,
                clusters_reallocated: taken as u64,
                state,
                runs: run_details,
                verdict,
                confidence: (confidence.min(1.0) * 100.0).round() / 100.0,
                confidence_parts: Default::default(),
                notes: note_texts,
                note_codes,
                created: create_time,
                modified: write_time,
                mft_changed: None,
                sha256,
                extracted,
                target_rel: crate::safeio::target_rel(&path_str, &short),
                path_source: Some("fat".to_string()),
                journal: None,
                streams: Vec::new(),
                compressed: false,
                replay: None,
                extract_refused: None,
                efs: None,
                efs_decrypted: None,
            });

            if e.is_directory() && e.deleted() && first >= 2 {
                // A deleted directory's own entries can still be read, so its
                // children keep their real parent path.
                dirs.push((DirSource::Chain(first), path_str));
            }
        }
    }

    records.sort_by(|a, b| a.path.cmp(&b.path).then(a.mft_record.cmp(&b.mft_record)));
    Ok(ScanReport {
        volume,
        records,
        journal: None,
        carved: Vec::new(),
        carve: None,
        pro: carve_status_off_fat(opts, kind),
        logreplay: None,
        logfile: None,
        volume_source: None,
        unreadable: Vec::new(),
        source_sha256: None,
        source_hash_skipped: None,
    })
}

/// The carver walks the NTFS `$Bitmap` to tell free clusters from allocated
/// ones, and this volume has a FAT allocation table instead. When carving was
/// asked for and the build could have done it, the report says it did not run
/// and why: an empty carve section on its own cannot be told apart from a
/// volume that had nothing to find.
fn carve_status_off_fat(opts: &ScanOptions, kind: FatKind) -> crate::pro::ProStatus {
    let mut pro = opts.pro_status.clone();
    if opts.pro.is_some() && pro.carve.available {
        pro.carve = crate::pro::Capability::no(format!(
            "carving needs the NTFS $Bitmap, and this image is {}: without it free clusters \
             cannot be told from allocated ones",
            kind.name()
        ));
    }
    pro
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A boot sector with the fields the probe reads, so the geometry can be
    /// tested without an image on disk.
    #[derive(Clone, Copy)]
    struct Bpb {
        bps: u16,
        spc: u8,
        reserved: u16,
        fats: u8,
        root_entries: u16,
        total_16: u16,
        total_32: u32,
        fat_16: u16,
        fat_32: u32,
        root_cluster: u32,
    }

    impl Default for Bpb {
        fn default() -> Self {
            Self {
                bps: 512,
                spc: 1,
                reserved: 1,
                fats: 2,
                root_entries: 0,
                total_16: 0,
                total_32: 0,
                fat_16: 0,
                fat_32: 0,
                root_cluster: 0,
            }
        }
    }

    impl Bpb {
        fn bytes(self) -> Vec<u8> {
            let mut raw = vec![0u8; 512];
            raw[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
            raw[0x0B..0x0D].copy_from_slice(&self.bps.to_le_bytes());
            raw[0x0D] = self.spc;
            raw[0x0E..0x10].copy_from_slice(&self.reserved.to_le_bytes());
            raw[0x10] = self.fats;
            raw[0x11..0x13].copy_from_slice(&self.root_entries.to_le_bytes());
            raw[0x13..0x15].copy_from_slice(&self.total_16.to_le_bytes());
            raw[0x16..0x18].copy_from_slice(&self.fat_16.to_le_bytes());
            raw[0x20..0x24].copy_from_slice(&self.total_32.to_le_bytes());
            raw[0x24..0x28].copy_from_slice(&self.fat_32.to_le_bytes());
            raw[0x2C..0x30].copy_from_slice(&self.root_cluster.to_le_bytes());
            raw
        }
    }

    #[test]
    fn a_floppy_shaped_boot_sector_is_fat12() {
        // The geometry mkfs.fat writes for a 1.44 MB floppy: 2,847 clusters.
        let boot = Boot::probe(
            &Bpb {
                root_entries: 224,
                total_16: 2880,
                fat_16: 9,
                ..Bpb::default()
            }
            .bytes(),
        )
        .expect("a floppy is a FAT12 volume");
        assert_eq!(boot.kind, FatKind::Fat12);
        assert_eq!(boot.cluster_count, 2_847);
        assert_eq!(boot.root_dir_sectors(), 14);
        assert_eq!(boot.root_source(), DirSource::Region);
    }

    #[test]
    fn a_sixteen_megabyte_boot_sector_is_fat16() {
        let boot = Boot::probe(
            &Bpb {
                root_entries: 512,
                total_16: 32768,
                fat_16: 127,
                ..Bpb::default()
            }
            .bytes(),
        )
        .expect("32,481 clusters is FAT16");
        assert_eq!(boot.kind, FatKind::Fat16);
        assert_eq!(boot.cluster_count, 32_481);
        assert_eq!(boot.root_dir_sectors(), 32);
    }

    #[test]
    fn a_boot_sector_too_small_for_its_own_geometry_is_refused_not_panicked_on() {
        // A FAT32-shaped BPB whose FAT is larger than the volume. Subtracting
        // that used to wrap in release and abort in debug; it is a refusal now.
        assert!(Boot::probe(
            &Bpb {
                total_32: 100,
                fat_32: 5_000_000,
                root_cluster: 2,
                ..Bpb::default()
            }
            .bytes()
        )
        .is_none());

        // The same, with the total below the reserved sectors alone.
        assert!(Boot::probe(
            &Bpb {
                reserved: 32,
                total_32: 8,
                fat_32: 1,
                root_cluster: 2,
                ..Bpb::default()
            }
            .bytes()
        )
        .is_none());
    }

    #[test]
    fn a_bpb_carrying_both_shapes_is_refused() {
        // A root entry count with no 16-bit FAT size is neither layout.
        assert!(Boot::probe(
            &Bpb {
                root_entries: 224,
                total_16: 2880,
                ..Bpb::default()
            }
            .bytes()
        )
        .is_none());
        // A FAT32-shaped BPB on a volume too small to hold 65,525 clusters.
        assert!(Boot::probe(
            &Bpb {
                total_16: 2880,
                fat_32: 9,
                root_cluster: 2,
                ..Bpb::default()
            }
            .bytes()
        )
        .is_none());
    }

    #[test]
    fn a_twelve_bit_slot_reads_both_halves_of_the_shared_byte() {
        // Entries 0 and 1 are the reserved media descriptor and the end-of-chain
        // marker, so they take the first three bytes. Entries 2 and 3 then share
        // the next three: cluster 2 is the low 12 bits of 23 61, cluster 3 the
        // high 12 of 61 45. 0x123 and 0x456 pack to 23 61 45.
        let fat = [0xF8, 0xFF, 0xFF, 0x23, 0x61, 0x45];
        assert_eq!(fat12_slot(&fat, 2), Some(0x123));
        assert_eq!(fat12_slot(&fat, 3), Some(0x456));
        // A slot past the table is unknown, not zero.
        assert_eq!(fat12_slot(&fat, 400), None);
    }
}
