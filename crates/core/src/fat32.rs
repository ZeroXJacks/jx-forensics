//! FAT32 deleted-entry recovery.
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
//! Long names survive deletion better than the chain does: Windows marks the
//! long-name entries deleted too, but their characters are still in the record
//! and their checksum byte still identifies which short entry they belonged to.
//! That checksum is used to put a name back together, and the short name is
//! always reported beside it so nothing is hidden.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::report::{Notes, RecordKind, RecoveredRecord, RecoveryState, RunDetail, VolumeInfo};
use crate::scan::{ScanOptions, ScanReport};
use crate::Image;

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LONG_NAME: u8 = 0x0F;
const DELETED: u8 = 0xE5;
const ENTRY_SIZE: usize = 32;
const FAT_EOC: u32 = 0x0FFF_FFF8;

/// The fields of the FAT32 boot sector this decoder needs.
#[derive(Debug, Clone)]
pub struct Boot {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub fat_count: u8,
    pub total_sectors: u32,
    pub fat_sectors: u32,
    pub root_cluster: u32,
    pub serial: u32,
    pub label: String,
}

impl Boot {
    pub fn cluster_bytes(&self) -> u64 {
        self.bytes_per_sector as u64 * self.sectors_per_cluster as u64
    }

    pub fn cluster_count(&self) -> u64 {
        let data_sectors = self.total_sectors as u64
            - self.reserved_sectors as u64
            - (self.fat_sectors as u64 * self.fat_count as u64);
        data_sectors / self.sectors_per_cluster as u64
    }

    fn fat_offset(&self) -> u64 {
        self.reserved_sectors as u64 * self.bytes_per_sector as u64
    }

    fn data_offset(&self) -> u64 {
        (self.reserved_sectors as u64 + self.fat_sectors as u64 * self.fat_count as u64)
            * self.bytes_per_sector as u64
    }

    pub fn cluster_offset(&self, cluster: u32) -> u64 {
        self.data_offset() + (cluster as u64 - 2) * self.cluster_bytes()
    }

    /// Is this the boot sector of a FAT32 volume?
    ///
    /// The filesystem-type string at 0x52 is advisory, so the decision is made
    /// on the geometry: a FAT32 BPB has a 32-bit FAT size at 0x24 and a root
    /// cluster number at 0x2C, and a cluster count above the FAT16 ceiling.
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
        let total = u32::from_le_bytes([raw[0x20], raw[0x21], raw[0x22], raw[0x23]]);
        let fat_sectors = u32::from_le_bytes([raw[0x24], raw[0x25], raw[0x26], raw[0x27]]);
        let root_cluster = u32::from_le_bytes([raw[0x2C], raw[0x2D], raw[0x2E], raw[0x2F]]);
        if fat_count == 0 || fat_sectors == 0 || root_cluster < 2 {
            return None;
        }
        let boot = Boot {
            bytes_per_sector: bps,
            sectors_per_cluster: spc,
            reserved_sectors: reserved,
            fat_count,
            total_sectors: total,
            fat_sectors,
            root_cluster,
            serial: u32::from_le_bytes([raw[0x43], raw[0x44], raw[0x45], raw[0x46]]),
            label: String::from_utf8_lossy(&raw[0x47..0x52]).trim().to_string(),
        };
        // Below this the formatter would have written FAT16, and the 32-bit FAT
        // fields above mean nothing.
        if boot.cluster_count() < 65_525 {
            return None;
        }
        Some(boot)
    }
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
    fn open(path: &Path, password: Option<&str>) -> Result<Self> {
        let mut image = Image::open_with_password(path, password)?;
        let raw = image.read_at(0, 512)?;
        let boot =
            Boot::probe(&raw).ok_or_else(|| Error::Malformed("not a FAT32 volume".to_string()))?;
        let fat_len = boot.fat_sectors as u64 * boot.bytes_per_sector as u64;
        let fat = image.read_at(boot.fat_offset(), fat_len as usize)?;
        Ok(Self { image, boot, fat })
    }

    fn next_cluster(&self, cluster: u32) -> Option<u32> {
        let off = cluster as usize * 4;
        if off + 4 > self.fat.len() {
            return None;
        }
        let raw = u32::from_le_bytes([
            self.fat[off],
            self.fat[off + 1],
            self.fat[off + 2],
            self.fat[off + 3],
        ]) & 0x0FFF_FFFF;
        if (2..FAT_EOC).contains(&raw) {
            Some(raw)
        } else {
            None
        }
    }

    fn is_free(&self, cluster: u32) -> bool {
        let off = cluster as usize * 4;
        if off + 4 > self.fat.len() {
            return false;
        }
        let raw = u32::from_le_bytes([
            self.fat[off],
            self.fat[off + 1],
            self.fat[off + 2],
            self.fat[off + 3],
        ]) & 0x0FFF_FFFF;
        raw == 0
    }

    /// The clusters of a live chain, following the FAT.
    fn chain(&self, start: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cluster = start;
        while cluster >= 2 && cluster < self.boot.cluster_count() as u32 + 2 {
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
        let mut stack = vec![(self.boot.root_cluster, String::from("\\"))];
        let mut seen = Vec::new();
        while let Some((cluster, path)) = stack.pop() {
            if seen.contains(&cluster) || seen.len() > 100_000 {
                continue;
            }
            seen.push(cluster);
            let entries = self.read_dir(cluster)?;
            for e in &entries {
                if e.first_byte() == 0 || e.deleted() || e.is_long_name() || e.is_volume_label() {
                    continue;
                }
                let first = e.first_cluster();
                if first < 2 {
                    continue;
                }
                let chain = self.chain(first);
                for c in &chain {
                    owned.push(*c);
                }
                if e.is_directory() {
                    stack.push((first, format!("{path}{}\\", e.short_name())));
                }
            }
        }
        Ok(owned)
    }

    /// Every 32-byte entry of one directory, in on-disk order.
    fn read_dir(&mut self, start: u32) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        let chain = self.chain(start);
        let cluster_bytes = self.boot.cluster_bytes() as usize;
        let mut index = 0usize;
        for cluster in chain {
            let off = self.boot.cluster_offset(cluster);
            let bytes = self.image.read_at(off, cluster_bytes)?;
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

pub fn is_fat32(path: &Path) -> Result<bool> {
    is_fat32_with(path, None)
}

/// [`is_fat32`], with the password an AD-encrypted container needs.
pub fn is_fat32_with(path: &Path, password: Option<&str>) -> Result<bool> {
    let mut image = Image::open_with_password(path, password)?;
    let raw = image.read_at(0, 512)?;
    Ok(Boot::probe(&raw).is_some())
}

/// Scan a FAT32 volume for deleted directory entries.
pub fn scan(path: &Path, opts: &ScanOptions) -> Result<ScanReport> {
    let mut reader = Reader::open(path, opts.ewf_password.as_deref())?;
    let boot = reader.boot.clone();
    let live = reader.live_clusters()?;
    let cluster_bytes = boot.cluster_bytes();
    // The size of the volume the engine sees: for an image inside an E01
    // container that is the disk it holds, not the container file's size.
    let image_size = reader.image.len();

    let volume = VolumeInfo {
        path: path.display().to_string(),
        image_size,
        bytes_per_sector: boot.bytes_per_sector,
        cluster_size: boot.cluster_bytes() as u32,
        cluster_count: boot.cluster_count(),
        mft_lcn: 0,
        mft_record_size: 0,
        mft_records: 0,
        mft_runs: 0,
        volume_serial: boot.serial as u64,
        clusters_allocated: Some(live.len() as u64),
        filesystem: "fat32".to_string(),
    };

    let mut records: Vec<RecoveredRecord> = Vec::new();
    let mut dirs: Vec<(u32, String)> = vec![(boot.root_cluster, String::new())];
    let mut visited: Vec<u32> = Vec::new();

    while let Some((cluster, parent)) = dirs.pop() {
        if visited.contains(&cluster) || visited.len() > 10_000 {
            continue;
        }
        visited.push(cluster);
        let entries = reader.read_dir(cluster)?;
        for (i, e) in entries.iter().enumerate() {
            if e.is_long_name() || e.is_volume_label() {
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
                    dirs.push((e.first_cluster(), path_str));
                }
                continue;
            }

            let first = e.first_cluster();
            let size = e.size() as u64;
            let mut notes = Notes::new();
            if long.is_none() {
                notes.coded(
                    "fat32.name_lost",
                    "long name lost on deletion; the 8.3 name is shown, with its first \
                     character unknown",
                );
            }
            if first < 2 {
                notes.coded(
                    "fat32.no_first_cluster",
                    "the entry names no first cluster; nothing to read",
                );
            } else if size == 0 {
                notes.coded(
                    "fat32.no_size",
                    "the entry records no size; nothing to read",
                );
            } else {
                notes.coded(
                    "fat32.chain_assumed_contiguous",
                    "FAT was cleared on deletion, so the chain is taken as contiguous from \
                     the first cluster",
                );
            }

            let needed = if first >= 2 && size > 0 {
                size.div_ceil(cluster_bytes) as u32
            } else {
                0
            };
            let mut taken = 0u32;
            let mut run_details: Vec<RunDetail> = Vec::new();
            for c in 0..needed {
                let cluster = first + c;
                let reused = live.contains(&cluster) || !reader.is_free(cluster);
                if reused {
                    taken += 1;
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
            } else if taken == 0 {
                RecoveryState::Intact
            } else if taken >= needed {
                RecoveryState::Overwritten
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
            };
            let mut confidence = 0.20; // the entry parsed
            if size > 0 {
                confidence += 0.15;
                if taken == 0 {
                    confidence += 0.30;
                } else {
                    confidence += 0.30 * (1.0 - taken as f64 / needed as f64);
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
                if !e.is_directory() && needed > 0 && taken == 0 {
                    let want = size as usize;
                    let mut bytes = Vec::with_capacity(want);
                    for c in 0..needed {
                        let off = boot.cluster_offset(first + c);
                        let chunk = reader.image.read_at(off, cluster_bytes as usize)?;
                        bytes.extend_from_slice(&chunk);
                    }
                    bytes.truncate(want);
                    let digest = hex::encode(Sha256::digest(&bytes));
                    sha256 = Some(digest);
                    let out = output_path(dir, &path_str, &short);
                    if let Some(p) = out.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    std::fs::write(&out, &bytes)?;
                    extracted = Some(out.display().to_string());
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
                notes: note_texts,
                note_codes,
                created: create_time,
                modified: write_time,
                mft_changed: None,
                sha256,
                extracted,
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
                dirs.push((first, path_str));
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
        pro: carve_status_off_ntfs(opts),
        logreplay: None,
        logfile: None,
    })
}

/// The carver walks the NTFS `$Bitmap` to tell free clusters from allocated
/// ones, and this volume has a FAT32 allocation table instead. When carving
/// was asked for and the build could have done it, the report says it did not
/// run and why: an empty carve section on its own cannot be told apart from a
/// volume that had nothing to find.
fn carve_status_off_ntfs(opts: &ScanOptions) -> crate::pro::ProStatus {
    let mut pro = opts.pro_status.clone();
    if opts.pro.is_some() && pro.carve.available {
        pro.carve = crate::pro::Capability::no(
            "carving needs the NTFS $Bitmap, and this image is fat32: without it free clusters cannot be told from allocated ones",
        );
    }
    pro
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c => c,
        })
        .collect()
}

fn output_path(dir: &Path, path: &str, short: &str) -> PathBuf {
    let mut out = dir.to_path_buf();
    let mut parts: Vec<String> = path
        .split('\\')
        .filter(|p| !p.is_empty())
        .map(sanitize)
        .collect();
    if parts.is_empty() {
        parts.push(sanitize(short));
    }
    for part in parts {
        out.push(part);
    }
    out
}
