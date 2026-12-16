//! exFAT deleted-entry recovery.
//!
//! exFAT keeps the same shape of evidence as FAT: a deleted file is a directory
//! entry set whose InUse bit was cleared (0x85 becomes 0x05, 0xC0 becomes 0x40,
//! 0xC1 becomes 0x41) and whose clusters were marked free in the allocation
//! bitmap. The characters of the name are still in the 0xC1 entries, and the
//! 0xC0 stream extension still holds the first cluster, the data length and the
//! `NoFatChain` flag the file had when it was live.
//!
//! That flag is the one thing exFAT gives a recovery tool that FAT does not:
//! when it is set, the record itself says the stream was one contiguous extent,
//! so the extent does not have to be guessed. When it is clear the file was
//! fragmented, its FAT chain was cleared on deletion, and the only defensible
//! reading is "this many clusters from here, contiguous" - an assumption.
//!
//! Either way the data is only as good as the bitmap: a cluster a live file now
//! owns has been overwritten. Every record says which of these applies, in the
//! record itself rather than only in the documentation.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::report::{Notes, RecordKind, RecoveredRecord, RecoveryState, RunDetail, VolumeInfo};
use crate::scan::{ScanOptions, ScanReport};
use crate::Image;

const ENTRY_SIZE: usize = 32;
// Entry types carry their InUse bit in 0x80, which deletion clears, so the
// decoder compares the masked type and reads that bit separately.
const ENTRY_FILE: u8 = 0x05;
const ENTRY_STREAM: u8 = 0x40;
const ENTRY_NAME: u8 = 0x41;
/// The allocation bitmap entry is 0x81; masked, its type is 0x01.
const ENTRY_BITMAP: u8 = 0x01;
const ATTR_DIRECTORY: u8 = 0x10;
const FLAG_NO_FAT_CHAIN: u8 = 0x02;
const IN_USE: u8 = 0x80;
const FAT_EOC: u32 = 0xFFFF_FFF8;

/// The fields of the exFAT boot sector this decoder needs.
#[derive(Debug, Clone)]
pub struct Boot {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub fat_offset_sectors: u32,
    pub fat_length_sectors: u32,
    pub heap_offset_sectors: u32,
    pub cluster_count: u32,
    pub root_cluster: u32,
    pub serial: u32,
    pub revision: u16,
    pub volume_flags: u16,
}

impl Boot {
    pub fn cluster_bytes(&self) -> u64 {
        self.bytes_per_sector as u64 * self.sectors_per_cluster as u64
    }

    fn fat_offset(&self) -> u64 {
        self.fat_offset_sectors as u64 * self.bytes_per_sector as u64
    }

    fn fat_len(&self) -> u64 {
        self.fat_length_sectors as u64 * self.bytes_per_sector as u64
    }

    pub fn cluster_offset(&self, cluster: u32) -> u64 {
        (self.heap_offset_sectors as u64 + (cluster as u64 - 2) * self.sectors_per_cluster as u64)
            * self.bytes_per_sector as u64
    }

    /// Was the volume dismounted cleanly?
    ///
    /// Bit 0 is VolumeDirty, bit 1 MediaFailure. A dirty volume means the
    /// directory tree on it may be mid-update, which is worth saying out loud
    /// because it changes what a deleted entry can mean.
    pub fn clean(&self) -> bool {
        self.volume_flags & 0x3 == 0
    }

    /// Is this the boot sector of an exFAT volume?
    ///
    /// The OEM name at offset 3 is the definitive marker: exFAT is identified by
    /// it, not by BPB geometry the way FAT is. Everything else is checked so a
    /// corrupt sector is refused instead of being walked off the end of the
    /// image.
    pub fn probe(raw: &[u8]) -> Option<Boot> {
        if raw.len() < 512 || &raw[3..11] != b"EXFAT   " {
            return None;
        }
        let bps_shift = raw[0x6C];
        let spc_shift = raw[0x6D];
        if !(9..=12).contains(&bps_shift) || spc_shift > 25 {
            return None;
        }
        let bytes_per_sector = 1u32 << bps_shift;
        let sectors_per_cluster = 1u32 << spc_shift;
        if bytes_per_sector * sectors_per_cluster > 32 * 1024 * 1024 {
            return None;
        }
        let fat_offset_sectors = u32::from_le_bytes([raw[0x50], raw[0x51], raw[0x52], raw[0x53]]);
        let fat_length_sectors = u32::from_le_bytes([raw[0x54], raw[0x55], raw[0x56], raw[0x57]]);
        let heap_offset_sectors = u32::from_le_bytes([raw[0x58], raw[0x59], raw[0x5A], raw[0x5B]]);
        let cluster_count = u32::from_le_bytes([raw[0x5C], raw[0x5D], raw[0x5E], raw[0x5F]]);
        let root_cluster = u32::from_le_bytes([raw[0x60], raw[0x61], raw[0x62], raw[0x63]]);
        if fat_length_sectors == 0 || cluster_count == 0 || root_cluster < 2 {
            return None;
        }
        if root_cluster >= cluster_count + 2 {
            return None;
        }
        Some(Boot {
            bytes_per_sector,
            sectors_per_cluster,
            fat_offset_sectors,
            fat_length_sectors,
            heap_offset_sectors,
            cluster_count,
            root_cluster,
            serial: u32::from_le_bytes([raw[0x64], raw[0x65], raw[0x66], raw[0x67]]),
            revision: u16::from_le_bytes([raw[0x68], raw[0x69]]),
            volume_flags: u16::from_le_bytes([raw[0x6A], raw[0x6B]]),
        })
    }
}

/// One parsed entry set: the 0x85 file entry with its stream and name entries.
#[derive(Debug, Clone)]
struct EntrySet {
    deleted: bool,
    directory: bool,
    name: String,
    first_cluster: u32,
    data_length: u64,
    no_fat_chain: bool,
    /// Whether the stream extension was actually present and readable.
    has_stream: bool,
    /// The modify timestamp from the file entry, as exFAT packs it.
    modified_stamp: u32,
}

struct Reader {
    image: Image,
    boot: Boot,
    fat: Vec<u8>,
    bitmap: Vec<u8>,
}

impl Reader {
    fn open(path: &Path, password: Option<&str>) -> Result<Self> {
        let mut image = Image::open_with_password(path, password)?;
        let raw = image.read_at(0, 512)?;
        let boot =
            Boot::probe(&raw).ok_or_else(|| Error::Malformed("not an exFAT volume".to_string()))?;
        let fat_len = boot.fat_len();
        if fat_len > image.len() {
            return Err(Error::Malformed(
                "the FAT length in the boot sector runs past the image".to_string(),
            ));
        }
        let fat = image.read_at(boot.fat_offset(), fat_len as usize)?;
        let mut reader = Self {
            image,
            boot,
            fat,
            bitmap: Vec::new(),
        };
        let (first, length) = reader.find_bitmap()?;
        reader.bitmap = reader.read_stream(first, length, true)?;
        Ok(reader)
    }

    /// The root directory's allocation bitmap entry, which is where the volume
    /// keeps the only authoritative record of which clusters are free.
    fn find_bitmap(&mut self) -> Result<(u32, u64)> {
        let raw = self.read_stream(self.boot.root_cluster, u64::MAX, true)?;
        for chunk in raw.chunks(ENTRY_SIZE) {
            if chunk.len() < ENTRY_SIZE {
                break;
            }
            if chunk[0] == 0x00 {
                break;
            }
            if chunk[0] & 0x7F == ENTRY_BITMAP {
                let first = u32::from_le_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]);
                let length = u64::from_le_bytes([
                    chunk[24], chunk[25], chunk[26], chunk[27], chunk[28], chunk[29], chunk[30],
                    chunk[31],
                ]);
                if first < 2 || length == 0 {
                    break;
                }
                return Ok((first, length));
            }
        }
        Err(Error::Malformed(
            "the root directory has no allocation bitmap; the volume cannot be judged".to_string(),
        ))
    }

    fn fat_next(&self, cluster: u32) -> Option<u32> {
        let off = cluster as usize * 4;
        if off + 4 > self.fat.len() {
            return None;
        }
        let raw = u32::from_le_bytes([
            self.fat[off],
            self.fat[off + 1],
            self.fat[off + 2],
            self.fat[off + 3],
        ]);
        if (2..FAT_EOC).contains(&raw) {
            Some(raw)
        } else {
            None
        }
    }

    /// Read a stream: contiguous from the first cluster when the record says so,
    /// otherwise following the FAT. `limit` caps the bytes read.
    fn read_stream(&mut self, first: u32, length: u64, no_fat_chain: bool) -> Result<Vec<u8>> {
        let cluster_bytes = self.boot.cluster_bytes();
        let max_clusters = self.boot.cluster_count as u64;
        let mut out: Vec<u8> = Vec::new();
        let mut cluster = first;
        let mut seen = 0u64;
        while (out.len() as u64) < length && seen < max_clusters {
            if cluster < 2 || cluster >= self.boot.cluster_count + 2 {
                break;
            }
            let off = self.boot.cluster_offset(cluster);
            if off + cluster_bytes > self.image.len() {
                break;
            }
            let chunk = self.image.read_at(off, cluster_bytes as usize)?;
            out.extend_from_slice(&chunk);
            seen += 1;
            if no_fat_chain {
                cluster += 1;
            } else {
                match self.fat_next(cluster) {
                    Some(next) => cluster = next,
                    None => break,
                }
            }
        }
        if length != u64::MAX {
            out.truncate(length.min(out.len() as u64) as usize);
        }
        Ok(out)
    }

    fn allocated(&self, cluster: u32) -> bool {
        let index = (cluster - 2) as usize;
        match self.bitmap.get(index / 8) {
            Some(byte) => byte >> (index % 8) & 1 == 1,
            // Past the end of the bitmap nothing is known, so it is treated as
            // taken rather than reported as free.
            None => true,
        }
    }

    /// Every directory entry set under one directory stream.
    fn entry_sets(&mut self, first: u32, no_fat_chain: bool) -> Result<Vec<EntrySet>> {
        let raw = self.read_stream(first, u64::MAX, no_fat_chain)?;
        let mut sets = Vec::new();
        let mut at = 0usize;
        while at + ENTRY_SIZE <= raw.len() {
            let head = &raw[at..at + ENTRY_SIZE];
            if head[0] == 0x00 {
                break;
            }
            let kind = head[0] & 0x7F;
            if kind != ENTRY_FILE {
                at += ENTRY_SIZE;
                continue;
            }
            let in_use = head[0] & IN_USE != 0;
            let secondaries = head[1] as usize;
            let attributes = u16::from_le_bytes([head[4], head[5]]);
            let mut set = EntrySet {
                deleted: !in_use,
                directory: attributes & ATTR_DIRECTORY as u16 != 0,
                name: String::new(),
                first_cluster: 0,
                data_length: 0,
                no_fat_chain: false,
                has_stream: false,
                modified_stamp: u32::from_le_bytes([head[12], head[13], head[14], head[15]]),
            };
            let mut name_units: Vec<u16> = Vec::new();
            let mut name_length = 0usize;
            for i in 1..=secondaries {
                let off = at + i * ENTRY_SIZE;
                if off + ENTRY_SIZE > raw.len() {
                    break;
                }
                let entry = &raw[off..off + ENTRY_SIZE];
                match entry[0] & 0x7F {
                    ENTRY_STREAM if i == 1 => {
                        set.has_stream = true;
                        set.no_fat_chain = entry[1] & FLAG_NO_FAT_CHAIN != 0;
                        name_length = entry[3] as usize;
                        set.first_cluster =
                            u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]);
                        set.data_length = u64::from_le_bytes([
                            entry[24], entry[25], entry[26], entry[27], entry[28], entry[29],
                            entry[30], entry[31],
                        ]);
                    }
                    ENTRY_NAME => {
                        for pair in entry[2..].chunks(2) {
                            if pair.len() == 2 {
                                name_units.push(u16::from_le_bytes([pair[0], pair[1]]));
                            }
                        }
                    }
                    _ => {}
                }
            }
            if name_length > 0 && name_length <= name_units.len() {
                name_units.truncate(name_length);
            }
            set.name = String::from_utf16_lossy(&name_units);
            sets.push(set);
            at += (1 + secondaries) * ENTRY_SIZE;
        }
        Ok(sets)
    }
}

pub fn is_exfat(path: &Path) -> Result<bool> {
    is_exfat_with(path, None)
}

/// [`is_exfat`], with the password an AD-encrypted container needs.
pub fn is_exfat_with(path: &Path, password: Option<&str>) -> Result<bool> {
    let mut image = Image::open_with_password(path, password)?;
    if image.len() < 512 {
        return Ok(false);
    }
    let raw = image.read_at(0, 512)?;
    Ok(Boot::probe(&raw).is_some())
}

pub fn scan(path: &Path, opts: &ScanOptions) -> Result<ScanReport> {
    let mut reader = Reader::open(path, opts.ewf_password.as_deref())?;
    let boot = reader.boot.clone();
    let cluster_bytes = boot.cluster_bytes();
    let image_size = reader.image.len();

    let volume = VolumeInfo {
        path: path.display().to_string(),
        image_size,
        bytes_per_sector: boot.bytes_per_sector as u16,
        cluster_size: cluster_bytes as u32,
        cluster_count: boot.cluster_count as u64,
        mft_lcn: 0,
        mft_record_size: 0,
        mft_records: 0,
        mft_runs: 0,
        volume_serial: boot.serial as u64,
        clusters_allocated: Some(
            (0..boot.cluster_count)
                .filter(|c| reader.allocated(c + 2))
                .count() as u64,
        ),
        filesystem: "exfat".to_string(),
    };

    let mut records: Vec<RecoveredRecord> = Vec::new();
    let mut dirs: Vec<(u32, bool, String)> = vec![(boot.root_cluster, true, String::new())];
    let mut visited: Vec<u32> = Vec::new();
    let mut index = 0u32;

    while let Some((cluster, no_fat_chain, parent)) = dirs.pop() {
        if visited.contains(&cluster) || visited.len() > 10_000 {
            continue;
        }
        visited.push(cluster);
        let sets = reader.entry_sets(cluster, no_fat_chain)?;
        for set in sets.iter() {
            let name = if set.name.is_empty() {
                "(name not readable)".to_string()
            } else {
                set.name.clone()
            };
            let path_str = if parent.is_empty() {
                format!("\\{name}")
            } else {
                format!("{parent}\\{name}")
            };

            if !set.deleted {
                if set.directory && set.first_cluster >= 2 {
                    dirs.push((set.first_cluster, set.no_fat_chain, path_str));
                }
                continue;
            }

            let first = set.first_cluster;
            let size = set.data_length;
            let needed = if first >= 2 && size > 0 {
                size.div_ceil(cluster_bytes) as u32
            } else {
                0
            };

            let mut notes = Notes::new();
            if !set.has_stream {
                notes.coded(
                    "exfat.stream_missing",
                    "the stream extension is gone, so the first cluster and size are unknown",
                );
            } else if first < 2 {
                notes.coded(
                    "exfat.no_first_cluster",
                    "the record names no first cluster; nothing to read",
                );
            } else if size == 0 {
                notes.coded("exfat.empty", "the record says the file held no data");
            } else if set.no_fat_chain {
                notes.coded(
                    "exfat.extent_recorded_contiguous",
                    "the record says the stream was one contiguous extent, so the extent is \
                     read from the record rather than guessed; the clusters themselves were \
                     freed on deletion and may have been reused",
                );
            } else {
                notes.coded(
                    "exfat.extent_assumed_fragmented",
                    "the file was fragmented: its FAT chain was cleared on deletion, so the \
                     extent is taken as contiguous from the first cluster and may be wrong",
                );
            }
            if !boot.clean() {
                notes.coded(
                    "volume.not_clean",
                    "the volume was not cleanly unmounted, so its directory tree may be \
                     mid-update",
                );
            }

            let mut taken = 0u32;
            let mut run_details: Vec<RunDetail> = Vec::new();
            for c in 0..needed {
                let cluster = first + c;
                let reused = reader.allocated(cluster);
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

            let state = if set.directory {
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
                    "clusters still free (content likely intact; see the note on the extent)"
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

            let mut confidence = 0.20;
            if set.has_stream {
                confidence += 0.15;
            }
            if size > 0 {
                if taken == 0 {
                    confidence += 0.30;
                } else {
                    confidence += 0.30 * (1.0 - taken as f64 / needed as f64);
                }
                // A recorded contiguous extent scores above a guessed one, but
                // never as high as an NTFS runlist: the bitmap still decides.
                confidence += if set.no_fat_chain { 0.15 } else { 0.05 };
            }
            if !set.name.is_empty() {
                confidence += 0.10;
            }

            let mut sha256 = None;
            let mut extracted = None;
            if let Some(dir) = opts.extract_dir.as_ref() {
                if !set.directory && needed > 0 && taken == 0 {
                    let want = size as usize;
                    let mut bytes = Vec::with_capacity(want);
                    for c in 0..needed {
                        let off = boot.cluster_offset(first + c);
                        let chunk = reader.image.read_at(off, cluster_bytes as usize)?;
                        bytes.extend_from_slice(&chunk);
                    }
                    bytes.truncate(want);
                    sha256 = Some(hex::encode(Sha256::digest(&bytes)));
                    let out = output_path(dir, &path_str);
                    if let Some(p) = out.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    std::fs::write(&out, &bytes)?;
                    extracted = Some(out.display().to_string());
                }
            }

            let modified = exfat_timestamp(set.modified_stamp);

            let (note_texts, note_codes) = notes.into_parts();
            index += 1;
            records.push(RecoveredRecord {
                mft_record: index,
                sequence: 0,
                kind: if set.directory {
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
                created: None,
                modified,
                mft_changed: None,
                sha256,
                extracted,
                path_source: Some("exfat".to_string()),
                journal: None,
                streams: Vec::new(),
                compressed: false,
                replay: None,
                extract_refused: None,
                efs: None,
                efs_decrypted: None,
            });

            if set.directory && first >= 2 && taken == 0 {
                dirs.push((first, set.no_fat_chain, path_str));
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
/// ones, and this volume has a exFAT allocation table instead. When carving
/// was asked for and the build could have done it, the report says it did not
/// run and why: an empty carve section on its own cannot be told apart from a
/// volume that had nothing to find.
fn carve_status_off_ntfs(opts: &ScanOptions) -> crate::pro::ProStatus {
    let mut pro = opts.pro_status.clone();
    if opts.pro.is_some() && pro.carve.available {
        pro.carve = crate::pro::Capability::no(
            "carving needs the NTFS $Bitmap, and this image is exfat: without it free clusters cannot be told from allocated ones",
        );
    }
    pro
}

/// exFAT timestamps are a 32-bit packed date and time, the FAT form with the
/// seconds field counting two-second steps.
fn exfat_timestamp(stamp: u32) -> Option<String> {
    if stamp == 0 {
        return None;
    }
    let date = (stamp >> 16) as u16;
    let time = stamp as u16;
    let year = 1980 + (date >> 9) as u32;
    let month = (date >> 5 & 0x0F) as u32;
    let day = (date & 0x1F) as u32;
    let hour = (time >> 11) as u32;
    let minute = (time >> 5 & 0x3F) as u32;
    let second = (time & 0x1F) as u32 * 2;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c => c,
        })
        .collect()
}

fn output_path(dir: &Path, path: &str) -> PathBuf {
    let mut out = dir.to_path_buf();
    let parts: Vec<String> = path
        .split('\\')
        .filter(|p| !p.is_empty())
        .map(sanitize)
        .collect();
    for part in parts {
        out.push(part);
    }
    out
}
