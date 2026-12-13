//! On-disk NTFS structures: boot sector, update sequence array, attribute
//! records, mapping pairs (runlists), `$FILE_NAME` values and MFT records.
//!
//! Everything here is a straight decode of the documented layout. Nothing is
//! assumed about where an attribute sits inside a record: attributes are
//! walked from `first_attribute_offset`, because a record carrying an
//! `$ATTRIBUTE_LIST` or extra attributes does not put `$DATA` at a fixed
//! offset (a claim the original project plan made and which is wrong).

use crate::error::{Error, Result};
use crate::report::DataRun;
use crate::timefmt;

pub const AT_STANDARD_INFORMATION: u32 = 0x10;
pub const AT_ATTRIBUTE_LIST: u32 = 0x20;
pub const AT_FILE_NAME: u32 = 0x30;
pub const AT_DATA: u32 = 0x80;

/// `$DATA` attribute flags. A compressed stream is stored in NTFS compression
/// units (LZNT1), not as plain clusters, so its runs cannot be read out as the
/// file's bytes; the scan has to say so rather than hand back noise.
pub const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
pub const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;
pub const ATTR_FLAG_SPARSE: u16 = 0x8000;
pub const AT_INDEX_ROOT: u32 = 0x90;
pub const AT_BITMAP: u32 = 0xB0;
pub const AT_END: u32 = 0xFFFF_FFFF;

pub const MFT_RECORD_IN_USE: u16 = 0x0001;
pub const MFT_RECORD_IS_DIRECTORY: u16 = 0x0002;

pub const FILE_ATTR_DIRECTORY: u32 = 0x1000_0000;

/// Metadata records 0..24 are the NTFS system files.
pub const FIRST_USER_RECORD: u32 = 24;
pub const ROOT_RECORD: u32 = 5;

pub fn attribute_name(atype: u32) -> String {
    match atype {
        0x10 => "$STANDARD_INFORMATION".into(),
        0x20 => "$ATTRIBUTE_LIST".into(),
        0x30 => "$FILE_NAME".into(),
        0x40 => "$OBJECT_ID".into(),
        0x50 => "$SECURITY_DESCRIPTOR".into(),
        0x60 => "$VOLUME_NAME".into(),
        0x70 => "$VOLUME_INFORMATION".into(),
        0x80 => "$DATA".into(),
        0x90 => "$INDEX_ROOT".into(),
        0xA0 => "$INDEX_ALLOCATION".into(),
        0xB0 => "$BITMAP".into(),
        0xC0 => "$REPARSE_POINT".into(),
        0xD0 => "$EA_INFORMATION".into(),
        0xE0 => "$EA".into(),
        0x100 => "$LOGGED_UTILITY_STREAM".into(),
        other => format!("{other:#x}"),
    }
}

fn u16le(b: &[u8], off: usize) -> Result<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| Error::Malformed(format!("u16 at {off} out of bounds")))
}

fn u32le(b: &[u8], off: usize) -> Result<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| Error::Malformed(format!("u32 at {off} out of bounds")))
}

fn u64le(b: &[u8], off: usize) -> Result<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or_else(|| Error::Malformed(format!("u64 at {off} out of bounds")))
}

fn i64le_signed(bytes: &[u8]) -> i64 {
    // Sign-extend a little-endian run offset of 1..8 bytes.
    let mut v: i64 = 0;
    for (i, b) in bytes.iter().enumerate() {
        v |= (*b as i64) << (8 * i);
    }
    let bits = bytes.len() * 8;
    if bits < 64 && (bytes[bytes.len() - 1] & 0x80) != 0 {
        v |= -1i64 << bits;
    }
    v
}

#[derive(Debug, Clone, Copy)]
pub struct BootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub cluster_size: u32,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mftmirr_lcn: u64,
    pub mft_record_size: u32,
    pub serial: u64,
    pub cluster_count: u64,
}

impl BootSector {
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < 512 {
            return Err(Error::BadBoot("boot sector shorter than 512 bytes"));
        }
        if &buf[3..11] != b"NTFS    " {
            return Err(Error::NotNtfs);
        }
        let bytes_per_sector = u16le(buf, 0x0B)?;
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
            return Err(Error::BadBoot(
                "bytes per sector is not a power of two in 512..=4096",
            ));
        }
        let sectors_per_cluster = buf[0x0D];
        if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
            return Err(Error::BadBoot("sectors per cluster is not a power of two"));
        }
        let total_sectors = u64le(buf, 0x28)?;
        let mft_lcn = u64le(buf, 0x30)?;
        let mftmirr_lcn = u64le(buf, 0x38)?;
        let clusters_per_record = buf[0x40] as i8;
        let cluster_size = bytes_per_sector as u32 * sectors_per_cluster as u32;
        let mft_record_size = if clusters_per_record < 0 {
            1u32 << (-(clusters_per_record as i32))
        } else {
            clusters_per_record as u32 * cluster_size
        };
        if mft_record_size < 512 || !mft_record_size.is_power_of_two() {
            return Err(Error::BadBoot("implausible MFT record size"));
        }
        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size,
            total_sectors,
            mft_lcn,
            mftmirr_lcn,
            mft_record_size,
            serial: u64le(buf, 0x48)?,
            cluster_count: total_sectors / sectors_per_cluster as u64,
        })
    }
}

/// Undo the update sequence array. Returns `Err(TornRecord)` when a sector's
/// tail does not match the update sequence number, which is how a record
/// half-written at the moment of a crash looks.
pub fn apply_fixup(rec: &mut [u8], sector_size: usize) -> Result<()> {
    let usa_off = u16le(rec, 4)? as usize;
    let usa_count = u16le(rec, 6)? as usize;
    if usa_count < 2 || usa_off + usa_count * 2 > rec.len() {
        return Err(Error::Malformed(
            "update sequence array out of bounds".into(),
        ));
    }
    let usn = [rec[usa_off], rec[usa_off + 1]];
    for i in 1..usa_count {
        let pos = i * sector_size;
        if pos < 2 || pos > rec.len() {
            return Err(Error::TornRecord);
        }
        if rec[pos - 2] != usn[0] || rec[pos - 1] != usn[1] {
            return Err(Error::TornRecord);
        }
        rec[pos - 2] = rec[usa_off + i * 2];
        rec[pos - 1] = rec[usa_off + i * 2 + 1];
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Attribute {
    pub atype: u32,
    pub non_resident: bool,
    pub name: String,
    pub attr_id: u16,
    pub flags: u16,
    pub value: Vec<u8>,
    pub runs: Vec<DataRun>,
    /// Log2 of the clusters in one compression unit. Only meaningful on a
    /// non-resident stream that carries the compressed flag.
    pub compression_unit: u16,
    pub alloc_size: u64,
    pub data_size: u64,
    pub init_size: u64,
}

impl Attribute {
    pub fn type_name(&self) -> String {
        attribute_name(self.atype)
    }

    /// Stored in NTFS compression units: the runs are not the file's bytes.
    pub fn is_compressed(&self) -> bool {
        self.flags & ATTR_FLAG_COMPRESSED != 0
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & ATTR_FLAG_ENCRYPTED != 0
    }

    pub fn is_sparse_flagged(&self) -> bool {
        self.flags & ATTR_FLAG_SPARSE != 0
    }

    /// A named `$DATA` attribute is an alternate data stream.
    pub fn is_alternate_stream(&self) -> bool {
        self.atype == AT_DATA && !self.name.is_empty()
    }
}

/// Decode a mapping pairs array. A run with a `None` LCN is sparse (a hole).
pub fn decode_runs(buf: &[u8], mut pos: usize, end: usize) -> Vec<DataRun> {
    let mut runs = Vec::new();
    let mut lcn: i64 = 0;
    let end = end.min(buf.len());
    while pos < end {
        let header = buf[pos];
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = (header >> 4) as usize;
        pos += 1;
        if len_size == 0 || pos + len_size + off_size > end {
            break;
        }
        let mut count: u64 = 0;
        for (i, b) in buf[pos..pos + len_size].iter().enumerate() {
            count |= (*b as u64) << (8 * i);
        }
        pos += len_size;
        if off_size > 0 {
            let delta = i64le_signed(&buf[pos..pos + off_size]);
            pos += off_size;
            lcn += delta;
            runs.push(DataRun {
                lcn: Some(lcn),
                clusters: count,
            });
        } else {
            runs.push(DataRun {
                lcn: None,
                clusters: count,
            });
        }
    }
    runs
}

pub fn parse_attributes(rec: &[u8], first_off: usize, used_size: usize) -> Result<Vec<Attribute>> {
    let mut attrs = Vec::new();
    let mut pos = first_off;
    let limit = used_size.min(rec.len());
    while pos + 8 <= limit {
        let atype = u32le(rec, pos)?;
        if atype == AT_END {
            break;
        }
        let alen = u32le(rec, pos + 4)? as usize;
        if alen < 24 || pos + alen > rec.len() {
            break;
        }
        let non_resident = rec[pos + 8] != 0;
        let name_len = rec[pos + 9] as usize;
        let name_off = u16le(rec, pos + 10)? as usize;
        let flags = u16le(rec, pos + 12)?;
        let attr_id = u16le(rec, pos + 14)?;
        let mut name = String::new();
        if name_len > 0 {
            let start = pos + name_off;
            let end = start + name_len * 2;
            if end <= rec.len() {
                let units: Vec<u16> = rec[start..end]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                name = String::from_utf16_lossy(&units);
            }
        }
        let mut attr = Attribute {
            atype,
            non_resident,
            name,
            attr_id,
            flags,
            value: Vec::new(),
            runs: Vec::new(),
            compression_unit: 0,
            alloc_size: 0,
            data_size: 0,
            init_size: 0,
        };
        if non_resident {
            let run_off = u16le(rec, pos + 0x20)? as usize;
            // 0x22 is the compression unit: the stream is stored in units of
            // 2^this clusters. Windows always writes 4 (16 clusters); a record
            // that says something else is not one this decoder will guess about.
            attr.compression_unit = u16le(rec, pos + 0x22)?;
            attr.alloc_size = u64le(rec, pos + 0x28)?;
            attr.data_size = u64le(rec, pos + 0x30)?;
            attr.init_size = u64le(rec, pos + 0x38)?;
            attr.runs = decode_runs(rec, pos + run_off, pos + alen);
        } else {
            let vlen = u32le(rec, pos + 0x10)? as usize;
            let voff = u16le(rec, pos + 0x14)? as usize;
            let start = pos + voff;
            let end = start + vlen;
            if end <= rec.len() {
                attr.value = rec[start..end].to_vec();
            }
            attr.alloc_size = vlen as u64;
            attr.data_size = vlen as u64;
            attr.init_size = vlen as u64;
        }
        attrs.push(attr);
        pos += alen;
    }
    Ok(attrs)
}

#[derive(Debug, Clone)]
pub struct FileName {
    pub parent_ref: u64,
    pub parent_seq: u16,
    pub name: String,
    pub namespace: u8,
    pub flags: u32,
    pub real_size: u64,
    pub alloc_size: u64,
    pub created: u64,
    pub modified: u64,
    pub mft_changed: u64,
    pub accessed: u64,
}

pub fn parse_filename(value: &[u8]) -> Result<FileName> {
    if value.len() < 0x42 {
        return Err(Error::Malformed("$FILE_NAME value too short".into()));
    }
    let parent = u64le(value, 0)?;
    let name_len = value[0x40] as usize;
    let name_bytes = value
        .get(0x42..0x42 + name_len * 2)
        .ok_or_else(|| Error::Malformed("$FILE_NAME name runs past value".into()))?;
    let units: Vec<u16> = name_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok(FileName {
        parent_ref: parent & 0x0000_FFFF_FFFF_FFFF,
        parent_seq: (parent >> 48) as u16,
        name: String::from_utf16_lossy(&units),
        namespace: value[0x41],
        flags: u32le(value, 0x38)?,
        real_size: u64le(value, 0x30)?,
        alloc_size: u64le(value, 0x28)?,
        created: u64le(value, 8)?,
        modified: u64le(value, 0x18)?,
        mft_changed: u64le(value, 0x20)?,
        accessed: u64le(value, 0x10)?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct StandardInfo {
    pub created: u64,
    pub modified: u64,
    pub mft_changed: u64,
    pub accessed: u64,
}

#[derive(Debug, Clone)]
pub struct MftRecord {
    pub index: u32,
    pub in_use: bool,
    pub is_dir: bool,
    pub sequence: u16,
    pub link_count: u16,
    pub attrs: Vec<Attribute>,
    pub filenames: Vec<FileName>,
    /// Index into `attrs` of the unnamed `$DATA` attribute, when present.
    pub data_attr: Option<usize>,
    pub si: Option<StandardInfo>,
    pub torn: bool,
}

impl MftRecord {
    pub fn data(&self) -> Option<&Attribute> {
        self.data_attr.and_then(|i| self.attrs.get(i))
    }

    /// Prefer a Win32/POSIX name over a DOS 8.3 name.
    pub fn primary_name(&self) -> Option<&FileName> {
        self.filenames
            .iter()
            .find(|f| f.namespace == 1 || f.namespace == 3)
            .or_else(|| self.filenames.first())
    }
}

/// Parse one MFT record. A record whose signature or fixup is bad is returned
/// with `torn = true` rather than as an error: a scan must survive damage.
pub fn parse_record(raw: &[u8], index: u32, sector_size: usize) -> Result<MftRecord> {
    let mut rec = raw.to_vec();
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return Ok(MftRecord {
            index,
            in_use: false,
            is_dir: false,
            sequence: 0,
            link_count: 0,
            attrs: Vec::new(),
            filenames: Vec::new(),
            data_attr: None,
            si: None,
            torn: true,
        });
    }
    let torn = apply_fixup(&mut rec, sector_size).is_err();
    if torn {
        return Ok(MftRecord {
            index,
            in_use: false,
            is_dir: false,
            sequence: u16le(&rec, 0x10).unwrap_or(0),
            link_count: 0,
            attrs: Vec::new(),
            filenames: Vec::new(),
            data_attr: None,
            si: None,
            torn: true,
        });
    }
    let flags = u16le(&rec, 0x16)?;
    let first_off = u16le(&rec, 0x14)? as usize;
    let used = u32le(&rec, 0x18)? as usize;
    let attrs = parse_attributes(&rec, first_off, used)?;

    let mut filenames = Vec::new();
    let mut data_attr = None;
    let mut si = None;
    for (i, a) in attrs.iter().enumerate() {
        match a.atype {
            AT_FILE_NAME => {
                if let Ok(f) = parse_filename(&a.value) {
                    filenames.push(f);
                }
            }
            AT_DATA if a.name.is_empty() && data_attr.is_none() => data_attr = Some(i),
            AT_STANDARD_INFORMATION if a.value.len() >= 32 => {
                si = Some(StandardInfo {
                    created: u64le(&a.value, 0)?,
                    modified: u64le(&a.value, 8)?,
                    mft_changed: u64le(&a.value, 0x10)?,
                    accessed: u64le(&a.value, 0x18)?,
                });
            }
            _ => {}
        }
    }
    Ok(MftRecord {
        index,
        in_use: flags & MFT_RECORD_IN_USE != 0,
        is_dir: flags & MFT_RECORD_IS_DIRECTORY != 0,
        sequence: u16le(&rec, 0x10)?,
        link_count: u16le(&rec, 0x12)?,
        attrs,
        filenames,
        data_attr,
        si,
        torn: false,
    })
}

/// Format a raw FILETIME for output, or `None` when it is zero.
pub fn filetime_string(ft: u64) -> Option<String> {
    timefmt::filetime_to_string(ft)
}
