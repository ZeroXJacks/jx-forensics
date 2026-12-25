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
            // The byte holds a signed count of clusters per record, or a
            // negative power of two for records smaller than a cluster. The
            // smallest value it can hold, -128, asks for a shift of 128, which
            // is not a shift at all: it panicked a debug build and wrapped
            // silently in a release one. A shift that cannot produce a record
            // size is a bad boot sector.
            let shift = -(clusters_per_record as i32);
            match 1u32.checked_shl(shift as u32) {
                Some(size) => size,
                None => return Err(Error::BadBoot("implausible MFT record size")),
            }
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

/// One entry of an `$ATTRIBUTE_LIST`: where one attribute of a file lives.
///
/// A record that fills up moves attributes into extension records, and this list
/// is the only thing that says which record holds the rest of a stream. Without
/// it, a file whose `$DATA` was moved reads as a file with no data at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrListEntry {
    pub atype: u32,
    /// The first VCN this attribute covers: the position in the stream where
    /// this piece starts.
    pub lowest_vcn: u64,
    /// The record that holds it, sequence in the high 16 bits.
    pub file_ref: u64,
    pub attr_id: u16,
}

impl AttrListEntry {
    /// The record number, without the sequence.
    pub fn record(&self) -> u64 {
        self.file_ref & 0x0000_FFFF_FFFF_FFFF
    }
}

/// Parse an `$ATTRIBUTE_LIST` value into its entries.
///
/// Entries are variable length; one that does not fit in the bytes left ends the
/// list rather than being guessed at.
pub fn parse_attribute_list(bytes: &[u8]) -> Vec<AttrListEntry> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 0x1A <= bytes.len() {
        let atype = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        if atype == AT_END || atype == 0 {
            break;
        }
        let length = u16::from_le_bytes([bytes[at + 4], bytes[at + 5]]) as usize;
        if length < 0x1A || at + length > bytes.len() {
            break;
        }
        let lowest_vcn = u64::from_le_bytes([
            bytes[at + 8], bytes[at + 9], bytes[at + 10], bytes[at + 11],
            bytes[at + 12], bytes[at + 13], bytes[at + 14], bytes[at + 15],
        ]);
        let file_ref = u64::from_le_bytes([
            bytes[at + 16], bytes[at + 17], bytes[at + 18], bytes[at + 19],
            bytes[at + 20], bytes[at + 21], bytes[at + 22], bytes[at + 23],
        ]);
        let attr_id = u16::from_le_bytes([bytes[at + 24], bytes[at + 25]]);
        out.push(AttrListEntry { atype, lowest_vcn, file_ref, attr_id });
        at += length;
    }
    out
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
    /// The first VCN this attribute covers. Zero for the attribute in the base
    /// record; nonzero for a continuation in an extension record, which is how
    /// a stream too large for one record is described.
    pub lowest_vcn: u64,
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
///
/// Every way a mapping-pairs array can be wrong is an error rather than a cut
/// list: a decoder that stops at the first byte it does not like hands the
/// caller a shorter runlist that still looks whole, and every cluster past the
/// cut is then judged against a stream that does not exist. The rules are the
/// ones the format states:
///
/// * the length and offset field widths are 1..=8 bytes; a header asking for
///   more is not a runlist this decoder can read;
/// * a run has at least one cluster;
/// * the LCN is built by adding a signed delta to the previous run's LCN, and it
///   may not overflow or go negative;
/// * the array ends at a zero byte, which is the only legal early end.
pub fn decode_runs(buf: &[u8], mut pos: usize, end: usize) -> Result<Vec<DataRun>> {
    let mut runs = Vec::new();
    let mut lcn: i64 = 0;
    let end = end.min(buf.len());
    if pos > end {
        return Err(Error::Malformed(format!(
            "mapping pairs start at {pos:#x}, past the end of the attribute ({end:#x})"
        )));
    }
    while pos < end {
        let header = buf[pos];
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = (header >> 4) as usize;
        let header_at = pos;
        pos += 1;
        if len_size == 0 {
            return Err(Error::Malformed(format!(
                "mapping-pairs header at {header_at:#x} has a zero length-field width"
            )));
        }
        if len_size > 8 {
            return Err(Error::Malformed(format!(
                "mapping-pairs header at {header_at:#x} asks for a {len_size}-byte length field; \
                 the format allows at most 8"
            )));
        }
        if off_size > 8 {
            return Err(Error::Malformed(format!(
                "mapping-pairs header at {header_at:#x} asks for a {off_size}-byte offset field; \
                 the format allows at most 8"
            )));
        }
        let need = len_size + off_size;
        if pos + need > end {
            return Err(Error::Malformed(format!(
                "mapping pairs at {header_at:#x} run past the end of the attribute"
            )));
        }
        let mut count: u64 = 0;
        for (i, b) in buf[pos..pos + len_size].iter().enumerate() {
            // `len_size <= 8`, so the shift is at most 56 and cannot overflow.
            count |= (*b as u64) << (8 * i);
        }
        pos += len_size;
        if count == 0 {
            return Err(Error::Malformed(format!(
                "mapping pairs at {header_at:#x} describe a run of no clusters"
            )));
        }
        if off_size > 0 {
            let delta = i64le_signed(&buf[pos..pos + off_size]);
            pos += off_size;
            lcn = lcn.checked_add(delta).ok_or_else(|| {
                Error::Malformed(format!(
                    "mapping pairs at {header_at:#x} take the LCN past the end of an i64"
                ))
            })?;
            if lcn < 0 {
                return Err(Error::Malformed(format!(
                    "mapping pairs at {header_at:#x} put the first cluster at {lcn}, below zero"
                )));
            }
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
    Ok(runs)
}

/// Check a decoded runlist against the volume it claims to live on.
///
/// A run past the last cluster of the volume is not a run this tool can read:
/// asking the image for those bytes is a short read at best, and a scan that
/// accepted it would report clusters that do not exist.
pub fn validate_runs(runs: &[DataRun], cluster_count: u64) -> Result<()> {
    let mut total: u64 = 0;
    for (i, run) in runs.iter().enumerate() {
        if run.clusters == 0 {
            return Err(Error::Malformed(format!("run {i} covers no clusters")));
        }
        total = total
            .checked_add(run.clusters)
            .ok_or_else(|| Error::Malformed("the runlist covers more clusters than fit in 64 bits".into()))?;
        if let Some(lcn) = run.lcn {
            if lcn < 0 {
                return Err(Error::Malformed(format!(
                    "run {i} starts at cluster {lcn}, below zero"
                )));
            }
            let end = (lcn as u64).checked_add(run.clusters).ok_or_else(|| {
                Error::Malformed(format!("run {i} ends past the end of a 64-bit cluster number"))
            })?;
            if cluster_count > 0 && end > cluster_count {
                return Err(Error::Malformed(format!(
                    "run {i} covers clusters {lcn}..{end}, past the {cluster_count} clusters this \
                     volume has"
                )));
            }
        }
    }
    Ok(())
}

/// Walk a record's attributes.
///
/// Returns the attributes that parsed and, when the walk stopped early, the
/// reason. A record with one unreadable attribute is still a record: the scan
/// reports what it could read and says the rest was unreadable, which is a
/// truthful answer. Returning `Err` would drop the record entirely and returning
/// an empty list would make it look like a record with no attributes.
///
/// Every field is checked against the attribute's own declared length before it
/// is read. That is the point of the type: an attribute is a bounded object
/// inside a record, and a field that says it lives at `pos + 0x30` in a
/// 24-byte attribute is not pointing at padding, it is pointing at the next
/// attribute, whose bytes are another attribute's header.
pub fn parse_attributes(
    rec: &[u8],
    first_off: usize,
    used_size: usize,
) -> (Vec<Attribute>, Option<String>) {
    let mut attrs = Vec::new();
    if used_size > rec.len() {
        return (
            attrs,
            Some(format!(
                "the record says it uses {used_size} bytes but carries {}",
                rec.len()
            )),
        );
    }
    if first_off < 0x18 || first_off >= used_size || first_off % 8 != 0 {
        return (
            attrs,
            Some(format!(
                "the first attribute is said to be at {first_off:#x}, which is not an aligned \
                 offset inside the record's {used_size} used bytes"
            )),
        );
    }
    let limit = used_size;
    let mut pos = first_off;
    while pos + 4 <= limit {
        let atype = match u32le(rec, pos) {
            Ok(v) => v,
            Err(e) => return (attrs, Some(e.to_string())),
        };
        if atype == AT_END {
            return (attrs, None);
        }
        // The header read below touches `pos + 8`, so the record must carry
        // nine bytes from `pos`, not eight.
        if pos + 9 > limit {
            return (
                attrs,
                Some(format!("the attribute header at {pos:#x} is cut off")),
            );
        }
        let alen = match u32le(rec, pos + 4) {
            Ok(v) => v as usize,
            Err(e) => return (attrs, Some(e.to_string())),
        };
        let non_resident = rec[pos + 8] != 0;
        let header_len = if non_resident { 0x40 } else { 0x18 };
        if alen % 8 != 0 || alen < header_len {
            return (
                attrs,
                Some(format!(
                    "the attribute at {pos:#x} declares {alen} bytes, which is not a whole number \
                     of 8-byte units at least as long as its own header ({header_len})"
                )),
            );
        }
        let end = match pos.checked_add(alen) {
            Some(end) => end,
            None => return (attrs, Some(format!("the attribute at {pos:#x} has an impossible length"))),
        };
        if end > limit {
            return (
                attrs,
                Some(format!(
                    "the attribute at {pos:#x} runs to {end:#x}, past the record's {limit} used bytes"
                )),
            );
        }
        let name_len = rec[pos + 9] as usize;
        let name_off = u16le(rec, pos + 10).unwrap_or(0) as usize;
        let flags = u16le(rec, pos + 12).unwrap_or(0);
        let attr_id = u16le(rec, pos + 14).unwrap_or(0);
        let mut name = String::new();
        if name_len > 0 {
            if name_off < header_len {
                return (
                    attrs,
                    Some(format!(
                        "the attribute at {pos:#x} puts its name at {name_off:#x}, inside its own \
                         header"
                    )),
                );
            }
            let start = pos + name_off;
            let name_end = match start.checked_add(name_len * 2) {
                Some(v) => v,
                None => {
                    return (
                        attrs,
                        Some(format!("the attribute at {pos:#x} has an impossible name length")),
                    )
                }
            };
            if name_end > end {
                return (
                    attrs,
                    Some(format!(
                        "the name of the attribute at {pos:#x} runs past the attribute"
                    )),
                );
            }
            let units: Vec<u16> = rec[start..name_end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            name = String::from_utf16_lossy(&units);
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
            lowest_vcn: 0,
            alloc_size: 0,
            data_size: 0,
            init_size: 0,
        };
        if non_resident {
            let run_off = match u16le(rec, pos + 0x20) {
                Ok(v) => v as usize,
                Err(e) => return (attrs, Some(e.to_string())),
            };
            // The mapping pairs have to start inside this attribute, after the
            // common header. Windows and libntfs-3g put them at 0x40, but a
            // writer that emits a shorter non-resident header is still
            // readable, and the runs themselves are validated as they decode.
            if run_off < 0x18 || run_off > alen {
                return (
                    attrs,
                    Some(format!(
                        "the attribute at {pos:#x} puts its mapping pairs at {run_off:#x}, outside \
                         its own {alen} bytes"
                    )),
                );
            }
            // 0x22 is the compression unit: the stream is stored in units of
            // 2^this clusters. Windows always writes 4 (16 clusters); a record
            // that says something else is not one this decoder will guess about.
            attr.compression_unit = u16le(rec, pos + 0x22).unwrap_or(0);
            attr.lowest_vcn = u64le(rec, pos + 0x10).unwrap_or(0);
            attr.alloc_size = u64le(rec, pos + 0x28).unwrap_or(0);
            attr.data_size = u64le(rec, pos + 0x30).unwrap_or(0);
            attr.init_size = u64le(rec, pos + 0x38).unwrap_or(0);
            // `init_size > data_size` breaks the format's own invariant, but it
            // does not make the bytes unreadable: the readers that matter take the
            // data size, and the runlist is what bounds the read. It is left as
            // written rather than turned into a refusal that would drop a record
            // over a field nothing downstream uses.
            match decode_runs(rec, pos + run_off, end) {
                Ok(runs) => attr.runs = runs,
                Err(e) => return (attrs, Some(e.to_string())),
            }
        } else {
            let vlen = match u32le(rec, pos + 0x10) {
                Ok(v) => v as usize,
                Err(e) => return (attrs, Some(e.to_string())),
            };
            let voff = u16le(rec, pos + 0x14).unwrap_or(0) as usize;
            if vlen > 0 {
                if voff < 0x18 {
                    return (
                        attrs,
                        Some(format!(
                            "the attribute at {pos:#x} puts its value at {voff:#x}, inside its own \
                             header"
                        )),
                    );
                }
                let start = pos + voff;
                let value_end = match start.checked_add(vlen) {
                    Some(v) => v,
                    None => {
                        return (
                            attrs,
                            Some(format!("the attribute at {pos:#x} has an impossible value length")),
                        )
                    }
                };
                if value_end > end {
                    return (
                        attrs,
                        Some(format!(
                            "the value of the attribute at {pos:#x} runs past the attribute"
                        )),
                    );
                }
                attr.value = rec[start..value_end].to_vec();
            }
            attr.alloc_size = vlen as u64;
            attr.data_size = vlen as u64;
            attr.init_size = vlen as u64;
        }
        attrs.push(attr);
        pos = end;
    }
    (attrs, None)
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
    /// Why the attribute walk stopped early, when it did. A record with this set
    /// is reported, never dropped: the attributes that parsed are still
    /// evidence, and the scan says the rest was unreadable instead of pretending
    /// the record was complete.
    pub parse_error: Option<String>,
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
            parse_error: None,
        });
    }
    // A record whose update sequence array does not match was half-written when
    // the volume stopped. It is still a record with bytes in it, and a scan that
    // dropped it would be hiding evidence: the bytes are parsed best-effort and
    // the record is marked torn, so everything it says is reported as uncertain
    // rather than as absent.
    let torn = apply_fixup(&mut rec, sector_size).is_err();
    let flags = u16le(&rec, 0x16)?;
    let first_off = u16le(&rec, 0x14)? as usize;
    let used = u32le(&rec, 0x18)? as usize;
    // A used size past the end of the record, or before its own header, is not a
    // number to clamp: it says the record's own account of itself is wrong, and
    // the attributes walked from it would be read out of whatever follows.
    if used < 0x18 || used > rec.len() {
        let mut out = MftRecord {
            index,
            in_use: flags & MFT_RECORD_IN_USE != 0,
            is_dir: flags & MFT_RECORD_IS_DIRECTORY != 0,
            sequence: u16le(&rec, 0x10).unwrap_or(0),
            link_count: u16le(&rec, 0x12).unwrap_or(0),
            attrs: Vec::new(),
            filenames: Vec::new(),
            data_attr: None,
            si: None,
            torn: false,
            parse_error: Some(format!(
                "the record says it uses {used} bytes, which does not fit its {} bytes",
                rec.len()
            )),
        };
        out.parse_error = Some(format!(
            "the record says it uses {used} bytes, which does not fit its {} bytes",
            rec.len()
        ));
        return Ok(out);
    }
    let (attrs, parse_error) = parse_attributes(&rec, first_off, used);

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
        torn,
        parse_error,
    })
}

/// Format a raw FILETIME for output, or `None` when it is zero.
pub fn filetime_string(ft: u64) -> Option<String> {
    timefmt::filetime_to_string(ft)
}
