//! `$MFT` navigation and the `$Bitmap` cluster-allocation map.

use std::collections::{BTreeMap, HashMap};

use crate::error::{Error, Result};
use crate::ntfs::{self, BootSector, MftRecord};
use crate::report::DataRun;
use crate::Volume;

/// Reads MFT records through `$MFT`'s own runlist, so a fragmented `$MFT` is
/// handled the same way as a contiguous one.
pub struct MftReader<'a> {
    img: &'a mut dyn Volume,
    pub boot: BootSector,
    pub mft_runs: Vec<DataRun>,
    pub mft_bytes: u64,
    pub record_count: u32,
    /// Where record 0 came from: the table itself, or the mirror NTFS keeps.
    pub mft_source: MftSource,
    cache: HashMap<u32, MftRecord>,
    /// The last block of raw records read, and the index it starts at.
    ///
    /// A record is 1 KB and a scan asks for every one of them in order, so
    /// reading a record at a time costs one seek and one read per record. A
    /// block is the same bytes fetched once: 64 records, 64 KB, and the scan
    /// asks the image 64 times less often for the same data.
    block: Option<(u32, Vec<u8>)>,
    /// Record bytes a `$LogFile` replay produced, by record number.
    ///
    /// A replayed record is served from here instead of the image, so the
    /// volume itself is never modified: the overlay is the only place the
    /// replayed bytes exist, and it dies with the scan.
    overlay: BTreeMap<u32, Vec<u8>>,
}

/// Which copy of record 0 the reader used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MftSource {
    /// The `$MFT` itself.
    Primary,
    /// `$MFTMirr`, because the primary would not read or would not parse. The
    /// string is what the primary said.
    Mirror(String),
}

impl MftSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            MftSource::Primary => "primary",
            MftSource::Mirror(_) => "mirror",
        }
    }
}

/// Read and parse record 0 at `lcn`.
fn read_record0(
    img: &mut dyn Volume,
    boot: &ntfs::BootSector,
    lcn: u64,
) -> Result<ntfs::MftRecord> {
    let raw = img.read_at(lcn * boot.cluster_size as u64, boot.mft_record_size as usize)?;
    let rec = ntfs::parse_record(&raw, 0, boot.bytes_per_sector as usize)?;
    if rec.torn {
        return Err(Error::Malformed(format!(
            "$MFT record 0 at cluster {lcn} does not parse"
        )));
    }
    Ok(rec)
}

/// Records read from the image in one go.
const BLOCK_RECORDS: u32 = 64;

impl<'a> MftReader<'a> {
    pub fn open(img: &'a mut dyn Volume) -> Result<Self> {
        let boot_raw = img.read_at(0, 512)?;
        let boot = BootSector::parse(&boot_raw)?;
        let mut mft_source = MftSource::Primary;

        // Record 0 describes $MFT itself, so it is read from the boot sector's
        // LCN before any runlist is known. NTFS keeps a copy of the first four
        // records in $MFTMirr for exactly this case, so a record 0 the image
        // will not give back is not the end of the scan: the mirror's copy
        // describes the same table.
        let rec0 = match read_record0(img, &boot, boot.mft_lcn) {
            Ok(rec) => rec,
            Err(primary) => {
                let mirrored = if boot.mftmirr_lcn == 0 || boot.mftmirr_lcn == boot.mft_lcn {
                    None
                } else {
                    read_record0(img, &boot, boot.mftmirr_lcn).ok()
                };
                match mirrored {
                    Some(rec) => {
                        mft_source = MftSource::Mirror(primary.to_string());
                        rec
                    }
                    None => return Err(primary),
                }
            }
        };
        let data = rec0
            .data()
            .ok_or_else(|| {
                Error::Malformed(match rec0.parse_error.as_ref() {
                    Some(reason) => format!("$MFT record 0 has no readable $DATA: {reason}"),
                    None => "$MFT record 0 has no $DATA".to_string(),
                })
            })?;
        if !data.non_resident {
            return Err(Error::Malformed("$MFT $DATA is resident".into()));
        }
        let mft_bytes = data.data_size;
        if mft_bytes == 0 {
            return Err(Error::Malformed("$MFT $DATA is empty".into()));
        }
        if mft_bytes > img.len() {
            return Err(Error::Malformed(format!(
                "$MFT says it is {mft_bytes} bytes, larger than the {}-byte volume it sits on",
                img.len()
            )));
        }
        let mft_runs = data.runs.clone();
        ntfs::validate_runs(&mft_runs, boot.cluster_count)?;
        // The record count is what the scan iterates, so a truncated or wrapped
        // count is the difference between a scan and a runaway loop.
        let records = mft_bytes / boot.mft_record_size as u64;
        let record_count = u32::try_from(records).map_err(|_| {
            Error::Malformed(format!(
                "$MFT holds {records} records, more than this tool can address in one scan"
            ))
        })?;

        Ok(Self {
            img,
            boot,
            mft_runs,
            mft_bytes,
            record_count,
            mft_source,
            cache: HashMap::new(),
            block: None,
            overlay: BTreeMap::new(),
        })
    }

    /// Read from the volume through the range gate: the one place a byte range
    /// is validated before the image is touched.
    pub fn read_checked(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let cluster_size = self.boot.cluster_size as u64;
        let cluster_count = self.boot.cluster_count;
        let mut gate = crate::gate::Gate::new(self.img, cluster_size, cluster_count);
        gate.read_at(offset, len)
    }

    pub fn image(&mut self) -> &mut dyn Volume {
        self.img
    }

    /// Read `len` bytes at `offset` of a runlist-addressed stream.
    pub fn read_vcn_runs(&mut self, runs: &[DataRun], offset: u64, len: u64) -> Result<Vec<u8>> {
        let cs = self.boot.cluster_size as u64;
        read_stream(self.img, runs, cs, offset, len)
    }

    /// Serve these record bytes instead of the image's, for every later read.
    ///
    /// Called once, by a scan that asked for a log replay. The parsed-record
    /// cache is cleared so nothing read before the overlay can be handed back
    /// as if it came after.
    pub fn set_overlay(&mut self, overlay: BTreeMap<u32, Vec<u8>>) {
        self.cache.clear();
        self.block = None;
        self.overlay = overlay;
    }

    /// Whether this record's bytes came from a replay rather than the image.
    pub fn is_overlaid(&self, index: u32) -> bool {
        self.overlay.contains_key(&index)
    }

    /// Read `len` bytes of the `$MFT` stream at `offset`, halving the request
    /// while the image is too short to hold it. A short image is reported by the
    /// records it actually lacks, not by the size of the block that was asked for.
    fn read_stream_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let mut want = len;
        loop {
            let read = if self.mft_runs.is_empty() {
                let abs = self.boot.mft_lcn * self.boot.cluster_size as u64 + offset;
                self.img.read_at(abs, want as usize)
            } else {
                let Self { img, mft_runs, .. } = self;
                read_stream(
                    &mut **img,
                    mft_runs,
                    self.boot.cluster_size as u64,
                    offset,
                    want,
                )
            };
            match read {
                Ok(bytes) => return Ok(bytes),
                Err(e) if matches!(e, Error::ShortRead { .. }) && want > 1 => {
                    want = want / 2;
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn record_raw(&mut self, index: u32) -> Result<Option<Vec<u8>>> {
        if let Some(bytes) = self.overlay.get(&index) {
            return Ok(Some(bytes.clone()));
        }
        let size = self.boot.mft_record_size as u64;
        let off = index as u64 * size;
        if off + size > self.mft_bytes {
            return Ok(None);
        }

        // Inside the block that was read last: hand back the slice.
        if let Some((first, bytes)) = &self.block {
            if index >= *first {
                let start = (index - *first) as usize * size as usize;
                if start + size as usize <= bytes.len() {
                    return Ok(Some(bytes[start..start + size as usize].to_vec()));
                }
            }
        }

        // Read the block this record belongs to. The block starts on a
        // multiple of BLOCK_RECORDS so consecutive records share it.
        let first = index - (index % BLOCK_RECORDS);
        let block_off = first as u64 * size;
        let records_left = (self.mft_bytes - block_off) / size;
        let count = BLOCK_RECORDS.min(records_left as u32).max(1);
        // A block read is an optimisation, not a promise: when the image ends
        // inside the block (a cut image, a bad region), read a smaller block
        // instead of failing the record that is actually present. Only the
        // records the image really does not hold come back as errors.
        let bytes = self.read_stream_at(block_off, count as u64 * size)?;
        let start = (index - first) as usize * size as usize;
        if start + size as usize > bytes.len() {
            // The block stopped short of this record, which means the block was
            // shrunk past it. Read the record itself rather than call it absent.
            self.block = None;
            return Ok(Some(self.read_stream_at(off, size)?));
        }
        let out = bytes[start..start + size as usize].to_vec();
        self.block = Some((first, bytes));
        Ok(Some(out))
    }

    /// Parse (and cache) one MFT record.
    pub fn record(&mut self, index: u32) -> Result<Option<MftRecord>> {
        if let Some(r) = self.cache.get(&index) {
            return Ok(Some(r.clone()));
        }
        let raw = match self.record_raw(index)? {
            Some(raw) => raw,
            None => return Ok(None),
        };
        let rec = ntfs::parse_record(&raw, index, self.boot.bytes_per_sector as usize)?;
        self.cache.insert(index, rec.clone());
        Ok(Some(rec))
    }

    /// Load `$Bitmap` (record 6) as a cluster-allocation map.
    ///
    /// This is the file the original plan left out, and it is the difference
    /// between "the data runs still point somewhere" and "the data is still
    /// there": a cluster that `$Bitmap` marks allocated has been handed to
    /// another file, and the bytes under this record's runlist now belong to
    /// that file.
    pub fn load_bitmap(&mut self) -> Result<Option<ClusterBitmap>> {
        let rec = match self.record(6)? {
            Some(r) => r,
            None => return Ok(None),
        };
        // $Bitmap keeps its bits in the unnamed $DATA attribute. (The
        // $BITMAP attribute type is a different thing: it appears inside
        // directories and inside $MFT itself.)
        let attr = match rec.data() {
            Some(a) => a.clone(),
            None => return Ok(None),
        };
        let cluster_count = self.boot.cluster_count;
        let needed = cluster_count.div_ceil(8);
        let stated = if attr.non_resident {
            if attr.init_size > 0 {
                attr.init_size
            } else {
                attr.data_size
            }
        } else {
            attr.value.len() as u64
        };
        let want = stated.min(needed).max(stated.min(8));
        let bytes = if attr.non_resident {
            // A $Bitmap that cannot be read whole is still evidence for the part
            // that could be read: the covered range is judged, and the rest is
            // Unknown. A short read here is recorded, not fatal.
            match self.read_vcn_runs(&attr.runs, 0, want) {
                Ok(bytes) => bytes,
                Err(_) => {
                    let available = attr.runs.iter().try_fold(0u64, |acc, run| {
                        acc.checked_add(run.clusters.saturating_mul(self.boot.cluster_size as u64))
                    });
                    let short = available.unwrap_or(0).min(want);
                    match self.read_vcn_runs(&attr.runs, 0, short) {
                        Ok(bytes) => bytes,
                        Err(_) => Vec::new(),
                    }
                }
            }
        } else {
            attr.value.clone()
        };
        Ok(Some(ClusterBitmap::from_bytes(bytes, cluster_count)))
    }
}

/// What `$Bitmap` says about one cluster.
///
/// Three states, because the format has three answers and a decoder that
/// collapses them loses the only distinction that matters to a person deciding
/// whether to recover a file: "free" is a claim about the disk, "unknown" is an
/// admission that this tool cannot make one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocState {
    /// The bit is present and set: the cluster belongs to something now.
    Allocated,
    /// The bit is present and clear: the cluster is free.
    Free,
    /// The bit is not in the bitmap, or the cluster is past the end of the
    /// volume: nothing can be said about it.
    Unknown,
}

/// One bit per cluster, bit 0 of byte 0 being cluster 0 (least significant bit
/// first, as NTFS stores it).
///
/// The bitmap is only authoritative for the clusters it actually covers. A
/// truncated `$Bitmap` is common on a damaged or partially acquired volume, and
/// reading a missing bit as "free" turns every file past the truncation into a
/// confident "content likely intact". So the type carries the volume's cluster
/// count and answers `Unknown` outside its own bytes.
pub struct ClusterBitmap {
    bits: Vec<u8>,
    /// Clusters the volume has, from the boot sector.
    clusters: u64,
}

impl ClusterBitmap {
    pub fn from_bytes(bits: Vec<u8>, volume_clusters: u64) -> Self {
        Self {
            bits,
            clusters: volume_clusters,
        }
    }

    /// Clusters this bitmap can speak for: its own bits, capped at the volume.
    pub fn covered(&self) -> u64 {
        (self.bits.len() as u64 * 8).min(self.clusters)
    }

    /// True when every cluster on the volume has a bit.
    pub fn is_complete(&self) -> bool {
        self.covered() >= self.clusters
    }

    /// What the bitmap says about one cluster.
    pub fn state(&self, cluster: u64) -> AllocState {
        if cluster >= self.clusters {
            return AllocState::Unknown;
        }
        if cluster >= self.bits.len() as u64 * 8 {
            return AllocState::Unknown;
        }
        let byte = self.bits[(cluster / 8) as usize];
        if byte & (1 << (cluster % 8)) != 0 {
            AllocState::Allocated
        } else {
            AllocState::Free
        }
    }

    /// True only for a cluster the bitmap says is allocated. An unknown cluster
    /// is not allocated, and callers that need the distinction use [`state`].
    pub fn is_allocated(&self, cluster: u64) -> bool {
        matches!(self.state(cluster), AllocState::Allocated)
    }

    /// Clusters the bitmap marks allocated, counted only inside the volume.
    pub fn allocated_count(&self) -> u64 {
        let mut count = 0u64;
        for (i, byte) in self.bits.iter().enumerate() {
            let base = i as u64 * 8;
            if base >= self.clusters {
                break;
            }
            let valid = (self.clusters - base).min(8) as u32;
            let mask = if valid >= 8 { 0xFF } else { (1u16 << valid) as u8 - 1 };
            count += (byte & mask).count_ones() as u64;
        }
        count
    }
}

/// Read `len` bytes at `offset` of a runlist-addressed stream, straight from the
/// image. Free of `self` so a caller can hold the runlist by reference while the
/// image is borrowed mutably.
///
/// A stream that the runlist does not cover to the end of the request is an
/// error. Returning the bytes that happened to be there is how a truncated
/// runlist becomes a file that looks whole: the caller hashes and writes a
/// shorter stream and reports it as the file.
fn read_stream(
    img: &mut dyn Volume,
    runs: &[DataRun],
    cluster_size: u64,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>> {
    let cs = cluster_size;
    let mut out = Vec::with_capacity(len as usize);
    let mut pos: u64 = 0;
    for run in runs {
        let run_bytes = run.clusters.checked_mul(cs).ok_or_else(|| {
            Error::Malformed(format!(
                "a run of {} clusters overflows the byte space at {cs} bytes a cluster",
                run.clusters
            ))
        })?;
        let run_start = pos;
        let run_end = pos.checked_add(run_bytes).ok_or_else(|| {
            Error::Malformed("the runlist's byte offsets overflow a u64".to_string())
        })?;
        pos = run_end;
        let lo = offset.max(run_start);
        let hi = offset.saturating_add(len).min(run_end);
        if hi <= lo {
            continue;
        }
        let want = (hi - lo) as usize;
        match run.lcn {
            Some(lcn) => {
                let abs = (lcn as u64)
                    .checked_mul(cs)
                    .and_then(|v| v.checked_add(lo - run_start))
                    .ok_or_else(|| {
                        Error::Malformed(format!(
                            "run at cluster {lcn} resolves past the end of the image"
                        ))
                    })?;
                out.extend_from_slice(&img.read_at(abs, want)?);
            }
            None => out.extend(std::iter::repeat(0u8).take(want)),
        }
    }
    if (out.len() as u64) < len {
        return Err(Error::ShortRead {
            offset,
            wanted: len as usize,
            got: out.len(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_bit_order() {
        // Byte 0 = 0b0000_0101 => clusters 0 and 2 allocated.
        let bm = ClusterBitmap::from_bytes(vec![0b0000_0101, 0b1000_0000], 16);
        assert!(bm.is_allocated(0));
        assert!(!bm.is_allocated(1));
        assert!(bm.is_allocated(2));
        assert!(bm.is_allocated(15));
        assert_eq!(bm.state(16), AllocState::Unknown, "past the volume");
        assert_eq!(bm.allocated_count(), 3);
        assert!(bm.is_complete());
    }

    #[test]
    fn a_missing_bit_is_unknown_not_free() {
        // One byte of bitmap for a 4096-cluster volume: clusters 8.. are not
        // described by it, and the answer has to say so.
        let bm = ClusterBitmap::from_bytes(vec![0x00], 4096);
        assert_eq!(bm.state(0), AllocState::Free);
        assert_eq!(bm.state(8), AllocState::Unknown);
        assert_eq!(bm.state(4095), AllocState::Unknown);
        assert_eq!(bm.covered(), 8);
        assert!(!bm.is_complete());
        assert!(!bm.is_allocated(9));
    }

    #[test]
    fn allocated_count_ignores_padding_bits() {
        // 0b1111_1111 in the second byte, but the volume has only 10 clusters,
        // so clusters 10..15 are padding and are not counted.
        let bm = ClusterBitmap::from_bytes(vec![0xFF, 0xFF], 10);
        assert_eq!(bm.allocated_count(), 10);
    }
}
