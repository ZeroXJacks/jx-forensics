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

/// Records read from the image in one go.
const BLOCK_RECORDS: u32 = 64;

impl<'a> MftReader<'a> {
    pub fn open(img: &'a mut dyn Volume) -> Result<Self> {
        let boot_raw = img.read_at(0, 512)?;
        let boot = BootSector::parse(&boot_raw)?;

        // Record 0 describes $MFT itself, so it is read from the boot
        // sector's LCN before any runlist is known.
        let raw = img.read_at(
            boot.mft_lcn * boot.cluster_size as u64,
            boot.mft_record_size as usize,
        )?;
        let rec0 = ntfs::parse_record(&raw, 0, boot.bytes_per_sector as usize)?;
        if rec0.torn {
            return Err(Error::Malformed("$MFT record 0 does not parse".into()));
        }
        let data = rec0
            .data()
            .ok_or_else(|| Error::Malformed("$MFT record 0 has no $DATA".into()))?;
        if !data.non_resident {
            return Err(Error::Malformed("$MFT $DATA is resident".into()));
        }
        let mft_bytes = data.data_size;
        let mft_runs = data.runs.clone();
        let record_count = (mft_bytes / boot.mft_record_size as u64) as u32;

        Ok(Self {
            img,
            boot,
            mft_runs,
            mft_bytes,
            record_count,
            cache: HashMap::new(),
            block: None,
            overlay: BTreeMap::new(),
        })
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
        let want = count as u64 * size;
        let bytes = if self.mft_runs.is_empty() {
            let abs = self.boot.mft_lcn * self.boot.cluster_size as u64 + block_off;
            self.img.read_at(abs, want as usize)?
        } else {
            let Self { img, mft_runs, .. } = self;
            read_stream(
                &mut **img,
                mft_runs,
                self.boot.cluster_size as u64,
                block_off,
                want,
            )?
        };
        let start = (index - first) as usize * size as usize;
        if start + size as usize > bytes.len() {
            return Ok(None);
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
        let bytes = if attr.non_resident {
            let n = if attr.init_size > 0 {
                attr.init_size
            } else {
                attr.data_size
            };
            self.read_vcn_runs(&attr.runs, 0, n)?
        } else {
            attr.value.clone()
        };
        Ok(Some(ClusterBitmap::from_bytes(bytes)))
    }
}

/// One bit per cluster, bit 0 of byte 0 being cluster 0 (least significant bit
/// first, as NTFS stores it).
pub struct ClusterBitmap {
    bits: Vec<u8>,
    clusters: u64,
}

impl ClusterBitmap {
    pub fn from_bytes(bits: Vec<u8>) -> Self {
        let clusters = bits.len() as u64 * 8;
        Self { bits, clusters }
    }

    pub fn is_allocated(&self, cluster: u64) -> bool {
        if cluster >= self.clusters {
            return false;
        }
        let byte = self.bits[(cluster / 8) as usize];
        byte & (1 << (cluster % 8)) != 0
    }

    pub fn allocated_count(&self) -> u64 {
        self.bits.iter().map(|b| b.count_ones() as u64).sum()
    }
}

/// Read `len` bytes at `offset` of a runlist-addressed stream, straight from the
/// image. Free of `self` so a caller can hold the runlist by reference while the
/// image is borrowed mutably.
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
        let run_start = pos;
        let run_end = pos + run.clusters * cs;
        pos = run_end;
        let lo = offset.max(run_start);
        let hi = (offset + len).min(run_end);
        if hi <= lo {
            continue;
        }
        let want = (hi - lo) as usize;
        match run.lcn {
            Some(lcn) => {
                let abs = lcn as u64 * cs + (lo - run_start);
                out.extend_from_slice(&img.read_at(abs, want)?);
            }
            None => out.extend(std::iter::repeat(0u8).take(want)),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_bit_order() {
        // Byte 0 = 0b0000_0101 => clusters 0 and 2 allocated.
        let bm = ClusterBitmap::from_bytes(vec![0b0000_0101, 0b1000_0000]);
        assert!(bm.is_allocated(0));
        assert!(!bm.is_allocated(1));
        assert!(bm.is_allocated(2));
        assert!(bm.is_allocated(15));
        assert!(!bm.is_allocated(16));
        assert_eq!(bm.allocated_count(), 3);
    }
}
