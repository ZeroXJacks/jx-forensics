//! Verdict correctness on damaged volumes, with the images built in the test.
//!
//! Every case here is one of the failures a review found by running the binary
//! on damaged images: a volume whose `$Bitmap` reads back as zeros, a runlist
//! that does not cover the file, a stream whose valid-data length is zero, a
//! run length that would hang the scan, two deleted records claiming the same
//! clusters, and a torn record. Each one is a test that failed before the fix
//! and stays in the suite afterwards.
//!
//! The images are constructed here in Rust rather than by a shell script, so the
//! suite needs no mkntfs, no ntfs-3g and no Python: a 64-cluster NTFS volume
//! with a real boot sector, a real `$MFT`, a real `$Bitmap` and records written
//! by hand.

use std::path::PathBuf;

use jx_forensics_core::{scan_image, RecoveredRecord, RecoveryState, ScanOptions};

const SECTOR: usize = 512;
const CLUSTER: usize = 4096;
const RECORD: usize = 1024;
const CLUSTERS: u64 = 64;
const MFT_LCN: u64 = 4;
/// Records the `$MFT` runlist covers: 8 clusters of 4 KiB is 32 records.
const MFT_RECORDS: u32 = 32;

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

/// A resident attribute with an optional name.
fn resident(atype: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let name_off = 0x18usize;
    let val_off = name_off + name.len() * 2;
    let total = align8(val_off + value.len());
    let mut a = vec![0u8; total];
    put_u32(&mut a, 0, atype);
    put_u32(&mut a, 4, total as u32);
    a[8] = 0;
    a[9] = name.len() as u8;
    put_u16(&mut a, 10, name_off as u16);
    put_u32(&mut a, 16, value.len() as u32);
    put_u16(&mut a, 20, val_off as u16);
    for (i, unit) in name.encode_utf16().enumerate() {
        put_u16(&mut a, name_off + i * 2, unit);
    }
    a[val_off..val_off + value.len()].copy_from_slice(value);
    a
}

/// A non-resident attribute: a runlist, and the three sizes the format carries.
fn non_resident(runs: &[u8], alloc: u64, data: u64, init: u64) -> Vec<u8> {
    let run_off = 0x40usize;
    let total = align8(run_off + runs.len());
    let mut a = vec![0u8; total];
    put_u32(&mut a, 0, 0x80);
    put_u32(&mut a, 4, total as u32);
    a[8] = 1;
    put_u16(&mut a, 32, run_off as u16);
    put_u64(&mut a, 40, alloc);
    put_u64(&mut a, 48, data);
    put_u64(&mut a, 56, init);
    a[run_off..run_off + runs.len()].copy_from_slice(runs);
    a
}

/// An `$ATTRIBUTE_LIST` value with one entry per (type, lowest VCN, record, id).
fn attribute_list(entries: &[(u32, u64, u32, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (atype, lowest_vcn, record, attr_id) in entries {
        let at = out.len();
        out.resize(at + 0x1A, 0);
        out[at..at + 4].copy_from_slice(&atype.to_le_bytes());
        out[at + 4..at + 6].copy_from_slice(&0x1Au16.to_le_bytes());
        out[at + 8..at + 16].copy_from_slice(&lowest_vcn.to_le_bytes());
        let file_ref = (1u64 << 48) | u64::from(*record);
        out[at + 16..at + 24].copy_from_slice(&file_ref.to_le_bytes());
        out[at + 24..at + 26].copy_from_slice(&attr_id.to_le_bytes());
    }
    out
}

/// A non-resident attribute whose runs begin at `lowest_vcn`, which is how a
/// stream too large for one attribute is described in pieces.
fn non_resident_at_vcn(runs: &[u8], alloc: u64, data: u64, init: u64, lowest_vcn: u64) -> Vec<u8> {
    let mut a = non_resident(runs, alloc, data, init);
    put_u64(&mut a, 0x10, lowest_vcn);
    a
}

fn file_name(parent: u64, name: &str, size: u64) -> Vec<u8> {
    let mut v = vec![0u8; 0x42 + name.len() * 2];
    put_u64(&mut v, 0, parent);
    put_u64(&mut v, 0x28, size);
    put_u64(&mut v, 0x30, size);
    v[0x40] = name.len() as u8;
    v[0x41] = 1; // Win32 namespace
    for (i, unit) in name.encode_utf16().enumerate() {
        put_u16(&mut v, 0x42 + i * 2, unit);
    }
    v
}

/// One MFT record with the given attributes.
fn record(sequence: u16, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut rec = vec![0u8; RECORD];
    rec[0..4].copy_from_slice(b"FILE");
    put_u16(&mut rec, 4, 0x30); // update sequence array at 0x30
    put_u16(&mut rec, 6, (1 + RECORD / SECTOR) as u16);
    put_u16(&mut rec, 0x10, sequence);
    put_u16(&mut rec, 0x12, 1);
    put_u16(&mut rec, 0x14, 0x38); // first attribute
    put_u16(&mut rec, 0x16, flags);
    put_u16(&mut rec, 0x30, 0xAAAA);
    let mut at = 0x38usize;
    for attr in attrs {
        rec[at..at + attr.len()].copy_from_slice(attr);
        at += attr.len();
    }
    put_u32(&mut rec, at, 0xFFFF_FFFF);
    at += 8;
    put_u32(&mut rec, 0x18, at as u32); // used size
    put_u32(&mut rec, 0x1C, RECORD as u32);
    // The update sequence numbers sit in the last two bytes of every sector.
    for i in 1..=(RECORD / SECTOR) {
        rec[i * SECTOR - 2] = 0xAA;
        rec[i * SECTOR - 1] = 0xAA;
    }
    rec
}

/// A volume with `$MFT`, `$Bitmap` and a root directory, ready for records.
struct Volume {
    bytes: Vec<u8>,
    next_record: u32,
    /// Where `$MFT` sits: `move_mft_to` changes it, and every later record goes
    /// where the table actually is.
    mft_lcn: u64,
}

impl Volume {
    fn new() -> Self {
        let mut bytes = vec![0u8; (CLUSTERS as usize) * CLUSTER];
        // Boot sector.
        bytes[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        bytes[3..11].copy_from_slice(b"NTFS    ");
        put_u16(&mut bytes, 0x0B, SECTOR as u16);
        bytes[0x0D] = (CLUSTER / SECTOR) as u8;
        put_u64(&mut bytes, 0x28, CLUSTERS * (CLUSTER as u64 / SECTOR as u64));
        put_u64(&mut bytes, 0x30, MFT_LCN);
        put_u64(&mut bytes, 0x38, 16);
        bytes[0x40] = 0xF6; // 2^-10 clusters per record = 1024 bytes
        put_u64(&mut bytes, 0x48, 0x1234_5678_9ABC_DEF0);

        let mut v = Self {
            bytes,
            next_record: 24,
            mft_lcn: MFT_LCN,
        };
        // $MFT: one run covering clusters 4..12 (32 records).
        let mft_runs = [0x11u8, 0x08, 0x04, 0x00];
        let mft_size = (MFT_RECORDS as u64) * RECORD as u64;
        let rec0 = record(
            1,
            0x0001,
            &[
                resident(0x10, "", &[0u8; 48]),
                non_resident(&mft_runs, mft_size, mft_size, mft_size),
            ],
        );
        v.put_record(0, &rec0);

        // $Bitmap: one run of one cluster at LCN 20, 8 bytes = 64 clusters.
        let bm_runs = [0x11u8, 0x01, 0x14, 0x00];
        let rec6 = record(
            1,
            0x0001,
            &[non_resident(&bm_runs, 8, 8, 8)],
        );
        v.put_record(6, &rec6);

        // $ROOT: a directory record, in use.
        let rec5 = record(
            1,
            0x0003,
            &[
                resident(0x10, "", &[0u8; 48]),
                resident(0x30, "", &file_name(5, ".", 0)),
            ],
        );
        v.put_record(5, &rec5);
        v
    }

    fn put_record(&mut self, index: u32, rec: &[u8]) {
        let at = (self.mft_lcn as usize) * CLUSTER + index as usize * RECORD;
        self.bytes[at..at + rec.len()].copy_from_slice(rec);
    }

    fn record_slot(&mut self) -> u32 {
        let index = self.next_record;
        self.next_record += 1;
        index
    }

    /// Mark clusters allocated in `$Bitmap` (bit set = allocated).
    fn mark_allocated(&mut self, from: u64, to: u64) {
        let base = 20 * CLUSTER;
        for cluster in from..to {
            let byte = base + (cluster / 8) as usize;
            self.bytes[byte] |= 1 << (cluster % 8);
        }
    }

    /// Shrink $Bitmap to `bytes` bytes, so the clusters past it are unknown.
    fn shrink_bitmap(&mut self, bytes: u64) {
        let rec = record(
            1,
            0x0001,
            &[non_resident(&[0x11, 0x01, 0x14, 0x00], bytes, bytes, bytes)],
        );
        self.put_record(6, &rec);
    }

    /// Remove the `$Bitmap` record entirely: the volume has no allocation map.
    fn drop_bitmap_record(&mut self) {
        let zeros = vec![0u8; RECORD];
        self.put_record(6, &zeros);
    }

    /// A deleted file whose stream is NTFS-compressed.
    fn compressed_file(&mut self, name: &str, lcn: i64, clusters: u64, data: u64) -> u32 {
        let index = self.record_slot();
        let runs = vec![0x11u8, clusters as u8, lcn as u8, 0x00];
        let mut attr = non_resident(&runs, data, data, data);
        // Non-resident flags at 0x0C: 0x0001 is "compressed".
        put_u16(&mut attr, 12, 0x0001);
        // Compression unit size at 0x22: 4 means 16 clusters.
        put_u16(&mut attr, 34, 4);
        let rec = record(
            1,
            0x0000,
            &[
                resident(0x10, "", &[0u8; 48]),
                resident(0x30, "", &file_name(5, name, data)),
                attr,
            ],
        );
        self.put_record(index, &rec);
        index
    }

    /// Put a copy of record 0 at the `$MFTMirr` cluster, then destroy the
    /// primary copy: what a damaged first cluster looks like on a real volume.
    fn damage_primary_record_zero(&mut self) {
        let mft_clusters = (MFT_RECORDS as u64 * RECORD as u64) / CLUSTER as u64;
        let from = self.mft_lcn as usize * CLUSTER;
        let mirror_lcn = u64::from_le_bytes(self.bytes[0x38..0x40].try_into().unwrap());
        let to = mirror_lcn as usize * CLUSTER;
        let copy = self.bytes[from..from + RECORD].to_vec();
        self.bytes[to..to + RECORD].copy_from_slice(&copy);
        // Only record 0's own slot: the rest of the table is what the mirror
        // is meant to let the scan keep reading.
        let _ = mft_clusters;
        for b in &mut self.bytes[from..from + RECORD] {
            *b = 0;
        }
    }

    fn zero_bitmap(&mut self) {
        let base = 20 * CLUSTER;
        for b in &mut self.bytes[base..base + 8] {
            *b = 0;
        }
    }

    /// Write a deleted file record: a name, and a non-resident stream.
    fn deleted_file(&mut self, name: &str, lcn: i64, clusters: u64, data: u64, init: u64) -> u32 {
        let index = self.record_slot();
        // One run: length field one byte (when it fits), offset field one byte.
        let mut runs = Vec::new();
        if clusters < 0x100 && (0..=0xFF).contains(&lcn) {
            runs.push(0x11);
            runs.push(clusters as u8);
            runs.push(lcn as u8);
            runs.push(0);
        } else {
            runs.push(0x21);
            runs.push(clusters as u8);
            runs.push((lcn & 0xFF) as u8);
            runs.push(0x00);
        }
        let rec = record(
            1,
            0x0000, // deleted
            &[
                resident(0x10, "", &[0u8; 48]),
                resident(0x30, "", &file_name(5, name, data)),
                non_resident(&runs, data, data, init),
            ],
        );
        self.put_record(index, &rec);
        index
    }

    /// Write a record whose bytes are supplied whole, for the damaged cases.
    fn put_raw(&mut self, index: u32, rec: &[u8]) {
        self.put_record(index, rec);
    }

    /// Move the whole `$MFT` to `lcn`, so the image can be cut short after it.
    fn move_mft_to(&mut self, lcn: u64) {
        let mft_clusters = (MFT_RECORDS as u64 * RECORD as u64) / CLUSTER as u64;
        let from = MFT_LCN as usize * CLUSTER;
        let to = lcn as usize * CLUSTER;
        let len = mft_clusters as usize * CLUSTER;
        let copy = self.bytes[from..from + len].to_vec();
        for b in &mut self.bytes[from..from + len] {
            *b = 0;
        }
        self.bytes[to..to + len].copy_from_slice(&copy);
        put_u64(&mut self.bytes, 0x30, lcn);
        self.mft_lcn = lcn;
        // Record 0's runlist is where the reader learns where the table is, so
        // it has to name the new place too.
        let mft_size = MFT_RECORDS as u64 * RECORD as u64;
        let rec0 = record(
            1,
            0x0001,
            &[
                resident(0x10, "", &[0u8; 48]),
                non_resident(
                    &[0x11, mft_clusters as u8, lcn as u8, 0x00],
                    mft_size,
                    mft_size,
                    mft_size,
                ),
            ],
        );
        self.bytes[to..to + rec0.len()].copy_from_slice(&rec0);
    }

    fn write(&self, path: &PathBuf) {
        std::fs::write(path, &self.bytes).expect("image written");
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "jx-damaged-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn scan(volume: &Volume, scratch: &Scratch, extract: bool) -> Vec<RecoveredRecord> {
    let image = scratch.0.join("image.img");
    volume.write(&image);
    let opts = ScanOptions {
        extract_dir: if extract {
            Some(scratch.0.join("out"))
        } else {
            None
        },
        ..ScanOptions::default()
    };
    scan_image(&image, &opts)
        .expect("the scan completes")
        .records
}

fn find<'a>(records: &'a [RecoveredRecord], name: &str) -> &'a RecoveredRecord {
    records
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("{name} is in the report: {:?}", names(records)))
}

fn names(records: &[RecoveredRecord]) -> Vec<String> {
    records.iter().map(|r| r.name.clone()).collect()
}

// ---- 1. a zeroed $Bitmap is not evidence that everything survived ----------

#[test]
fn a_zeroed_bitmap_does_not_make_a_file_whose_clusters_a_live_file_owns_intact() {
    let mut v = Volume::new();
    // A live file (record 30, in use) owns clusters 30..34.
    let live = record(
        1,
        0x0001,
        &[
            resident(0x10, "", &[0u8; 48]),
            resident(0x30, "", &file_name(5, "live.bin", 16384)),
            non_resident(&[0x11, 0x04, 0x1E, 0x00], 16384, 16384, 16384),
        ],
    );
    v.put_raw(30, &live);
    // A deleted file that used the same clusters before it was deleted.
    v.deleted_file("gone.bin", 30, 4, 16384, 16384);
    // ddrescue-style damage: the bitmap reads back as zeros.
    v.zero_bitmap();

    let s = scratch("zeroed-bitmap");
    let records = scan(&v, &s, false);
    let gone = find(&records, "gone.bin");

    assert_ne!(
        gone.state,
        RecoveryState::Intact,
        "a live file owns these clusters; the bitmap says nothing because it is zeroed"
    );
    assert!(
        gone.confidence < 1.0,
        "confidence {} claims certainty about bytes nothing verified",
        gone.confidence
    );
    assert!(
        gone.notes.iter().any(|n| n.contains("live MFT record") || n.contains("live file")),
        "the record says why: {:?}",
        gone.notes
    );
}

// ---- 4. two deleted records cannot both be intact on one set of clusters -----

#[test]
fn two_deleted_records_on_the_same_clusters_are_not_both_intact() {
    let mut v = Volume::new();
    v.deleted_file("first.bin", 40, 4, 16384, 16384);
    v.deleted_file("second.bin", 40, 4, 16384, 16384);

    let s = scratch("same-clusters");
    let records = scan(&v, &s, false);
    let first = find(&records, "first.bin");
    let second = find(&records, "second.bin");

    assert!(
        !(first.state == RecoveryState::Intact && second.state == RecoveryState::Intact),
        "both records claim clusters 40..44 and both were called intact"
    );
    assert!(
        first.state == RecoveryState::Unknown || second.state == RecoveryState::Unknown,
        "at least one of them has to say it cannot be told apart: {:?} / {:?}",
        first.state,
        second.state
    );
}

// ---- 5. a runlist that does not cover the file is not intact ---------------

#[test]
fn a_runlist_shorter_than_the_file_is_not_intact_and_is_not_extracted_whole() {
    let mut v = Volume::new();
    // 4 clusters of runs but a 40 KiB file: the extent does not reach the size.
    v.deleted_file("short.bin", 44, 4, 40960, 40960);

    let s = scratch("short-runlist");
    let records = scan(&v, &s, true);
    let rec = find(&records, "short.bin");

    assert_ne!(rec.state, RecoveryState::Intact, "the runs cover 16 KiB of a 40 KiB file");
    assert!(
        rec.extracted.is_none(),
        "a file the extent does not cover must not be written as if it were whole: {:?}",
        rec.extracted
    );
    assert!(
        rec.notes.iter().any(|n| n.contains("cover") || n.contains("short")),
        "the record says the extent is short: {:?}",
        rec.notes
    );
}

// ---- 6. a zero valid-data length means zeros, not the old cluster contents --

#[test]
fn a_stream_with_no_valid_data_is_written_as_zeros() {
    let mut v = Volume::new();
    // Clusters 48..52 hold recognisable old bytes.
    let at = 48 * CLUSTER;
    for i in 0..(4 * CLUSTER) {
        v.bytes[at + i] = 0x5A;
    }
    // init_size = 0: NTFS says none of the stream was ever written.
    v.deleted_file("unwritten.bin", 48, 4, 16384, 0);

    let s = scratch("init-zero");
    let records = scan(&v, &s, true);
    let rec = find(&records, "unwritten.bin");

    let path = rec
        .extracted
        .as_ref()
        .unwrap_or_else(|| panic!("the record was extracted: {:?}", rec.notes));
    let bytes = std::fs::read(path).expect("extracted file");
    assert_eq!(bytes.len(), 16384, "the file's size is its data size");
    assert!(
        bytes.iter().all(|b| *b == 0),
        "a stream with no valid data is zeros, not the clusters' old contents"
    );
}

// ---- 9. a huge run length must not hang or be believed ---------------------

#[test]
fn an_impossible_run_length_is_refused_quickly() {
    let mut v = Volume::new();
    let index = v.record_slot();
    // Length field eight bytes: 2^40 clusters, far past a 64-cluster volume.
    let mut runs = vec![0x19u8]; // len width 1, offset width 1? no: 0x19 = off 1, len 9
    runs.clear();
    runs.push(0x81); // len 1 byte, offset 8 bytes
    runs.push(0x04);
    runs.extend_from_slice(&[0x28, 0, 0, 0, 0, 0, 0, 0]); // LCN 40
    runs.push(0);
    let huge = {
        // A run of 2^40 clusters: eight length bytes.
        let mut r = vec![0x88u8];
        r.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]);
        r.extend_from_slice(&[0x28, 0, 0, 0, 0, 0, 0, 0]);
        r.push(0);
        r
    };
    let rec = record(
        1,
        0x0000,
        &[
            resident(0x10, "", &[0u8; 48]),
            resident(0x30, "", &file_name(5, "huge.bin", 1 << 40)),
            non_resident(&huge, 1 << 40, 1 << 40, 1 << 40),
        ],
    );
    v.put_raw(index, &rec);

    let s = scratch("huge-run");
    let started = std::time::Instant::now();
    let records = scan(&v, &s, false);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "the scan took {elapsed:?}: a run past the volume is not a run to walk"
    );
    let rec = find(&records, "huge.bin");
    assert_ne!(rec.state, RecoveryState::Intact);
    assert!(
        rec.notes.iter().any(|n| n.contains("volume") || n.contains("past")),
        "the record says the run is impossible: {:?}",
        rec.notes
    );
}

// ---- 12. a torn record is reported, not silently dropped -------------------

#[test]
fn a_torn_record_is_reported_rather_than_hidden() {
    let mut v = Volume::new();
    let index = v.deleted_file("torn.bin", 52, 2, 8192, 8192);
    // Corrupt one sector's update sequence number, as a half-written record looks.
    let at = (MFT_LCN as usize) * CLUSTER + index as usize * RECORD;
    v.bytes[at + SECTOR - 2] = 0x00;

    let s = scratch("torn");
    let records = scan(&v, &s, false);
    let rec = find(&records, "torn.bin");
    assert_eq!(rec.state, RecoveryState::Unknown);
    assert!(
        rec.notes.iter().any(|n| n.contains("torn") || n.contains("update sequence")),
        "the record says it is torn: {:?}",
        rec.notes
    );
}

#[test]
fn debug_record_zero_parses() {
    let v = Volume::new();
    let at = (MFT_LCN as usize) * CLUSTER;
    let raw = &v.bytes[at..at + RECORD];
    eprintln!("hdr {:02x?}", &raw[0..8]);
    eprintln!("usa {:02x?}", &raw[0x30..0x38]);
    eprintln!("tail1 {:02x?}", &raw[510..512]);
    eprintln!("tail2 {:02x?}", &raw[1022..1024]);
    match jx_forensics_core::ntfs::parse_record(raw, 0, SECTOR) {
        Ok(rec) => {
            eprintln!("torn={} parse_error={:?} attrs={} data={}", rec.torn, rec.parse_error, rec.attrs.len(), rec.data().is_some());
            for a in &rec.attrs {
                eprintln!("  attr {:#x} runs={} value={}", a.atype, a.runs.len(), a.value.len());
            }
        }
        Err(e) => eprintln!("err: {e}"),
    }
}

// ---- 3. a refusal must not leave half a file on disk -----------------------

#[test]
fn a_refusal_leaves_nothing_on_disk() {
    let mut v = Volume::new();
    // The bitmap covers 8 clusters; this file starts at cluster 7, so its second
    // cluster is outside what the map can speak for.
    v.shrink_bitmap(1);
    v.deleted_file("straddle.bin", 7, 2, 8192, 8192);

    let s = scratch("refusal-leaves-nothing");
    let records = scan(&v, &s, true);
    let rec = find(&records, "straddle.bin");

    assert_ne!(rec.state, RecoveryState::Intact, "half the file is unjudged");
    assert!(rec.extracted.is_none(), "no file is reported: {:?}", rec.extracted);
    let out = s.0.join("out");
    let left: Vec<_> = std::fs::read_dir(&out)
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    if !left.is_empty() {
        for p in &left {
            println!("LEFT {:?} len={:?}", p, std::fs::metadata(p).map(|m| m.len()));
        }
        println!("REC name={} state={:?} extracted={:?} notes={:?}", rec.name, rec.state, rec.extracted, rec.notes);
    }
    assert!(left.is_empty(), "a refusal left these behind: {left:?}");
}

// ---- 10. one unreadable record does not end the scan -----------------------

#[test]
fn a_truncated_image_reports_what_it_could_not_read() {
    let mut v = Volume::new();
    // The $MFT moves to the end of the volume, so cutting the image short takes
    // the last records with it and leaves $Bitmap readable.
    v.move_mft_to(56);
    v.deleted_file("kept.bin", 8, 1, 4096, 4096); // record 24
    v.deleted_file("lost.bin", 9, 1, 4096, 4096); // record 25

    let s = scratch("truncated-image");
    let image = s.0.join("image.img");
    v.write(&image);
    // Keep records 0..26, drop the rest of the table.
    let keep = (56 * CLUSTER + 26 * RECORD) as u64;
    let f = std::fs::OpenOptions::new().write(true).open(&image).expect("open");
    f.set_len(keep).expect("truncated");
    drop(f);

    let report = jx_forensics_core::scan_image(&image, &ScanOptions::default())
        .expect("a cut image is a report, not a failed scan");

    assert!(
        !report.unreadable.is_empty(),
        "the records the image could not return are reported"
    );
    assert!(
        report.unreadable.iter().all(|u| u.mft_record >= 26),
        "only the records past the cut are unreadable: {:?}",
        report.unreadable.iter().map(|u| u.mft_record).collect::<Vec<_>>()
    );
    let seen = names(&report.records);
    assert!(seen.contains(&"kept.bin".to_string()), "records before the cut are still reported: {seen:?}");
    assert!(seen.contains(&"lost.bin".to_string()), "records before the cut are still reported: {seen:?}");

    // The gap has to reach the places a consumer reads, not only the report
    // object: one JSONL line per unreadable record, under its own key so it is
    // never mistaken for a recovered record.
    let jsonl = report.to_jsonl();
    let gap_lines: Vec<&str> = jsonl.lines().filter(|l| l.starts_with("{\"unreadable\":")).collect();
    assert_eq!(
        gap_lines.len(),
        report.unreadable.len(),
        "every unreadable record has a line: {jsonl}"
    );
    assert!(
        gap_lines[0].contains("\"mft_record\":26"),
        "the line names the record: {}",
        gap_lines[0]
    );
    assert_eq!(
        jsonl.lines().count() - gap_lines.len(),
        report.records.len(),
        "record lines and records agree"
    );
}

// ---- 2. a partial file keeps its offsets, its name says partial ------------

#[test]
fn a_partial_file_keeps_true_offsets_and_is_named_partial() {
    let mut v = Volume::new();
    // Four clusters; the second one now belongs to another file. They sit clear
    // of the $MFT and the $Bitmap, so writing them damages nothing.
    v.mark_allocated(31, 32);
    v.deleted_file("gappy.bin", 30, 4, 4 * 4096, 4 * 4096);
    // The bytes that are still the file's, written into the volume.
    for (cluster, byte) in [(30u64, 0xAAu8), (32, 0xCC), (33, 0xDD)] {
        let at = cluster as usize * CLUSTER;
        for b in &mut v.bytes[at..at + CLUSTER] {
            *b = byte;
        }
    }

    let s = scratch("partial-offsets");
    let records = scan(&v, &s, true);
    let rec = find(&records, "gappy.bin");

    assert_eq!(rec.state, RecoveryState::Partial, "a gap is partial, not intact");
    let path = rec
        .extracted
        .as_ref()
        .unwrap_or_else(|| panic!("a partial file is still written: {:?}", rec.notes));
    assert!(
        path.ends_with("gappy.bin.partial"),
        "the name says the file has a hole: {path}"
    );
    assert!(
        rec.sha256.is_none(),
        "a file with substituted zeros carries no hash of the deleted file"
    );
    let bytes = std::fs::read(path).expect("read back");
    assert_eq!(bytes.len(), 4 * 4096, "the file keeps the size the record states");
    assert!(bytes[..4096].iter().all(|b| *b == 0xAA), "first cluster is the file's");
    assert!(
        bytes[4096..8192].iter().all(|b| *b == 0),
        "the taken cluster is zeros, not the next cluster's bytes shifted down"
    );
    assert!(bytes[8192..12288].iter().all(|b| *b == 0xCC), "third cluster is at its own offset");
    assert!(bytes[12288..].iter().all(|b| *b == 0xDD), "fourth cluster is at its own offset");
}

// ---- 7. a compressed stream is not decoded without an allocation map -------

#[test]
fn a_compressed_stream_with_no_bitmap_is_refused() {
    let mut v = Volume::new();
    v.compressed_file("packed.bin", 8, 1, 4096);
    v.drop_bitmap_record();

    let s = scratch("compressed-no-bitmap");
    let records = scan(&v, &s, true);
    let rec = find(&records, "packed.bin");

    assert_eq!(rec.state, RecoveryState::Refused, "the unit is not judged, so not decoded");
    assert!(rec.extracted.is_none(), "nothing is written: {:?}", rec.extracted);
    let refused = rec.extract_refused.clone().unwrap_or_default();
    assert!(
        refused.contains("$Bitmap"),
        "the refusal says what is missing: {refused}"
    );
    let out = s.0.join("out");
    let left: Vec<_> = std::fs::read_dir(&out)
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "a refusal leaves nothing behind: {left:?}");
}

// ---- structural: the report names the bytes it came from -------------------

#[test]
fn the_report_carries_the_source_image_hash() {
    use sha2::{Digest, Sha256};
    let mut v = Volume::new();
    v.deleted_file("hashed.bin", 30, 1, 4096, 4096);
    let s = scratch("source-hash");
    let image = s.0.join("image.img");
    v.write(&image);

    let report = jx_forensics_core::scan_image(&image, &ScanOptions::default())
        .expect("the scan completes");
    let bytes = std::fs::read(&image).expect("image");
    let want = format!("{:x}", Sha256::digest(&bytes));
    assert_eq!(
        report.source_sha256.as_deref(),
        Some(want.as_str()),
        "the report carries the SHA-256 of the file it read"
    );
    assert!(report.source_hash_skipped.is_none());

    v.mark_allocated(40, 41);
    let other = s.0.join("other.img");
    v.write(&other);
    let other_report = jx_forensics_core::scan_image(&other, &ScanOptions::default())
        .expect("the scan completes");
    assert_ne!(other_report.source_sha256, report.source_sha256);
}

// ---- structural: $MFTMirr is the fallback for a damaged record 0 -----------

#[test]
fn a_damaged_record_zero_falls_back_to_the_mft_mirror() {
    let mut v = Volume::new();
    v.deleted_file("after.bin", 30, 1, 4096, 4096);
    v.damage_primary_record_zero();

    let s = scratch("mft-mirror");
    let image = s.0.join("image.img");
    v.write(&image);
    let report = jx_forensics_core::scan_image(&image, &ScanOptions::default())
        .expect("a damaged record 0 is not the end of the scan");
    assert_eq!(
        report.volume.mft_source, "mirror",
        "the report says the table came from the mirror"
    );
    assert_eq!(report.volume.mft_records, MFT_RECORDS, "the table is the same size");
    assert!(
        names(&report.records).contains(&"after.bin".to_string()),
        "records are still found: {:?}",
        names(&report.records)
    );
}

// ---- structural: $DATA that lives in an extension record -------------------

#[test]
fn a_record_whose_data_lives_in_an_extension_record_is_read() {
    let mut v = Volume::new();
    let ext_index = 25u32;
    let ext = record(
        1,
        0x0000,
        &[non_resident(&[0x11, 0x02, 30, 0x00], 8192, 8192, 8192)],
    );
    v.put_raw(ext_index, &ext);
    let list = attribute_list(&[(0x80, 0, ext_index, 0)]);
    let base = record(
        1,
        0x0000,
        &[
            resident(0x10, "", &[0u8; 48]),
            resident(0x30, "", &file_name(5, "extended.bin", 8192)),
            resident(0x20, "", &list),
        ],
    );
    v.put_raw(24, &base);
    for (cluster, byte) in [(30u64, 0x5Au8), (31, 0xA5)] {
        let at = cluster as usize * CLUSTER;
        for b in &mut v.bytes[at..at + CLUSTER] {
            *b = byte;
        }
    }

    let s = scratch("attribute-list");
    let records = scan(&v, &s, true);
    let rec = find(&records, "extended.bin");

    assert_eq!(rec.size, 8192, "the size comes from the extension record");
    assert_eq!(rec.data_runs, vec![(Some(30), 2)], "the runs come from the extension record");
    assert!(
        rec.notes.iter().any(|n| n.contains("$ATTRIBUTE_LIST")),
        "the report says the data came from an extension record: {:?}",
        rec.notes
    );
    let path = rec
        .extracted
        .as_ref()
        .unwrap_or_else(|| panic!("the file is written: {:?}", rec.notes));
    let bytes = std::fs::read(path).expect("read back");
    assert_eq!(bytes.len(), 8192);
    assert!(bytes[..4096].iter().all(|b| *b == 0x5A));
    assert!(bytes[4096..].iter().all(|b| *b == 0xA5));
}

// ---- structural: a stream that begins at a nonzero VCN ---------------------

#[test]
fn a_stream_that_begins_at_a_nonzero_vcn_is_not_written_at_offset_zero() {
    let mut v = Volume::new();
    let rec = record(
        1,
        0x0000,
        &[
            resident(0x10, "", &[0u8; 48]),
            resident(0x30, "", &file_name(5, "tail.bin", 16384)),
            non_resident_at_vcn(&[0x11, 0x02, 30, 0x00], 16384, 16384, 16384, 2),
        ],
    );
    v.put_raw(24, &rec);

    let s = scratch("starting-vcn");
    let records = scan(&v, &s, true);
    let got = find(&records, "tail.bin");

    assert_ne!(
        got.state,
        RecoveryState::Intact,
        "a tail is not the whole file: {:?}",
        got.verdict
    );
    assert!(got.extracted.is_none(), "nothing is written at offset zero");
    assert!(
        got.notes.iter().any(|n| n.contains("VCN 2")),
        "the report names the starting VCN: {:?}",
        got.notes
    );
    let out = s.0.join("out");
    let left: Vec<_> = std::fs::read_dir(&out)
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "nothing is left behind: {left:?}");
}

// ---- structural: the confidence number names its parts ---------------------

#[test]
fn the_confidence_number_names_its_parts() {
    let mut v = Volume::new();
    v.deleted_file("parts.bin", 30, 1, 4096, 4096);
    let s = scratch("confidence-parts");
    let records = scan(&v, &s, false);
    let rec = find(&records, "parts.bin");

    let p = rec.confidence_parts;
    assert_eq!(p.record, 0.20, "the record part is the parsed-record share");
    assert!(
        p.total() >= rec.confidence,
        "the number is the sum of its parts, minus any evidence against the file: parts {} vs confidence {}",
        p.total(),
        rec.confidence
    );
    assert!(
        rec.confidence <= 0.85,
        "no record reaches certainty without a content hash: {}",
        rec.confidence
    );
    assert!(
        p.allocation > 0.0,
        "the allocation share is named and non-zero for free clusters"
    );
}
