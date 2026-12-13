//! The fragmented carving fixture, checked from the public side.
//!
//! `jx-forensics-frag.img.gz` exists for the paid carver: a real JPEG written
//! across three holes with a live file between each pair, then deleted, so its
//! bytes are free but in three pieces and putting it back together means
//! crossing two gaps. Nothing in this crate carves, so this test does not test
//! stitching. What it does is hold the fixture to what it claims: three runs,
//! two allocated files in between, every cluster of the file free, and the
//! bytes at those clusters exactly the JPEG that was written. If the builder
//! ever produces a contiguous file, or a file in two pieces, the fixture stops
//! proving what the paid test says it proves and this fails first.
//!
//! The numbers a paid carver has to reproduce on this image are stated here and
//! in `tests/fixtures/README.md`: `stitched_gaps` 2, `gap_bytes` 122,880, the
//! item's size and SHA-256 equal to `frag-src/photo.jpg`, and `complete` false.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::mft::ClusterBitmap;
use jx_forensics_core::{scan_image, Image, MftReader, RecoveredRecord, ScanOptions};
use sha2::{Digest, Sha256};

const CLUSTER: u64 = 4096;
/// Each hole is 15 clusters, and the live filler between two holes is 15 too.
const HOLE_CLUSTERS: u64 = 15;
/// The two gaps the JPEG's data crosses: the live fillers p2.bin and p4.bin.
const GAPS: u32 = 2;
const GAP_BYTES: u64 = GAPS as u64 * HOLE_CLUSTERS * CLUSTER;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .canonicalize()
        .expect("fixtures directory exists")
}

struct TempImage(PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn materialise() -> (TempImage, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-frag.img.gz");
    let mut bytes = Vec::new();
    GzDecoder::new(std::fs::File::open(gz).expect("frag fixture present"))
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    // Each test gets its own file: they run in parallel in one process, and a
    // shared name meant one test's cleanup deleted the image another was
    // reading.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("jx-frag-{}-{}.img", std::process::id(), serial));
    std::fs::write(&path, &bytes).expect("temp image written");
    (TempImage(path.clone()), path)
}

fn source() -> Vec<u8> {
    std::fs::read(fixture_dir().join("frag-src").join("photo.jpg"))
        .expect("the fixture's source JPEG is committed")
}

fn photo(records: &[RecoveredRecord]) -> &RecoveredRecord {
    records
        .iter()
        .find(|r| r.name == "photo.jpg")
        .expect("photo.jpg is reported")
}

#[test]
fn the_file_is_in_three_pieces_with_a_live_file_between_each_pair() {
    let (_guard, image) = materialise();
    let mut img = Image::open(&image).expect("image opens");
    let mut reader = MftReader::open(&mut img).expect("mft opens");
    let bitmap: ClusterBitmap = reader
        .load_bitmap()
        .expect("bitmap reads")
        .expect("bitmap present");
    drop(reader);

    let report = scan_image(&image, &ScanOptions::default()).expect("scan runs");
    let record = photo(&report.records);
    assert_eq!(record.size, source().len() as u64, "every byte of the file");

    let runs = &record.data_runs;
    assert_eq!(runs.len(), 3, "three pieces, not one: {:?}", runs);
    // 39 clusters of file over three holes of 15: 15, 15 and the remaining 9.
    let file_clusters = record.size.div_ceil(CLUSTER);
    let want = [
        HOLE_CLUSTERS,
        HOLE_CLUSTERS,
        file_clusters - 2 * HOLE_CLUSTERS,
    ];
    for ((lcn, clusters), want) in runs.iter().zip(want) {
        let lcn = lcn.expect("no hole in this file") as u64;
        assert_eq!(
            *clusters, want,
            "the piece fills its hole, and the last one stops short"
        );
        for cluster in lcn..lcn + clusters {
            assert!(
                !bitmap.is_allocated(cluster),
                "cluster {cluster} of the file is free"
            );
        }
    }

    // The gap between two pieces is a live file's clusters, one hole wide.
    for pair in runs.windows(2) {
        let end = pair[0].0.expect("no hole") as u64 + pair[0].1;
        let next = pair[1].0.expect("no hole") as u64;
        assert!(next > end, "the pieces are not adjacent: {end} then {next}");
        assert_eq!(next - end, HOLE_CLUSTERS, "one hole of live data between");
        for cluster in end..next {
            assert!(
                bitmap.is_allocated(cluster),
                "cluster {cluster} in the gap belongs to a file that is still there"
            );
        }
    }
}

#[test]
fn the_bytes_at_those_clusters_are_the_file_that_was_written() {
    let (_guard, image) = materialise();
    let report = scan_image(&image, &ScanOptions::default()).expect("scan runs");
    let record = photo(&report.records);
    let want = source();

    // Join the pieces in disk order, the way a carver reading free space as one
    // stream does, and see whether that is the file.
    let mut img = Image::open(&image).expect("image opens");
    let mut joined = Vec::new();
    for (lcn, clusters) in &record.data_runs {
        let offset = lcn.expect("no hole") as u64 * CLUSTER;
        let len = clusters * CLUSTER;
        joined.extend_from_slice(&img.read_at(offset, len as usize).expect("cluster read"));
    }
    joined.truncate(want.len());

    assert_eq!(joined.len(), want.len(), "the pieces cover the file");
    assert_eq!(
        hex::encode(Sha256::digest(&joined)),
        hex::encode(Sha256::digest(&want)),
        "the joined bytes are the JPEG that was written"
    );
    assert_ne!(
        record.data_runs[0].0, record.data_runs[1].0,
        "and they did not come from one place"
    );
}

#[test]
fn the_free_engine_recovers_it_from_its_record() {
    // The record survives deletion, so this fixture is not evidence about the
    // carver: the free path reads the runlist and gets the file back. That is
    // the point of the fixture being here at all. The paid test's job is the
    // case with no record, and this test fails if the fixture ever stops
    // offering the record path a three-run file to read.
    let (_guard, image) = materialise();
    let out = std::env::temp_dir().join(format!("jx-frag-out-{}", std::process::id()));
    std::fs::create_dir_all(&out).expect("output dir");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan runs");
    let record = photo(&report.records);
    let written = Path::new(record.extracted.as_deref().expect("written out"));
    let bytes = std::fs::read(written).expect("extracted file is there");
    assert_eq!(
        bytes,
        source(),
        "the record path gets the fragmented file back"
    );
    assert_eq!(
        record.sha256.as_deref(),
        Some(hex::encode(Sha256::digest(source())).as_str()),
        "and says so in the record"
    );
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn the_numbers_a_carver_has_to_reproduce_are_what_this_image_holds() {
    // Stated as an assertion so the paid test cannot quietly disagree with the
    // fixture it reads.
    let (_guard, image) = materialise();
    let mut img = Image::open(&image).expect("image opens");
    let mut reader = MftReader::open(&mut img).expect("mft opens");
    let bitmap = reader
        .load_bitmap()
        .expect("bitmap reads")
        .expect("bitmap present");
    drop(reader);

    let report = scan_image(&image, &ScanOptions::default()).expect("scan runs");
    let record = photo(&report.records);

    let mut gaps = 0u32;
    let mut gap_bytes = 0u64;
    for pair in record.data_runs.windows(2) {
        let end = pair[0].0.expect("no hole") as u64 + pair[0].1;
        let next = pair[1].0.expect("no hole") as u64;
        if next > end {
            gaps += 1;
            gap_bytes += (next - end) * CLUSTER;
        }
    }
    assert_eq!(gaps, GAPS, "stitched_gaps a carver must report");
    assert_eq!(gap_bytes, GAP_BYTES, "gap_bytes a carver must report");
    assert!(bitmap.is_allocated(record.data_runs[0].0.expect("no hole") as u64 + HOLE_CLUSTERS));
}
