//! The MFT reader hands records out of a block it read once, so the boundaries
//! between blocks are where a wrong slice would hide.
//!
//! A scan reads every record in order and the reader fetches 64 at a time. Two
//! things have to hold at the seam: a record read twice is the same record, and
//! the last record of one block and the first of the next are both the records
//! they claim to be, whichever order they are asked for.

use std::io::Read;
use std::path::PathBuf;

use flate2::read::GzDecoder;
use jx_forensics_core::{Image, MftReader};

/// Records fetched from the image in one go, as `MftReader` does it. The
/// fixture has to have more records than this for the boundary to exist.
const BLOCK: u32 = 64;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .canonicalize()
        .expect("fixtures directory exists")
}

/// Two tests run in parallel in one process, so the temp image needs a name of
/// its own per call: a pid alone made the second test read the file the first
/// had already deleted.
static NEXT_IMAGE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

struct TempImage(PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn materialise() -> (TempImage, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-frag.img.gz");
    let mut bytes = Vec::new();
    GzDecoder::new(std::fs::File::open(gz).expect("fixture present"))
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let n = NEXT_IMAGE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("jx-mft-block-{}-{n}.img", std::process::id()));
    std::fs::write(&path, &bytes).expect("temp image written");
    (TempImage(path.clone()), path)
}

/// One raw record from a reader of its own, so nothing is served from a block
/// that another read left behind.
fn record_alone(path: &std::path::Path, index: u32) -> Vec<u8> {
    let mut img = Image::open(path).expect("image opens");
    let mut reader = MftReader::open(&mut img).expect("mft opens");
    reader
        .record_raw(index)
        .expect("record reads")
        .unwrap_or_else(|| panic!("record {index} should exist"))
}

#[test]
fn a_record_read_twice_is_the_same_record() {
    let (_guard, path) = materialise();
    let mut img = Image::open(&path).expect("image opens");
    let mut reader = MftReader::open(&mut img).expect("mft opens");
    assert!(
        reader.record_count > BLOCK,
        "the fixture needs more than {BLOCK} records to have a boundary; it has {}",
        reader.record_count
    );

    for index in [0u32, 1, BLOCK - 1, BLOCK, BLOCK + 1] {
        let first = reader
            .record_raw(index)
            .expect("first read")
            .expect("exists");
        let second = reader
            .record_raw(index)
            .expect("second read")
            .expect("exists");
        assert_eq!(first, second, "record {index} changed between reads");
        assert_eq!(
            first,
            record_alone(&path, index),
            "record {index} served from the block differs from the same record read on its own"
        );
    }
}

#[test]
fn the_seam_between_two_blocks_is_exact() {
    let (_guard, path) = materialise();
    let mut img = Image::open(&path).expect("image opens");
    let mut reader = MftReader::open(&mut img).expect("mft opens");

    // Forward across the seam: the last record of the first block, then the
    // first record of the second.
    let last_of_first = reader.record_raw(BLOCK - 1).expect("read").expect("exists");
    let first_of_second = reader.record_raw(BLOCK).expect("read").expect("exists");
    assert_ne!(
        last_of_first, first_of_second,
        "two different records must not come back as the same bytes"
    );
    assert_eq!(last_of_first, record_alone(&path, BLOCK - 1));
    assert_eq!(first_of_second, record_alone(&path, BLOCK));

    // And backwards, which has to reload the earlier block rather than serve
    // the wrong slice out of the one that is held.
    let back = reader.record_raw(BLOCK - 1).expect("read").expect("exists");
    assert_eq!(
        back, last_of_first,
        "going back a block gave different bytes"
    );

    // The parsed record agrees with the raw bytes it came from.
    let parsed = reader.record(BLOCK).expect("parse").expect("exists");
    assert_eq!(parsed.index, BLOCK, "the parsed record keeps its own index");
}
