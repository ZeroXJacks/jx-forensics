//! Regression test: the same volume, read out of an E01 container.
//!
//! `jx-forensics-fat32.e01` is the committed FAT32 fixture wrapped in an Expert
//! Witness container by `tools/fixture/mkewf.py` (EWF v1, one segment, zlib
//! chunks). The test scans the raw image and the container and compares what
//! comes back: if the container reader were wrong anywhere, the records would
//! differ, the hashes would differ, or the scan would fail outright.
//!
//! What this proves: the container reader, against two containers written by two
//! different scripts. `mkewf.py` is our own writer; `mkewf2.py` was written from
//! the specification separately and makes different choices on purpose - chunks
//! stored uncompressed, all-zero chunks recorded as sparse, a table2 mirror, the
//! case-data and hash sections in the way. A reader that agrees with both is
//! reading the format rather than one writer's habits.
//!
//! What this does not prove: that a container written by EnCase, FTK Imager or
//! `ewfacquire` reads correctly - those writers produce section types and
//! options these images do not contain, and the honest note is in the fixtures
//! README.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{ewf, scan_image, RecoveredRecord, ScanOptions};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .canonicalize()
        .expect("fixtures directory exists")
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
    let dir =
        std::env::temp_dir().join(format!("jx-ewf-{}-{}-{}", std::process::id(), stamp, name));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn raw_image(scratch: &Scratch) -> PathBuf {
    let gz = fixture_dir().join("jx-forensics-fat32.img.gz");
    let mut bytes = Vec::new();
    GzDecoder::new(std::fs::File::open(gz).expect("fat32 fixture present"))
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let path = scratch.0.join("fat32.raw");
    std::fs::write(&path, &bytes).expect("raw image written");
    path
}

fn scan(path: &Path) -> Vec<RecoveredRecord> {
    let report = scan_image(path, &ScanOptions::default()).expect("scan succeeds");
    report.records
}

fn digest(records: &[RecoveredRecord]) -> Vec<(String, Option<String>, String)> {
    let mut out: Vec<(String, Option<String>, String)> = records
        .iter()
        .map(|r| (r.name.clone(), r.sha256.clone(), format!("{:?}", r.state)))
        .collect();
    out.sort();
    out
}

#[test]
fn the_container_reports_the_same_records_as_the_raw_image() {
    let scratch = scratch("same");
    let raw = raw_image(&scratch);
    let e01 = fixture_dir().join("jx-forensics-fat32.e01");

    let from_raw = scan(&raw);
    let from_container = scan(&e01);

    assert!(!from_raw.is_empty(), "the raw fixture recovers records");
    assert_eq!(
        from_raw.len(),
        from_container.len(),
        "the container must yield the same number of records"
    );
    assert_eq!(
        digest(&from_raw),
        digest(&from_container),
        "names, hashes and states must match record for record"
    );
}

#[test]
fn the_container_geometry_is_read_from_the_volume_section() {
    let e01 = fixture_dir().join("jx-forensics-fat32.e01");
    let container = ewf::Ewf::open(&e01).expect("container opens");

    assert_eq!(container.bytes_per_sector, 512);
    assert_eq!(container.media_type, 0x01, "a fixed disk");
    assert_eq!(container.media_flags, 0x03, "an image of physical media");
    assert_eq!(container.sectors_per_chunk, 64);
    assert_eq!(
        container.sector_count, 131_072,
        "64 MiB of 512-byte sectors"
    );
    assert_eq!(container.len(), 67_108_864);
    assert_eq!(
        container.chunk_count,
        container.len() / (64 * 512),
        "one chunk per 32 KiB, no padding chunk"
    );
    let kinds: Vec<&str> = container.sections.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, vec!["volume", "sectors", "table", "done"]);
}

#[test]
fn a_container_from_a_second_writer_reports_the_same_records() {
    // `jx-forensics-fat32-second.e01` is the same volume wrapped by
    // `tools/fixture/mkewf2.py`, a writer built from the specification that
    // shares no code with `mkewf.py`: it stores chunks uncompressed where
    // compression would not pay, records all-zero chunks as sparse entries,
    // writes a table2 mirror, and puts case-data and hash sections in the way.
    let scratch = scratch("second");
    let raw = raw_image(&scratch);
    let e01 = fixture_dir().join("jx-forensics-fat32-second.e01");

    let from_raw = scan(&raw);
    let from_container = scan(&e01);

    assert!(!from_raw.is_empty(), "the raw fixture recovers records");
    assert_eq!(
        digest(&from_raw),
        digest(&from_container),
        "a second writer's container must yield the same records, hashes and states"
    );
}

#[test]
fn a_container_written_by_another_tool_reports_the_same_records() {
    // Written by `ewfacquire` from libewf 20140813, the reference implementation
    // of the format, fetched as a Debian package and run without root:
    //   ewfacquire -u -q -c best -f encase6 -S 8388608 -t OUT fat32.img
    // This is the only fixture here that no code of ours produced, and it is what
    // proved the chunk table holds four-byte entries rather than the eight-byte
    // ones our reader and our writers had agreed on between themselves.
    let scratch = scratch("ewfacquire");
    let raw = raw_image(&scratch);
    let e01 = fixture_dir().join("jx-forensics-fat32-ewfacquire.e01");

    let from_raw = scan(&raw);
    let from_container = scan(&e01);
    assert!(!from_raw.is_empty(), "the raw fixture recovers records");
    assert_eq!(
        digest(&from_raw),
        digest(&from_container),
        "a container written by libewf's ewfacquire must yield the same records, hashes and states"
    );
}

#[test]
fn a_raw_image_is_not_mistaken_for_a_container() {
    let scratch = scratch("raw");
    let raw = raw_image(&scratch);
    assert!(!ewf::is_ewf(&raw).expect("signature check runs"));
    assert!(ewf::is_ewf(&fixture_dir().join("jx-forensics-fat32.e01")).expect("check runs"));
}

#[test]
fn a_damaged_chunk_is_an_error_not_a_silent_zero() {
    // Flip a byte inside the first compressed chunk: the zlib stream no longer
    // decompresses, and the scan has to say so instead of reporting the volume
    // as empty or as garbage.
    let scratch = scratch("damaged");
    let e01 = fixture_dir().join("jx-forensics-fat32.e01");
    let mut bytes = std::fs::read(&e01).expect("container readable");
    // The sectors section body starts after the file header and the volume
    // section; a few hundred bytes in is inside the first chunk.
    let at = 13 + 76 + 1052 + 16 + 40;
    bytes[at] ^= 0xFF;
    let damaged = scratch.0.join("damaged.e01");
    std::fs::write(&damaged, &bytes).expect("damaged copy written");

    let result = scan_image(&damaged, &ScanOptions::default());
    assert!(
        result.is_err(),
        "a damaged container must fail loudly, got a report"
    );
}
