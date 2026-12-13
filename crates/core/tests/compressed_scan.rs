//! Regression test: a deleted NTFS file whose stream really is compressed.
//!
//! `jx-forensics-compressed.img.gz` is a 16 MB `mkntfs` volume with two deleted
//! records whose `$DATA` carries the compressed flag and holds genuine LZNT1
//! compression units: 86,800 bytes of plaintext in two units of 16 clusters,
//! each unit's compressed bytes in one or two clusters, the rest of each unit
//! sparse, which is the layout NTFS uses.
//!
//! The two records differ in their last unit, which is the shape that matters
//! most. `compressed-report.txt` holds only the bytes that are left in it, and
//! `compressed-frame.txt` holds the whole frame, padded with zeros past the end
//! of the file, which is what Windows writes: the writer compresses the frame,
//! not the file, so the stream decodes past the size the record asks for. The
//! first draft of the decoder required every unit to decode to exactly that size
//! and refused the second shape, which is every file whose size is not a whole
//! number of frames. The Windows CI test found it; this one keeps it found.
//!
//! The compressed bytes were written by the `lznt1` Python package
//! (you0708/lznt1, Apache-2.0), an implementation that shares no code with this
//! decoder, so a pass here says the decoder reads a stream it did not write.
//! What it does not say is that Windows writes the same shape: that is what
//! `windows_lznt1.rs` covers, on a stream Windows' own driver compressed.
//!
//! `docs/compression-notes.md` records why this took a fixture rather than an
//! afternoon: the format is small, and a decoder proved only against its own
//! writer proves nothing.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, RecoveredRecord, RecoveryState, ScanOptions};

const REPORT_SHA: &str = "c11a9b39d1240b825259900554780e4396a92a36d2d913d9cab5a6241ec1ee44";
const REPORT_SIZE: u64 = 86_800;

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
    let dir = std::env::temp_dir().join(format!(
        "jx-compressed-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn scan(scratch: &Scratch) -> (Vec<RecoveredRecord>, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-compressed.img.gz");
    let mut file = std::fs::File::open(&gz).expect("compressed fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let image = scratch.0.join("compressed.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let out = scratch.0.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");
    assert_eq!(report.volume.filesystem, "ntfs");
    (report.records, out)
}

fn hash(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).expect("extracted file is there");
    format!("{:x}", Sha256::finalize(Sha256::new_with_prefix(&bytes)))
}

fn by_name<'a>(records: &'a [RecoveredRecord], name: &str) -> &'a RecoveredRecord {
    records.iter().find(|r| r.name == name).unwrap_or_else(|| {
        panic!(
            "the {name} record is in the scan: {:?}",
            records.iter().map(|r| r.name.as_str()).collect::<Vec<_>>()
        )
    })
}

fn the_record(records: &[RecoveredRecord]) -> &RecoveredRecord {
    records
        .iter()
        .find(|r| r.name == "compressed-report.txt")
        .unwrap_or_else(|| {
            panic!(
                "the compressed record is in the scan: {:?}",
                records.iter().map(|r| r.name.as_str()).collect::<Vec<_>>()
            )
        })
}

#[test]
fn a_compressed_stream_is_decoded_and_written_byte_for_byte() {
    let scratch = scratch("bytes");
    let (records, _) = scan(&scratch);
    let record = the_record(&records);

    assert!(record.compressed, "the compressed flag is read");
    assert_eq!(record.state, RecoveryState::Intact);
    assert_eq!(record.size, REPORT_SIZE);
    assert_eq!(
        record.sha256.as_deref(),
        Some(REPORT_SHA),
        "the hash is of the plaintext, not of the compression units"
    );
    let path = Path::new(record.extracted.as_deref().expect("written out"));
    assert_eq!(
        std::fs::metadata(path).expect("metadata").len(),
        REPORT_SIZE
    );
    assert_eq!(hash(path), REPORT_SHA, "the bytes on disk");
    assert!(
        record.extract_refused.is_none(),
        "nothing was refused: {:?}",
        record.extract_refused
    );
}

/// The last compression unit is a whole frame, and the record's data size says
/// where the file ends inside it. A decoder that requires the unit to decode to
/// exactly the remaining bytes refuses this file, which is the shape Windows
/// writes for any file whose size is not a whole number of frames.
#[test]
fn a_last_unit_that_decodes_past_the_files_size_is_trimmed_to_it() {
    let scratch = scratch("frame");
    let (records, _) = scan(&scratch);
    let record = by_name(&records, "compressed-frame.txt");

    assert!(record.compressed, "the compressed flag is read");
    assert_eq!(record.state, RecoveryState::Intact);
    assert_eq!(record.size, REPORT_SIZE);
    assert!(
        record.extract_refused.is_none(),
        "a frame that decodes past the file is trimmed, not refused: {:?}",
        record.extract_refused
    );
    assert_eq!(
        record.sha256.as_deref(),
        Some(REPORT_SHA),
        "the bytes are the file's, cut where the data size says"
    );
    let path = Path::new(record.extracted.as_deref().expect("written out"));
    assert_eq!(
        std::fs::metadata(path).expect("metadata").len(),
        REPORT_SIZE,
        "the file is its size, not the frame's"
    );
    assert_eq!(hash(path), REPORT_SHA);
    // Nothing was invented: the stream carried the whole frame, so no byte of
    // the file had to be filled with zeros.
    let note = record
        .notes
        .iter()
        .find(|n| n.contains("compression unit"))
        .unwrap_or_else(|| panic!("no decode note: {:?}", record.notes));
    assert!(
        !note.contains("zeros the stream did not carry"),
        "the frame was carried, so nothing was filled: {note}"
    );
}

/// The extent is the units NTFS wrote: two clusters of compressed bytes, the
/// rest of the unit sparse, then one more cluster and another sparse tail. A
/// decoder that read the runs as plain clusters would get the compressed bytes
/// as the file, which is what this test would catch.
#[test]
fn the_extent_is_the_compression_units_the_volume_wrote() {
    let scratch = scratch("layout");
    let (records, _) = scan(&scratch);
    let record = the_record(&records);

    assert_eq!(
        record.data_runs,
        vec![(Some(11), 2), (None, 14), (Some(13), 1), (None, 15)],
        "two units of sixteen clusters, each with its compressed prefix and a sparse tail"
    );
    // `clusters_total` counts the clusters that carry bytes, which is what the
    // reallocation fraction is about; the sparse tails are holes in the stream
    // and are in the run list above but not in this count.
    assert_eq!(record.clusters_total, 3);
    assert_eq!(record.clusters_reallocated, 0);
}

/// A decoded stream says so in its own record, with the number of units, so a
/// reader can tell "this was compressed and decoded" from "this was stored".
#[test]
fn the_record_says_the_stream_was_decoded() {
    let scratch = scratch("note");
    let (records, _) = scan(&scratch);
    let record = the_record(&records);

    let note = record
        .note_codes
        .iter()
        .find(|c| c.code == "ntfs.compression_decoded")
        .unwrap_or_else(|| panic!("no decode note: {:?}", record.notes));
    assert_eq!(note.params.get("units").map(String::as_str), Some("2"));
    assert!(
        record.notes[note.index].contains("compression unit"),
        "{}",
        record.notes[note.index]
    );
}
