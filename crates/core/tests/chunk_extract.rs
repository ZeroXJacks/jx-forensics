//! Regression test: a deleted file larger than the extraction buffer.
//!
//! `jx-forensics-chunk.img.gz` is a 64 MB NTFS volume with one 12,000,000 byte
//! file written to it and then deleted. That is well over the 8 MB working
//! buffer extraction uses, so this file exercises the chunked path: read in
//! chunks, hashed as it is written, never held in memory whole.
//!
//! Before the chunked path this file was read into one buffer and hashed from
//! it, which peaked at about twice the file's size in memory. The hash here is
//! the one the file had before deletion, so the test says the chunked bytes are
//! the file's bytes and not merely a file of the right length.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, RecoveredRecord, RecoveryState, ScanOptions};

/// SHA-256 of the 12,000,000 byte file before it was deleted.
const CHUNK_SHA: &str = "89a6480caea26e4a4deda0dce2145940dc676739a5c9ed6a66c63aadfd6e3b5d";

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
        "jx-chunk-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn scan(scratch: &Scratch) -> (Vec<RecoveredRecord>, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-chunk.img.gz");
    let mut file = std::fs::File::open(&gz).expect("chunk fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let image = scratch.0.join("chunk.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let out = scratch.0.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");
    (report.records, out)
}

fn hash(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).expect("extracted file is there");
    format!("{:x}", Sha256::finalize(Sha256::new_with_prefix(&bytes)))
}

#[test]
fn a_file_larger_than_the_buffer_comes_back_byte_exact() {
    let scratch = scratch("bytes");
    let (records, _) = scan(&scratch);

    let record = records
        .iter()
        .find(|r| r.name == "chunk.bin")
        .expect("chunk.bin is reported");
    assert_eq!(record.size, 12_000_000);
    assert_eq!(record.state, RecoveryState::Intact);
    assert_eq!(record.sha256.as_deref(), Some(CHUNK_SHA));

    let path = Path::new(record.extracted.as_deref().expect("written out"));
    assert_eq!(hash(path), CHUNK_SHA, "the bytes on disk");
    assert_eq!(
        std::fs::metadata(path).expect("file exists").len(),
        12_000_000
    );
}

#[test]
fn the_record_says_the_file_was_written_in_chunks() {
    let scratch = scratch("note");
    let (records, _) = scan(&scratch);

    let record = records
        .iter()
        .find(|r| r.name == "chunk.bin")
        .expect("chunk.bin is reported");
    let codes: Vec<&str> = record.note_codes.iter().map(|c| c.code.as_str()).collect();
    assert!(
        codes.contains(&"ntfs.extract_chunked"),
        "the record says the file was read in chunks: {codes:?}"
    );
    let note = record
        .notes
        .iter()
        .find(|n| n.contains("working buffer"))
        .expect("the note explains the buffer");
    assert!(note.contains("12000000"), "{note}");
}
