//! Regression test: the record shapes a real volume produces but a fixture
//! builder cannot ask libntfs-3g for.
//!
//! `jx-forensics-coverage.img.gz` is a formatted NTFS volume whose deleted
//! records were written by `tools/fixture/mkcoverage.py`: a resident file, a
//! three-run fragmented file, a sparse file with a hole in the middle, a
//! compressed stream, an alternate data stream, and two deleted directories
//! that give the files their original path back.
//!
//! The expected hashes below are the hashes of the bytes the builder wrote into
//! the image, so a passing test says the extraction returned those bytes and
//! not something that merely parsed.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, RecordKind, RecoveredRecord, RecoveryState, ScanOptions};

const PLAN_SHA: &str = "297626fed5ff913386c5372de8acfe971f2063e9003f7ae23b441328d91a66f8";
const PHOTO_SHA: &str = "44b8a464f57d74a232fe1d3516687f77648351159824910be21b55395a5d4761";
const SPARSE_SHA: &str = "051a51e706a32da392a218af2d7497b0f3748c06dc1c6a28fd18b6635cce6b83";
const SECRET_SHA: &str = "cc0a2a00f827c7cce3de9212e183b3f8f852dd3cd6dd49b3273cfd4a8c8ca4c4";
const NOTES_SHA: &str = "07dfd0924203cab43d7a6d2ece99bfdb26d3a0097b99826b3c673445ff7ed296";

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
        "jx-forensics-coverage-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn materialise(scratch: &Scratch) -> PathBuf {
    let gz = fixture_dir().join("jx-forensics-coverage.img.gz");
    let mut file = std::fs::File::open(&gz).expect("fixture image present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let path = scratch.0.join("coverage.img");
    std::fs::write(&path, &bytes).expect("temp image written");
    path
}

fn hash(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).expect("extracted file is there");
    let mut h = Sha256::new();
    h.update(&bytes);
    format!("{:x}", h.finalize())
}

fn by_name<'a>(records: &'a [RecoveredRecord], name: &str) -> &'a RecoveredRecord {
    records
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("record for {name} is in the report"))
}

fn extracted_path(record: &RecoveredRecord) -> &Path {
    Path::new(
        record
            .extracted
            .as_deref()
            .unwrap_or_else(|| panic!("{} was extracted", record.name)),
    )
}

fn scan(scratch: &Scratch) -> Vec<RecoveredRecord> {
    let image = materialise(scratch);
    let out = scratch.0.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");
    report.records
}

#[test]
fn every_shape_is_reported_and_the_paths_come_back_whole() {
    let scratch = scratch("paths");
    let records = scan(&scratch);

    assert_eq!(records.len(), 7, "seven deleted records on the fixture");
    let dirs: Vec<_> = records
        .iter()
        .filter(|r| r.kind == RecordKind::Dir)
        .map(|r| r.path.as_str())
        .collect();
    assert_eq!(dirs, vec!["\\Projects", "\\Projects\\2026"]);

    for name in [
        "plan.md",
        "photo.bin",
        "sparse.img",
        "packed.bin",
        "secret.txt",
    ] {
        let r = by_name(&records, name);
        assert_eq!(
            r.path,
            format!("\\Projects\\2026\\{name}"),
            "{name} keeps the folder it was deleted from"
        );
        assert_eq!(r.path_source.as_deref(), Some("mft"));
    }
}

#[test]
fn the_extracted_tree_uses_the_original_folders() {
    let scratch = scratch("tree");
    let records = scan(&scratch);

    let plan = extracted_path(by_name(&records, "plan.md"));
    assert!(
        plan.ends_with("Projects/2026/plan.md"),
        "written under the original folder, got {}",
        plan.display()
    );
    assert_eq!(hash(plan), PLAN_SHA);
}

#[test]
fn a_resident_record_comes_back_byte_exact() {
    let scratch = scratch("resident");
    let records = scan(&scratch);

    let plan = by_name(&records, "plan.md");
    assert_eq!(plan.state, RecoveryState::Resident);
    assert!(plan.resident);
    assert_eq!(plan.size, 180);
    assert_eq!(plan.sha256.as_deref(), Some(PLAN_SHA));
    assert_eq!(hash(extracted_path(plan)), PLAN_SHA);
}

#[test]
fn a_fragmented_file_is_written_from_all_three_runs() {
    let scratch = scratch("fragmented");
    let records = scan(&scratch);

    let photo = by_name(&records, "photo.bin");
    assert_eq!(photo.data_runs.len(), 3, "three extents, not one");
    assert!(photo
        .data_runs
        .iter()
        .all(|(lcn, c)| lcn.is_some() && *c == 2));
    assert_eq!(photo.state, RecoveryState::Intact);
    assert_eq!(photo.size, 24_576);
    assert_eq!(photo.sha256.as_deref(), Some(PHOTO_SHA));
    assert_eq!(hash(extracted_path(photo)), PHOTO_SHA);
}

#[test]
fn a_sparse_file_is_written_with_its_hole_as_zeros() {
    let scratch = scratch("sparse");
    let records = scan(&scratch);

    let sparse = by_name(&records, "sparse.img");
    assert_eq!(sparse.data_runs.len(), 3);
    assert!(
        sparse.data_runs.iter().any(|(lcn, _)| lcn.is_none()),
        "the hole is reported as a sparse run, not as a cluster number"
    );
    assert_eq!(sparse.sha256.as_deref(), Some(SPARSE_SHA));
    let bytes = std::fs::read(extracted_path(sparse)).expect("sparse file written");
    assert_eq!(bytes.len(), 24_576);
    assert!(
        bytes[8_192..16_384].iter().all(|b| *b == 0),
        "the hole reads as zeros"
    );
    assert_eq!(hash(extracted_path(sparse)), SPARSE_SHA);
}

/// The trap this project has fallen into once: a stream carrying the compressed
/// flag that was never compressed. `packed.bin` is exactly that - its clusters
/// hold plain bytes - and the decoder has to refuse it rather than decode noise
/// and call it a file. What catches it is the LZNT1 chunk header: these bytes
/// have no 0x3000 signature, so they are not an LZNT1 stream at all.
#[test]
fn a_stream_flagged_compressed_that_was_never_compressed_is_refused() {
    let scratch = scratch("compressed");
    let records = scan(&scratch);

    let packed = by_name(&records, "packed.bin");
    assert!(packed.compressed, "the compression flag is read");
    assert_eq!(packed.state, RecoveryState::Refused);
    let why = packed
        .extract_refused
        .as_deref()
        .expect("a refusal carries its reason");
    assert!(
        why.contains("LZNT1") && why.contains("signature"),
        "the reason names the cause: {why}"
    );
    assert!(packed.extracted.is_none(), "no file is written");
    assert!(packed.sha256.is_none(), "no hash is claimed for it");

    let out = scratch.0.join("out");
    let written: Vec<String> = walk(&out)
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(
        !written.iter().any(|n| n == "packed.bin"),
        "packed.bin is not on disk: {written:?}"
    );
}

#[test]
fn an_alternate_data_stream_is_extracted_beside_its_file() {
    let scratch = scratch("ads");
    let records = scan(&scratch);

    let secret = by_name(&records, "secret.txt");
    assert_eq!(secret.streams.len(), 2, "unnamed stream plus one named");
    let unnamed = &secret.streams[0];
    let notes = &secret.streams[1];
    assert_eq!(unnamed.name, "");
    assert_eq!(notes.name, "notes");
    assert_eq!(unnamed.sha256.as_deref(), Some(SECRET_SHA));
    assert_eq!(notes.sha256.as_deref(), Some(NOTES_SHA));
    assert_eq!(hash(extracted_path(secret)), SECRET_SHA);
    let notes_path = Path::new(notes.extracted.as_deref().expect("the stream was written"));
    assert_eq!(hash(notes_path), NOTES_SHA);
    assert_eq!(
        notes_path.file_name().unwrap().to_string_lossy(),
        "secret.txt_notes"
    );
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}
