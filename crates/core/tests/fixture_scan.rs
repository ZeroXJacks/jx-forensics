//! Regression test: scan the committed fixture image and compare the result
//! with the recorded expectation, field by field.
//!
//! The fixture is a 16 MB NTFS volume with real deletions, built with
//! `mkntfs` plus libntfs-3g's own `ntfs_create`/`ntfs_delete`. How it was made
//! is in `tools/fixture/` and in the fixtures README. The Python reference
//! implementation produces the same six records on it.

use std::io::Read;
use std::path::PathBuf;

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, RecoveredRecord, ScanOptions};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .canonicalize()
        .expect("fixtures directory exists")
}

/// Decompress the fixture image into a temp path for the duration of a scan.
fn materialise_image() -> (tempfile_path::TempPath, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-fixture.img.gz");
    let mut file = std::fs::File::open(&gz).expect("fixture image present");
    let mut decoder = GzDecoder::new(&mut file);
    let mut bytes = Vec::new();
    decoder
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");

    // One image per call: the tests in this file run in parallel threads of
    // the same process, so a pid-only name makes them race over one file and
    // delete it under each other.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "jx-forensics-fixture-{}-{}-{}-{}.img",
        std::process::id(),
        serial,
        stamp,
        bytes.len()
    ));
    std::fs::write(&path, &bytes).expect("temp image written");
    (tempfile_path::TempPath::new(path.clone()), path)
}

/// Small RAII helper so the temp image is removed even when an assertion fails.
mod tempfile_path {
    use std::path::PathBuf;

    pub struct TempPath(PathBuf);

    impl TempPath {
        pub fn new(path: PathBuf) -> Self {
            Self(path)
        }
    }

    impl Drop for TempPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

fn projection(record: &serde_json::Value) -> serde_json::Value {
    // Timestamps and extraction paths are excluded: the first depends on when
    // the fixture was built, the second on where it was extracted.
    let mut out = serde_json::Map::new();
    for key in [
        "mft_record",
        "sequence",
        "type",
        "name",
        "path",
        "size",
        "alloc_size",
        "namespace",
        "resident",
        "data_runs",
        "clusters_total",
        "clusters_reallocated",
        "verdict",
        "confidence",
        "notes",
    ] {
        out.insert(key.to_string(), record[key].clone());
    }
    serde_json::Value::Object(out)
}

#[test]
fn fixture_scan_matches_recorded_expectation() {
    let (_guard, image) = materialise_image();
    let report = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");

    assert_eq!(report.volume.cluster_size, 4096, "cluster size");
    assert_eq!(report.volume.bytes_per_sector, 512, "sector size");
    assert_eq!(report.volume.cluster_count, 4095, "cluster count");
    assert_eq!(report.volume.mft_record_size, 1024, "MFT record size");
    assert!(report.volume.clusters_allocated.is_some(), "$Bitmap parsed");

    let expected_text =
        std::fs::read_to_string(fixture_dir().join("expected.jsonl")).expect("expectation file");
    let expected: Vec<serde_json::Value> = expected_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("expectation is valid JSON"))
        .collect();

    let got: Vec<serde_json::Value> = report
        .to_jsonl()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("output is valid JSON"))
        .collect();

    assert_eq!(
        got.len(),
        expected.len(),
        "record count: got {}, expected {}",
        got.len(),
        expected.len()
    );

    for (g, e) in got.iter().zip(expected.iter()) {
        assert_eq!(projection(g), projection(e), "record mismatch");
    }
}

#[test]
fn the_deleted_directory_and_its_child_are_both_reported() {
    let (_guard, image) = materialise_image();
    let report = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");

    let dir = report
        .records
        .iter()
        .find(|r| r.name == "Old")
        .expect("deleted directory record is reported");
    assert_eq!(dir.path, "\\Docs\\Old");
    assert_eq!(dir.confidence, 0.0);

    let child = report
        .records
        .iter()
        .find(|r| r.name == "a.txt")
        .expect("child of a deleted directory is reported");
    assert_eq!(child.path, "\\Docs\\Old\\a.txt");
    assert!(child.resident, "a.txt is resident in its MFT record");
    assert!(
        child.notes.iter().any(|n| n.contains("is deleted")),
        "the note explains that the path came from a deleted parent: {:?}",
        child.notes
    );
}

#[test]
fn an_overwritten_file_is_flagged_not_silently_extracted() {
    let (_guard, image) = materialise_image();
    let report = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");

    let photo = report
        .records
        .iter()
        .find(|r| r.name == "photo.jpg")
        .expect("photo.jpg record is reported");
    assert!(
        photo.clusters_reallocated > 0,
        "photo.jpg's clusters were partly reused by a later write"
    );
    // The machine value is the contract; the sentence behind it may be reworded
    // as the wording gets more precise, and this one now names what it saw.
    assert_eq!(
        photo.state,
        jx_forensics_core::RecoveryState::Overwritten,
        "photo.jpg's clusters belong to another file now: {}",
        photo.verdict
    );
    assert!(
        photo.confidence < 1.0,
        "confidence reflects the reuse: {}",
        photo.confidence
    );
}

#[test]
fn extraction_is_byte_exact_for_intact_records() {
    let (_guard, image) = materialise_image();
    let out = std::env::temp_dir().join(format!("jx-forensics-extract-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);

    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..Default::default()
    };
    let report = scan_image(&image, &opts).expect("scan with extraction succeeds");

    let intact: Vec<_> = report
        .records
        .iter()
        .filter(|r| r.kind == jx_forensics_core::RecordKind::File && r.clusters_reallocated == 0)
        .collect();
    assert!(!intact.is_empty(), "fixture has recoverable files");

    for r in intact {
        let path = r.extracted.as_ref().expect("extracted path recorded");
        let bytes = std::fs::read(path).expect("extracted file exists");
        assert_eq!(
            bytes.len() as u64,
            r.size,
            "{} extracted at the recorded size",
            r.name
        );
        let digest = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&bytes))
        };
        assert_eq!(Some(digest), r.sha256, "{} hashes as recorded", r.name);
    }

    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn a_non_ntfs_image_is_refused() {
    let path = std::env::temp_dir().join(format!("jx-forensics-junk-{}.img", std::process::id()));
    std::fs::write(&path, vec![0u8; 4096]).expect("write junk");
    let result = scan_image(&path, &ScanOptions::default());
    let _ = std::fs::remove_file(&path);
    assert!(
        result.is_err(),
        "a non-NTFS image must be an error, not a guess"
    );
}

#[test]
fn a_record_whose_clusters_were_taken_is_not_written_out() {
    // The whole point of the verdict: when every cluster belongs to another
    // file now, extraction must produce nothing rather than another file's
    // bytes under the deleted file's name.
    let (_guard, image) = materialise_image();
    let out = std::env::temp_dir().join(format!("jx-forensics-taken-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);

    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..Default::default()
    };
    let report = scan_image(&image, &opts).expect("scan with extraction succeeds");
    let photo = report
        .records
        .iter()
        .find(|r| r.name == "photo.jpg")
        .expect("photo.jpg record is reported");

    assert!(
        photo.clusters_reallocated == photo.clusters_total,
        "the fixture takes every cluster of photo.jpg: {}/{}",
        photo.clusters_reallocated,
        photo.clusters_total
    );
    assert!(
        photo.extracted.is_none(),
        "nothing is written for a fully overwritten record: {:?}",
        photo.extracted
    );
    assert!(photo.sha256.is_none(), "and no hash is claimed for it");
    assert!(
        photo.notes.iter().any(|n| n.contains("not written")),
        "the note says why: {:?}",
        photo.notes
    );
    assert!(
        !out.join(format!("{:05}_photo.jpg", photo.mft_record))
            .exists(),
        "no file lands on disk for it"
    );

    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn the_output_is_byte_for_byte_what_it_was() {
    // A committed baseline of the whole JSONL stream, order included. It exists
    // so that a change to how records are produced or written has to prove the
    // output is unchanged, rather than promising it: the desktop app and the
    // fixture tests both read this stream, and a reshaped or reordered one would
    // be a silent regression.
    //
    // Regenerate only when a contract change is deliberate, and say so in
    // docs/jsonl-contract.md in the same commit:
    //   jx-forensics scan fixture.img --no-journal --jsonl tests/fixtures/expected-stream.jsonl
    let (_guard, image) = materialise_image();
    let report = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");

    let expected = std::fs::read_to_string(fixture_dir().join("expected-stream.jsonl"))
        .expect("stream baseline file");
    let got = report.to_jsonl();

    assert_eq!(
        got, expected,
        "the JSONL stream changed; if that is deliberate, regenerate the baseline \
         and record it in docs/jsonl-contract.md"
    );
}

#[test]
fn a_streamed_scan_emits_the_same_stream_in_the_same_order() {
    // Streaming keeps nothing in the report and hands every record to the sink
    // in output order. It has to be the same bytes as the retained run, or the
    // flat-memory path would be a different product.
    let (_guard, image) = materialise_image();

    let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = {
        let collected = collected.clone();
        std::sync::Arc::new(move |r: &RecoveredRecord| {
            if let Ok(line) = serde_json::to_string(r) {
                collected.lock().expect("lock").push(line);
            }
        })
    };

    let opts = ScanOptions {
        stream_records: true,
        on_record: Some(sink),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");
    assert!(
        report.records.is_empty(),
        "a streamed scan keeps no records, which is the point"
    );

    let mut streamed = collected.lock().expect("lock").join("\n");
    streamed.push('\n');
    let expected = std::fs::read_to_string(fixture_dir().join("expected-stream.jsonl"))
        .expect("stream baseline file");
    assert_eq!(
        streamed, expected,
        "the streamed output differs from the baseline"
    );
}
