//! The path a record would be written to, reported before anything is written.
//!
//! The extraction screen has to tell a user how many files a run would collide
//! with at their destination before they press the button. That count is only
//! honest if the path it counts is the path the run will use, so the engine
//! reports it: `target_rel` comes from the same `safe_path` the write goes
//! through, and these tests hold the two together.
//!
//! The first test is the one that matters: on a clean destination every record
//! the engine says it wrote must have been written at exactly `target_rel`.
//! Anything else and the count would be counting files that do not exist.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::report::RecordKind;
use jx_forensics_core::safeio::{target_rel, ConflictPolicy};
use jx_forensics_core::{scan_image, ScanOptions};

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
        "jx-target-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

/// The committed fixture, decompressed, plus a destination inside the scratch.
fn image_and_destination(scratch: &Scratch, destination: &str) -> (PathBuf, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-fixture.img.gz");
    let mut file = std::fs::File::open(&gz).expect("fixture image present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let image = scratch.0.join("fixture.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    (image, scratch.0.join(destination))
}

#[test]
fn the_reported_target_is_where_the_bytes_landed() {
    let scratch = scratch("lands");
    let (image, destination) = image_and_destination(&scratch, "out");
    let opts = ScanOptions {
        extract_dir: Some(destination.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");

    let mut written = 0usize;
    for record in &report.records {
        let rel = record
            .target_rel
            .as_deref()
            .unwrap_or_else(|| panic!("{} has no target_rel", record.name));
        let Some(extracted) = record.extracted.as_deref() else {
            // Nothing was written for this record. A directory is the
            // exception: extracting the files under it creates it, and that is
            // not this record's file. For anything else the target is still
            // named and nothing is at it, which is what the count needs.
            if record.kind != RecordKind::Dir {
                let predicted = destination.join(rel);
                assert!(
                    !predicted.exists(),
                    "{} was not written but {} exists",
                    record.name,
                    predicted.display()
                );
            }
            continue;
        };
        written += 1;
        let actual = Path::new(extracted);
        let relative = actual
            .strip_prefix(&destination)
            .unwrap_or_else(|_| panic!("{} was written outside the destination", record.name));
        let relative = relative.to_string_lossy().replace('\\', "/");
        assert_eq!(
            rel, relative,
            "{}: the reported target is not where the file landed",
            record.name
        );
        assert!(
            destination.join(rel).is_file(),
            "{}: nothing at the reported target",
            record.name
        );
    }
    // Six records come back: one directory and one fully overwritten file are
    // never written, so four files land. A count of anything else means the
    // extraction changed shape and the fixture note is out of date.
    assert_eq!(written, 4, "four of the six records are written");
}

#[test]
fn a_clean_scan_still_names_every_target() {
    let scratch = scratch("clean");
    let (image, _) = image_and_destination(&scratch, "unused");
    // No destination: nothing is written, and the target is still reported, so
    // the count can run before a destination is chosen.
    let report = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");
    assert!(!report.records.is_empty());
    for record in &report.records {
        assert!(
            record.target_rel.is_some(),
            "{} has no target_rel on a scan with no extraction",
            record.name
        );
    }
    let photo = report
        .records
        .iter()
        .find(|r| r.name == "scan.jpg")
        .expect("scan.jpg is reported");
    assert_eq!(photo.target_rel.as_deref(), Some("Photos/scan.jpg"));
}

#[test]
fn a_file_already_at_the_destination_is_named_by_the_target() {
    let work = scratch("collide");
    let (image, destination) = image_and_destination(&work, "out");
    let first = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");
    let victim = first
        .records
        .iter()
        .find(|r| r.name == "scan.jpg")
        .expect("scan.jpg is reported");
    assert_eq!(victim.state, jx_forensics_core::RecoveryState::Intact);
    let rel = victim.target_rel.clone().expect("a target for scan.jpg");

    // The control: on a clean destination this record is written.
    let clean_dir = scratch("collide-clean");
    let (_, clean_destination) = image_and_destination(&clean_dir, "out");
    let clean_report = scan_image(
        &image,
        &ScanOptions {
            extract_dir: Some(clean_destination.clone()),
            ..ScanOptions::default()
        },
    )
    .expect("scan succeeds");
    let control = clean_report
        .records
        .iter()
        .find(|r| r.name == "scan.jpg")
        .expect("scan.jpg is reported");
    assert_eq!(control.target_rel.as_deref(), Some(rel.as_str()));
    assert!(
        control.extracted.is_some(),
        "the control run writes scan.jpg when nothing is in the way"
    );

    // Put a file exactly where the engine says it would write, then run with
    // skip: the record is skipped, and the target still names the file that
    // was in the way. That is the count the screen shows before a run.
    let occupied = destination.join(&rel);
    std::fs::create_dir_all(occupied.parent().unwrap()).expect("destination dirs");
    std::fs::write(&occupied, b"someone else's file").expect("the file in the way");

    let opts = ScanOptions {
        extract_dir: Some(destination.clone()),
        on_conflict: ConflictPolicy::Skip,
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");
    let photo = report
        .records
        .iter()
        .find(|r| r.name == "scan.jpg")
        .expect("scan.jpg is reported");
    assert_eq!(photo.target_rel.as_deref(), Some(rel.as_str()));
    assert!(
        photo.extracted.is_none(),
        "the run was told to skip a conflict, so nothing was written"
    );
    assert_eq!(
        std::fs::read_to_string(&occupied).expect("the file in the way is still there"),
        "someone else's file",
        "a skipped conflict must not touch the file that was there"
    );
}

#[test]
fn a_path_that_leaves_the_destination_is_neutralised_in_the_target() {
    // The target is the safe path, not the volume's path: no `..`, no absolute
    // prefix, nothing a screen could join onto a destination and escape with.
    let rel = target_rel("\\..\\..\\Windows\\System32\\evil.dll", "evil.dll").expect("a target");
    assert_eq!(rel, "_/_/Windows/System32/evil.dll");
    assert!(!rel.contains(".."));
    assert!(!rel.starts_with('/'));

    let drive = target_rel("C:\\Temp\\evil.exe", "evil.exe").expect("a target");
    assert_eq!(drive, "C_/Temp/evil.exe");

    assert_eq!(target_rel("\\Keep\\keeper.txt", ""), None);
}
