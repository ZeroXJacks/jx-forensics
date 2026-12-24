//! Regression test: deleted-entry recovery on a real exFAT volume.
//!
//! `jx-forensics-exfat.img.gz` is a 64 MB volume formatted by `mkfs.exfat`
//! (exfatprogs 1.2.0), with files written and then deleted the way an operating
//! system does it: the InUse bit cleared on every entry of the set (0x85 to
//! 0x05, 0xC0 to 0x40, 0xC1 to 0x41), the FAT chain cleared and the allocation
//! bitmap bits freed. One deleted file's clusters are then handed to a live
//! file, so that record must be refused rather than extracted.
//!
//! `exfat-manifest.json` holds the SHA-256 of every file before it was deleted,
//! so a pass here says the decoder returned those bytes and not something that
//! merely parsed. `fsck.exfat -n` on the built image is the independent check
//! that the volume itself is well formed; it reports `clean. directories 1,
//! files 2` (the two live files) before the fixture is compressed.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, RecoveredRecord, RecoveryState, ScanOptions};

const HELLO_SHA: &str = "598861ef6d33c33ab3fea568bf03babe8428b353c73315adbe7d93e99f385d9a";
const BIG_SHA: &str = "105ea8dcb395ffb97e1b0579493a69cea2bd7212bd0bc47b772b5fad8637969d";
const PHOTO_SHA: &str = "18ea9ccffddf5753b24ccf306beb56e0b6c6b5a168deba89c4ff367de47e9a96";
const VICTIM_SHA: &str = "7eff35980ca741e75938676049a23e4645bc26acbed6573685c41015fe9ccd22";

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
        "jx-exfat-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn scan(scratch: &Scratch) -> (Vec<RecoveredRecord>, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-exfat.img.gz");
    let mut file = std::fs::File::open(&gz).expect("exfat fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let image = scratch.0.join("exfat.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let out = scratch.0.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");
    assert_eq!(report.volume.filesystem, "exfat");
    assert_eq!(report.volume.cluster_size, 4096);
    (report.records, out)
}

fn hash(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).expect("extracted file is there");
    format!("{:x}", Sha256::finalize(Sha256::new_with_prefix(&bytes)))
}

fn find<'a>(records: &'a [RecoveredRecord], name: &str) -> &'a RecoveredRecord {
    records
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("no record named {name}"))
}

#[test]
fn every_deleted_entry_is_found_and_the_live_files_are_not() {
    let scratch = scratch("found");
    let (records, _) = scan(&scratch);

    assert_eq!(records.len(), 4, "four deleted files, no live ones");
    let mut names: Vec<&str> = records.iter().map(|r| r.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec![
            "BIG.BIN",
            "HELLO.TXT",
            "VICTIM.DAT",
            "holiday-photo-2026.jpg"
        ],
        "every deleted name comes back, the live files do not"
    );
    assert!(records
        .iter()
        .all(|r| r.path_source.as_deref() == Some("exfat")));
}

#[test]
fn the_recovered_bytes_are_the_deleted_bytes() {
    let scratch = scratch("bytes");
    let (records, _) = scan(&scratch);

    for (name, want) in [
        ("HELLO.TXT", HELLO_SHA),
        ("BIG.BIN", BIG_SHA),
        ("holiday-photo-2026.jpg", PHOTO_SHA),
    ] {
        let r = find(&records, name);
        assert_eq!(r.state, RecoveryState::Intact, "{name}");
        assert_eq!(r.sha256.as_deref(), Some(want), "{name}");
        let path = Path::new(r.extracted.as_deref().expect("written out"));
        assert_eq!(hash(path), want, "{name} on disk");
    }
}

#[test]
fn an_overwritten_file_is_refused_and_nothing_is_written() {
    let scratch = scratch("overwritten");
    let (records, _) = scan(&scratch);

    let victim = find(&records, "VICTIM.DAT");
    assert_eq!(victim.state, RecoveryState::Overwritten);
    assert_eq!(victim.clusters_reallocated, victim.clusters_total);
    assert!(
        victim.sha256.is_none(),
        "no hash for a record that was not read"
    );
    assert!(victim.extracted.is_none(), "nothing written for it");
    assert!(victim.verdict.contains("overwritten"), "{}", victim.verdict);

    // And the bytes really are gone: the extent the record points at now holds
    // the live file's content, not the deleted file's.
    let image = std::fs::read(scratch.0.join("exfat.img")).expect("image readable");
    let cluster_bytes = 4096usize;
    let lcn = victim.data_runs[0].0.expect("first cluster") as usize;
    let start = lcn * cluster_bytes;
    let now = &image[start..start + victim.size as usize];
    use sha2::{Digest, Sha256};
    let now_sha = format!("{:x}", Sha256::new_with_prefix(now).finalize());
    assert_ne!(
        now_sha, VICTIM_SHA,
        "the deleted content should no longer be at those clusters"
    );
}

#[test]
fn every_record_carries_the_limit_on_what_was_read() {
    let scratch = scratch("notes");
    let (records, _) = scan(&scratch);

    // The parent's condition: the caveat lives in the record, not only in the
    // docs. A contiguous stream says the extent came from the record; a
    // fragmented one says the extent is an assumption.
    for r in &records {
        let joined = r.notes.join(" ");
        assert!(
            joined.contains("freed on deletion and may have been reused")
                || joined.contains("extent is taken as contiguous from the first cluster"),
            "{} carries no limit: {:?}",
            r.name,
            r.notes
        );
    }

    // This fixture's files were all written contiguously, so the record says so.
    let hello = find(&records, "HELLO.TXT");
    assert!(
        hello
            .notes
            .iter()
            .any(|n| n.contains("one contiguous extent")),
        "{:?}",
        hello.notes
    );
}

#[test]
fn every_note_carries_a_code_the_ui_can_localize() {
    let scratch = scratch("codes");
    let (records, _) = scan(&scratch);

    for r in &records {
        assert_eq!(
            r.note_codes.len(),
            r.notes.len(),
            "{} has {} notes and {} codes",
            r.name,
            r.notes.len(),
            r.note_codes.len()
        );
        for (i, code) in r.note_codes.iter().enumerate() {
            assert_eq!(code.index, i, "{} code index out of step", r.name);
            assert!(
                code.code.starts_with("exfat.") || code.code == "volume.not_clean",
                "{} has an unexpected code {}",
                r.name,
                code.code
            );
        }
    }
}

#[test]
fn the_reported_geometry_is_the_volume_the_formatter_made() {
    let scratch = scratch("geometry");
    let gz = fixture_dir().join("jx-forensics-exfat.img.gz");
    let mut file = std::fs::File::open(&gz).expect("exfat fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    assert_eq!(bytes.len(), 64 * 1024 * 1024);
    assert_eq!(&bytes[3..11], b"EXFAT   ");

    let image = scratch.0.join("exfat.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let report = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");
    assert_eq!(report.volume.bytes_per_sector, 512);
    assert_eq!(report.volume.cluster_size, 4096);
    assert_eq!(report.volume.cluster_count, 15_872);
}

/// Case 8 of the review list, exFAT half: a data length larger than the volume.
///
/// The stream extension's length is as attacker-controlled as the name. A claim
/// of sixteen exabytes on a 64 MB volume used to be taken at face value; it is
/// now bounded by what the volume holds, and the record says so.
///
/// The length lives at offset 24 of the stream extension, not at offset 8: the
/// first version of this test patched the wrong field and reported a pass that
/// proved nothing, which is why the offset is stated here.
#[test]
fn a_data_length_larger_than_the_volume_is_bounded_and_reported() {
    let scratch = scratch("size-bounds");
    let gz = fixture_dir().join("jx-forensics-exfat.img.gz");
    let mut file = std::fs::File::open(&gz).expect("exfat fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");

    // A deleted stream extension is 0x40 and follows its file entry (0x05).
    let mut patched = false;
    let mut at = 32usize;
    while at + 32 <= bytes.len() {
        if bytes[at] == 0x40 && bytes[at - 32] == 0x05 {
            bytes[at + 24..at + 32].copy_from_slice(&u64::MAX.to_le_bytes());
            patched = true;
            break;
        }
        at += 32;
    }
    assert!(patched, "the fixture has a deleted stream extension");

    let image = scratch.0.join("exfat.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let out = scratch.0.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("the scan completes on a bounded claim");

    let bounded: Vec<&RecoveredRecord> = report
        .records
        .iter()
        .filter(|r| r.notes.iter().any(|n| n.contains("bounded to what the volume has")))
        .collect();
    assert!(
        !bounded.is_empty(),
        "the bound is reported: {:?}",
        report
            .records
            .iter()
            .map(|r| (r.name.clone(), r.notes.clone()))
            .collect::<Vec<_>>()
    );
    for record in bounded {
        if let Some(path) = record.extracted.as_ref() {
            let written = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            assert!(
                written <= 64 * 1024 * 1024,
                "nothing larger than the volume is written: {written} bytes"
            );
        }
    }
}
