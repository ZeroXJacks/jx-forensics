//! Regression test: a deleted exFAT directory and file that were really
//! fragmented, and the two ways a delete can leave them.
//!
//! `jx-forensics-exfat-frag.img.gz` is a 64 MB `mkfs.exfat` volume with
//! 512-byte clusters, built by `tools/fixture/mkexfatfrag.py`. The pieces of
//! every fragmented stream are separated by live files, so no cluster in the
//! image is marked allocated without an owner, and the builder refuses to write
//! the image unless the fragmentation is real: the clusters are not adjacent,
//! the FAT says what it should, and a directory's first cluster has no
//! end-of-directory marker in it.
//!
//! | Path | State |
//! |---|---|
//! | `\Archive` | fragmented directory, deleted with its FAT chain left in place |
//! | `\Lost` | fragmented directory, deleted with its FAT chain cleared |
//! | `\Photos` | contiguous directory, deleted normally (the control) |
//! | `\frag-video.mp4` | fragmented file, chain left in place |
//! | `\frag-lost.bin` | fragmented file, chain cleared |
//!
//! The two deletions are both real volume states: freeing the bitmap bits and
//! leaving the FAT alone is what an interrupted delete leaves behind, and
//! `fsck.exfat -n` reports that image clean, because a FAT entry on a cluster no
//! live entry claims is not an inconsistency. Which of the two Windows does on
//! a given delete is not something this fixture can settle, and the fixture
//! README says so.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, RecoveredRecord, RecoveryState, ScanOptions};

const VIDEO_SHA: &str = "0208d8ac42a888c2222417db171e9b155a72d82e827197907cd243f382852704";
const LOST_FILE_SHA: &str = "387cdd5eecc00fd046902996d0a021d740da2fbfbe5f377deab4fb58e1730fbc";
const REPORT_SHA: &str = "3c22872c52bb7b9fbe4de98ef7d4ed64d735074ed3ce62a80af11c69fcf43ccf";
const NOTES_SHA: &str = "100b4f9c6b91baa2fa62f2ea83a79f420446f33d576ade552b6f9db989e06f05";
const END_SHA: &str = "3c1c007bda5302fb484ff264f19f68df21d4ea1fe75ca8d63b851759a8b5d7c1";
const PHOTO_SHA: &str = "93d9f55deb89e8ff097758ed441d6ea80b49d10e1bc426a7c51c3741e6ac7f8f";
const TRIP_SHA: &str = "0f9481c28e5e6e8d556a737cecdeb6b3a3767cc4e9edc6c3ee2cbd5ba85293b6";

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
        "jx-exfat-frag-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn scan(scratch: &Scratch) -> (Vec<RecoveredRecord>, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-exfat-frag.img.gz");
    let mut file = std::fs::File::open(&gz).expect("fragmented exfat fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let image = scratch.0.join("exfat-frag.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let out = scratch.0.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");
    assert_eq!(report.volume.filesystem, "exfat");
    assert_eq!(report.volume.cluster_size, 512);
    (report.records, out)
}

fn find<'a>(records: &'a [RecoveredRecord], path: &str) -> &'a RecoveredRecord {
    records.iter().find(|r| r.path == path).unwrap_or_else(|| {
        let seen: Vec<&str> = records.iter().map(|r| r.path.as_str()).collect();
        panic!("no record at {path}; saw {seen:?}")
    })
}

fn codes(r: &RecoveredRecord) -> Vec<&str> {
    r.note_codes.iter().map(|c| c.code.as_str()).collect()
}

fn hash(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).expect("extracted file is there");
    format!("{:x}", Sha256::finalize(Sha256::new_with_prefix(&bytes)))
}

#[test]
fn a_fragmented_directory_whose_chain_survived_is_read_through_the_chain() {
    let scratch = scratch("chain");
    let (records, _) = scan(&scratch);

    let archive = find(&records, "\\Archive");
    assert_eq!(
        archive.data_runs,
        vec![(Some(46), 1), (Some(48), 1)],
        "the extent is the chain, not the next cluster along"
    );
    assert!(
        codes(archive).contains(&"exfat.dir_extent_from_fat_chain"),
        "the record says where the extent came from: {:?}",
        archive.notes
    );
    assert!(
        !codes(archive).contains(&"exfat.dir_chain_truncated"),
        "nothing was left unread: {:?}",
        archive.notes
    );

    // The children in the second cluster are the ones a contiguous read of the
    // first cluster could never reach.
    for (name, want) in [
        ("archive-final-report.txt", REPORT_SHA),
        ("archive-notes.md", NOTES_SHA),
        ("archive-end.log", END_SHA),
    ] {
        let child = find(&records, &format!("\\Archive\\{name}"));
        assert_eq!(child.state, RecoveryState::Intact, "{name}");
        assert_eq!(child.sha256.as_deref(), Some(want), "{name}");
        assert_eq!(
            hash(Path::new(child.extracted.as_deref().expect("written"))),
            want,
            "{name} on disk"
        );
    }
}

#[test]
fn a_fragmented_directory_whose_chain_is_gone_says_what_it_could_not_read() {
    let scratch = scratch("truncated");
    let (records, _) = scan(&scratch);

    let lost = find(&records, "\\Lost");
    let note = lost
        .note_codes
        .iter()
        .find(|c| c.code == "exfat.dir_chain_truncated")
        .unwrap_or_else(|| panic!("the truncation is reported with a code: {:?}", lost.notes));
    assert_eq!(note.params.get("read").map(String::as_str), Some("1"));
    assert_eq!(note.params.get("wanted").map(String::as_str), Some("2"));
    assert!(
        lost.notes[note.index].contains("not listed"),
        "the sentence says what is missing: {}",
        lost.notes[note.index]
    );

    // What the first cluster held is still reported, with its real path.
    for i in 1..=4 {
        let child = find(&records, &format!("\\Lost\\lost-filler-b{i}.txt"));
        assert_eq!(child.state, RecoveryState::Intact, "filler {i}");
    }
    // And what only the second cluster could have told us is not invented.
    assert!(
        !records.iter().any(|r| r.path.contains("lost-second-child")),
        "the child in the unreachable cluster is not listed: {:?}",
        records.iter().map(|r| r.path.as_str()).collect::<Vec<_>>()
    );
}

#[test]
fn a_contiguous_directory_still_reads_from_the_record() {
    let scratch = scratch("control");
    let (records, _) = scan(&scratch);

    let photos = find(&records, "\\Photos");
    assert_eq!(photos.data_runs, vec![(Some(52), 1)]);
    assert!(
        codes(photos).contains(&"exfat.dir_extent_recorded_contiguous"),
        "{:?}",
        photos.notes
    );
    for (name, want) in [
        ("holiday-photo-2026.jpg", PHOTO_SHA),
        ("trip-log.txt", TRIP_SHA),
    ] {
        let child = find(&records, &format!("\\Photos\\{name}"));
        assert_eq!(child.sha256.as_deref(), Some(want), "{name}");
        assert_eq!(
            hash(Path::new(child.extracted.as_deref().expect("written"))),
            want,
            "{name} on disk"
        );
    }
}

#[test]
fn a_fragmented_file_whose_chain_survived_comes_back_byte_exact() {
    let scratch = scratch("file");
    let (records, _) = scan(&scratch);

    let video = find(&records, "\\frag-video.mp4");
    assert_eq!(
        video.data_runs,
        vec![(Some(53), 1), (Some(55), 1), (Some(57), 1)],
        "three pieces, none of them next to another"
    );
    assert_eq!(video.state, RecoveryState::Intact);
    assert_eq!(video.sha256.as_deref(), Some(VIDEO_SHA));
    assert_eq!(
        hash(Path::new(video.extracted.as_deref().expect("written"))),
        VIDEO_SHA
    );
    assert!(
        codes(video).contains(&"exfat.extent_from_fat_chain"),
        "{:?}",
        video.notes
    );
}

#[test]
fn a_fragmented_file_whose_chain_is_gone_says_the_extent_is_an_assumption() {
    let scratch = scratch("assumed");
    let (records, _) = scan(&scratch);

    let lost = find(&records, "\\frag-lost.bin");
    assert!(
        codes(lost).contains(&"exfat.extent_assumed_fragmented"),
        "{:?}",
        lost.notes
    );
    // The record points at two adjacent clusters; the file's real second piece
    // was one cluster further on, and a live file holds that one now. So the
    // extent is wrong, the record says it is an assumption, and nothing is
    // written for it.
    assert_eq!(lost.data_runs, vec![(Some(58), 1), (Some(59), 1)]);
    assert_eq!(lost.clusters_reallocated, 1);
    assert_ne!(lost.sha256.as_deref(), Some(LOST_FILE_SHA));
    assert!(lost.extracted.is_none(), "nothing is written for it");
}

#[test]
fn the_live_files_that_separate_the_pieces_are_not_reported() {
    let scratch = scratch("live");
    let (records, _) = scan(&scratch);

    for name in ["g1.bin", "g2.bin", "g3.bin", "g4.bin", "g5.bin"] {
        assert!(
            !records.iter().any(|r| r.name == name),
            "{name} is a live file and is not a deleted entry"
        );
    }
    assert!(records
        .iter()
        .all(|r| r.path_source.as_deref() == Some("exfat")));
}

/// Every note a record carries has a code, and the codes are this decoder's.
#[test]
fn every_note_carries_a_code_the_ui_can_localize() {
    let scratch = scratch("codes");
    let (records, _) = scan(&scratch);

    for r in &records {
        assert_eq!(
            r.note_codes.len(),
            r.notes.len(),
            "{} has {} notes and {} codes",
            r.path,
            r.notes.len(),
            r.note_codes.len()
        );
        for (i, code) in r.note_codes.iter().enumerate() {
            assert_eq!(code.index, i, "{} code index out of step", r.path);
            assert!(
                code.code.starts_with("exfat.") || code.code == "volume.not_clean",
                "{} has an unexpected code {}",
                r.path,
                code.code
            );
        }
    }
}
