//! Regression test: deleted-entry recovery on a real FAT12 volume.
//!
//! `jx-forensics-fat12.img.gz` is a 1.44 MB volume formatted by `mkfs.fat -F 12`
//! (dosfstools 4.2), with files written and then deleted the way an operating
//! system does it: the cluster chain cleared in the 12-bit FAT and the first
//! byte of every directory entry, long-name entries included, set to 0xE5.
//! `fat12-manifest.json` holds the SHA-256 of every file before it was deleted,
//! so a pass here says the decoder returned those bytes and not something that
//! merely parsed.
//!
//! FAT12 is also the width where the root directory is a fixed region between
//! the FATs and the data area rather than a cluster chain, and where two FAT
//! slots share three bytes. Both are exercised by this image: the deleted
//! entries at the top level live in the root region, and `BIG.BIN`'s five
//! clusters are a chain of 12-bit slots.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, RecoveredRecord, RecoveryState, ScanOptions};

const HELLO_SHA: &str = "1cec66f9d6b86168dba9b1c24262212e40a67ea5cb6416501417e2706c20446d";
const BIG_SHA: &str = "6e266ccad7eb23f92a0628c794f842ba562e05cb01b93d94cc266cc7dc50280d";
const NESTED_SHA: &str = "667461d9805dbc23cdd30970ebbdad3bf438c095b818fb79cd204064aff05e15";
const PHOTO_SHA: &str = "937f93a75f858182bac442ba51f4f7d608222b71fbcb60d75d0dbefad9f0db47";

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
        "jx-fat12-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

/// Rewrite one deleted entry's size field to `size`, as a damaged or hostile
/// volume would, and return the name the entry had.
fn set_first_deleted_entry_size(bytes: &mut [u8], size: u32) -> String {
    let bps = u16::from_le_bytes([bytes[11], bytes[12]]) as usize;
    let reserved = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
    let fats = bytes[16] as usize;
    let fat_sectors = u16::from_le_bytes([bytes[22], bytes[23]]) as usize;
    let root_off = (reserved + fats * fat_sectors) * bps;
    let mut at = root_off;
    while at + 32 <= bytes.len() {
        if bytes[at] == 0x00 {
            break;
        }
        if bytes[at] == 0xE5 && bytes[at + 11] != 0x0F {
            // 8.3: the first character is 0xE5, then seven more name bytes and
            // the three-byte extension.
            let name: String = bytes[at + 1..at + 8]
                .iter()
                .map(|b| *b as char)
                .collect::<String>()
                .trim()
                .to_string();
            bytes[at + 0x1C..at + 0x20].copy_from_slice(&size.to_le_bytes());
            return name;
        }
        at += 32;
    }
    panic!("the fixture has a deleted entry in its root directory");
}

fn scan(scratch: &Scratch) -> (Vec<RecoveredRecord>, PathBuf) {
    let gz = fixture_dir().join("jx-forensics-fat12.img.gz");
    let mut file = std::fs::File::open(&gz).expect("fat12 fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let image = scratch.0.join("fat12.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let out = scratch.0.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("scan succeeds");
    assert_eq!(
        report.volume.filesystem, "fat12",
        "the volume says which width it was read as"
    );
    assert_eq!(report.volume.cluster_size, 512);
    assert_eq!(report.volume.cluster_count, 2_847);
    (report.records, out)
}

fn hash(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).expect("extracted file is there");
    format!("{:x}", Sha256::finalize(Sha256::new_with_prefix(&bytes)))
}

#[test]
fn every_deleted_entry_is_found_and_the_live_files_are_not() {
    let scratch = scratch("found");
    let (records, _) = scan(&scratch);

    assert_eq!(records.len(), 5, "five deleted entries, no live ones");
    let names: Vec<&str> = records.iter().map(|r| r.name.as_str()).collect();
    assert!(
        names.contains(&"holiday-photo-2026.jpg"),
        "long name rebuilt: {names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|n| n.contains("KEEP") || n.contains("TAKER")),
        "live files are not deleted entries: {names:?}"
    );
    assert!(records
        .iter()
        .all(|r| r.path_source.as_deref() == Some("fat")));
}

#[test]
fn the_original_folders_come_back_with_the_files() {
    let scratch = scratch("paths");
    let (records, out) = scan(&scratch);

    let nested = records
        .iter()
        .find(|r| r.name.ends_with("ESTED.TXT"))
        .expect("the nested file is reported");
    assert_eq!(nested.path, "\\DATA\\SUB\\?ESTED.TXT");
    let nested_path = Path::new(nested.extracted.as_deref().expect("written out"));
    assert!(
        nested_path.ends_with("DATA/SUB/_ESTED.TXT"),
        "{}",
        nested_path.display()
    );
    assert!(out.join("DATA").join("SUB").is_dir());
    assert_eq!(hash(nested_path), NESTED_SHA);
}

#[test]
fn the_recovered_bytes_are_the_deleted_bytes() {
    let scratch = scratch("bytes");
    let (records, _) = scan(&scratch);

    for (suffix, want) in [
        ("ELLO.TXT", HELLO_SHA),
        ("IG.BIN", BIG_SHA),
        ("ESTED.TXT", NESTED_SHA),
    ] {
        let r = records
            .iter()
            .find(|r| r.name.ends_with(suffix))
            .unwrap_or_else(|| panic!("record ending {suffix}"));
        assert_eq!(r.state, RecoveryState::Intact, "{}", r.name);
        assert_eq!(r.sha256.as_deref(), Some(want), "{}", r.name);
        let path = Path::new(r.extracted.as_deref().expect("written"));
        assert_eq!(hash(path), want, "{} on disk", r.name);
    }

    let photo = records
        .iter()
        .find(|r| r.name == "holiday-photo-2026.jpg")
        .expect("the long-named file is reported under its long name");
    assert_eq!(photo.sha256.as_deref(), Some(PHOTO_SHA));
    assert_eq!(
        hash(Path::new(photo.extracted.as_deref().expect("written"))),
        PHOTO_SHA
    );
}

#[test]
fn a_file_whose_clusters_were_handed_to_a_live_file_is_not_written() {
    let scratch = scratch("overwritten");
    let (records, _) = scan(&scratch);

    let victim = records
        .iter()
        .find(|r| r.name.ends_with("ICTIM.DAT"))
        .expect("the taken file is still reported");
    assert_eq!(victim.state, RecoveryState::Overwritten);
    assert!(victim.extracted.is_none(), "no bytes are written for it");
    assert!(victim.sha256.is_none());
    assert!(
        victim.notes.iter().any(|n| n.contains("contiguous")),
        "the contiguous assumption is stated: {:?}",
        victim.notes
    );
}

/// The notes on a FAT12 record are coded as FAT12, not under the FAT32 name the
/// other volumes in this repository use. A consumer that localizes by code has
/// to be able to tell the widths apart.
#[test]
fn the_notes_carry_this_width_not_another_one() {
    let scratch = scratch("codes");
    let (records, _) = scan(&scratch);

    for r in &records {
        assert!(
            !r.note_codes.is_empty(),
            "{} carries its notes as codes: {:?}",
            r.name,
            r.notes
        );
        for code in &r.note_codes {
            assert!(
                code.code.starts_with("fat12."),
                "{} carries {} on a FAT12 volume",
                r.name,
                code.code
            );
            assert!(
                r.notes[code.index].contains("contiguous")
                    || r.notes[code.index].contains("long name"),
                "{}: the code points at its own sentence",
                r.name
            );
        }
    }
}

/// Case 8 of the review list: a size field larger than the volume.
///
/// The entry's size is as attacker-controlled as its name. Four gigabytes of
/// claimed clusters on a 1.44 MB volume used to mean a four-gigabyte allocation
/// and a read past the end of the image; it now means a bounded claim that the
/// report states.
#[test]
fn a_size_field_larger_than_the_volume_is_bounded_and_reported() {
    let scratch = scratch("size-bounds");
    let gz = fixture_dir().join("jx-forensics-fat12.img.gz");
    let mut file = std::fs::File::open(&gz).expect("fat12 fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let name = set_first_deleted_entry_size(&mut bytes, 0xFFFF_FFFF);
    let image = scratch.0.join("fat12.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let out = scratch.0.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let report = scan_image(&image, &opts).expect("the scan completes on a bounded claim");

    let record = report
        .records
        .iter()
        .find(|r| r.name.to_ascii_uppercase().contains(name.trim()))
        .unwrap_or_else(|| {
            panic!(
                "{name} is reported; records: {:?}",
                report.records.iter().map(|r| r.name.clone()).collect::<Vec<_>>()
            )
        });
    assert!(
        record.notes.iter().any(|n| n.contains("bounded to what the volume has")),
        "the report says the claim was bounded: {:?}",
        record.notes
    );
    if let Some(path) = record.extracted.as_ref() {
        let written = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        assert!(
            written <= 1_474_560,
            "nothing larger than the volume is written: {written} bytes"
        );
    }
}
