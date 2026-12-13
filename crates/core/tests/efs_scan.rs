//! Regression tests: what the engine says about an EFS-encrypted record.
//!
//! `jx-forensics-efs.img.gz` is the committed NTFS fixture with one deleted
//! record marked the way Windows marks an encrypted file: the encrypted flag on
//! its `$DATA` and a `$LOGGED_UTILITY_STREAM` named `$EFS` holding the key
//! wrapped for a certificate. `tools/fixture/mkefs.py` writes it, in the layout
//! `include/ntfs-3g/layout.h` defines.
//!
//! There is no way to decrypt EFS without the private half of one of those
//! certificates, and nothing here pretends otherwise. What these tests hold the
//! engine to is the part that is useful without a key: the record says which
//! certificate the file needs, for which user, and how to export it, so the
//! person reading the report has something to go and find.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, ScanOptions};

const FIXTURE: &str = "jx-forensics-efs.img.gz";
/// The record `mkefs.py` marks.
const EFS_RECORD: u32 = 73;
/// What `mkefs.py` writes into the stream.
const THUMBPRINT: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3";
const USER_NAME: &str = "JX-LAB\\ibrahim";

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
        std::env::temp_dir().join(format!("jx-efs-{}-{}-{}", std::process::id(), stamp, name));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn decompress(fixture: &str) -> Vec<u8> {
    let gz = fixture_dir().join(fixture);
    let mut file = std::fs::File::open(&gz).unwrap_or_else(|e| panic!("{fixture}: {e}"));
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    bytes
}

fn image_of(scratch: &Scratch, edit: impl FnOnce(&mut Vec<u8>)) -> PathBuf {
    let mut bytes = decompress(FIXTURE);
    edit(&mut bytes);
    let path = scratch.0.join("image.img");
    std::fs::write(&path, &bytes).expect("temp image written");
    path
}

/// Offset of the record inside the image.
fn record_at(image: &[u8], index: u32) -> usize {
    let mft_lcn = u64::from_le_bytes(image[0x30..0x38].try_into().unwrap());
    let cluster = image[0x0D] as u64 * 512;
    (mft_lcn * cluster) as usize + index as usize * 1024
}

/// Rewrite one attribute's type in a record, leaving the record valid.
fn retype_attribute(image: &mut [u8], index: u32, from: u32, to: u32) {
    let base = record_at(image, index);
    let mut rec = image[base..base + 1024].to_vec();
    let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    for i in 1..count {
        let saved = [rec[usa_off + i * 2], rec[usa_off + i * 2 + 1]];
        rec[i * 512 - 2..i * 512].copy_from_slice(&saved);
    }
    let mut pos = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    let used = u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]) as usize;
    let mut found = None;
    while pos + 8 <= used {
        let atype = u32::from_le_bytes(rec[pos..pos + 4].try_into().unwrap());
        if atype == 0xFFFF_FFFF {
            break;
        }
        if atype == from {
            found = Some(pos);
            break;
        }
        pos += u32::from_le_bytes(rec[pos + 4..pos + 8].try_into().unwrap()) as usize;
    }
    let at = found.expect("the attribute is there");
    rec[at..at + 4].copy_from_slice(&to.to_le_bytes());
    // Re-protect: sector tails back into the update sequence array.
    let usn = [rec[usa_off], rec[usa_off + 1]];
    for i in 1..count {
        let tail = [rec[i * 512 - 2], rec[i * 512 - 1]];
        rec[usa_off + i * 2] = tail[0];
        rec[usa_off + i * 2 + 1] = tail[1];
        rec[i * 512 - 2..i * 512].copy_from_slice(&usn);
    }
    image[base..base + 1024].copy_from_slice(&rec);
}

fn scan(path: &Path, extract: Option<PathBuf>) -> jx_forensics_core::ScanReport {
    let opts = ScanOptions {
        extract_dir: extract,
        ..ScanOptions::default()
    };
    scan_image(path, &opts).expect("scan succeeds")
}

#[test]
fn an_encrypted_record_names_the_certificate_the_file_needs() {
    let scratch = scratch("listing");
    let path = image_of(&scratch, |_| {});
    let report = scan(&path, None);
    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == EFS_RECORD)
        .expect("the encrypted record is reported");

    assert_eq!(
        record.state,
        jx_forensics_core::RecoveryState::Refused,
        "an encrypted stream is refused, not called intact"
    );
    let efs = record.efs.as_ref().expect("the $EFS stream is reported");
    assert_eq!(efs.version, 2);
    assert_eq!(efs.ddf.len(), 1, "one user may open the file");
    assert!(efs.drf.is_empty(), "no recovery agent on this file");
    let entry = &efs.ddf[0];
    assert_eq!(entry.thumbprint, THUMBPRINT);
    assert_eq!(entry.user_name.as_deref(), Some(USER_NAME));
    assert_eq!(entry.encrypted_key_bytes, 256);

    assert!(
        record.verdict.contains(THUMBPRINT),
        "the verdict names the certificate: {}",
        record.verdict
    );
    assert!(
        record.verdict.contains(USER_NAME),
        "and the user: {}",
        record.verdict
    );
    assert!(
        record.verdict.contains("certutil -exportPFX"),
        "and how to export it: {}",
        record.verdict
    );
    assert!(
        !record.verdict.contains("--efs-key"),
        "a build that cannot take a key must not suggest the flag: {}",
        record.verdict
    );
    assert_eq!(record.sha256, None, "no bytes were written");
}

#[test]
fn the_refusal_reaches_extraction_and_writes_nothing() {
    let scratch = scratch("extract");
    let out = scratch.0.join("out");
    let path = image_of(&scratch, |_| {});
    let report = scan(&path, Some(out.clone()));
    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == EFS_RECORD)
        .expect("the encrypted record is reported");

    let refused = record
        .extract_refused
        .as_ref()
        .expect("extraction says why it did not happen");
    assert!(refused.contains(THUMBPRINT), "{refused}");
    assert!(refused.contains("certutil -exportPFX"), "{refused}");
    assert_eq!(record.extracted, None);

    let written: Vec<_> = walk(&out);
    assert!(
        !written.iter().any(|p| p.contains("victim")),
        "nothing was written for the encrypted file: {written:?}"
    );
}

fn walk(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path.display().to_string());
            }
        }
    }
    out
}

#[test]
fn an_encrypted_record_with_no_efs_stream_says_the_key_is_gone() {
    let scratch = scratch("nostream");
    // Turn the $EFS attribute into a type nothing reads: the record is still
    // encrypted, and the stream that held its key is not there any more.
    let path = image_of(&scratch, |bytes| {
        retype_attribute(bytes, EFS_RECORD, 0x100, 0x101);
    });
    let report = scan(&path, None);
    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == EFS_RECORD)
        .expect("the encrypted record is reported");

    assert_eq!(record.state, jx_forensics_core::RecoveryState::Refused);
    assert!(record.efs.is_none());
    assert!(
        record.verdict.contains("no $EFS stream left"),
        "the refusal names the missing stream: {}",
        record.verdict
    );
    assert!(
        record
            .verdict
            .contains("No certificate brings this file back"),
        "and says a key would not help: {}",
        record.verdict
    );
}

#[test]
fn a_record_that_is_not_encrypted_carries_no_efs_section() {
    let scratch = scratch("plain");
    let path = image_of(&scratch, |_| {});
    let report = scan(&path, None);
    let plain = report
        .records
        .iter()
        .find(|r| r.mft_record == 71)
        .expect("scan.jpg is reported");
    assert!(plain.efs.is_none());
    assert!(!plain.verdict.starts_with("EFS-encrypted"));
}
