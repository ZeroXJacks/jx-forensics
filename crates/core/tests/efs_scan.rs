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
use jx_forensics_core::efs::key::EfsKey;
use jx_forensics_core::{scan_image, ScanOptions};

/// The fixture's plaintext, rebuilt here rather than trusted from a hash: the
/// builder writes byte `i` as `(i * 31 + 7) & 0xFF`.
fn expected_plaintext(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 31) + 7) as u8).collect()
}

fn key(name: &str) -> std::sync::Arc<EfsKey> {
    let path = fixture_dir().join(name);
    std::sync::Arc::new(EfsKey::from_file(&path, None).expect("the test key loads"))
}

/// The export password of `efs-test-key.pfx`. A committed test fixture, not a
/// secret; what matters is that the code never repeats it back.
const PFX_PASSWORD: &str = "secret";

fn key_with_password(name: &str, password: &str) -> std::sync::Arc<EfsKey> {
    let path = fixture_dir().join(name);
    std::sync::Arc::new(
        EfsKey::from_file(&path, Some(password)).expect("the key file opens with its password"),
    )
}

const FIXTURE: &str = "jx-forensics-efs.img.gz";
/// The record `mkefs.py` marks.
const EFS_RECORD: u32 = 73;
/// What `mkefs.py` writes into the stream.
const THUMBPRINT: &str = "00112233445566778899aabbccddeeff00112233";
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

/// The `$MFT` as runs of the image, read from record 0's own `$DATA`.
///
/// A record's place in the image is not `mft_lcn + index * size` once the table
/// is fragmented: the table is a stream, and the stream is what the runs
/// describe. Patching an image by the linear guess writes into whatever cluster
/// happens to sit there and leaves the record the scan reads untouched, which is
/// exactly how an earlier version of these tests failed.
fn mft_runs(image: &[u8]) -> Vec<(u64, u64)> {
    let cluster = image[0x0D] as u64 * 512;
    let mft_lcn = u64::from_le_bytes(image[0x30..0x38].try_into().unwrap());
    let rec_size = {
        let c = image[0x40] as i8;
        if c > 0 {
            1u64 << c
        } else {
            1u64 << (-c as u32)
        }
    };
    let base = (mft_lcn * cluster) as usize;
    let mut rec = image[base..base + rec_size as usize].to_vec();
    let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    for i in 1..count {
        let saved = [rec[usa_off + i * 2], rec[usa_off + i * 2 + 1]];
        rec[i * 512 - 2..i * 512].copy_from_slice(&saved);
    }
    let mut pos = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    let used = u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]) as usize;
    while pos + 8 <= used {
        let atype = u32::from_le_bytes(rec[pos..pos + 4].try_into().unwrap());
        if atype == 0xFFFF_FFFF {
            break;
        }
        if atype == 0x80 && rec[pos + 8] == 1 {
            let run_off = u16::from_le_bytes([rec[pos + 32], rec[pos + 33]]) as usize;
            let mut runs = Vec::new();
            let mut at = pos + run_off;
            let mut lcn: i64 = 0;
            loop {
                let header = rec[at];
                if header == 0 {
                    break;
                }
                // NTFS runlist header: low nibble is the length field's width,
                // high nibble is the offset field's width.
                let len_bytes = (header & 0x0F) as usize;
                let off_bytes = ((header >> 4) & 0x0F) as usize;
                let mut len: u64 = 0;
                for i in 0..len_bytes {
                    len |= (rec[at + 1 + i] as u64) << (8 * i);
                }
                let mut delta: i64 = 0;
                for i in 0..off_bytes {
                    delta |= (rec[at + 1 + len_bytes + i] as i64) << (8 * i);
                }
                if off_bytes > 0 && (delta & (1 << (8 * off_bytes - 1))) != 0 {
                    delta -= 1 << (8 * off_bytes);
                }
                lcn += delta;
                runs.push((lcn as u64, len));
                at += 1 + len_bytes + off_bytes;
            }
            return runs;
        }
        pos += u32::from_le_bytes(rec[pos + 4..pos + 8].try_into().unwrap()) as usize;
    }
    panic!("$MFT record 0 has a non-resident $DATA runlist");
}

/// Offset of a record inside the image, through the `$MFT` runlist.
fn record_at(image: &[u8], index: u32) -> usize {
    let cluster = image[0x0D] as u64 * 512;
    let rec_size = {
        let c = image[0x40] as i8;
        if c > 0 {
            1u64 << c
        } else {
            1u64 << (-c as u32)
        }
    };
    let mut offset = u64::from(index) * rec_size;
    for (lcn, len) in mft_runs(image) {
        let run_bytes = len * cluster;
        if offset < run_bytes {
            return (lcn * cluster + offset) as usize;
        }
        offset -= run_bytes;
    }
    panic!("record {index} is past the end of the $MFT runs");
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

/// Point a record's first data run at `lcn`, leaving the record valid.
fn set_first_run_lcn(image: &mut [u8], index: u32, lcn: u64) {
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
    while pos + 8 <= used {
        let atype = u32::from_le_bytes(rec[pos..pos + 4].try_into().unwrap());
        if atype == 0xFFFF_FFFF {
            break;
        }
        if atype == 0x80 && rec[pos + 8] == 1 {
            let run_off = u16::from_le_bytes([rec[pos + 32], rec[pos + 33]]) as usize;
            let header = rec[pos + run_off];
            let len_bytes = (header & 0x0F) as usize;
            let off_bytes = ((header >> 4) & 0x0F) as usize;
            for i in 0..off_bytes {
                rec[pos + run_off + 1 + len_bytes + i] = ((lcn >> (8 * i)) & 0xFF) as u8;
            }
            let usn = [rec[usa_off], rec[usa_off + 1]];
            for i in 1..count {
                let tail = [rec[i * 512 - 2], rec[i * 512 - 1]];
                rec[usa_off + i * 2] = tail[0];
                rec[usa_off + i * 2 + 1] = tail[1];
                rec[i * 512 - 2..i * 512].copy_from_slice(&usn);
            }
            image[base..base + 1024].copy_from_slice(&rec);
            return;
        }
        pos += u32::from_le_bytes(rec[pos + 4..pos + 8].try_into().unwrap()) as usize;
    }
    panic!("the record has a non-resident $DATA");
}

fn scan(path: &Path, extract: Option<PathBuf>) -> jx_forensics_core::ScanReport {
    let opts = ScanOptions {
        extract_dir: extract,
        ..ScanOptions::default()
    };
    scan_image(path, &opts).expect("scan succeeds")
}

fn scan_with_key(
    path: &Path,
    extract: Option<PathBuf>,
    key: std::sync::Arc<EfsKey>,
) -> jx_forensics_core::ScanReport {
    let opts = ScanOptions {
        extract_dir: extract,
        efs_key: Some(key),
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
        record.verdict.contains("openssl pkcs12"),
        "and the one command that turns a .pfx into a key this build reads: {}",
        record.verdict
    );
    assert!(
        record.verdict.contains("--efs-key efs-key.pem"),
        "and the flag of this build, which does take a key: {}",
        record.verdict
    );
    assert!(
        !record.verdict.contains("cannot decrypt"),
        "a build with a decryptor must not deny it: {}",
        record.verdict
    );
    assert_eq!(record.sha256, None, "no bytes were written");
    assert!(
        record.efs_decrypted.is_none(),
        "nothing was decrypted without a key"
    );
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
fn a_key_file_decrypts_the_file_and_the_bytes_are_the_ones_encrypted() {
    let scratch = scratch("decrypt");
    let out = scratch.0.join("out");
    let path = image_of(&scratch, |_| {});
    let report = scan_with_key(&path, Some(out.clone()), key("efs-test-key.pem"));
    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == EFS_RECORD)
        .expect("the encrypted record is reported");

    let decrypted = record
        .efs_decrypted
        .as_ref()
        .expect("the record says it was decrypted");
    assert_eq!(decrypted.certificate, THUMBPRINT);
    assert_eq!(decrypted.algorithm, "AES-256-CBC");
    assert_eq!(decrypted.bytes, 100_000, "trimmed to the file's own size");

    // The bytes on disk are the ones the builder encrypted, at the file's size.
    let written = std::fs::read(out.join("Docs").join("victim.bin")).expect("the file is written");
    assert_eq!(written.len(), 100_000);
    assert_eq!(
        written,
        expected_plaintext(100_000),
        "the plaintext is the one that went in"
    );
    assert_eq!(
        record.sha256.as_deref(),
        Some(decrypted.plaintext_sha256.as_str()),
        "the hash in the record is the hash of what was written"
    );
    assert!(
        record.verdict.contains("decrypted with the private key"),
        "{}",
        record.verdict
    );
    assert!(
        record.notes.iter().any(|n| n.contains("no integrity tag")),
        "the record says the bytes cannot be checked: {:?}",
        record.notes
    );
}

#[test]
fn a_key_for_another_certificate_is_refused_and_writes_nothing() {
    let scratch = scratch("wrongkey");
    let out = scratch.0.join("out");
    let path = image_of(&scratch, |_| {});
    let report = scan_with_key(&path, Some(out.clone()), key("efs-other-key.pem"));
    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == EFS_RECORD)
        .expect("the encrypted record is reported");

    assert!(record.efs_decrypted.is_none());
    assert_eq!(record.extracted, None);
    let refused = record
        .extract_refused
        .as_ref()
        .expect("the refusal is in the record");
    assert!(
        refused.contains("none of the 1 wrapped key(s)"),
        "the refusal says the key did not fit: {refused}"
    );
    assert!(
        refused.contains("efs-other-key.pem"),
        "and names the key file it tried, never its contents: {refused}"
    );
    assert!(
        !out.join("Docs").join("victim.bin").exists(),
        "no file was written for a key that does not fit"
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

#[test]
fn a_pfx_export_decrypts_the_same_bytes_as_the_pem_it_holds() {
    let scratch = scratch("pfx");
    let path = image_of(&scratch, |_| {});
    let with_pem = scan_with_key(&path, Some(scratch.0.join("pem")), key("efs-test-key.pem"));
    let with_pfx = scan_with_key(
        &path,
        Some(scratch.0.join("pfx")),
        key_with_password("efs-test-key.pfx", PFX_PASSWORD),
    );

    let pem_record = with_pem
        .records
        .iter()
        .find(|r| r.mft_record == EFS_RECORD)
        .expect("the encrypted record is reported");
    let pfx_record = with_pfx
        .records
        .iter()
        .find(|r| r.mft_record == EFS_RECORD)
        .expect("the encrypted record is reported");

    let from_pem = pem_record
        .efs_decrypted
        .as_ref()
        .expect("the PEM decrypts the record");
    let from_pfx = pfx_record
        .efs_decrypted
        .as_ref()
        .expect("the .pfx decrypts the record");
    assert_eq!(
        from_pfx.plaintext_sha256, from_pem.plaintext_sha256,
        "the .pfx holds the same key, so it produces the same plaintext"
    );
    assert_eq!(from_pfx.certificate, THUMBPRINT);
    assert_eq!(from_pfx.algorithm, "AES-256-CBC");
    assert_eq!(from_pfx.bytes, 100_000);
    assert_eq!(
        std::fs::read(scratch.0.join("pfx").join("Docs").join("victim.bin"))
            .expect("the file is written"),
        expected_plaintext(100_000),
        "the bytes written from the .pfx are the ones that went in"
    );
    assert!(
        pfx_record
            .verdict
            .contains("decrypted with the private key"),
        "{}",
        pfx_record.verdict
    );
}

#[test]
fn a_pfx_given_without_its_password_is_refused_and_names_the_option() {
    let path = fixture_dir().join("efs-test-key.pfx");
    let err = EfsKey::from_file(&path, None).expect_err("a .pfx needs its password");
    let text = err.to_string();
    assert!(text.contains("PKCS#12"), "{text}");
    assert!(
        text.contains("--efs-password-file"),
        "the refusal names the way to give the password: {text}"
    );
    assert!(
        text.contains("was not modified"),
        "and says the file was left alone: {text}"
    );
}

/// Case 11 of the review list: an encrypted record whose clusters were reused
/// used to return nothing, so the file vanished from the report entirely.
///
/// The record is pointed at cluster 4, inside the `$MFT`, which the volume's own
/// `$Bitmap` marks allocated. An earlier version of this test patched raw bytes
/// by a linear guess at the record's offset and silently patched the wrong
/// cluster, which is why the record position now comes from the `$MFT` runlist.
#[test]
fn an_encrypted_record_whose_clusters_were_reused_is_still_reported() {
    let scratch = scratch("efs-blocked");
    let path = image_of(&scratch, |bytes| set_first_run_lcn(bytes, EFS_RECORD, 4));
    let report = scan_with_key(&path, Some(scratch.0.join("out")), key("efs-test-key.pem"));

    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == EFS_RECORD)
        .unwrap_or_else(|| {
            panic!(
                "the encrypted record is still in the report; records: {:?}",
                report.records.iter().map(|r| r.mft_record).collect::<Vec<_>>()
            )
        });
    assert_eq!(
        record.state,
        jx_forensics_core::RecoveryState::Refused,
        "reused clusters are a refusal, not a disappearance"
    );
    assert!(record.extracted.is_none(), "no bytes were written");
    let reason = record.extract_refused.clone().unwrap_or_default();
    assert!(
        reason.contains("belongs to another file"),
        "the refusal says why: {reason}"
    );
}
