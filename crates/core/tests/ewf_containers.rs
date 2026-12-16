//! Regression tests: containers this project's writer did not make.
//!
//! Everything under `tests/fixtures/ewf` was written by another tool, and each
//! test below names the tool. The E01 and Ex01 fixtures come from libewf's
//! `ewfacquire`, the reference implementation of the format, which is the same
//! writer EnCase-compatible acquisitions are checked against. The AD-encrypted
//! fixture comes from `tools/fixture/mkadcrypt.py`, which implements AccessData's
//! published AD encryption header, and it was checked by reading it with
//! `ewfprobe` (an independent reader that opens FTK Imager's own encrypted
//! images) before it was committed: that reader decrypted it and recomputed the
//! acquisition's MD5 over the image inside.
//!
//! What these tests prove: the reader reads those containers, and what it reads
//! is the image that went in, byte for byte. What they do not prove: that a
//! container written by EnCase or FTK Imager itself reads the same way. No such
//! file was available here, and `tests/fixtures/README.md` says so where a buyer
//! can see it.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

use jx_forensics_core::ewf::{self, Ewf, Format};
use jx_forensics_core::{scan_image, RecoveredRecord, ScanOptions};

/// SHA-256 of the 1,153,434-byte pseudo-random image the two multi-segment sets
/// hold. `tools/fixture/build-ewf-containers.sh` makes the image from a fixed
/// seed and prints this hash.
const RANDOM_IMAGE_SHA256: &str =
    "4744131e49692ec9d9211c261507e49d6a54bfc49d907d4d00a5789fca91a537";
/// SHA-256 of the committed 64 MiB FAT32 image, once gunzipped.
const FAT32_IMAGE_SHA256: &str = "55a277dacb2ca4ebf726cc8c8c8ffc1af51f617c5ab502dc4fe176ceeb323594";
/// The password `tools/fixture/mkadcrypt.py` was given when it wrote the
/// AD-encrypted fixture.
const AD_PASSWORD: &str = "jx-fixture-password";

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .canonicalize()
        .expect("fixtures directory exists")
}

fn ewf_dir() -> PathBuf {
    fixture_dir().join("ewf")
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
        std::env::temp_dir().join(format!("jx-ewf2-{}-{}-{}", std::process::id(), stamp, name));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn raw_image(scratch: &Scratch) -> PathBuf {
    let gz = fixture_dir().join("jx-forensics-fat32.img.gz");
    let mut bytes = Vec::new();
    GzDecoder::new(std::fs::File::open(gz).expect("fat32 fixture present"))
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let path = scratch.0.join("fat32.raw");
    std::fs::write(&path, &bytes).expect("raw image written");
    path
}

/// SHA-256 of everything the container holds, read through its own API.
fn image_sha256(container: &mut Ewf) -> String {
    let mut hasher = Sha256::new();
    let len = container.len();
    let mut at = 0u64;
    while at < len {
        let take = ((len - at) as usize).min(4 * 1024 * 1024);
        let bytes = container
            .read_at(at, take)
            .unwrap_or_else(|e| panic!("read at {at} of {len}: {e}"));
        hasher.update(&bytes);
        at += take as u64;
    }
    hex::encode(hasher.finalize())
}

fn digest(records: &[RecoveredRecord]) -> Vec<(String, Option<String>, String)> {
    let mut out: Vec<(String, Option<String>, String)> = records
        .iter()
        .map(|r| (r.name.clone(), r.sha256.clone(), format!("{:?}", r.state)))
        .collect();
    out.sort();
    out
}

fn scan(path: &Path, password: Option<&str>) -> Vec<RecoveredRecord> {
    let opts = ScanOptions {
        ewf_password: password.map(|p| p.to_string()),
        ..Default::default()
    };
    scan_image(path, &opts).expect("scan succeeds").records
}

#[test]
fn a_multisegment_e01_rebuilds_the_image_byte_for_byte() {
    // `ewfacquire -c none -f encase6 -S 1048576`: two segments, E01 and E02,
    // because the segment size is a limit on the file and this image does not
    // compress. Reading it must give back exactly the bytes that went in, from
    // whichever segment each chunk landed in.
    let path = ewf_dir().join("random-e01.E01");
    let mut container = Ewf::open(&path).expect("the set opens");
    assert_eq!(container.format, Format::V1);
    assert_eq!(container.segment_count(), 2, "the set is two files");
    assert_eq!(container.len(), 1_153_024);
    assert_eq!(
        image_sha256(&mut container),
        RANDOM_IMAGE_SHA256,
        "the image rebuilt from the set must be the image that went in"
    );
}

#[test]
fn a_multisegment_ex01_rebuilds_the_image_byte_for_byte() {
    // `ewfacquire -c none -f encase7-v2 -S 1048576`: EWF version 2, split into
    // Ex01 and Ex02. The second segment's sector table starts at chunk 31, which
    // is what stitching the segments together has to honour.
    let path = ewf_dir().join("random-ex01.Ex01");
    let mut container = Ewf::open(&path).expect("the set opens");
    assert_eq!(container.format, Format::V2);
    assert_eq!(container.segment_count(), 2, "the set is two files");
    assert_eq!(container.len(), 1_153_024);
    assert_eq!(
        image_sha256(&mut container),
        RANDOM_IMAGE_SHA256,
        "the image rebuilt from the set must be the image that went in"
    );
}

#[test]
fn an_ex01_container_reports_the_same_records_as_the_raw_image() {
    // `ewfacquire -c best -f encase7-v2` over the committed FAT32 image. This is
    // the whole pipeline through EWF version 2: section walk, device and case
    // information, deflate and pattern-fill chunks, then the FAT32 decoder.
    let scratch = scratch("ex01");
    let raw = raw_image(&scratch);
    let ex01 = ewf_dir().join("fat32-ex01.Ex01");

    let mut container = Ewf::open(&ex01).expect("the container opens");
    assert_eq!(container.format, Format::V2);
    assert_eq!(container.segment_count(), 1);
    assert_eq!(container.bytes_per_sector, 512);
    assert_eq!(container.sectors_per_chunk, 64);
    assert_eq!(container.sector_count, 131_072);
    assert_eq!(container.len(), 67_108_864);
    assert_eq!(container.media_type, 0x01, "a fixed disk");
    assert_eq!(image_sha256(&mut container), FAT32_IMAGE_SHA256);
    let kinds: Vec<&str> = container.sections.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec!["device", "case", "sector", "sector_table", "md5", "done"],
        "the sections the container holds, in the order it holds them"
    );

    let from_raw = scan(&raw, None);
    let from_container = scan(&ex01, None);
    assert!(!from_raw.is_empty(), "the raw fixture recovers records");
    assert_eq!(
        digest(&from_raw),
        digest(&from_container),
        "an Ex01 container must yield the same records, hashes and states as the raw image"
    );
}

#[test]
fn an_ad_encrypted_container_needs_its_password_and_says_so() {
    let ad = ewf_dir().join("fat32-ad.e01");
    assert!(
        ewf::is_ewf(&ad).expect("signature check runs"),
        "an AD-encrypted file is a container this reader knows how to name"
    );
    let error = Ewf::open(&ad).expect_err("no password, no image");
    let message = error.to_string();
    assert!(
        message.contains("AD-encrypted") && message.contains("password"),
        "the refusal must say what the file is and what it needs, got: {message}"
    );

    let error = Ewf::open_with_password(&ad, Some("not-the-password"))
        .expect_err("a wrong password must not open it");
    let message = error.to_string();
    assert!(
        message.contains("does not open"),
        "a wrong password is reported as one, got: {message}"
    );
}

#[test]
fn an_ad_encrypted_container_decrypts_to_the_image_it_holds() {
    let ad = ewf_dir().join("fat32-ad.e01");
    let mut container =
        Ewf::open_with_password(&ad, Some(AD_PASSWORD)).expect("the password opens it");
    assert!(container.ad_encrypted);
    assert_eq!(container.format, Format::V1);
    assert_eq!(container.segment_count(), 1);
    assert_eq!(container.len(), 67_108_864);
    assert_eq!(
        image_sha256(&mut container),
        FAT32_IMAGE_SHA256,
        "what comes out of the decryption must be the image that went in"
    );
}

#[test]
fn a_scan_reads_through_ad_encryption() {
    // The same volume, wrapped by `mkewf.py` and then encrypted by
    // `mkadcrypt.py`: the scan has to reach the FAT32 volume through the
    // decryption and report what the raw image reports.
    let scratch = scratch("ad-scan");
    let raw = raw_image(&scratch);
    let ad = ewf_dir().join("fat32-ad.e01");

    let from_raw = scan(&raw, None);
    let from_ad = scan(&ad, Some(AD_PASSWORD));
    assert!(!from_raw.is_empty(), "the raw fixture recovers records");
    assert_eq!(
        digest(&from_raw),
        digest(&from_ad),
        "a scan through AD encryption must yield the same records as the raw image"
    );
}

#[test]
fn an_unknown_compression_method_is_refused_by_its_number() {
    // EWF version 2 defines 0 (none), 1 (deflate) and 2 (bzip2). A file header
    // naming anything else comes from a writer nobody has documented, and the
    // reader says which number it saw instead of decompressing on a guess.
    let scratch = scratch("method");
    let ex01 = ewf_dir().join("fat32-ex01.Ex01");
    let mut bytes = std::fs::read(&ex01).expect("fixture readable");
    bytes[10] = 3;
    bytes[11] = 0;
    let patched = scratch.0.join("method3.Ex01");
    std::fs::write(&patched, &bytes).expect("patched copy written");

    let error = Ewf::open(&patched).expect_err("method 3 is not a compression method EWF defines");
    let message = error.to_string();
    assert!(
        message.contains("compression method 3"),
        "the refusal must name the method, got: {message}"
    );
}

#[test]
fn a_bzip2_ex01_is_refused_by_name() {
    // bzip2 is part of EWF version 2. This build has no bzip2 decoder, so the
    // container is refused rather than read as if its chunks were stored.
    let scratch = scratch("bzip2");
    let ex01 = ewf_dir().join("fat32-ex01.Ex01");
    let mut bytes = std::fs::read(&ex01).expect("fixture readable");
    bytes[10] = 2;
    bytes[11] = 0;
    let patched = scratch.0.join("bzip2.Ex01");
    std::fs::write(&patched, &bytes).expect("patched copy written");

    let error = Ewf::open(&patched).expect_err("bzip2 is not decoded by this build");
    let message = error.to_string();
    assert!(
        message.contains("bzip2"),
        "the refusal must name bzip2, got: {message}"
    );
}

#[test]
fn a_logical_evidence_file_is_refused_by_name() {
    // `LVF` is EWF's logical evidence signature: an L01 holds files, not
    // sectors. Reading it as a disk image would be a category error.
    let scratch = scratch("l01");
    let ex01 = ewf_dir().join("fat32-ex01.Ex01");
    let mut bytes = std::fs::read(&ex01).expect("fixture readable");
    bytes[0..8].copy_from_slice(b"LVF\x09\x0d\x0a\xff\x00");
    let patched = scratch.0.join("logical.L01");
    std::fs::write(&patched, &bytes).expect("patched copy written");

    let error = Ewf::open(&patched).expect_err("a logical evidence file is not a disk image");
    let message = error.to_string();
    assert!(
        message.contains("logical evidence file") && message.contains("EWF-L01"),
        "the refusal must name what the file is, got: {message}"
    );
}

#[test]
fn an_encrypted_ewf2_section_is_refused_by_name() {
    // Guidance's own EWF version 2 encryption marks a section encrypted and was
    // never published. Flip that flag on the container's last section and the
    // reader must refuse it rather than read ciphertext as if it were a
    // descriptor's data.
    let scratch = scratch("native-encryption");
    let ex01 = ewf_dir().join("fat32-ex01.Ex01");
    let mut bytes = std::fs::read(&ex01).expect("fixture readable");
    let at = bytes.len() - 64;
    bytes[at + 4] = 0x02;
    let checksum = adler32(&bytes[at..at + 60]);
    bytes[at + 60..at + 64].copy_from_slice(&checksum.to_le_bytes());
    let patched = scratch.0.join("encrypted.Ex01");
    std::fs::write(&patched, &bytes).expect("patched copy written");

    let error = Ewf::open(&patched).expect_err("an encrypted section is not guessed at");
    let message = error.to_string();
    assert!(
        message.contains("encrypted section"),
        "the refusal must name the encrypted section, got: {message}"
    );
}

#[test]
fn a_missing_segment_is_reported_instead_of_a_short_image() {
    let scratch = scratch("missing");
    let copy = scratch.0.join("set.E01");
    std::fs::copy(ewf_dir().join("random-e01.E01"), &copy).expect("first segment copied");

    let error = Ewf::open(&copy).expect_err("half a set is not an image");
    let message = error.to_string();
    assert!(
        message.contains("segment 2") && message.contains("incomplete"),
        "the refusal must say which segment is missing, got: {message}"
    );
}

#[test]
fn opening_a_later_segment_reads_the_whole_set() {
    let path = ewf_dir().join("random-e01.E02");
    let mut container = Ewf::open(&path).expect("a later segment opens its set");
    assert_eq!(container.segment_count(), 2);
    assert_eq!(image_sha256(&mut container), RANDOM_IMAGE_SHA256);
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for byte in bytes {
        a = (a + *byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}
