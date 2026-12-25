//! Malformed-input tests: the parsers must return errors, never panic, and a
//! damaged image must not take the whole scan down with it.
//!
//! Two halves. The first is hand-built cases for each rule the format states.
//! The second is a deterministic mutation harness: a valid record is corrupted
//! byte by byte, tens of thousands of times, and every run must come back with
//! either a record or a structured error. It runs on stable Rust with no
//! fuzzing toolchain, so it is a real test in CI rather than a target someone
//! has to remember to run; `fuzz/` carries the same entry points for libFuzzer
//! when someone wants coverage-guided search.

use std::io::Read;

use jx_forensics_core::mft::AllocState;
use jx_forensics_core::ntfs::{decode_runs, parse_attributes, parse_record, validate_runs};
use jx_forensics_core::report::DataRun;
use jx_forensics_core::{scan_image, ScanOptions};

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn resident_attr(atype: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let name_off = 0x18usize;
    let val_off = name_off + name.len() * 2;
    let total = align8(val_off + value.len());
    let mut a = vec![0u8; total];
    a[0..4].copy_from_slice(&atype.to_le_bytes());
    a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    a[8] = 0;
    a[9] = name.len() as u8;
    a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[0x14..0x16].copy_from_slice(&(val_off as u16).to_le_bytes());
    for (i, unit) in name.encode_utf16().enumerate() {
        a[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    a[val_off..val_off + value.len()].copy_from_slice(value);
    a
}

fn non_resident_attr(runs: &[u8], data_size: u64) -> Vec<u8> {
    let run_off = 0x40usize;
    let total = align8(run_off + runs.len());
    let mut a = vec![0u8; total];
    a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    a[8] = 1;
    a[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
    a[0x22..0x24].copy_from_slice(&0u16.to_le_bytes());
    a[0x28..0x30].copy_from_slice(&data_size.to_le_bytes());
    a[0x30..0x38].copy_from_slice(&data_size.to_le_bytes());
    a[0x38..0x40].copy_from_slice(&data_size.to_le_bytes());
    a[run_off..run_off + runs.len()].copy_from_slice(runs);
    a
}

fn record_with(attrs: &[u8]) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&0x30u16.to_le_bytes()); // usa offset
    rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // usa count
    rec[0x10..0x12].copy_from_slice(&1u16.to_le_bytes()); // sequence
    rec[0x12..0x14].copy_from_slice(&1u16.to_le_bytes()); // link count
    rec[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes()); // first attribute
    rec[0x16..0x18].copy_from_slice(&0u16.to_le_bytes()); // flags
    rec[0x18..0x1C].copy_from_slice(&((0x38 + attrs.len()) as u32).to_le_bytes());
    rec[0x30..0x32].copy_from_slice(&0xAAAAu16.to_le_bytes());
    rec[0x38..0x38 + attrs.len()].copy_from_slice(attrs);
    // The end marker, so the walk stops where the format says it does.
    rec[0x38 + attrs.len()..0x38 + attrs.len() + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rec[0x18..0x1C].copy_from_slice(&((0x38 + attrs.len() + 8) as u32).to_le_bytes());
    // Update sequence numbers in each sector's last two bytes.
    rec[510] = 0xAA;
    rec[511] = 0xAA;
    rec[1022] = 0xAA;
    rec[1023] = 0xAA;
    rec
}

fn valid_record() -> Vec<u8> {
    let mut attrs = Vec::new();
    // $STANDARD_INFORMATION with 48 bytes of times.
    attrs.extend(resident_attr(0x10, "", &[0u8; 48]));
    // $FILE_NAME: 0x42 header + name
    let mut fname = vec![0u8; 0x42 + 2 * 4];
    fname[0..8].copy_from_slice(&5u64.to_le_bytes()); // parent record 5
    fname[0x40] = 4; // name length
    fname[0x42..0x4A].copy_from_slice(&[b't' as u16, b'e' as u16, b's' as u16, b't' as u16].map(u16::to_le_bytes).concat());
    attrs.extend(resident_attr(0x30, "", &fname));
    // $DATA non-resident, one run: 4 clusters from LCN 100.
    attrs.extend(non_resident_attr(&[0x11, 0x04, 0x64, 0x00], 4 * 4096));
    record_with(&attrs)
}

#[test]
fn a_boot_sector_that_asks_for_an_impossible_record_size_is_refused() {
    // Found by the fs_metadata fuzz target: the byte at 0x40 is a signed count
    // of clusters per record, and its most negative value (-128) asked for a
    // shift of 128. A debug build panicked there, and a release build wrapped
    // the shift and carried on with a record size of one byte. Both are wrong:
    // the volume cannot describe itself, so the answer is a refusal.
    let mut boot = vec![0u8; 512];
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes()); // bytes per sector
    boot[0x0D] = 8; // sectors per cluster
    boot[0x28..0x30].copy_from_slice(&0x1000u64.to_le_bytes()); // total sectors
    boot[0x40] = 0x80; // -128 clusters per record

    let parsed = jx_forensics_core::ntfs::BootSector::parse(&boot);
    assert!(
        parsed.is_err(),
        "a record size that cannot exist is a bad boot sector, not a panic"
    );

    // The neighbours on either side still describe valid volumes: -9 is a
    // 512-byte record and -12 is 4096, so the guard is not a blanket refusal.
    for (value, size) in [(0xF7u8, 512u32), (0xF4u8, 4096u32)] {
        let mut boot = boot.clone();
        boot[0x40] = value;
        let parsed = jx_forensics_core::ntfs::BootSector::parse(&boot).expect("a valid record size");
        assert_eq!(parsed.mft_record_size, size);
    }
}

#[test]
fn a_well_formed_record_parses() {
    let rec = parse_record(&valid_record(), 42, 512).expect("parses");
    assert!(!rec.torn);
    assert!(rec.parse_error.is_none(), "{:?}", rec.parse_error);
    assert_eq!(rec.sequence, 1);
    assert!(rec.data().is_some(), "the $DATA attribute is found");
    assert_eq!(rec.data().unwrap().runs.len(), 1);
}

#[test]
fn runlist_field_widths_over_eight_bytes_are_refused() {
    for len_size in 9u8..=15 {
        let header = len_size; // offset width 0
        let mut buf = vec![header];
        buf.extend(std::iter::repeat(1u8).take(len_size as usize));
        buf.push(0);
        let err = decode_runs(&buf, 0, buf.len()).expect_err("width is refused");
        assert!(
            err.to_string().contains("length field"),
            "len_size {len_size}: {err}"
        );
    }
    for off_size in 9u8..=15 {
        let header = (off_size << 4) | 1; // one length byte, off_size offset bytes
        let mut buf = vec![header, 1u8];
        buf.extend(std::iter::repeat(0u8).take(off_size as usize));
        buf.push(0);
        let err = decode_runs(&buf, 0, buf.len()).expect_err("width is refused");
        assert!(
            err.to_string().contains("offset field"),
            "off_size {off_size}: {err}"
        );
    }
}

#[test]
fn a_truncated_runlist_is_an_error_not_a_shorter_list() {
    // Header promises four length bytes and four offset bytes; only two arrive.
    let buf = [0x44u8, 0x01, 0x02];
    let err = decode_runs(&buf, 0, buf.len()).expect_err("truncated run");
    assert!(err.to_string().contains("past the end"), "{err}");
}

#[test]
fn a_zero_length_run_is_refused() {
    let buf = [0x11u8, 0x00, 0x05, 0x00];
    let err = decode_runs(&buf, 0, buf.len()).expect_err("zero clusters");
    assert!(err.to_string().contains("no clusters"), "{err}");
}

#[test]
fn a_run_below_cluster_zero_is_refused() {
    // One length byte, one offset byte, offset -5.
    let buf = [0x11u8, 0x01, 0xFB, 0x00];
    let err = decode_runs(&buf, 0, buf.len()).expect_err("negative LCN");
    assert!(err.to_string().contains("below zero"), "{err}");
}

#[test]
fn an_lcn_overflow_is_refused() {
    // Two runs: the second adds i64::MAX-ish to an already high LCN.
    let mut buf = vec![0x81u8]; // one length byte, eight offset bytes
    buf.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0x40]); // length 1, a huge offset
    buf.push(0x81);
    buf.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0x40]);
    buf.push(0);
    let err = decode_runs(&buf, 0, buf.len()).expect_err("overflow");
    assert!(err.to_string().contains("past the end of an i64"), "{err}");
}

#[test]
fn runs_past_the_end_of_the_volume_are_refused() {
    let runs = vec![DataRun {
        lcn: Some(1000),
        clusters: 10,
    }];
    let err = validate_runs(&runs, 500).expect_err("past the volume");
    assert!(err.to_string().contains("past the 500 clusters"), "{err}");
    assert!(validate_runs(&runs, 5000).is_ok());
}

#[test]
fn an_attribute_longer_than_the_record_is_refused_and_the_walk_stops() {
    let good = resident_attr(0x10, "", &[0u8; 48]);
    let mut bad = resident_attr(0x30, "", &[0u8; 16]);
    bad[4..8].copy_from_slice(&0xFFFF_FFF8u32.to_le_bytes()); // 8-aligned, past the record
    let mut attrs = good.clone();
    attrs.extend(bad);
    let rec = record_with(&attrs);
    let used = 0x38 + attrs.len() + 8;
    let (parsed, err) = parse_attributes(&rec, 0x38, used);
    assert_eq!(parsed.len(), 1, "the attribute before the damage is kept");
    let err = err.expect("the damage is reported");
    assert!(err.contains("past the record"), "{err}");
}

#[test]
fn a_non_resident_field_inside_a_short_attribute_is_refused() {
    // 24 bytes, flagged non-resident: the mapping-pairs offset would be read
    // from the neighbouring attribute, which is the bug this rule closes.
    let mut a = vec![0u8; 24];
    a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    a[4..8].copy_from_slice(&24u32.to_le_bytes());
    a[8] = 1;
    let mut attrs = a;
    attrs.extend(resident_attr(0x10, "", &[0u8; 48]));
    let rec = record_with(&attrs);
    let (parsed, err) = parse_attributes(&rec, 0x38, 0x38 + attrs.len() + 8);
    assert!(parsed.is_empty());
    let err = err.expect("refused");
    assert!(err.contains("not a whole number of 8-byte units"), "{err}");
}

#[test]
fn a_resident_value_that_runs_past_its_attribute_is_refused() {
    let mut a = resident_attr(0x80, "", &[0u8; 16]);
    a[0x10..0x14].copy_from_slice(&64u32.to_le_bytes()); // value length 64 in a 40-byte attribute
    let rec = record_with(&a);
    let (parsed, err) = parse_attributes(&rec, 0x38, 0x38 + a.len() + 8);
    assert!(parsed.is_empty());
    let err = err.expect("refused");
    assert!(err.contains("runs past the attribute"), "{err}");
}

#[test]
fn a_record_whose_used_size_is_impossible_is_flagged_not_dropped() {
    let mut rec = valid_record();
    rec[0x18..0x1C].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    let parsed = parse_record(&rec, 7, 512).expect("parsing returns a record");
    assert!(
        parsed.parse_error.is_some(),
        "the record says why it cannot be trusted"
    );
    assert!(parsed.data().is_none());
}

#[test]
fn a_malformed_record_never_panics() {
    let valid = valid_record();
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    // Byte-level corruption of a valid record.
    for _ in 0..20_000 {
        let mut rec = valid.clone();
        let hits = 1 + (next() % 6) as usize;
        for _ in 0..hits {
            let at = (next() as usize) % rec.len();
            rec[at] = (next() & 0xFF) as u8;
        }
        let _ = parse_record(&rec, 1, 512);
    }

    // Truncation at every length, from nothing to the whole record.
    for len in 0..valid.len() {
        let _ = parse_record(&valid[..len], 2, 512);
    }

    // Random bytes as a record, and random bytes as a runlist.
    for _ in 0..5_000 {
        let len = (next() as usize) % 2048;
        let rec: Vec<u8> = (0..len).map(|_| (next() & 0xFF) as u8).collect();
        let _ = parse_record(&rec, 3, 512);
        let end = rec.len();
        let _ = decode_runs(&rec, 0, end);
    }

    // Attribute walks over random records, with a used size that always fits.
    for _ in 0..5_000 {
        let len = 64 + (next() as usize) % 960;
        let rec: Vec<u8> = (0..len).map(|_| (next() & 0xFF) as u8).collect();
        let first = (next() as usize) % len;
        let _ = parse_attributes(&rec, first, len);
    }
}

#[test]
fn a_bitmap_that_cannot_be_read_leaves_allocation_unknown() {
    // A cluster past the end of the bitmap is Unknown, which is what the scan
    // turns into an Unknown record state rather than "intact".
    let bm = jx_forensics_core::ClusterBitmap::from_bytes(vec![0xFF], 8192);
    assert_eq!(bm.state(7), AllocState::Allocated);
    assert_eq!(bm.state(8), AllocState::Unknown);
    assert!(!bm.is_complete());
}

/// The scan must not modify its own evidence, and a second extraction into the
/// same destination must add files rather than replace them.
#[test]
fn the_image_is_unchanged_and_a_repeat_run_adds_rather_than_replaces() {
    use sha2::{Digest, Sha256};

    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/jx-forensics-coverage.img.gz");
    let mut gz = std::fs::File::open(&fixture).expect("fixture present");
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&mut gz)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("jx-repeat-{}-{}", std::process::id(), stamp));
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("coverage.img");
    std::fs::write(&image, &bytes).unwrap();

    let before = {
        let mut h = Sha256::new();
        h.update(std::fs::read(&image).unwrap());
        format!("{:x}", h.finalize())
    };
    let meta_before = std::fs::metadata(&image).unwrap().modified().unwrap();

    let out = dir.join("out");
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let first = scan_image(&image, &opts).expect("first scan");
    let first_paths: Vec<String> = first
        .records
        .iter()
        .filter_map(|r| r.extracted.clone())
        .collect();
    assert!(!first_paths.is_empty(), "something was extracted");
    for p in &first_paths {
        let body = std::fs::read(p).expect("extracted file is there");
        let _ = body;
    }
    let first_hashes: Vec<(String, Vec<u8>)> = first_paths
        .iter()
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect();

    // A second run into the same destination: every existing file is a conflict,
    // and the default policy renames beside it.
    let second = scan_image(&image, &opts).expect("second scan");
    let second_paths: Vec<String> = second
        .records
        .iter()
        .filter_map(|r| r.extracted.clone())
        .collect();
    assert_eq!(
        second_paths.len(),
        first_paths.len(),
        "the same records extract again"
    );
    for (path, body) in &first_hashes {
        assert_eq!(
            &std::fs::read(path).unwrap(),
            body,
            "the first run's file at {path} was replaced"
        );
    }
    assert!(
        second_paths.iter().any(|p| !first_paths.contains(p)),
        "the second run wrote beside the first rather than over it"
    );

    let after = {
        let mut h = Sha256::new();
        h.update(std::fs::read(&image).unwrap());
        format!("{:x}", h.finalize())
    };
    assert_eq!(before, after, "the source image is byte-identical after scanning");
    assert_eq!(
        meta_before,
        std::fs::metadata(&image).unwrap().modified().unwrap(),
        "and its modification time is unchanged"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
