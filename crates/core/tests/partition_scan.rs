//! Regression test: a whole-disk image is scanned at its volume, not refused.
//!
//! Every fixture in this repository is a volume image: a boot sector at byte 0.
//! A real acquisition is usually a whole disk with a partition table, and the
//! engine used to answer `NotNtfs` to one. These tests wrap the committed NTFS
//! fixture in an MBR disk and in a GPT disk and check three things: the volume is
//! found where the table says it is, the records are the same records, and a disk
//! with more than one readable volume is refused rather than guessed at.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::{scan_image, ScanOptions};

const SECTOR: u64 = 512;
const START_LBA: u64 = 2048;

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
    let dir = std::env::temp_dir().join(format!("jx-part-{name}-{stamp}"));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    Scratch(dir)
}

/// The committed NTFS volume, decompressed.
fn volume_bytes() -> Vec<u8> {
    let source = fixture_dir().join("jx-forensics-fixture.img.gz");
    let mut decoder = GzDecoder::new(std::fs::File::open(source).expect("fixture opens"));
    let mut bytes = Vec::new();
    decoder.read_to_end(&mut bytes).expect("fixture unpacks");
    bytes
}

fn write(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("image written");
}

/// A disk image with an MBR naming one NTFS partition that holds `volume`.
fn mbr_disk(volumes: &[&[u8]]) -> Vec<u8> {
    let total = START_LBA * SECTOR + volumes.iter().map(|v| v.len() as u64).sum::<u64>() + SECTOR;
    let mut disk = vec![0u8; total as usize];
    for (i, volume) in volumes.iter().enumerate() {
        let at = 0x1BE + 16 * i;
        disk[at] = 0x80;
        disk[at + 4] = 0x07; // NTFS or exFAT
        let start = START_LBA + (i as u64 * volume.len() as u64 / SECTOR);
        disk[at + 8..at + 12].copy_from_slice(&(start as u32).to_le_bytes());
        disk[at + 12..at + 16]
            .copy_from_slice(&((volume.len() as u64 / SECTOR) as u32).to_le_bytes());
        let offset = (start * SECTOR) as usize;
        disk[offset..offset + volume.len()].copy_from_slice(volume);
    }
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk
}

/// A disk image with a GPT naming one Microsoft basic data partition per volume.
fn gpt_disk(volumes: &[&[u8]]) -> Vec<u8> {
    let total = 4 * 1024 * 1024 + volumes.iter().map(|v| v.len() as u64).sum::<u64>();
    let mut disk = vec![0u8; total as usize];

    // Protective MBR, which is what makes a reader look for the GPT at all.
    disk[0x1BE + 4] = 0xEE;
    disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let entry_size = 128usize;
    let mut entries = vec![0u8; entry_size * volumes.len()];
    let mut at_lba = START_LBA;
    for (i, volume) in volumes.iter().enumerate() {
        let at = i * entry_size;
        // EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, Microsoft basic data.
        entries[at..at + 16].copy_from_slice(&[
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26,
            0x99, 0xC7,
        ]);
        let sectors = volume.len() as u64 / SECTOR;
        entries[at + 32..at + 40].copy_from_slice(&at_lba.to_le_bytes());
        entries[at + 40..at + 48].copy_from_slice(&(at_lba + sectors - 1).to_le_bytes());
        for (j, unit) in "BASIC".encode_utf16().enumerate() {
            entries[at + 56 + j * 2..at + 58 + j * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let offset = (at_lba * SECTOR) as usize;
        disk[offset..offset + volume.len()].copy_from_slice(volume);
        at_lba += sectors + 8;
    }

    let entries_lba = 2u64;
    let table_at = (entries_lba * SECTOR) as usize;
    disk[table_at..table_at + entries.len()].copy_from_slice(&entries);

    let mut header = vec![0u8; 92];
    header[0..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    header[12..16].copy_from_slice(&92u32.to_le_bytes());
    header[24..32].copy_from_slice(&1u64.to_le_bytes());
    header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    header[80..84].copy_from_slice(&(volumes.len() as u32).to_le_bytes());
    header[84..88].copy_from_slice(&(entry_size as u32).to_le_bytes());
    header[88..92].copy_from_slice(&crc32(&entries).to_le_bytes());
    let crc = crc32(&header);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    disk[SECTOR as usize..SECTOR as usize + header.len()].copy_from_slice(&header);
    disk
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

/// The records a scan reports, as (record number, name, path), sorted.
fn records(image: &Path, partition: Option<u32>) -> Vec<(u32, String, String)> {
    let opts = ScanOptions {
        partition,
        ..ScanOptions::default()
    };
    let report = scan_image(image, &opts).expect("the image scans");
    let mut out: Vec<(u32, String, String)> = report
        .records
        .iter()
        .map(|r| (r.mft_record, r.name.clone(), r.path.clone()))
        .collect();
    out.sort();
    out
}

#[test]
fn a_volume_image_still_scans_from_byte_zero() {
    let dir = scratch("volume");
    let image = dir.0.join("volume.img");
    write(&image, &volume_bytes());
    let opts = ScanOptions::default();
    let report = scan_image(&image, &opts).expect("the volume scans");
    assert_eq!(report.volume.partition_index, 0);
    assert_eq!(report.volume.partition_offset, 0);
    assert!(report.volume.partition_scheme.is_empty());
    assert_eq!(report.records.len(), 6);
}

#[test]
fn an_mbr_disk_is_scanned_at_the_partition_that_holds_the_volume() {
    let dir = scratch("mbr");
    let volume = volume_bytes();
    let bare = dir.0.join("bare.img");
    write(&bare, &volume);
    let disk = dir.0.join("disk.img");
    write(&disk, &mbr_disk(&[&volume]));

    let report = scan_image(&disk, &ScanOptions::default()).expect("the disk scans");
    assert_eq!(report.volume.partition_index, 1);
    assert_eq!(report.volume.partition_scheme, "mbr");
    assert_eq!(report.volume.partition_offset, START_LBA * SECTOR);
    assert_eq!(
        report.volume.image_size,
        volume.len() as u64,
        "the volume's size is the partition's, not the disk's"
    );
    assert_eq!(
        records(&disk, None),
        records(&bare, None),
        "the same volume read through a partition table reports the same records"
    );
}

#[test]
fn a_gpt_disk_is_scanned_at_the_partition_that_holds_the_volume() {
    let dir = scratch("gpt");
    let volume = volume_bytes();
    let bare = dir.0.join("bare.img");
    write(&bare, &volume);
    let disk = dir.0.join("disk.img");
    write(&disk, &gpt_disk(&[&volume]));

    let report = scan_image(&disk, &ScanOptions::default()).expect("the disk scans");
    assert_eq!(report.volume.partition_index, 1);
    assert_eq!(report.volume.partition_scheme, "gpt");
    assert_eq!(report.volume.partition_offset, START_LBA * SECTOR);
    assert_eq!(records(&disk, None), records(&bare, None));
}

#[test]
fn a_disk_with_two_readable_volumes_is_refused_rather_than_guessed_at() {
    let dir = scratch("two");
    let volume = volume_bytes();
    let disk = dir.0.join("disk.img");
    write(&disk, &mbr_disk(&[&volume, &volume]));

    let error =
        scan_image(&disk, &ScanOptions::default()).expect_err("two volumes are not one volume");
    let text = format!("{error}");
    assert!(
        text.contains("--partition"),
        "the refusal says how to choose: {text}"
    );
    assert_eq!(
        text.matches("NTFS or exFAT").count(),
        2,
        "the refusal lists both volumes: {text}"
    );

    // And choosing one is all it takes.
    let report = scan_image(
        &disk,
        &ScanOptions {
            partition: Some(2),
            ..ScanOptions::default()
        },
    )
    .expect("the named partition scans");
    assert_eq!(report.volume.partition_index, 2);
    assert_eq!(report.records.len(), 6);
}

#[test]
fn naming_a_partition_that_is_not_there_says_what_is() {
    let dir = scratch("missing");
    let volume = volume_bytes();
    let disk = dir.0.join("disk.img");
    write(&disk, &mbr_disk(&[&volume]));
    let error = scan_image(
        &disk,
        &ScanOptions {
            partition: Some(7),
            ..ScanOptions::default()
        },
    )
    .expect_err("there is no partition 7");
    let text = format!("{error}");
    assert!(text.contains("no partition 7"), "{text}");
    assert!(text.contains("NTFS or exFAT"), "{text}");
}

#[test]
fn an_image_that_is_neither_a_volume_nor_a_disk_is_still_not_ntfs() {
    let dir = scratch("junk");
    let image = dir.0.join("junk.img");
    write(&image, &vec![0u8; 1 << 20]);
    let error = scan_image(&image, &ScanOptions::default()).expect_err("not a volume");
    assert!(
        matches!(error, jx_forensics_core::Error::NotNtfs),
        "the error a caller already handles: {error}"
    );
}
