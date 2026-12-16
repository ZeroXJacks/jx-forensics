//! Which FAT width a volume is, and what happens to a boot sector that
//! describes none of them.
//!
//! This file exists because of a crash. The decoder used to read a FAT32-shaped
//! boot sector out of every FAT volume: it took the 32-bit FAT size at 0x24,
//! which on a FAT12/16 volume is boot code, and subtracted it from the sector
//! count. On a plain `mkfs.fat -F 16` image that panicked in a debug build
//! ("attempt to subtract with overflow") and produced a two-terabyte FAT length
//! in a release build. A tool that crashes on a real input is worse than one
//! that refuses it, and the README claimed it refused.
//!
//! So: every width is read as itself, and a boot sector whose geometry does not
//! add up is an error, not a panic and not a guess.

use std::io::Read;
use std::path::PathBuf;

use flate2::read::GzDecoder;
use jx_forensics_core::{fat, scan_image, ScanOptions};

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
        "jx-fatprobe-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

/// One of the committed FAT images, decompressed into the scratch directory.
fn image(scratch: &Scratch, name: &str) -> PathBuf {
    let gz = fixture_dir().join(format!("jx-forensics-{name}.img.gz"));
    let mut file = std::fs::File::open(&gz).unwrap_or_else(|e| panic!("{name} fixture: {e}"));
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let path = scratch.0.join(format!("{name}.img"));
    std::fs::write(&path, &bytes).expect("temp image written");
    path
}

#[test]
fn each_width_is_read_as_itself() {
    let scratch = scratch("widths");
    for (name, want) in [("fat12", "fat12"), ("fat16", "fat16"), ("fat32", "fat32")] {
        let path = image(&scratch, name);
        assert_eq!(
            fat::probe(&path)
                .expect("the image opens")
                .map(|k| k.name()),
            Some(want),
            "{name} is read as {want}"
        );
        let report = scan_image(&path, &ScanOptions::default()).expect("it scans");
        assert_eq!(report.volume.filesystem, want, "{name}");
    }
}

#[test]
fn a_fat16_volume_is_not_read_as_fat32() {
    let scratch = scratch("not-fat32");
    let path = image(&scratch, "fat16");
    assert!(
        !fat::is_fat32(&path).expect("the image opens"),
        "a FAT16 volume is not FAT32, whatever its boot code looks like"
    );
    assert!(fat::is_fat(&path).expect("the image opens"));
}

#[test]
fn a_boot_sector_that_describes_no_volume_is_an_error_not_a_crash() {
    let scratch = scratch("nonsense");
    let path = scratch.0.join("nonsense.img");

    // A FAT32-shaped BPB whose FAT is far larger than the volume. This is the
    // shape that used to underflow: total (100) minus the FAT area.
    let mut raw = vec![0u8; 4096];
    raw[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes()); // bytes per sector
    raw[0x0D] = 1; // sectors per cluster
    raw[0x0E..0x10].copy_from_slice(&1u16.to_le_bytes()); // reserved sectors
    raw[0x10] = 2; // FAT copies
    raw[0x11..0x13].copy_from_slice(&0u16.to_le_bytes()); // root entries: none
    raw[0x13..0x15].copy_from_slice(&100u16.to_le_bytes()); // total sectors
    raw[0x24..0x28].copy_from_slice(&5_000_000u32.to_le_bytes()); // FAT size
    raw[0x2C..0x30].copy_from_slice(&2u32.to_le_bytes()); // root cluster
    std::fs::write(&path, &raw).expect("image written");

    assert_eq!(
        fat::probe(&path).expect("the file opens"),
        None,
        "a boot sector that cannot hold its own FAT is not a FAT volume"
    );
    // And the whole pipeline says so instead of dying.
    let err = scan_image(&path, &ScanOptions::default());
    assert!(err.is_err(), "the scan reports a reason instead of a crash");
}

#[test]
fn a_volume_too_small_for_its_declared_width_is_refused() {
    let scratch = scratch("too-small");
    let path = scratch.0.join("small.img");

    // FAT32-shaped (no root region, a root cluster) on 2,880 sectors, which is
    // 2,847 clusters: FAT12 by the cluster-count rule. The two disagree, so the
    // volume is neither.
    let mut raw = vec![0u8; 4096];
    raw[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    raw[0x0D] = 1;
    raw[0x0E..0x10].copy_from_slice(&1u16.to_le_bytes());
    raw[0x10] = 2;
    raw[0x13..0x15].copy_from_slice(&2880u16.to_le_bytes());
    raw[0x24..0x28].copy_from_slice(&9u32.to_le_bytes());
    raw[0x2C..0x30].copy_from_slice(&2u32.to_le_bytes());
    std::fs::write(&path, &raw).expect("image written");

    assert_eq!(fat::probe(&path).expect("the file opens"), None);
}

#[test]
fn a_short_image_is_refused_rather_than_read() {
    let scratch = scratch("short");
    let path = scratch.0.join("short.img");
    std::fs::write(&path, [0u8; 100]).expect("image written");
    assert_eq!(
        fat::probe(&path).expect("the file opens"),
        None,
        "a hundred bytes is not a boot sector"
    );
}
