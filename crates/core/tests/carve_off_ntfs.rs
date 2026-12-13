//! Regression test: a paid build asked to carve a volume that has no NTFS
//! `$Bitmap` has to say so.
//!
//! The carver decides free from allocated by walking `$Bitmap`. FAT32 and exFAT
//! keep a FAT instead, so carving cannot run on them. Before this test the
//! report carried an empty carve section, no carve summary, and a capability
//! that still said available, which reads exactly like a volume with nothing to
//! find. A buyer cannot tell those two apart, and the tool must not make them
//! guess.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use flate2::read::GzDecoder;
use jx_forensics_core::mft::{ClusterBitmap, MftReader};
use jx_forensics_core::pro::{JournalResolver, ProStage, ProStatus};
use jx_forensics_core::{scan_image, Result, ScanOptions, ScanReport};

/// A stage that is licensed and was asked to carve: the case a buyer hits by
/// passing `--carve` on a paid build and pointing it at a FAT32 image.
struct WantsToCarve;

impl ProStage for WantsToCarve {
    fn status(&self) -> ProStatus {
        ProStatus::both()
    }

    fn open_journal(&self, _reader: &mut MftReader) -> Result<Option<Box<dyn JournalResolver>>> {
        Ok(None)
    }

    fn carve(
        &self,
        _reader: &mut MftReader,
        _bitmap: Option<&ClusterBitmap>,
        _report: &mut ScanReport,
        _extract_dir: Option<&Path>,
    ) -> Result<()> {
        Ok(())
    }
}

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
        "jx-carve-off-ntfs-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn scan_with_a_paid_stage(gz_name: &str, name: &str) -> ScanReport {
    let scratch = scratch(name);
    let gz = fixture_dir().join(gz_name);
    let mut file = std::fs::File::open(&gz).expect("fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let image = scratch.0.join("volume.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let opts = ScanOptions {
        pro: Some(Arc::new(WantsToCarve)),
        pro_status: ProStatus::both(),
        ..ScanOptions::default()
    };
    scan_image(&image, &opts).expect("scan succeeds")
}

fn assert_carve_says_why(report: &ScanReport, filesystem: &str) {
    assert!(
        report.carved.is_empty(),
        "{filesystem}: nothing can be carved without a $Bitmap"
    );
    assert!(
        report.carve.is_none(),
        "{filesystem}: no carve summary may claim the pass ran"
    );
    assert!(
        !report.pro.carve.available,
        "{filesystem}: carving was asked for and did not run, so the capability must say so"
    );
    let reason = report.pro.carve.reason.clone().unwrap_or_default();
    assert!(
        reason.contains(filesystem),
        "{filesystem}: the reason has to name the filesystem, got: {reason}"
    );
    assert!(
        reason.contains("$Bitmap"),
        "{filesystem}: the reason has to name what is missing, got: {reason}"
    );
    // The journal is a different capability and this volume has none of it, but
    // the licence and the request were fine, so it must not be reported as
    // refused for a licensing reason.
    assert!(
        report.pro.journal.available,
        "journal capability is untouched"
    );
}

#[test]
fn carving_a_fat32_volume_says_the_bitmap_is_missing() {
    let report = scan_with_a_paid_stage("jx-forensics-fat32.img.gz", "fat32");
    assert_eq!(report.volume.filesystem, "fat32");
    assert_carve_says_why(&report, "fat32");
}

#[test]
fn carving_an_exfat_volume_says_the_bitmap_is_missing() {
    let report = scan_with_a_paid_stage("jx-forensics-exfat.img.gz", "exfat");
    assert_eq!(report.volume.filesystem, "exfat");
    assert_carve_says_why(&report, "exfat");
}

#[test]
fn a_volume_scanned_with_no_paid_stage_keeps_the_free_build_reason() {
    // The free build's own reason must survive: it is not "this volume cannot
    // be carved", it is "this build has no carver".
    let scratch = scratch("free");
    let gz = fixture_dir().join("jx-forensics-fat32.img.gz");
    let mut file = std::fs::File::open(&gz).expect("fixture present");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("fixture decompresses");
    let image = scratch.0.join("volume.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let report = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");
    assert!(!report.pro.carve.available);
    let reason = report.pro.carve.reason.clone().unwrap_or_default();
    assert!(reason.contains("not in this build"), "got: {reason}");
}
