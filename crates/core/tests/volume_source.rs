//! The scan reads a volume a paid stage supplies, instead of the image.
//!
//! This is the seam a shadow copy arrives through: the stage is asked for a
//! volume before the record loop, the engine scans whatever it is handed, and
//! the report names it. Nothing here knows what a shadow copy is - the test's
//! layer hands back the same bytes under a different name, which is what makes
//! it a test of the seam and not of the layer above it.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::mft::{ClusterBitmap, MftReader};
use jx_forensics_core::pro::{Capability, ProStage, ProStatus, SubstitutedVolume};
use jx_forensics_core::{scan_image, scan_volume, Error, Result, ScanOptions, ScanReport, Volume};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name);
    let file = std::fs::File::open(&path).expect("the fixture is readable");
    let mut bytes = Vec::new();
    GzDecoder::new(file)
        .read_to_end(&mut bytes)
        .expect("the fixture gunzips");
    bytes
}

/// A volume held in memory: the same bytes, handed over as a `Volume`.
struct Memory {
    data: Vec<u8>,
}

impl Volume for Memory {
    fn path(&self) -> &Path {
        Path::new("memory.img")
    }

    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let start = offset as usize;
        if start >= self.data.len() {
            return Err(Error::ShortRead {
                offset,
                wanted: len,
                got: 0,
            });
        }
        let end = (start + len).min(self.data.len());
        Ok(self.data[start..end].to_vec())
    }
}

struct Layer {
    data: Vec<u8>,
}

impl ProStage for Layer {
    fn status(&self) -> ProStatus {
        ProStatus {
            journal: Capability::no("test layer"),
            carve: Capability::no("test layer"),
            vss: Capability::yes(),
        }
    }

    fn substitute_volume(
        &self,
        _path: &Path,
        _at: &jx_forensics_core::scan::Location,
    ) -> Result<Option<Box<dyn Volume>>> {
        Ok(Some(Box::new(Memory {
            data: self.data.clone(),
        })))
    }

    fn substituted_volume(&self) -> Option<SubstitutedVolume> {
        Some(SubstitutedVolume {
            kind: "test_layer".to_string(),
            index: Some(1),
            identifier: Some("test".to_string()),
            created: None,
            notes: vec!["the bytes are the same ones the image holds".to_string()],
        })
    }

    fn open_journal(
        &self,
        _reader: &mut MftReader,
    ) -> Result<Option<Box<dyn jx_forensics_core::pro::JournalResolver>>> {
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

#[test]
fn a_supplied_volume_is_scanned_and_the_report_names_it() {
    let bytes = fixture("jx-forensics-fixture.img.gz");
    let mut image = Memory {
        data: bytes.clone(),
    };
    let plain = scan_volume(
        &mut image,
        Path::new("memory.img"),
        &Default::default(),
        &ScanOptions::default(),
    )
    .expect("the volume scans through the trait");

    // The image still has to exist: it is what the layer reads its bytes from in
    // the real case, and the scan opens it to locate the volume before it asks
    // the stage for one.
    let on_disk = std::env::temp_dir().join(format!("jx-volume-source-{}.img", std::process::id()));
    std::fs::write(&on_disk, &bytes).expect("the image is written");
    let layered = scan_image(
        &on_disk,
        &ScanOptions {
            pro: Some(std::sync::Arc::new(Layer { data: bytes })),
            ..Default::default()
        },
    )
    .expect("the layer's volume is scanned instead of the file");

    assert_eq!(
        plain.records.len(),
        layered.records.len(),
        "the same bytes produce the same records"
    );
    let source = layered
        .volume_source
        .as_ref()
        .expect("the report names the volume it read");
    assert_eq!(source.kind, "test_layer");
    assert_eq!(source.index, Some(1));
    assert!(
        plain.volume_source.is_none(),
        "a scan of an image says nothing about a layer"
    );
    // The paths are the same because the bytes are: the point of the test is
    // that the engine cannot tell the difference, and the report can.
    let plain_paths: Vec<&str> = plain.records.iter().map(|r| r.path.as_str()).collect();
    let layered_paths: Vec<&str> = layered.records.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(plain_paths, layered_paths);
    let _ = std::fs::remove_file(&on_disk);
}

#[test]
fn a_volume_entry_point_refuses_a_filesystem_it_does_not_scan_through_one() {
    let mut fat = Memory {
        data: fixture("jx-forensics-fat32.img.gz"),
    };
    let refused = scan_volume(
        &mut fat,
        Path::new("memory.img"),
        &Default::default(),
        &ScanOptions::default(),
    );
    match refused {
        Err(Error::Other(message)) => assert!(
            message.contains("NTFS") && message.contains("scan_image"),
            "the refusal says which entry point to use: {message}"
        ),
        other => panic!("a FAT32 volume is refused, not scanned: {other:?}"),
    }
}
