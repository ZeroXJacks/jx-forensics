//! What only real Windows can produce: a file NTFS compressed itself.
//!
//! Every other fixture in this repository was built on Linux by driving
//! libntfs-3g directly, which can set the compressed flag but cannot compress
//! the bytes: LZNT1 is a Windows implementation. So the engine's answer to a
//! genuinely compressed file has never been tested against one. This test makes
//! the real thing on the Windows runner the CI already provides:
//!
//! 1. a fixed VHD, formatted NTFS, mounted on a spare drive letter;
//! 2. a file written to it and compressed by Windows (`compact /c`);
//! 3. the compression checked before the file is deleted, so a test that
//!    silently did not compress anything cannot pass;
//! 4. the file deleted, the VHD detached;
//! 5. the VHD scanned as a raw image, which a fixed VHD is, apart from the
//!    footer at the end that the engine never reads.
//!
//! What is asserted is that the engine gives the file back: the record is read
//! as compressed, the stream is decoded, and the bytes on disk are the bytes
//! that went in, compared by SHA-256. This is the only fixture in the project
//! whose compressed stream was written by an implementation that is not this
//! project and not the Python package the Linux fixture uses: it is the one
//! Windows' own NTFS driver compressed, which is the evidence
//! `docs/compression-notes.md` says is needed and nothing less.
//!
//! If Windows ever starts compressing in a way the record no longer shows, this
//! test fails rather than the product quietly claiming a recovery it cannot do.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;

use jx_forensics_core::{scan_image, RecoveryState, ScanOptions};
use sha2::{Digest, Sha256};

const VHD: &str = r"C:\jx-lznt1-fixture.vhd";
const NAME: &str = "packed.txt";

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{program} {args:?} failed: {text}");
    text
}

fn diskpart(script: &str) -> String {
    let path = PathBuf::from(r"C:\jx-lznt1-diskpart.txt");
    std::fs::write(&path, script).expect("diskpart script written");
    let text = run("diskpart", &["/s", path.to_str().expect("script path")]);
    let _ = std::fs::remove_file(&path);
    text
}

/// The NTFS volume inside the VHD, as its own file.
///
/// `diskpart` writes a partition table, so the volume does not start at byte 0
/// of the VHD and the engine, which takes a volume image, would see the MBR and
/// say `NotNtfs`. This finds the first partition the table names and copies the
/// volume out, which is what a forensic reader does with a partitioned disk.
fn volume_slice(vhd: &Path) -> Vec<u8> {
    let disk = std::fs::read(vhd).expect("the VHD reads back");
    assert!(disk.len() > 512, "a VHD should be bigger than one sector");
    assert_eq!(
        &disk[510..512],
        &[0x55, 0xAA],
        "the VHD should carry a partition table"
    );
    let mut start = None;
    for i in 0..4 {
        let entry = 0x1BE + 16 * i;
        let kind = disk[entry + 4];
        let lba = u32::from_le_bytes([
            disk[entry + 8],
            disk[entry + 9],
            disk[entry + 10],
            disk[entry + 11],
        ]) as usize;
        if kind != 0 && lba != 0 {
            start = Some((kind, lba * 512));
            break;
        }
    }
    let (kind, offset) = start.expect("the partition table names a partition");
    assert_eq!(kind, 0x07, "the partition should be NTFS (type 0x07)");
    assert!(offset < disk.len(), "the partition starts inside the VHD");
    disk[offset..].to_vec()
}

/// A drive letter nothing is using, so the test does not collide with the
/// runner's own volumes.
fn spare_letter() -> char {
    for letter in ['V', 'W', 'X', 'Y', 'Z'] {
        let root = format!("{letter}:\\");
        if !Path::new(&root).exists() {
            return letter;
        }
    }
    panic!("no spare drive letter on this runner");
}

struct Fixture {
    vhd: PathBuf,
    letter: char,
}

impl Fixture {
    fn build() -> Self {
        let letter = spare_letter();
        let _ = std::fs::remove_file(VHD);
        // A fixed VHD is a raw disk image with a footer, which is exactly what
        // the engine wants to be handed: no VHDX, no dynamic allocation.
        diskpart(&format!(
            "create vdisk file=\"{VHD}\" maximum=64 type=fixed\n\
             select vdisk file=\"{VHD}\"\n\
             attach vdisk\n\
             create partition primary\n\
             format fs=ntfs quick label=JXLZNT1\n\
             assign letter={letter}\n\
             exit\n"
        ));
        let fixture = Self {
            vhd: PathBuf::from(VHD),
            letter,
        };
        assert!(
            Path::new(&format!("{letter}:\\")).exists(),
            "the volume should be mounted on {letter}:"
        );
        fixture
    }

    fn file(&self) -> PathBuf {
        Path::new(&format!("{}:\\", self.letter)).join(NAME)
    }

    fn detach(&self) {
        diskpart(&format!(
            "select vdisk file=\"{}\"\n\
             detach vdisk\n\
             exit\n",
            self.vhd.display()
        ));
    }

    /// The same, but a failure is not a panic: this runs from `Drop`, and a
    /// panic there while a test is already unwinding aborts the process and
    /// loses the message that says what went wrong.
    fn detach_quietly(&self) {
        let script = format!(
            "select vdisk file=\"{}\"\n\
             detach vdisk\n\
             exit\n",
            self.vhd.display()
        );
        let path = PathBuf::from(r"C:\jx-lznt1-detach.txt");
        if std::fs::write(&path, script).is_ok() {
            let _ = Command::new("diskpart")
                .args(["/s", path.to_str().unwrap_or("")])
                .output();
            let _ = std::fs::remove_file(&path);
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.detach_quietly();
        let _ = std::fs::remove_file(&self.vhd);
    }
}

#[test]
fn a_file_windows_compressed_itself_is_detected_and_refused() {
    let fixture = Fixture::build();
    let path = fixture.file();

    // Compressible, and big enough that NTFS will not keep it resident: a
    // resident stream lives inside the record and has no clusters to compress.
    let mut body = String::new();
    for i in 0..4096 {
        body.push_str(&format!(
            "line {i}: the quick brown fox jumps over the lazy dog\n"
        ));
    }
    std::fs::write(&path, &body).expect("test file written");
    assert!(
        std::fs::metadata(&path).expect("metadata").len() > 100_000,
        "the file must be big enough to have clusters of its own"
    );

    // Compress it, then prove Windows actually did, before anything is deleted.
    let compacted = run("compact", &["/c", "/f", path.to_str().expect("path")]);
    let attributes = run(
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            &format!("(Get-Item '{}').Attributes.ToString()", path.display()),
        ],
    );
    assert!(
        attributes.to_lowercase().contains("compressed"),
        "the file is not marked compressed, so the fixture proves nothing.\n\
         compact said: {compacted}\nattributes: {attributes}"
    );
    let layout = run("compact", &["/q", path.to_str().expect("path")]);

    std::fs::remove_file(&path).expect("test file deleted");
    fixture.detach();

    // Extraction has to be asked for: the engine only writes when it is writing.
    let out = std::env::temp_dir().join(format!("jx-lznt1-out-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let opts = ScanOptions {
        extract_dir: Some(out.clone()),
        ..ScanOptions::default()
    };
    let slice = PathBuf::from(r"C:\jx-lznt1-volume.img");
    std::fs::write(&slice, volume_slice(&fixture.vhd)).expect("the volume slice is written");
    let report = scan_image(&slice, &opts).expect("the volume scans as an image");
    let _ = std::fs::remove_file(&slice);
    let record = report
        .records
        .iter()
        .find(|r| r.name == NAME)
        .unwrap_or_else(|| {
            panic!(
                "the deleted record for {NAME} is not in the scan; {} records seen",
                report.records.len()
            )
        });

    assert!(
        record.compressed,
        "the record should still say its stream was compressed.\ncompact said: {layout}"
    );
    assert_ne!(
        record.state,
        RecoveryState::Refused,
        "a compressed stream is decoded, not refused: {:?}",
        record.extract_refused
    );
    assert!(
        record.extract_refused.is_none(),
        "nothing was refused: {:?}",
        record.extract_refused
    );

    // The bytes that come back are the bytes that went in.
    let want = format!("{:x}", Sha256::new_with_prefix(body.as_bytes()).finalize());
    assert_eq!(
        record.sha256.as_deref(),
        Some(want.as_str()),
        "the recovered hash is the plaintext's, and the plaintext was built here"
    );
    let path = Path::new(
        record
            .extracted
            .as_deref()
            .expect("a compressed stream is written out"),
    );
    let got = std::fs::read(path).expect("the extracted file is there");
    assert_eq!(
        got.len(),
        body.len(),
        "the extracted file is the file's length, not a compression unit's"
    );
    assert_eq!(
        format!("{:x}", Sha256::new_with_prefix(&got).finalize()),
        want,
        "the bytes on disk are the bytes that went in"
    );
    assert!(
        record
            .note_codes
            .iter()
            .any(|c| c.code == "ntfs.compression_decoded"),
        "the record says the stream was decoded: {:?}",
        record.notes
    );
    let _ = std::fs::remove_dir_all(&out);
}
