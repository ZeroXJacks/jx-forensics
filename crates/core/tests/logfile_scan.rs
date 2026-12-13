//! Regression test: the `$LogFile` reader against a log it can decode.
//!
//! `jx-forensics-logfile.img.gz` is an NTFS volume formatted by `mkntfs` with a
//! transaction log written into it by `tools/fixture/mklogfile.py`: a restart
//! page with two clients, two pages of log records and pages that were never
//! written, in the layout Microsoft documents. No driver on this machine writes
//! a real NTFS log, so what these tests prove is the reader against that writer
//! and not against a log Windows produced. They do prove the things that can be
//! proved this way: every field is read from the offset it claims, a record is
//! attributed to the MFT record it names, and a torn page is refused instead of
//! being believed.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use jx_forensics_core::logfile::LogFileSummary;
use jx_forensics_core::{scan_image, ScanOptions};

/// LSNs the fixture's writer put in the log.
const FIRST_LSN: u64 = 0x1000_0010;
const LAST_LSN: u64 = 0x1000_0040;
const CURRENT_LSN: u64 = 0x1000_0060;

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
        "jx-logfile-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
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

fn log_of(scratch: &Scratch, fixture: &str, edit: impl FnOnce(&mut Vec<u8>)) -> LogFileSummary {
    let mut bytes = decompress(fixture);
    edit(&mut bytes);
    let image = scratch.0.join("image.img");
    std::fs::write(&image, &bytes).expect("temp image written");
    let report = scan_image(&image, &ScanOptions::default()).expect("scan succeeds");
    report.logfile.expect("an NTFS scan reports its log")
}

#[test]
fn the_restart_page_is_read_and_its_clients_are_named() {
    let scratch = scratch("restart");
    let log = log_of(&scratch, "jx-forensics-logfile.img.gz", |_| {});

    assert!(log.note.is_none(), "note: {:?}", log.note);
    assert_eq!(log.stream_size, 20_480, "the log is five 4 KiB pages");
    assert_eq!(log.bytes_read, 20_480);
    assert!(!log.capped);
    assert_eq!(log.page_size, 4096);
    assert_eq!(log.system_page_size, 4096);
    assert_eq!(log.version.as_deref(), Some("1.1"));
    assert_eq!(
        log.clients,
        vec!["$MFT".to_string(), "$LogFile".to_string()],
        "both clients are named from the restart area"
    );
    assert_eq!(log.current_lsn, Some(CURRENT_LSN));
}

#[test]
fn every_written_page_is_walked_and_every_record_decoded() {
    let scratch = scratch("records");
    let log = log_of(&scratch, "jx-forensics-logfile.img.gz", |_| {});

    assert_eq!(log.pages, 2, "two pages carry records");
    assert_eq!(log.pages_rejected, 0);
    assert_eq!(log.records, 4, "four log records in the fixture");
    assert_eq!(log.records_rejected, 0);
    assert_eq!(log.first_lsn, Some(FIRST_LSN));
    assert_eq!(log.last_lsn, Some(LAST_LSN));
    assert_eq!(log.sample.len(), 4);
    let lsns: Vec<u64> = log.sample.iter().map(|r| r.lsn).collect();
    assert_eq!(
        lsns,
        vec![
            FIRST_LSN,
            FIRST_LSN + 0x10,
            FIRST_LSN + 0x20,
            FIRST_LSN + 0x30
        ],
        "records in the order the log holds them"
    );
}

#[test]
fn an_mft_record_change_names_the_record_and_the_offset() {
    let scratch = scratch("targets");
    let log = log_of(&scratch, "jx-forensics-logfile.img.gz", |_| {});

    let mft: Vec<(u32, u16)> = log
        .sample
        .iter()
        .filter(|r| r.client_name == "$MFT")
        .map(|r| {
            (
                r.target_record.expect("an $MFT record names its target"),
                r.target_offset.expect("and the offset inside it"),
            )
        })
        .collect();
    assert_eq!(mft, vec![(33, 0x2A0), (34, 0x100), (35, 0x018)]);

    let other = log
        .sample
        .iter()
        .find(|r| r.client_name == "$LogFile")
        .expect("the $LogFile client record is decoded too");
    assert_eq!(other.record_type, 1);
    assert_eq!(
        other.target_record, None,
        "only an $MFT record claims an MFT target"
    );
    assert!(
        !other.payload_head.is_empty(),
        "the payload's first bytes are kept as hex"
    );
}

#[test]
fn a_torn_page_is_refused_instead_of_believed() {
    let scratch = scratch("torn");
    // The first log page starts at cluster 12 on this volume (cluster 11 is the
    // restart page), 4096 B clusters. Break the update sequence number in one of
    // its sectors: that is what a torn write leaves behind, and the page must
    // not be decoded.
    let log = log_of(&scratch, "jx-forensics-logfile.img.gz", |bytes| {
        let page = 12 * 4096;
        let sector_end = page + 1024;
        bytes[sector_end - 1] ^= 0xFF;
    });

    assert_eq!(log.pages, 1, "the intact page is still walked");
    assert_eq!(log.pages_rejected, 1, "the torn page is counted, not read");
    assert_eq!(log.records, 2, "only the intact page's records are decoded");
}

#[test]
fn a_log_with_no_restart_page_says_so() {
    // mkntfs zeroes `$LogFile`, which is what a freshly formatted volume looks
    // like. The reader must say that plainly rather than report an empty log as
    // a clean one.
    let scratch = scratch("empty");
    let log = log_of(&scratch, "jx-forensics-fixture.img.gz", |_| {});

    assert_eq!(log.records, 0);
    let note = log.note.unwrap_or_default();
    assert!(
        note.contains("no restart page validated"),
        "honest note, got: {note}"
    );
}

#[test]
fn the_log_is_read_from_the_clusters_its_runlist_names() {
    let scratch = scratch("runs");
    let log = log_of(&scratch, "jx-forensics-logfile.img.gz", |_| {});

    // If the reader had used record 2's original (empty) $DATA, or the wrong
    // cluster size, it would have found no restart page at all.
    assert!(log.note.is_none());
    assert_eq!(log.bytes_read, log.stream_size);
    assert!(Path::new(&scratch.0).is_dir());
}
