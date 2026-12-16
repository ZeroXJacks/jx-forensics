//! Regression tests: the `$LogFile` reader and the replay, against a log built
//! in the layout the NTFS driver uses.
//!
//! `jx-forensics-logfile.img.gz` is the committed NTFS fixture with a
//! transaction log written into it by `tools/fixture/mklogfile.py`, in the
//! structures `fs/ntfs3/fslog.c` defines. Two things are worth stating about
//! what these tests prove:
//!
//! * the log is accepted by ntfs-3g's own replay tool, `ntfsrecover`, which is
//!   a second implementation reading the same bytes (`build-logfile.sh` runs
//!   it). That is what makes the field offsets here evidence rather than a
//!   preference;
//! * no log written by Windows has been tested. The fixture writer and this
//!   reader agree because both follow that format, not because the writer was
//!   written to satisfy this reader - but agreement with Microsoft's own writer
//!   is still the thing that has not been shown.

use std::io::Read;
use std::path::PathBuf;

use flate2::read::GzDecoder;
use jx_forensics_core::logfile::replay::{ReplayMode, ReplayOutcome};
use jx_forensics_core::{scan_image, ScanOptions};

const FIXTURE: &str = "jx-forensics-logfile.img.gz";
/// LSNs the fixture's writer put in the log.
const FIRST_LSN: u64 = 0x1000_0010;
const LAST_LSN: u64 = 0x1000_0030;
const CURRENT_LSN: u64 = 0x1000_0040;
/// The record whose name the volume lost and the log still holds.
const REDO_RECORD: u32 = 69;
/// The record the volume holds as a live file, whose previous occupant the log
/// remembers in its undo data.
const UNDO_RECORD: u32 = 68;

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

fn image_of(scratch: &Scratch, edit: impl FnOnce(&mut Vec<u8>)) -> PathBuf {
    let mut bytes = decompress(FIXTURE);
    edit(&mut bytes);
    let path = scratch.0.join("image.img");
    std::fs::write(&path, &bytes).expect("temp image written");
    path
}

fn scan(path: &std::path::Path, replay: Option<ReplayMode>) -> jx_forensics_core::ScanReport {
    let opts = ScanOptions {
        replay,
        ..ScanOptions::default()
    };
    scan_image(path, &opts).expect("scan succeeds")
}

/// The log's cluster runs, so a test can reach a page without knowing the
/// volume's free space by heart.
fn log_pages(path: &std::path::Path) -> (u64, u32) {
    let bytes = std::fs::read(path).expect("image readable");
    let mft_lcn = u64::from_le_bytes(bytes[0x30..0x38].try_into().unwrap());
    let cluster = bytes[0x0D] as u64 * 512;
    let base = (mft_lcn * cluster + 2 * 1024) as usize;
    let mut rec = bytes[base..base + 1024].to_vec();
    // Undo the fixup so the record can be walked.
    let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    for i in 1..count {
        let saved = [rec[usa_off + i * 2], rec[usa_off + i * 2 + 1]];
        rec[i * 512 - 2..i * 512].copy_from_slice(&saved);
    }
    let first = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    let used = u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]) as usize;
    let mut pos = first;
    while pos + 8 <= used {
        let atype = u32::from_le_bytes(rec[pos..pos + 4].try_into().unwrap());
        if atype == 0xFFFF_FFFF {
            break;
        }
        let len = u32::from_le_bytes(rec[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if atype == 0x80 {
            let run_off = u16::from_le_bytes([rec[pos + 0x20], rec[pos + 0x21]]) as usize;
            let p = pos + run_off;
            let lb = (rec[p] & 0x0F) as usize;
            let ob = (rec[p] >> 4) as usize;
            let lcn = i64::from_le_bytes({
                let mut b = [0u8; 8];
                b[..ob].copy_from_slice(&rec[p + 1 + lb..p + 1 + lb + ob]);
                if ob < 8 && rec[p + lb + ob] & 0x80 != 0 {
                    for byte in b.iter_mut().skip(ob) {
                        *byte = 0xFF;
                    }
                }
                b
            });
            return (lcn as u64 * cluster, cluster as u32);
        }
        pos += len;
    }
    panic!("$LogFile has no $DATA run");
}

#[test]
fn the_restart_page_is_read_and_its_clients_are_named() {
    let scratch = scratch("restart");
    let path = image_of(&scratch, |_| {});
    let report = scan(&path, None);
    let log = report.logfile.expect("an NTFS scan reports its log");

    assert!(log.note.is_none(), "note: {:?}", log.note);
    assert_eq!(log.stream_size, 64 * 4096, "the log is 64 pages of 4 KiB");
    assert!(!log.capped);
    assert_eq!(log.page_size, 4096);
    assert_eq!(log.system_page_size, 4096);
    assert_eq!(log.version.as_deref(), Some("1.1"));
    assert_eq!(
        log.restart_page_offset, 0,
        "the first restart page is newer"
    );
    assert_eq!(
        log.clients,
        vec!["$MFT".to_string(), "$LogFile".to_string()],
        "both clients are named from the restart area"
    );
    assert_eq!(log.current_lsn, Some(CURRENT_LSN));
    assert_eq!(log.client_restart_lsn, vec![0x1000_0000, 0x1000_0000]);
}

#[test]
fn every_formatted_page_is_walked_and_every_record_decoded() {
    let scratch = scratch("records");
    let path = image_of(&scratch, |_| {});
    let report = scan(&path, None);
    let log = report.logfile.expect("an NTFS scan reports its log");

    // 64 pages, two of them restart pages.
    assert_eq!(log.pages, 62, "every formatted log page is walked");
    assert_eq!(log.pages_rejected, 0);
    assert_eq!(log.records, 3, "three log records in the fixture");
    assert_eq!(log.records_rejected, 0);
    assert_eq!(log.first_lsn, Some(FIRST_LSN));
    assert_eq!(log.last_lsn, Some(LAST_LSN));
    let lsns: Vec<u64> = log.sample.iter().map(|r| r.lsn).collect();
    assert_eq!(
        lsns,
        vec![FIRST_LSN, FIRST_LSN + 0x10, FIRST_LSN + 0x20],
        "records in LSN order"
    );
}

#[test]
fn an_mft_record_change_names_the_record_and_the_operation() {
    let scratch = scratch("targets");
    let path = image_of(&scratch, |_| {});
    let report = scan(&path, None);
    let log = report.logfile.expect("an NTFS scan reports its log");

    let mft: Vec<(u32, String, Option<String>)> = log
        .sample
        .iter()
        .filter(|r| r.client_name == "$MFT")
        .map(|r| {
            (
                r.target_record.expect("an $MFT record names its target"),
                r.redo_op.clone().unwrap_or_default(),
                r.undo_op.clone(),
            )
        })
        .collect();
    assert_eq!(
        mft,
        vec![
            (
                REDO_RECORD,
                "InitializeFileRecordSegment".to_string(),
                Some("InitializeFileRecordSegment".to_string())
            ),
            (
                UNDO_RECORD,
                "DeallocateFileRecordSegment".to_string(),
                Some("InitializeFileRecordSegment".to_string())
            ),
        ],
        "the target record and both operations are decoded from LOG_REC_HDR"
    );

    let other = log
        .sample
        .iter()
        .find(|r| r.client_name == "$LogFile")
        .expect("the $LogFile client record is decoded too");
    assert_eq!(
        other.target_record, None,
        "only an $MFT record claims an MFT target"
    );
}

#[test]
fn the_volume_alone_has_lost_the_name_the_log_still_holds() {
    let scratch = scratch("before");
    let path = image_of(&scratch, |_| {});
    let report = scan(&path, None);
    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == REDO_RECORD)
        .expect("the record is still there, without its name");
    assert_eq!(record.name, "", "the volume's copy has no name left");
    assert!(record.replay.is_none(), "nothing was replayed");
}

#[test]
fn redo_gives_the_record_its_name_back_from_the_log() {
    let scratch = scratch("redo");
    let path = image_of(&scratch, |_| {});
    let report = scan(&path, Some(ReplayMode::Redo));

    let replay = report.logreplay.as_ref().expect("a replay summary");
    assert!(replay.refused.is_none(), "refused: {:?}", replay.refused);
    assert_eq!(replay.mode.as_deref(), Some("redo"));
    assert_eq!(replay.applied, 2, "both $MFT records were applied");
    assert_eq!(replay.mft_records_touched, 2);

    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == REDO_RECORD)
        .expect("the record is reported");
    assert_eq!(
        record.name, "report.txt",
        "the name came back from the log's redo data"
    );
    let evidence = record
        .replay
        .as_ref()
        .expect("the record says where it came from");
    assert_eq!(evidence.mode, "redo");
    assert_eq!(evidence.lsn, FIRST_LSN);
    assert_eq!(evidence.operation, "InitializeFileRecordSegment");
}

#[test]
fn undo_recovers_the_previous_occupant_of_a_record_that_is_in_use() {
    let scratch = scratch("undo");
    let path = image_of(&scratch, |_| {});

    // Without replay the record is a live file, and a scan of deleted records
    // does not mention it at all.
    let plain = scan(&path, None);
    assert!(
        !plain.records.iter().any(|r| r.mft_record == UNDO_RECORD),
        "a record in use is not a deleted record"
    );

    let report = scan(&path, Some(ReplayMode::Undo));
    let replay = report.logreplay.as_ref().expect("a replay summary");
    assert!(replay.refused.is_none(), "refused: {:?}", replay.refused);
    assert_eq!(replay.mode.as_deref(), Some("undo"));

    let record = report
        .records
        .iter()
        .find(|r| r.mft_record == UNDO_RECORD)
        .expect("the record the log put back is reported");
    assert_eq!(
        record.name, "photo.jpg",
        "the log's undo data names the file that occupied this record before"
    );
    let evidence = record.replay.as_ref().expect("and says where it came from");
    assert_eq!(evidence.mode, "undo");
    assert_eq!(evidence.lsn, LAST_LSN - 0x10);
    assert_eq!(evidence.operation, "InitializeFileRecordSegment");
}

#[test]
fn a_replay_never_writes_to_the_image() {
    let scratch = scratch("readonly");
    let path = image_of(&scratch, |_| {});
    let before = sha256_of(&path);
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();

    let _ = scan(&path, Some(ReplayMode::Redo));
    let _ = scan(&path, Some(ReplayMode::Undo));

    assert_eq!(before, sha256_of(&path), "the image's bytes are unchanged");
    assert_eq!(
        modified,
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        "and its modification time is unchanged"
    );
}

fn sha256_of(path: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).expect("image readable");
    hex::encode(Sha256::digest(&bytes))
}

#[test]
fn a_torn_log_page_is_refused_instead_of_half_replayed() {
    let scratch = scratch("torn");
    let (log_at, _) = log_pages(&image_of(&scratch, |_| {}));
    let path = image_of(&scratch, |bytes| {
        // Break the update sequence number at the end of the second sector of
        // the first page that holds records: that is what a torn write leaves.
        let page = log_at as usize + 4096;
        bytes[page + 1024 - 1] ^= 0xFF;
    });

    let err = scan_image(
        &path,
        &ScanOptions {
            replay: Some(ReplayMode::Redo),
            ..ScanOptions::default()
        },
    )
    .expect_err("a torn log cannot be replayed");
    let message = err.to_string();
    assert!(
        message.contains("did not validate"),
        "the refusal names the damage, got: {message}"
    );

    // And the scan without replay still reports the log it could read, with the
    // page counted as rejected.
    let plain = scan(&path, None);
    let log = plain.logfile.expect("the log is still reported");
    assert_eq!(log.pages_rejected, 1);
}

#[test]
fn an_operation_the_replay_does_not_implement_is_refused_by_name() {
    let scratch = scratch("op");
    let (log_at, _) = log_pages(&image_of(&scratch, |_| {}));
    let path = image_of(&scratch, |bytes| {
        // The first record's payload starts 0x30 bytes into its page, and its
        // redo operation is the first two bytes of that payload. Point it at
        // UpdateResidentValue, which needs attribute arithmetic this replay
        // does not do.
        let payload = log_at as usize + 4096 + 0x40 + 0x30;
        bytes[payload] = 0x07;
        bytes[payload + 1] = 0x00;
    });

    let err = scan_image(
        &path,
        &ScanOptions {
            replay: Some(ReplayMode::Redo),
            ..ScanOptions::default()
        },
    )
    .expect_err("an unimplemented operation refuses the replay");
    let message = err.to_string();
    assert!(
        message.contains("UpdateResidentValue"),
        "the refusal names the operation, got: {message}"
    );
}

#[test]
fn a_broken_lsn_chain_is_refused() {
    let scratch = scratch("chain");
    let (log_at, _) = log_pages(&image_of(&scratch, |_| {}));
    let path = image_of(&scratch, |bytes| {
        // The second record's previous LSN. Records are variable length, so the
        // second one starts after the first one's payload, aligned to 8.
        let page = log_at as usize + 4096;
        let first_len = u32::from_le_bytes(
            bytes[page + 0x40 + 0x18..page + 0x40 + 0x1C]
                .try_into()
                .unwrap(),
        ) as usize;
        let second = page + 0x40 + ((0x30 + first_len + 7) & !7);
        // Point it at an LSN no record ends on.
        bytes[second + 0x08..second + 0x10].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
    });

    let err = scan_image(
        &path,
        &ScanOptions {
            replay: Some(ReplayMode::Redo),
            ..ScanOptions::default()
        },
    )
    .expect_err("a broken chain refuses the replay");
    let message = err.to_string();
    assert!(
        message.contains("chain is broken"),
        "the refusal names the chain, got: {message}"
    );
}

#[test]
fn a_log_with_no_restart_page_says_so() {
    // mkntfs zeroes `$LogFile`, which is what a freshly formatted volume looks
    // like. The reader must say that plainly rather than report an empty log as
    // a clean one, and the replay must refuse.
    let scratch = scratch("empty");
    let gz = fixture_dir().join("jx-forensics-fixture.img.gz");
    let mut file = std::fs::File::open(&gz).expect("the plain fixture is there");
    let mut bytes = Vec::new();
    GzDecoder::new(&mut file)
        .read_to_end(&mut bytes)
        .expect("it decompresses");
    let path = scratch.0.join("plain.img");
    std::fs::write(&path, &bytes).expect("written");

    let report = scan(&path, None);
    let log = report.logfile.expect("the log section is present");
    assert_eq!(log.records, 0);
    let note = log.note.unwrap_or_default();
    assert!(
        note.contains("no restart page validated"),
        "honest note, got: {note}"
    );

    let err = scan_image(
        &path,
        &ScanOptions {
            replay: Some(ReplayMode::Redo),
            ..ScanOptions::default()
        },
    )
    .expect_err("an empty log cannot be replayed");
    assert!(
        err.to_string().contains("no restart page validated"),
        "got: {err}"
    );
}

#[test]
fn a_replay_outcome_reports_what_it_applied() {
    // The outcome type is the seam the scan uses; check it directly so a
    // refactor of the scan cannot quietly turn a refusal into an empty view.
    let scratch = scratch("outcome");
    let path = image_of(&scratch, |_| {});
    let mut img = jx_forensics_core::Image::open(&path).expect("image opens");
    let mut reader = jx_forensics_core::MftReader::open(&mut img).expect("ntfs opens");
    let outcome = jx_forensics_core::logfile::replay::run(&mut reader, ReplayMode::Redo, 64 << 20)
        .expect("replay runs");
    match outcome {
        ReplayOutcome::Applied(replay) => {
            assert_eq!(replay.summary.applied, 2);
            assert_eq!(replay.view.len(), 2, "two records carry replayed bytes");
            assert!(replay.view.contains_key(&REDO_RECORD));
        }
        ReplayOutcome::Refused(replay) => panic!("refused: {:?}", replay.summary.refused),
    }
}
