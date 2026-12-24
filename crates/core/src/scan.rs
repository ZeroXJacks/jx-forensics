//! The scan: find deleted records, rebuild their paths, judge their clusters,
//! extract what can be extracted.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::logfile::replay::{AppliedChange, ReplayMode, ReplayOutcome, ReplaySummary};
use crate::mft::{AllocState, ClusterBitmap, MftReader};
use crate::ntfs::{self, MftRecord, FIRST_USER_RECORD, ROOT_RECORD};
use crate::pro::{JournalResolver, ProStage, ProStatus};
use crate::report::{
    CarveSummary, CarvedItem, JournalEvidence, JournalSummary, Notes, RecordKind, RecoveredRecord,
    RecoveryState, RunDetail, StreamInfo, VolumeInfo,
};
use crate::{Image, Partition, Volume};

/// A sink the caller hands the scan so it can show work as it happens, record by
/// record, instead of waiting for the whole volume. The desktop app uses it to
/// fill its extraction log while the engine is still writing.
pub type RecordSink = Arc<dyn Fn(&RecoveredRecord) + Send + Sync>;

#[derive(Clone, Default)]
pub struct ScanOptions {
    /// Include NTFS metadata records (0..24). Off by default: they are never
    /// user files and they are never deleted.
    pub include_metadata: bool,
    /// Directory to write recovered content into. Must not be the source.
    pub extract_dir: Option<PathBuf>,
    /// Drop records below this confidence before reporting.
    pub min_confidence: Option<f64>,
    /// Leave deleted directory records out of the output.
    pub skip_dirs: bool,
    /// Called once per record, as it is finished, in scan order.
    pub on_record: Option<RecordSink>,
    /// Stream the records instead of keeping them: each one goes to
    /// `on_record` in output order and the report comes back with an empty list.
    /// That is what keeps memory flat as the number of records grows; the caller
    /// has to be ready to receive every record through the sink.
    pub stream_records: bool,
    /// The paid stage, when this build has one and the licence allowed it.
    /// `None` means the paid code is not in this executable at all.
    pub pro: Option<Arc<dyn ProStage>>,
    /// What to report about the paid stage, with the reason when it is absent.
    pub pro_status: ProStatus,
    /// The private key of an EFS certificate, when the caller has one. Without
    /// it an encrypted stream is refused with the certificate it needs; with
    /// it, the stream is decrypted and written.
    pub efs_key: Option<Arc<crate::efs::key::EfsKey>>,
    /// The password an AD-encrypted EWF container needs. `None` for everything
    /// else, including plain E01 and Ex01 sets.
    pub ewf_password: Option<String>,
    /// Apply the volume's `$LogFile` before the scan, in memory, in this
    /// direction. `None` means the log is only reported, not applied, which is
    /// what every scan did before replay existed.
    pub replay: Option<ReplayMode>,
    /// Which partition to scan, 1-based, when the image is a whole disk.
    /// `None` scans the only readable volume and refuses when there is more
    /// than one, rather than picking for the user.
    pub partition: Option<u32>,
    /// What to do when a destination file already exists. Renaming is the
    /// default; overwriting is not offered at all, because a recovered file is
    /// the only copy of something that was deleted once already.
    pub on_conflict: crate::safeio::ConflictPolicy,
    /// Read clusters whose allocation state is unknown. Off by default: bytes
    /// from a cluster `$Bitmap` cannot speak for may belong to another file,
    /// and writing them under the deleted file's name is the failure this tool
    /// exists to prevent. A caller that turns this on gets the bytes and a note
    /// on every record that used it.
    pub extract_unknown: bool,
    /// Hash the source file and put its digest in the report.
    ///
    /// On by default for images up to [`IMAGE_HASH_LIMIT`]: a report that does
    /// not say which bytes produced it cannot be tied to an exhibit later. Above
    /// the limit the hash is skipped unless the caller asks, and the report says
    /// it was skipped and why, rather than leaving the field empty and letting a
    /// reader assume the image was never hashed at all.
    pub hash_image: Option<bool>,
}

/// Images up to this size are hashed without being asked.
pub const IMAGE_HASH_LIMIT: u64 = 4 * 1024 * 1024 * 1024;

impl std::fmt::Debug for ScanOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanOptions")
            .field("include_metadata", &self.include_metadata)
            .field("extract_dir", &self.extract_dir)
            .field("min_confidence", &self.min_confidence)
            .field("skip_dirs", &self.skip_dirs)
            .field("stream_records", &self.stream_records)
            .field("ewf_password", &self.ewf_password.as_ref().map(|_| "<set>"))
            .field("partition", &self.partition)
            .field("on_record", &self.on_record.as_ref().map(|_| "<sink>"))
            .field("pro", &self.pro.as_ref().map(|_| "<paid stage>"))
            .field("replay", &self.replay)
            .field("on_conflict", &self.on_conflict.as_str())
            .field("extract_unknown", &self.extract_unknown)
            .field("hash_image", &self.hash_image)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub volume: VolumeInfo,
    pub records: Vec<RecoveredRecord>,
    /// Present when the volume had a readable change journal.
    pub journal: Option<JournalSummary>,
    /// What the carve pass found, when it ran.
    pub carved: Vec<CarvedItem>,
    /// What the carve pass covered.
    pub carve: Option<CarveSummary>,
    /// Whether the paid stage ran, and why not when it did not.
    pub pro: ProStatus,
    /// What the volume's `$LogFile` held, when it was read.
    pub logfile: Option<crate::logfile::LogFileSummary>,
    /// What a `$LogFile` replay did, when one was asked for. A refused replay
    /// never reaches a report: the scan fails instead, because a report that
    /// looks replayed but is not is worse than no report.
    pub logreplay: Option<ReplaySummary>,
    /// Where the bytes came from, when a paid stage supplied them: a shadow
    /// copy rather than the volume as it is now. Absent means the image itself.
    pub volume_source: Option<crate::pro::SubstitutedVolume>,
    /// The SHA-256 of the source file this report came from, when it was
    /// computed: the exhibit's own fingerprint, not a hash of what was read out
    /// of it.
    pub source_sha256: Option<String>,
    /// Why the source hash is absent, when it is absent.
    pub source_hash_skipped: Option<String>,
    /// Records the image would not give back: a truncated image, a bad sector
    /// where a record should be. They are counted here rather than ending the
    /// scan, because a record that cannot be read is a fact about the image and
    /// not a reason to report nothing.
    pub unreadable: Vec<UnreadableRecord>,
}

/// One MFT record the image could not return, and why.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UnreadableRecord {
    pub mft_record: u32,
    /// What the read said, in the reader's own words.
    pub error: String,
}

impl ScanReport {
    /// The carved items as their own JSONL stream.
    ///
    /// They are kept out of the record stream on purpose: a carved file is not
    /// a record, and a consumer that counts records must not count it as one.
    pub fn to_carved_jsonl(&self) -> String {
        let mut out = String::new();
        for item in &self.carved {
            match serde_json::to_string(item) {
                Ok(line) => {
                    out.push_str(&line);
                    out.push('\n');
                }
                Err(e) => out.push_str(&format!("{{\"error\":\"{e}\"}}\n")),
            }
        }
        out
    }

    /// One JSON object per line, the documented contract.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for r in &self.records {
            match serde_json::to_string(r) {
                Ok(line) => {
                    out.push_str(&line);
                    out.push('\n');
                }
                Err(e) => out.push_str(&format!("{{\"error\":\"{e}\"}}\n")),
            }
        }
        // A record the image would not return is not a record and is never
        // written as one: it goes in its own line, under its own key, so a
        // consumer that counts records does not count it and a consumer that
        // checks coverage can still see the gap.
        out.push_str(&unreadable_jsonl(&self.unreadable));
        out
    }
}

/// Where the volume being scanned sits inside the image.
#[derive(Debug, Clone, Default)]
pub struct Location {
    /// Byte offset of the volume from the start of the image.
    pub offset: u64,
    /// The volume's length when the table states one.
    pub length: Option<u64>,
    /// 1-based index in the image's partition table; 0 for a volume image.
    pub partition_index: u32,
    /// `mbr`, `gpt`, or empty for a volume image.
    pub partition_scheme: &'static str,
}

pub fn scan_image(path: &Path, opts: &ScanOptions) -> Result<ScanReport> {
    let at = locate(path, opts)?;
    let (source_sha256, source_hash_skipped) = hash_source(path, opts)?;
    // A paid stage may have a different volume to read. A shadow copy is the
    // volume with some of its blocks replaced, and everything above the Volume
    // trait reads it without knowing which it holds.
    if let Some(stage) = opts.pro.as_ref() {
        if let Some(mut volume) = stage.substitute_volume(path, &at)? {
            // The layer hands back a volume, not an image: its offsets start at
            // zero, so the partition the image named does not apply to it.
            let mut report = scan_volume(volume.as_mut(), path, &Location::default(), opts)?;
            report.volume_source = stage.substituted_volume();
            report.source_sha256 = source_sha256;
            report.source_hash_skipped = source_hash_skipped;
            return Ok(report);
        }
    }
    let mut report = scan_volume_at(path, &at, opts)?;
    report.source_sha256 = source_sha256;
    report.source_hash_skipped = source_hash_skipped;
    Ok(report)
}

/// SHA-256 of the source file, and why it was not computed when it was not.
fn hash_source(path: &Path, opts: &ScanOptions) -> Result<(Option<String>, Option<String>)> {
    use sha2::{Digest, Sha256};
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        // A volume handed over by a paid stage may have no file behind it; the
        // scan itself will say what it can.
        Err(_) => {
            return Ok((
                None,
                Some("the source is not a file this process can open".to_string()),
            ))
        }
    };
    if !meta.is_file() {
        return Ok((
            None,
            Some("the source is not a regular file".to_string()),
        ));
    }
    let size = meta.len();
    let wanted = opts.hash_image.unwrap_or(size <= IMAGE_HASH_LIMIT);
    if !wanted {
        return Ok((
            None,
            Some(format!(
                "{size} bytes is above the {IMAGE_HASH_LIMIT} byte limit for hashing without \
                 being asked; pass the hash option to compute it"
            )),
        ));
    }
    let mut file = std::fs::File::open(path)
        .map_err(|e| Error::Other(format!("cannot read {} to hash it: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        use std::io::Read;
        let n = file
            .read(&mut buf)
            .map_err(|e| Error::Other(format!("cannot read {} to hash it: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((Some(hex::encode(hasher.finalize())), None))
}

/// Scan a volume the caller supplies, rather than a file this crate opens.
///
/// This is the entry point for a layer that derives a volume's bytes - the same
/// bytes, or some of them replaced by an earlier state - and hands them over as
/// a [`Volume`]. It reads the volume's own boot sector and refuses a filesystem
/// it does not scan through a `Volume`: FAT and exFAT are scanned from their
/// file, and a caller that has one of those has the file already.
pub fn scan_volume(
    volume: &mut dyn Volume,
    path: &Path,
    at: &Location,
    opts: &ScanOptions,
) -> Result<ScanReport> {
    let raw = volume.read_at(0, 512)?;
    if crate::fat::Boot::probe(&raw).is_some() || crate::exfat::Boot::probe(&raw).is_some() {
        return Err(Error::Other(
            "this entry point scans an NTFS volume through a Volume; a FAT32 or exFAT volume is \
             scanned from its file with scan_image"
                .to_string(),
        ));
    }
    scan_ntfs_volume(volume, path, at, opts)
}

/// Find the volume to scan.
///
/// An image that starts with a filesystem is a volume image and is scanned from
/// byte 0, which is what every release before this one assumed. An image that
/// starts with a partition table is a whole disk, which is what a real
/// acquisition usually is, so the table is read and one volume is chosen. When
/// there is more than one to choose from, nothing is chosen: a scan that picked
/// one of three volumes without saying so would be the kind of quiet wrong
/// answer this tool exists to avoid.
fn locate(path: &Path, opts: &ScanOptions) -> Result<Location> {
    {
        let mut img = Image::open_with_password(path, opts.ewf_password.as_deref())?;
        if filesystem_at(&mut img, 0).is_some() {
            return Ok(Location::default());
        }
    }
    let table = {
        let mut img = Image::open_with_password(path, opts.ewf_password.as_deref())?;
        crate::partition::read_table(&mut img)?
    };
    if table.is_empty() {
        // Neither a filesystem nor a table: the same error a caller has always
        // had for an image that is not a volume.
        return Err(Error::NotNtfs);
    }

    let mut readable: Vec<Partition> = Vec::new();
    for partition in &table {
        let mut img = Image::open_window(path, partition.offset, Some(partition.length))?;
        if filesystem_at(&mut img, 0).is_some() {
            readable.push(partition.clone());
        }
    }

    let chosen = match opts.partition {
        Some(index) => {
            let found = table.iter().find(|p| p.index == index).ok_or_else(|| {
                Error::Other(format!(
                    "the image has no partition {index}; it lists {}",
                    describe(&table)
                ))
            })?;
            if !readable.iter().any(|p| p.index == index) {
                return Err(Error::Other(format!(
                    "partition {index} ({} at {:#x}) holds no filesystem this build can read",
                    found.type_name, found.offset
                )));
            }
            found.clone()
        }
        None if readable.len() == 1 => readable[0].clone(),
        None if readable.is_empty() => {
            return Err(Error::Other(format!(
                "the image has a partition table and no volume this build can read; it lists {}",
                describe(&table)
            )))
        }
        None => {
            return Err(Error::Other(format!(
                "the image holds {} volumes this build can read ({}); pass --partition <n> to \
                 choose one",
                readable.len(),
                describe(&readable)
            )))
        }
    };

    Ok(Location {
        offset: chosen.offset,
        length: Some(chosen.length),
        partition_index: chosen.index,
        partition_scheme: chosen.scheme,
    })
}

fn describe(table: &[Partition]) -> String {
    table
        .iter()
        .map(|p| {
            let label = if p.label.is_empty() {
                String::new()
            } else {
                format!(" '{}'", p.label)
            };
            format!(
                "{} {} {} at {:#x} ({} bytes){label}",
                p.scheme, p.index, p.type_name, p.offset, p.length
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Which filesystem's boot sector is at this offset of the volume, if any.
fn filesystem_at(img: &mut dyn Volume, offset: u64) -> Option<&'static str> {
    let raw = img.read_at(offset, 512).ok()?;
    if crate::ntfs::BootSector::parse(&raw).is_ok() {
        return Some("ntfs");
    }
    if crate::fat::Boot::probe(&raw).is_some() {
        return Some("fat32");
    }
    if crate::exfat::Boot::probe(&raw).is_some() {
        return Some("exfat");
    }
    None
}

/// Scan the volume at `at` of the image at `path`, whichever decoder its own
/// boot sector calls for.
fn scan_volume_at(path: &Path, at: &Location, opts: &ScanOptions) -> Result<ScanReport> {
    let mut img =
        Image::open_window_with_password(path, at.offset, at.length, opts.ewf_password.as_deref())?;
    let raw = img.read_at(0, 512)?;
    if crate::fat::Boot::probe(&raw).is_some() {
        return crate::fat::scan(path, at, opts);
    }
    if crate::exfat::Boot::probe(&raw).is_some() {
        return crate::exfat::scan(path, at, opts);
    }
    scan_ntfs_volume(&mut img, path, at, opts)
}

/// The NTFS path, over any [`Volume`]: the volume's own bytes, or a layer's.
fn scan_ntfs_volume(
    img: &mut dyn Volume,
    path: &Path,
    at: &Location,
    opts: &ScanOptions,
) -> Result<ScanReport> {
    let mut reader = MftReader::open(img)?;
    // A `$Bitmap` the image will not return is a volume with no allocation map,
    // not a volume worth refusing: the scan says the map is missing and goes on.
    let mut early_unreadable: Vec<UnreadableRecord> = Vec::new();
    let bitmap = match reader.load_bitmap() {
        Ok(b) => b,
        Err(e) => {
            early_unreadable.push(UnreadableRecord {
                mft_record: 6,
                error: e.to_string(),
            });
            None
        }
    };

    // A replay runs before the record loop, so every later read of a record
    // sees the bytes the log says it should have. A refused replay is an
    // error: the caller asked for the log to be applied, and a scan that
    // quietly ran without it would read as a replay that found nothing.
    let mut replay_summary: Option<ReplaySummary> = None;
    let mut replay_evidence: Option<(ReplayMode, BTreeMap<u32, AppliedChange>)> = None;
    if let Some(mode) = opts.replay {
        match crate::logfile::replay::run(&mut reader, mode, 64 * 1024 * 1024)? {
            ReplayOutcome::Applied(replay) => {
                replay_evidence = Some((mode, replay.evidence.clone()));
                reader.set_overlay(replay.view.clone());
                replay_summary = Some(replay.summary);
            }
            ReplayOutcome::Refused(replay) => {
                return Err(Error::Other(format!(
                    "the $LogFile replay refused: {}",
                    replay.summary.refused.unwrap_or_default()
                )));
            }
        }
    }

    let volume = VolumeInfo {
        path: path.display().to_string(),
        image_size: reader.image().len(),
        bytes_per_sector: reader.boot.bytes_per_sector,
        cluster_size: reader.boot.cluster_size,
        cluster_count: reader.boot.cluster_count,
        mft_lcn: reader.boot.mft_lcn,
        mft_record_size: reader.boot.mft_record_size,
        mft_records: reader.record_count,
        mft_runs: reader.mft_runs.len(),
        mft_source: reader.mft_source.as_str().to_string(),
        volume_serial: reader.boot.serial,
        clusters_allocated: bitmap.as_ref().map(|b| b.allocated_count()),
        filesystem: "ntfs".to_string(),
        partition_offset: at.offset,
        partition_index: at.partition_index,
        partition_scheme: at.partition_scheme.to_string(),
        bitmap_clusters: bitmap.as_ref().map(|b| b.covered()),
        bitmap_complete: bitmap.as_ref().map(|b| b.is_complete()).unwrap_or(false),
        bitmap_state: match bitmap.as_ref() {
            None => "missing",
            Some(b) if b.is_complete() => "complete",
            Some(_) => "truncated",
        }
        .to_string(),
    };

    // The paid stage reads the journal once, before the record loop: replaying
    // it per record would re-parse the same megabyte a few hundred times. With
    // no stage there is no journal, and the report says why.
    let resolver: Option<Box<dyn JournalResolver>> = match opts.pro.as_ref() {
        Some(stage) => stage.open_journal(&mut reader)?,
        None => None,
    };
    let journal_summary = resolver.as_ref().map(|r| r.summary());

    // Two passes. The first learns the order without extracting anything: the
    // output is sorted by path, and sorting needs every path before the first
    // record can be written. The second re-reads each record in that order and
    // emits it, so the only thing that grows with the volume is a list of paths
    // and record numbers, not every record.
    // Ownership first. A bitmap bit says a cluster is marked taken; it does not
    // say by whom. A live record's runlist does, and that is the difference
    // between "marked allocated" and "this other file owns it now". The deleted
    // records' own claims are collected in the same pass, because two deleted
    // records pointing at one set of clusters cannot both be right.
    let (extents, mut unreadable) = collect_extents(&mut reader, opts)?;
    unreadable.extend(early_unreadable);

    let mut order: Vec<(String, u32)> = Vec::new();
    {
        let mut probe = opts.clone();
        probe.extract_dir = None;
        probe.on_record = None;
        for index in 0..reader.record_count {
            match build_record(
                &mut reader,
                &probe,
                bitmap.as_ref(),
                resolver.as_deref(),
                replay_evidence.as_ref(),
                &extents,
                index,
            ) {
                Ok(Some(rec)) => order.push((rec.path.clone(), rec.mft_record)),
                Ok(None) => {}
                // A record the image will not return is counted and reported:
                // one bad record must not cost the scan every other file.
                Err(e) => note_unreadable(&mut unreadable, index, &e),
            }
        }
    }
    order.sort();

    let mut records = Vec::new();
    for (_, index) in order {
        let rec = match build_record(
            &mut reader,
            opts,
            bitmap.as_ref(),
            resolver.as_deref(),
            replay_evidence.as_ref(),
            &extents,
            index,
        ) {
            Ok(Some(rec)) => rec,
            Ok(None) => continue,
            Err(e) => {
                note_unreadable(&mut unreadable, index, &e);
                continue;
            }
        };
        if let Some(sink) = opts.on_record.as_ref() {
            sink(&rec);
        }
        if !opts.stream_records {
            records.push(rec);
        }
    }

    records.sort_by(|a, b| a.path.cmp(&b.path).then(a.mft_record.cmp(&b.mft_record)));

    // Carving runs last and only over free clusters: a cluster another file
    // owns is that file's, and reading it as a carved candidate would be a
    // claim the image cannot support. The pass itself lives in the paid
    // component; the free build never compiles that call.
    let mut report = ScanReport {
        volume,
        records,
        journal: journal_summary,
        carved: Vec::new(),
        carve: None,
        pro: opts.pro_status.clone(),
        logfile: None,
        logreplay: replay_summary,
        volume_source: None,
        source_sha256: None,
        source_hash_skipped: None,
        unreadable,
    };
    // The metadata log is read after the records: it is evidence about changes
    // to records this scan has already reported, not a source of new ones. A
    // log the image will not give back is a log this report does not have, not
    // a reason to throw away every record already read.
    match crate::logfile::read(&mut reader, 64 * 1024 * 1024) {
        Ok(summary) => report.logfile = Some(summary),
        Err(e) => note_unreadable(&mut report.unreadable, LOGFILE_RECORD, &e),
    }

    if let Some(stage) = opts.pro.as_ref() {
        stage.carve(
            &mut reader,
            bitmap.as_ref(),
            &mut report,
            opts.extract_dir.as_deref(),
        )?;
        // The paid stage fills the carve section; the engine checks it before
        // the report leaves the scan, so neither edition can hand out a header
        // that calls a joined file whole.
        if let Some(summary) = report.carve.as_ref() {
            summary.check(&report.carved)?;
        }
    }
    Ok(report)
}

/// The record number `$LogFile` has in the table, for a log that will not read.
const LOGFILE_RECORD: u32 = 2;

/// The unreadable records as JSONL lines, each under an `unreadable` key.
pub fn unreadable_jsonl(list: &[UnreadableRecord]) -> String {
    let mut out = String::new();
    for u in list {
        if let Ok(line) = serde_json::to_string(u) {
            out.push_str("{\"unreadable\":");
            out.push_str(&line);
            out.push_str("}\n");
        }
    }
    out
}

/// Remove the empty folders this tool had to make up for a record that was not
/// written. Only names it invented (they start with '_') are removed, so a real
/// folder the user chose is never touched, and only while they are empty.
fn prune_invented_dirs(path: &Path) {
    let mut dir = path.parent();
    while let Some(d) = dir {
        let invented = d
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('_'));
        if !invented || std::fs::remove_dir(d).is_err() {
            break;
        }
        dir = d.parent();
    }
}

/// Record one unreadable record, once per record number.
fn note_unreadable(list: &mut Vec<UnreadableRecord>, index: u32, e: &crate::Error) {
    if list.iter().any(|u| u.mft_record == index) {
        return;
    }
    list.push(UnreadableRecord {
        mft_record: index,
        error: e.to_string(),
    });
}

/// Who claims which clusters.
///
/// The bitmap answers "is this cluster marked taken". It cannot answer "is it
/// this file's", and the difference is the whole verdict: a cluster a live
/// record's runlist covers belongs to that file now, whatever the bitmap says,
/// and two deleted records cannot both own the same clusters.
#[derive(Default)]
struct Extents {
    /// (first cluster, one past the last, owning record), sorted by first.
    live: Vec<(u64, u64, u32)>,
    /// The same for records that are not in use.
    deleted: Vec<(u64, u64, u32)>,
}

impl Extents {
    fn build(mut live: Vec<(u64, u64, u32)>, mut deleted: Vec<(u64, u64, u32)>) -> Self {
        live.sort_unstable();
        deleted.sort_unstable();
        Self { live, deleted }
    }

    /// The live record that owns this cluster, if one does.
    fn live_owner(&self, cluster: u64) -> Option<u32> {
        owner_in(&self.live, cluster, None)
    }

    /// Another deleted record that claims this cluster, if one does.
    fn other_deleted_owner(&self, cluster: u64, index: u32) -> Option<u32> {
        owner_in(&self.deleted, cluster, Some(index))
    }
}

fn owner_in(spans: &[(u64, u64, u32)], cluster: u64, skip: Option<u32>) -> Option<u32> {
    // Extents are few and sorted; a binary search finds the last one that could
    // contain the cluster, and the scan walks back a step or two at most.
    let at = spans.partition_point(|(start, _, _)| *start <= cluster);
    for (start, end, owner) in spans[..at].iter().rev().take(8) {
        if *start <= cluster && cluster < *end && Some(*owner) != skip {
            return Some(*owner);
        }
    }
    None
}

/// The `$DATA` an `$ATTRIBUTE_LIST` says lives in extension records, merged.
///
/// Runs are appended in VCN order: the first entry starts at VCN 0 and each
/// continuation begins where the one before it ended, which is what makes the
/// concatenation the stream and not a pile of runs. Returns the merged attribute
/// and the extension records it came from.
fn merge_extension_data(
    reader: &mut MftReader<'_>,
    list: &ntfs::Attribute,
    index: u32,
) -> Result<Option<(ntfs::Attribute, Vec<u32>)>> {
    let bytes = if list.non_resident {
        match read_attribute_bytes(reader, list)? {
            Some(bytes) => bytes,
            None => return Ok(None),
        }
    } else {
        list.value.clone()
    };
    let mut entries: Vec<ntfs::AttrListEntry> = ntfs::parse_attribute_list(&bytes)
        .into_iter()
        .filter(|e| e.atype == ntfs::AT_DATA && e.record() != u64::from(index))
        .collect();
    if entries.is_empty() {
        return Ok(None);
    }
    entries.sort_by_key(|e| e.lowest_vcn);
    let mut merged: Option<ntfs::Attribute> = None;
    let mut used: Vec<u32> = Vec::new();
    for entry in entries {
        let ext_index = entry.record();
        if ext_index > u64::from(u32::MAX) {
            continue;
        }
        let Some(ext) = reader.record(ext_index as u32)? else {
            continue;
        };
        let Some(attr) = ext
            .attrs
            .iter()
            .find(|a| a.atype == ntfs::AT_DATA && a.attr_id == entry.attr_id)
        else {
            continue;
        };
        match merged.as_mut() {
            None => {
                let mut first = attr.clone();
                first.runs = attr.runs.clone();
                merged = Some(first);
            }
            Some(into) => {
                into.runs.extend(attr.runs.iter().cloned());
                into.data_size = into.data_size.max(attr.data_size);
                into.alloc_size = into.alloc_size.max(attr.alloc_size);
                into.init_size = into.init_size.max(attr.init_size);
            }
        }
        if !used.contains(&(ext_index as u32)) {
            used.push(ext_index as u32);
        }
    }
    Ok(merged.map(|a| (a, used)))
}

/// Read every record's extents once, before the scan judges anything.
fn collect_extents(
    reader: &mut MftReader<'_>,
    opts: &ScanOptions,
) -> Result<(Extents, Vec<UnreadableRecord>)> {
    let mut live = Vec::new();
    let mut deleted = Vec::new();
    let mut unreadable = Vec::new();
    for index in 0..reader.record_count {
        if index < FIRST_USER_RECORD && !opts.include_metadata {
            continue;
        }
        let rec = match reader.record(index) {
            Ok(Some(rec)) => rec,
            Ok(None) => continue,
            // Ownership is evidence, and a record that will not read has none to
            // give. Losing its claim is a gap in the ownership map, not a reason
            // to abandon the other records in the image.
            Err(e) => {
                unreadable.push(UnreadableRecord {
                    mft_record: index,
                    error: e.to_string(),
                });
                continue;
            }
        };
        // An extension record carries attributes for another record and has no
        // name of its own. Its clusters are the base record's, and counting them
        // here would make every file whose data was moved look like two deleted
        // records fighting over the same extent.
        if rec.filenames.is_empty() {
            continue;
        }
        let Some(attr) = rec.data() else { continue };
        if !attr.non_resident {
            continue;
        }
        for run in &attr.runs {
            if let Some(lcn) = run.lcn {
                if lcn < 0 || run.clusters == 0 {
                    continue;
                }
                let start = lcn as u64;
                let end = start.saturating_add(run.clusters);
                if rec.in_use {
                    live.push((start, end, index));
                } else {
                    deleted.push((start, end, index));
                }
            }
        }
    }
    Ok((Extents::build(live, deleted), unreadable))
}

/// Build one record, or nothing when the record is not one this scan reports.
///
/// This is the whole per-record job: path, verdict, extraction, notes. A
/// streaming scan calls it twice, once to learn the order and once to emit, so
/// it must stay free of state that outlives a single record.
fn build_record(
    reader: &mut MftReader<'_>,
    opts: &ScanOptions,
    bitmap: Option<&ClusterBitmap>,
    resolver: Option<&dyn JournalResolver>,
    replay: Option<&(ReplayMode, BTreeMap<u32, AppliedChange>)>,
    extents: &Extents,
    index: u32,
) -> Result<Option<RecoveredRecord>> {
    if index < FIRST_USER_RECORD && !opts.include_metadata {
        return Ok(None);
    }
    let rec = match reader.record(index)? {
        Some(r) => r,
        None => return Ok(None),
    };
    // A record the log changed is reported even when it reads as in use on the
    // volume: the undo direction puts a deallocated record back the way it was,
    // and that restored record is exactly what a deletion left behind.
    let replay_here = replay
        .and_then(|(mode, evidence)| evidence.get(&index).map(|change| (*mode, change.clone())));
    // A torn record is reported, not dropped: it is a record that exists on the
    // volume, and its name is usually still readable even when its fixup is not.
    if rec.filenames.is_empty() || (rec.in_use && replay_here.is_none()) {
        return Ok(None);
    }
    let fn0 = match rec.primary_name() {
        Some(f) => f.clone(),
        None => return Ok(None),
    };
    if rec.is_dir && opts.skip_dirs {
        return Ok(None);
    }
    let (mft_path, mut notes) = path_of(reader, index, 0, &mut HashSet::new())?;

    // The journal remembers names the table has forgotten: a file renamed
    // or moved before deletion, and a record reused afterwards. Use it when
    // it resolves all the way to the root, and fall back to the table
    // otherwise rather than reporting a half path as the whole one.
    let frn = ((rec.sequence as u64) << 48) | index as u64;
    let mut path_str = mft_path.clone();
    let mut path_source = Some("mft".to_string());
    let mut evidence: Option<JournalEvidence> = None;
    if let Some(journal) = resolver {
        if let Some(hit) = journal.lookup(frn) {
            let mft_lost = mft_path.contains("<?");
            if hit.complete {
                path_str = hit.path;
                path_source = Some("usn".to_string());
                if mft_lost {
                    notes.push(
                        "path rebuilt from the change journal: the table record no longer \
                         resolves to the root"
                            .to_string(),
                    );
                }
            } else if mft_lost {
                path_str = hit.path;
                path_source = Some("usn-partial".to_string());
                notes.coded(
                    "ntfs.journal_partial",
                    "change journal resolved only part of the path; the rest of the parent \
                     chain is outside the journal's window",
                );
            }
            evidence = Some(hit.evidence);
        }
    }

    // A record whose $DATA was moved into an extension record: the
    // $ATTRIBUTE_LIST is the only thing that says where it went, and without it
    // the file reads as a record with no data at all.
    let mut moved: Option<(ntfs::Attribute, Vec<u32>)> = None;
    if let Some(list) = rec
        .attrs
        .iter()
        .find(|a| a.atype == ntfs::AT_ATTRIBUTE_LIST)
    {
        moved = merge_extension_data(reader, list, index)?;
    }
    let data_attr = moved.as_ref().map(|(a, _)| a).or_else(|| rec.data());
    if let Some((_, used)) = moved.as_ref() {
        notes.coded(
            "ntfs.attribute_list",
            &format!(
                "the file's data is described by $ATTRIBUTE_LIST and lives in {} extension \
                 record(s) ({}); the runs are merged in VCN order",
                used.len(),
                used.iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    let data = data_attr;
    if let Some(a) = data {
        if a.lowest_vcn > 0 {
            // The stream's first clusters are described elsewhere, so what this
            // record holds is a tail. It is reported as such rather than judged
            // as a whole file whose first bytes happen to be missing.
            notes.coded(
                "ntfs.starting_vcn",
                &format!(
                    "the stream's runs begin at VCN {}, so the first {} cluster(s) of this file                      are described in another attribute or record and are not in this scan",
                    a.lowest_vcn, a.lowest_vcn
                ),
            );
        }
    }
    let mut runs = Vec::new();
    let mut size = fn0.real_size;
    if let Some(a) = data {
        if a.non_resident {
            runs = a.runs.clone();
            size = if a.data_size > 0 {
                a.data_size
            } else {
                fn0.real_size
            };
        } else {
            size = a.value.len() as u64;
        }
    }

    // One pass over the runs. Each cluster is judged three ways: is it covered
    // by a live record's extent, what does the bitmap say, and does another
    // deleted record claim it. The state is only as strong as the weakest of
    // those answers, and none of them is allowed to become "intact" by default.
    let cluster_bytes = reader.boot.cluster_size as u64;
    let mut total = 0u64;
    let mut owned = 0u64;
    let mut marked_allocated = 0u64;
    let mut marked_free = 0u64;
    let mut unknown = 0u64;
    let mut shared = 0u64;
    let mut live_owner: Option<u32> = None;
    let mut shared_with: Option<u32> = None;
    let mut run_details: Vec<RunDetail> = Vec::new();
    let mut stream_offset = 0u64;
    let mut extent_problem: Option<String> = None;
    if let Some(a) = data {
        if a.non_resident {
            // A runlist is checked against the volume before it is walked. A run
            // that claims 2^40 clusters is not a slow scan, it is a lie about the
            // volume, and walking it is how a damaged image hangs the tool.
            if let Err(e) = ntfs::validate_runs(&a.runs, reader.boot.cluster_count) {
                extent_problem = Some(format!("the runlist is not usable: {e}"));
            }
            let covered: u64 = a.runs.iter().map(|r| r.clusters).sum();
            let covered_bytes = covered.saturating_mul(cluster_bytes);
            if extent_problem.is_none() && a.data_size > 0 && covered_bytes < a.data_size {
                extent_problem = Some(format!(
                    "the extent covers {covered_bytes} byte(s) of a {} byte file",
                    a.data_size
                ));
            }
            for run in &a.runs {
                let mut run_allocated = 0u64;
                if let Some(lcn) = run.lcn {
                    if extent_problem.is_none() {
                        let start = lcn.max(0) as u64;
                        for i in 0..run.clusters {
                            let c = start.saturating_add(i);
                            total += 1;
                            if let Some(owner) = extents.live_owner(c) {
                                owned += 1;
                                run_allocated += 1;
                                live_owner = Some(live_owner.map_or(owner, |seen| seen.min(owner)));
                                continue;
                            }
                            if let Some(other) = extents.other_deleted_owner(c, index) {
                                shared += 1;
                                shared_with = Some(shared_with.map_or(other, |seen| seen.min(other)));
                            }
                            match bitmap.as_ref().map(|bm| bm.state(c)) {
                                Some(AllocState::Allocated) => {
                                    marked_allocated += 1;
                                    run_allocated += 1;
                                }
                                Some(AllocState::Free) => marked_free += 1,
                                _ => unknown += 1,
                            }
                        }
                    }
                }
                run_details.push(RunDetail {
                    offset: stream_offset,
                    lcn: run.lcn,
                    clusters: run.clusters,
                    clusters_reallocated: run_allocated,
                });
                stream_offset = stream_offset.saturating_add(run.clusters.saturating_mul(cluster_bytes));
            }
        }
    }

    // A volume-level fact the record's state depends on, said on the record so
    // nobody has to know to look for it.
    if total > 0 || extent_problem.is_some() {
        match bitmap.as_ref() {
            None => notes.coded(
                "ntfs.bitmap_missing",
                "the volume's $Bitmap could not be read, so no cluster's allocation state is \
                 known; this record's state is unknown, not intact",
            ),
            Some(bm) if !bm.is_complete() => notes.coded_with(
                "ntfs.bitmap_truncated",
                format!(
                    "the volume's $Bitmap covers {} of {} clusters; allocation state outside that \
                     range is unknown",
                    bm.covered(),
                    reader.boot.cluster_count
                ),
                &[
                    ("covered", bm.covered().to_string()),
                    ("clusters", reader.boot.cluster_count.to_string()),
                ],
            ),
            _ => {}
        }
    }
    if let Some(owner) = live_owner {
        notes.coded_with(
            "ntfs.owned_by_live_file",
            format!(
                "clusters of this file are now covered by the runlist of live MFT record {owner}; \
                 the data there is that file's, whatever $Bitmap says"
            ),
            &[("record", owner.to_string())],
        );
    }
    if let Some(other) = shared_with {
        notes.coded_with(
            "ntfs.claimed_by_two_records",
            format!(
                "MFT record {other} also claims these clusters and is also deleted; at most one of \
                 the two records can be the file that was there, so neither is called intact"
            ),
            &[("record", other.to_string())],
        );
    }
    if let Some(problem) = extent_problem.as_ref() {
        notes.coded_with(
            "ntfs.extent_incomplete",
            format!("this record's extent cannot be trusted: {problem}"),
            &[("reason", problem.clone())],
        );
    }
    if rec.torn {
        notes.coded(
            "ntfs.torn_record",
            "the record's update sequence array does not match, so it was half-written when the \
             volume stopped; what it says about itself cannot be relied on",
        );
    }
    // A record whose own attribute walk stopped early is not a record whose
    // remaining attributes can be assumed absent.
    if let Some(err) = rec.parse_error.as_ref() {
        notes.coded_with(
            "ntfs.record_parse_incomplete",
            format!("the record's attribute list is incomplete: {err}"),
            &[("reason", err.clone())],
        );
    }

    let mut state = state_of(
        &rec, data.is_some(), total, owned, marked_allocated, marked_free, unknown, shared,
        extent_problem.is_some(),
    );
    let mut verdict = verdict_of(
        &rec,
        data,
        data.is_some(),
        total,
        owned,
        marked_allocated,
        marked_free,
        unknown,
        shared,
        extent_problem.as_deref(),
    );
    if (rec.parse_error.is_some() || rec.torn)
        && !matches!(state, RecoveryState::Refused | RecoveryState::Directory)
    {
        state = RecoveryState::Unknown;
        verdict = format!(
            "allocation state unknown: the record's attribute list is incomplete ({})",
            rec.parse_error.clone().unwrap_or_default()
        );
    }
    let (mut confidence, confidence_parts) = if rec.is_dir {
        (0.0, crate::report::ConfidenceParts::default())
    } else {
        confidence(
            &rec,
            data,
            notes.texts(),
            total,
            owned + marked_allocated,
            unknown,
            &fn0,
        )
    };
    // Evidence against the file takes the score down; nothing takes it up.
    if owned > 0 {
        confidence = (confidence - 0.30).max(0.0);
    }
    if shared > 0 {
        confidence = (confidence - 0.20).max(0.0);
    }
    // Without a content hash there is no verified content, so the top of the
    // range is not available: a number that says "certain" about bytes nobody
    // checked is the failure this pass exists to remove.
    confidence = confidence.min(CONFIDENCE_WITHOUT_CONTENT);

    if let Some(min) = opts.min_confidence {
        if confidence < min {
            return Ok(None);
        }
    }

    // Every $DATA attribute on the record: the unnamed one is the file's own
    // content, the named ones are alternate data streams. Both are reported.
    let stream_attrs: Vec<ntfs::Attribute> = rec
        .attrs
        .iter()
        .filter(|a| a.atype == ntfs::AT_DATA)
        .cloned()
        .collect();

    let compressed = data.map(|a| a.is_compressed()).unwrap_or(false);
    let encrypted = data.map(|a| a.is_encrypted()).unwrap_or(false);
    // An encrypted record's $EFS stream is what says which certificate the
    // file's key was encrypted to. Read it before the refusal is written, so
    // the refusal can name that certificate instead of saying "encrypted".
    let efs_raw = if encrypted {
        match crate::efs::stream_of(&rec).cloned() {
            Some(attr) => read_attribute_bytes(reader, &attr)?,
            None => None,
        }
    } else {
        None
    };
    let efs_parsed: Option<crate::efs::EfsStream> = match efs_raw.as_deref() {
        Some(bytes) => Some(crate::efs::parse(bytes)?),
        None => None,
    };
    let efs_verdict = if !encrypted {
        None
    } else if let Some(stream) = efs_parsed.as_ref() {
        Some(stream.refusal(crate::efs::DECRYPTS_WITH_KEY))
    } else {
        Some(
            "EFS-encrypted: the record has no $EFS stream left, so the file's key is gone with it. \
             No certificate brings this file back; only the bytes of the record's own $EFS \
             attribute would, and that attribute is not in the table any more"
                .to_string(),
        )
    };
    // An encrypted stream is not a recoverable stream in this build, whatever
    // the bitmap says about its clusters: saying "intact" here would read as
    // "you can have these bytes", and the user cannot. A compressed stream is
    // decoded, so its state comes from the bitmap like any other, and a
    // decompression that fails says why instead.
    if encrypted {
        state = RecoveryState::Refused;
        verdict = efs_verdict.clone().unwrap_or_default();
    }
    let mut efs_decrypted: Option<crate::efs::EfsDecryption> = None;
    let mut extract_refused: Option<String> = None;
    let mut sha256 = None;
    let mut extracted = None;
    let mut stream_results: Vec<(String, Option<String>, Option<String>)> = Vec::new();

    // Nothing is written from an extent that cannot be trusted, a record that
    // was half-written, or a cluster two deleted records claim: the bytes would
    // be a guess with a file name on them.
    // Two deleted records on one set of clusters is a reason not to claim the
    // file is intact, not a reason to withhold bytes that may well be right:
    // stale deleted records overlap the ones that replaced them all the time.
    // The record says which other record disagrees, and its state is Unknown.
    let extent_trustworthy = extent_problem.is_none() && !rec.torn;
    if let Some(dir) = opts.extract_dir.as_ref() {
        if !rec.is_dir && !extent_trustworthy {
            notes.coded(
                "ntfs.extract_withheld",
                "nothing was written: this record's extent, its own bytes, or its clusters are not \
                 trustworthy enough to name a file after",
            );
        }
        if !rec.is_dir && extent_trustworthy {
            // One destination for this record, resolved once. The path is checked
            // (no `..`, no reserved device name, nothing written through a
            // symlink) and an existing file is a decision the caller made, never
            // a truncation: recovered bytes are the only copy there is.
            let target = record_output(
                dir,
                &path_str,
                &fn0.name,
                index,
                rec.sequence,
                opts.on_conflict,
            )?;
            match target {
                None => {
                    notes.coded(
                        "ntfs.extract_skipped_exists",
                        "a file of that name is already in the destination, and the run was told \
                         to skip conflicts: nothing was written for this record",
                    );
                }
                Some(out) => {
                    if encrypted {
                        match (opts.efs_key.as_ref(), efs_parsed.as_ref(), efs_raw.as_deref()) {
                            (Some(key), Some(stream), Some(raw)) => {
                                match crate::efs::key::unwrap_file_key(stream, raw, key) {
                                    Ok(file_key) => {
                                        let attr = match rec.data() {
                                            Some(a) => a.clone(),
                                            None => return Ok(None),
                                        };
                                        // The ciphertext is read through the same
                                        // allocation rule as any other stream: a
                                        // cluster another file owns is that file's,
                                        // and one the bitmap cannot judge is not
                                        // decrypted into a file that looks recovered.
                                        let mut blocked: Option<String> = None;
                                        for run in &attr.runs {
                                            if let Some(lcn) = run.lcn {
                                                for i in 0..run.clusters {
                                                    match cluster_state(
                                                        bitmap,
                                                        lcn.saturating_add(i as i64),
                                                    ) {
                                                        AllocState::Allocated => {
                                                            blocked = Some(format!(
                                                                "EFS-encrypted: cluster {} now \
                                                                 belongs to another file, so the \
                                                                 ciphertext is not this file's any \
                                                                 more",
                                                                lcn.saturating_add(i as i64)
                                                            ));
                                                        }
                                                        AllocState::Unknown if !opts.extract_unknown => {
                                                            blocked.get_or_insert_with(|| {
                                                                format!(
                                                                    "EFS-encrypted: cluster {} is \
                                                                     outside what $Bitmap covers, so \
                                                                     the ciphertext cannot be judged",
                                                                    lcn.saturating_add(i as i64)
                                                                )
                                                            });
                                                        }
                                                        _ => {}
                                                    }
                                                    if blocked.is_some() {
                                                        break;
                                                    }
                                                }
                                            }
                                            if blocked.is_some() {
                                                break;
                                            }
                                        }
                                        if let Some(reason) = blocked {
                                            // The record is still a record: it is reported,
                                            // refused, with the reason. Returning nothing here
                                            // would drop an encrypted file from the report
                                            // because the clusters under it were reused, which
                                            // is the case a person most needs to see.
                                            extract_refused = Some(reason.clone());
                                            verdict = reason;
                                            state = RecoveryState::Refused;
                                        } else {
                                        let cipher =
                                            read_attribute_bytes(reader, &attr)?.unwrap_or_default();
                                        match crate::efs::key::decrypt_stream(&file_key, &cipher) {
                                            Ok(plain) => {
                                                // EFS pads the last sector, so the plaintext is longer
                                                // than the file. The record's own size is the file's.
                                                let want = fn0.real_size as usize;
                                                let body = if want > 0 && want <= plain.len() {
                                                    &plain[..want]
                                                } else {
                                                    &plain[..]
                                                };
                                                crate::safeio::write_new(&out, body)?;
                                                let digest = crate::efs::key::digest(body);
                                                efs_decrypted = Some(crate::efs::EfsDecryption {
                                                    certificate: file_key.entry.thumbprint.clone(),
                                                    algorithm: file_key.algorithm_name().to_string(),
                                                    plaintext_sha256: digest.clone(),
                                                    bytes: body.len() as u64,
                                                });
                                                state = classify(owned, marked_allocated, marked_free, unknown, shared, total, extent_problem.is_some());
                                                verdict = format!(
                                                    "EFS-encrypted, decrypted with the private key for \
                                                     certificate {} ({}), {} byte(s) written",
                                                    file_key.entry.thumbprint,
                                                    file_key.algorithm_name(),
                                                    body.len()
                                                );
                                                notes.coded(
                                                    "ntfs.efs_no_integrity",
                                                    "EFS stores no integrity tag, so the decrypted bytes \
                                                     cannot be checked against the file; they are what the \
                                                     key produced",
                                                );
                                                sha256 = Some(digest);
                                                extracted = Some(out.display().to_string());
                                            }
                                            Err(e) => {
                                                extract_refused = Some(format!(
                                                    "EFS-encrypted: the file's key was unwrapped with \
                                                     certificate {}, but its bytes could not be \
                                                     decrypted: {e}",
                                                    file_key.entry.thumbprint
                                                ));
                                            }
                                        }
                                        }
                                    }
                                    Err(e) => {
                                        extract_refused = Some(format!(
                                            "EFS-encrypted: {e}. The file needs the private key for one of \
                                             the certificates listed in its $EFS stream."
                                        ));
                                    }
                                }
                            }
                            _ => extract_refused = efs_verdict.clone(),
                        }
                    } else {
                        let (digest, note, written_path) = extract_to_file(
                            reader,
                            &rec,
                            data,
                            bitmap,
                            &out,
                            opts.extract_unknown,
                        )?;
                        if let Some(note) = note {
                            // A refusal is not just a note: nothing was written, and the
                            // record has to say so where a consumer looks for it.
                            if note.code.starts_with("ntfs.refused.") {
                                extract_refused = Some(note.text.clone());
                                state = RecoveryState::Refused;
                                verdict = note.text.clone();
                            }
                            notes.coded_with(note.code, note.text, &note.params);
                        }
                        if let Some(path) = written_path {
                            extracted = Some(path.display().to_string());
                        }
                        if let Some(digest) = digest {
                            sha256 = Some(digest);
                        }

                        // Alternate streams go beside the file, named
                        // "<file>:<stream>", which is how NTFS addresses them.
                        for attr in stream_attrs.iter().filter(|a| a.is_alternate_stream()) {
                            let name = format!("{}:{}", fn0.name, attr.name);
                            let mut digest = None;
                            let mut path = None;
                            if let Some(bytes) = extract_attr(reader, attr, bitmap, opts.extract_unknown)? {
                                digest = Some(hex::encode(Sha256::digest(&bytes)));
                                let stream_out = record_output(
                                    dir,
                                    &path_str,
                                    &name,
                                    index,
                                    rec.sequence,
                                    opts.on_conflict,
                                )?;
                                match stream_out {
                                    Some(p) => {
                                        crate::safeio::write_new(&p, &bytes)?;
                                        path = Some(p.display().to_string());
                                    }
                                    None => notes.coded_with(
                                        "ntfs.extract_skipped_exists",
                                        format!(
                                            "the alternate stream '{}' was not written: a file of that \
                                             name is already in the destination",
                                            attr.name
                                        ),
                                        &[("stream", attr.name.clone())],
                                    ),
                                }
                            }
                            stream_results.push((attr.name.clone(), digest, path));
                        }
                    }
                }
            }
        }
    }

    let mut streams: Vec<StreamInfo> = Vec::new();
    for attr in &stream_attrs {
        let (st_total, st_taken) = if attr.non_resident {
            let mut t = 0u64;
            let mut taken = 0u64;
            let limit = reader.boot.cluster_count as i64;
            for run in &attr.runs {
                t += run.clusters;
                if let (Some(lcn), Some(bm)) = (run.lcn, bitmap.as_ref()) {
                    // A run that reaches past the volume is not walked to its end:
                    // the clusters it claims outside the volume are not this
                    // volume's to judge, and walking them is how a damaged image
                    // hangs the scan.
                    let start = lcn.max(0);
                    let end = lcn.saturating_add(run.clusters as i64).min(limit).max(start);
                    for c in start..end {
                        if bm.is_allocated(c as u64) {
                            taken += 1;
                        }
                    }
                }
            }
            (t, taken)
        } else {
            (0, 0)
        };
        let (digest, path) = if attr.name.is_empty() {
            (sha256.clone(), extracted.clone())
        } else {
            stream_results
                .iter()
                .find(|(n, _, _)| *n == attr.name)
                .map(|(_, d, p)| (d.clone(), p.clone()))
                .unwrap_or((None, None))
        };
        streams.push(StreamInfo {
            name: attr.name.clone(),
            size: if attr.data_size > 0 {
                attr.data_size
            } else {
                attr.value.len() as u64
            },
            resident: !attr.non_resident,
            clusters_total: st_total,
            clusters_reallocated: st_taken,
            compressed: attr.is_compressed(),
            encrypted: attr.is_encrypted(),
            sha256: digest,
            extracted: path,
        });
    }

    // Where this record's own stream would land in a destination, from the
    // same safe-path call the write goes through. Reported before any
    // extraction happens, so the extraction screen can count conflicts.
    let target_rel = crate::safeio::target_rel(&path_str, &fn0.name);

    let times = rec.si.clone();
    let (note_texts, note_codes) = notes.into_parts();
    Ok(Some(RecoveredRecord {
        mft_record: index,
        sequence: rec.sequence,
        kind: if rec.is_dir {
            RecordKind::Dir
        } else {
            RecordKind::File
        },
        name: fn0.name.clone(),
        parent_record: fn0.parent_ref,
        parent_sequence: fn0.parent_seq,
        path: path_str,
        size,
        alloc_size: fn0.alloc_size,
        namespace: fn0.namespace,
        resident: data.map(|a| !a.non_resident).unwrap_or(false),
        data_runs: runs.iter().map(|r| (r.lcn, r.clusters)).collect(),
        clusters_total: total,
        clusters_reallocated: owned + marked_allocated,
        state,
        runs: run_details,
        confidence_parts,
        verdict,
        confidence: (confidence * 100.0).round() / 100.0,
        notes: note_texts,
        note_codes,
        created: ntfs::filetime_string(times.as_ref().map(|t| t.created).unwrap_or(fn0.created)),
        modified: ntfs::filetime_string(times.as_ref().map(|t| t.modified).unwrap_or(fn0.modified)),
        mft_changed: ntfs::filetime_string(
            times
                .as_ref()
                .map(|t| t.mft_changed)
                .unwrap_or(fn0.mft_changed),
        ),
        sha256,
        extracted,
        target_rel,
        path_source,
        journal: evidence,
        streams,
        compressed,
        extract_refused,
        efs: efs_parsed,
        efs_decrypted,
        replay: replay_here.map(|(mode, change)| crate::report::ReplayEvidence {
            mode: mode.as_str().to_string(),
            lsn: change.lsn,
            operation: change.operation,
        }),
    }))
}
/// Rebuild a record's path from parent references.
///
/// Two different things can happen to a parent record, and conflating them is
/// how recovery tools print confident nonsense:
///
/// * the parent is deleted but its record survives: its sequence number is one
///   higher than the child remembers, the name is still good, so the path
///   holds;
/// * the parent's record was reused by another file: the name now belongs to
///   something else, and the original path is gone.
fn path_of(
    reader: &mut MftReader<'_>,
    index: u32,
    depth: u32,
    seen: &mut HashSet<u32>,
) -> Result<(String, Notes)> {
    if depth > 64 || !seen.insert(index) {
        let mut notes = Notes::new();
        notes.coded("ntfs.parent_chain_loops", "parent chain loops");
        return Ok((String::new(), notes));
    }
    if index == ROOT_RECORD {
        return Ok((String::new(), Notes::new()));
    }
    let rec = match reader.record(index)? {
        Some(r) if !r.filenames.is_empty() => r,
        _ => return Ok((String::new(), unreadable_note(index))),
    };
    let fn0 = match rec.primary_name() {
        Some(f) => f.clone(),
        None => return Ok((String::new(), unreadable_note(index))),
    };

    let parent = reader.record(fn0.parent_ref as u32)?;
    let parent = match parent {
        Some(p) if !p.filenames.is_empty() => p,
        _ => {
            let mut notes = Notes::new();
            notes.coded_with(
                "ntfs.parent_unreadable",
                format!("parent MFT record {} unreadable", fn0.parent_ref),
                &[("record", fn0.parent_ref.to_string())],
            );
            return Ok((format!("\\{}", fn0.name), notes));
        }
    };

    let mut notes = Notes::new();
    if parent.sequence != fn0.parent_seq {
        if parent.in_use {
            notes.coded_with(
                "ntfs.parent_reused",
                format!(
                    "parent MFT record {} was reused by a later file (sequence {} -> {}); the original path is lost",
                    fn0.parent_ref, fn0.parent_seq, parent.sequence
                ),
                &[
                    ("record", fn0.parent_ref.to_string()),
                    ("from", fn0.parent_seq.to_string()),
                    ("to", parent.sequence.to_string()),
                ],
            );
            return Ok((format!("<?{}>\\{}", fn0.parent_ref, fn0.name), notes));
        }
        let pname = parent
            .primary_name()
            .map(|f| f.name.clone())
            .unwrap_or_default();
        notes.coded_with(
            "ntfs.parent_deleted",
            format!(
                "parent directory MFT record {} ('{}') is deleted; path rebuilt from its surviving record (sequence {} -> {})",
                fn0.parent_ref, pname, fn0.parent_seq, parent.sequence
            ),
            &[
                ("record", fn0.parent_ref.to_string()),
                ("name", pname.clone()),
                ("from", fn0.parent_seq.to_string()),
                ("to", parent.sequence.to_string()),
            ],
        );
    }

    let (parent_path, parent_notes) = path_of(reader, fn0.parent_ref as u32, depth + 1, seen)?;
    notes.append(parent_notes);
    let joined = if parent_path.is_empty() {
        format!("\\{}", fn0.name)
    } else {
        format!("{}\\{}", parent_path.trim_end_matches('\\'), fn0.name)
    };
    Ok((joined, notes))
}

/// The path of one record, for a caller outside the scan that has to name it.
///
/// The scan builds the same path for every record it reports. This is the same
/// walk for a single record, on demand, so a caller holding one record does not
/// have to rebuild the whole report to say which file it is.
pub fn path_of_public(reader: &mut MftReader<'_>, index: u32) -> Result<String> {
    let (path, _notes) = path_of(reader, index, 0, &mut HashSet::new())?;
    Ok(path)
}

/// The note for a record the table cannot read, with its code.
fn unreadable_note(index: u32) -> Notes {
    let mut notes = Notes::new();
    notes.coded_with(
        "ntfs.record_unreadable",
        format!("MFT record {index} unreadable"),
        &[("record", index.to_string())],
    );
    notes
}

/// The same judgement as [`verdict_of`], as a value the interface can switch on.
#[allow(clippy::too_many_arguments)]
fn state_of(
    rec: &MftRecord,
    has_data: bool,
    total: u64,
    owned: u64,
    marked_allocated: u64,
    marked_free: u64,
    unknown: u64,
    shared: u64,
    extent_problem: bool,
) -> RecoveryState {
    if rec.is_dir {
        return RecoveryState::Directory;
    }
    let a = match rec.data() {
        Some(a) if has_data => a,
        _ => return RecoveryState::NoData,
    };
    if !a.non_resident {
        return RecoveryState::Resident;
    }
    classify(
        owned,
        marked_allocated,
        marked_free,
        unknown,
        shared,
        total,
        extent_problem,
    )
}

/// The cluster-count half of the judgement, separated so it can be tested
/// without inventing an MFT record.
///
/// Three answers, and none of them is interchangeable with another:
///
/// * **owned** - a live record's runlist covers the cluster. The bytes are that
///   file's now. This is the only one that is evidence about ownership rather
///   than about a bitmap bit.
/// * **marked allocated** - `$Bitmap` says taken, but no live record's runlist
///   was found covering it. Something took it; what took it is not known.
/// * **marked free** - the bit is clear and nothing claims it.
/// * **unknown** - the bitmap does not cover the cluster at all.
///
/// "Intact" needs every cluster marked free and nothing else: one owned, shared
/// or unknown cluster is enough to make the honest answer something weaker.
#[allow(clippy::too_many_arguments)]
fn classify(
    owned: u64,
    marked_allocated: u64,
    marked_free: u64,
    unknown: u64,
    shared: u64,
    total: u64,
    extent_problem: bool,
) -> RecoveryState {
    if total == 0 {
        return RecoveryState::NoData;
    }
    if extent_problem {
        return RecoveryState::Unknown;
    }
    if shared > 0 {
        // Two deleted records on one set of clusters: at most one can be right.
        return RecoveryState::Unknown;
    }
    if owned >= total {
        return RecoveryState::Overwritten;
    }
    if owned > 0 {
        return RecoveryState::Partial;
    }
    if unknown >= total {
        return RecoveryState::Unknown;
    }
    if marked_allocated >= total {
        return RecoveryState::Overwritten;
    }
    if marked_allocated == 0 && unknown == 0 {
        return RecoveryState::Intact;
    }
    if marked_allocated == 0 {
        // Some clusters are free and some cannot be judged: the file may be half
        // gone, and nothing here says which half.
        return RecoveryState::Unknown;
    }
    RecoveryState::Partial
}

#[allow(clippy::too_many_arguments)]
fn verdict_of(
    rec: &MftRecord,
    data: Option<&ntfs::Attribute>,
    has_data: bool,
    total: u64,
    owned: u64,
    marked_allocated: u64,
    marked_free: u64,
    unknown: u64,
    shared: u64,
    extent_problem: Option<&str>,
) -> String {
    if rec.is_dir {
        return "directory record (no data stream)".to_string();
    }
    if !has_data {
        return "no $DATA attribute left".to_string();
    }
    // The attribute that carries the stream: the record's own, or the one an
    // $ATTRIBUTE_LIST pointed at. Never `rec.data()` directly, because a record
    // whose data was moved has none of its own and that is not a panic.
    let Some(a) = data else {
        return "no $DATA attribute left".to_string();
    };
    if !a.non_resident {
        return "resident in MFT record (content survived in the record)".to_string();
    }
    if let Some(problem) = extent_problem {
        return format!("allocation state unknown: {problem}");
    }
    if total == 0 {
        return "no data runs".to_string();
    }
    if shared > 0 {
        return format!(
            "allocation state unknown: {shared}/{total} clusters are also claimed by another \
             deleted record"
        );
    }
    if owned >= total {
        return "clusters are covered by a live file's runlist (content overwritten)".to_string();
    }
    if owned > 0 {
        return format!(
            "{owned}/{total} clusters are covered by a live file's runlist (partial)"
        );
    }
    if unknown >= total {
        return format!(
            "allocation state unknown: $Bitmap does not cover these {total} cluster(s), so nothing \
             says whether the content survived"
        );
    }
    if marked_allocated >= total {
        return "clusters are marked allocated, and no live record claims them (content likely \
                overwritten)"
            .to_string();
    }
    if marked_allocated == 0 && unknown == 0 {
        return "clusters are marked free in $Bitmap and no live record claims them (content likely \
                intact)"
            .to_string();
    }
    if marked_allocated == 0 {
        return format!(
            "allocation state unknown: {unknown}/{total} clusters are outside $Bitmap, {marked_free} \
             are marked free"
        );
    }
    if unknown > 0 {
        return format!(
            "{marked_allocated}/{total} clusters marked allocated, {unknown} unverifiable (partial)"
        );
    }
    format!("{marked_allocated}/{total} clusters marked allocated (partial)")
}

/// Every factor below is observable in the image, so a user can be told why a
/// file scored what it scored.
///
/// The score is heuristic: it sums the things this scan can see, and it is not a
/// probability. A cluster the bitmap cannot speak for scores nothing, so a file
/// whose allocation state is unknown cannot reach the top of the range on the
/// strength of a bitmap that was never read.
fn confidence(
    rec: &MftRecord,
    data: Option<&ntfs::Attribute>,
    notes: &[String],
    total: u64,
    allocated: u64,
    unknown: u64,
    fn0: &ntfs::FileName,
) -> (f64, crate::report::ConfidenceParts) {
    // Named parts, so a reader can see which one carries the score. The number
    // itself is their sum, capped below when nothing was verified byte for byte.
    let mut parts = crate::report::ConfidenceParts {
        record: 0.20, // the record parsed and its fixup array verified
        ..Default::default()
    };
    if let Some(a) = data {
        parts.size += 0.15;
        if a.data_size == fn0.real_size {
            parts.size += 0.10;
        }
        if notes.is_empty() {
            parts.notes = 0.25;
        }
        let judged = total.saturating_sub(unknown);
        if judged > 0 {
            parts.allocation = 0.30 * (1.0 - allocated as f64 / judged as f64);
        } else if !a.non_resident {
            parts.allocation = 0.30;
        }
    }
    let _ = rec;
    (parts.total().min(1.0), parts)
}

/// The highest score a record can reach without its content having been
/// verified byte for byte. The score is heuristic; this ceiling keeps it from
/// reading as proof.
const CONFIDENCE_WITHOUT_CONTENT: f64 = 0.85;

/// How much of a file extraction holds in memory at once.
///
/// This is a cap on memory, not on what can be recovered: a file larger than
/// this is read, hashed and written in chunks, and the record says so.
const EXTRACT_CHUNK_BYTES: u64 = 8 * 1024 * 1024;

/// What extraction has to say about itself, with the code the UI localizes.
struct ExtractNote {
    code: &'static str,
    text: String,
    params: Vec<(&'static str, String)>,
}

/// Read a record's stream, hash it and write it, in bounded chunks.
///
/// The whole file is never held in memory. A cluster that now belongs to
/// another file is skipped rather than read: writing those bytes would hand the
/// user another file's content under the deleted file's name, which is the one
/// failure this tool exists to prevent.
///
/// Returns the SHA-256 of what was written, and what has to be said about it.
/// Nothing is written, and no hash is returned, when every cluster was taken.
fn extract_to_file(
    reader: &mut MftReader<'_>,
    rec: &MftRecord,
    data: Option<&ntfs::Attribute>,
    bitmap: Option<&ClusterBitmap>,
    path: &Path,
    extract_unknown: bool,
) -> Result<(Option<String>, Option<ExtractNote>, Option<PathBuf>)> {
    let _ = rec;
    let a = match data {
        Some(a) => a.clone(),
        None => {
            return Ok((
                None,
                Some(ExtractNote {
                    code: "ntfs.extract_no_data",
                    text: "no $DATA attribute left: nothing extracted".to_string(),
                    params: Vec::new(),
                }),
                None,
            ))
        }
    };

    // A resident stream lives inside the record, so it is already bounded.
    if !a.non_resident {
        crate::safeio::write_new(path, &a.value)?;
        return Ok((
            Some(hex::encode(Sha256::digest(&a.value))),
            None,
            Some(path.to_path_buf()),
        ));
    }

    // A stream that begins at a nonzero VCN is the tail of a stream whose head
    // is described elsewhere. Writing its runs from offset zero would put every
    // byte at the wrong offset and hand out a file that is not the file that was
    // there, so the tail is not written as if it were the whole.
    if a.lowest_vcn > 0 {
        return Ok((
            None,
            Some(ExtractNote {
                code: "ntfs.refused.starting_vcn",
                text: format!(
                    "the stream's runs begin at VCN {}, so its first {} cluster(s) are described \
                     elsewhere; nothing was written rather than putting the tail at offset zero",
                    a.lowest_vcn, a.lowest_vcn
                ),
                params: vec![("vcn", a.lowest_vcn.to_string())],
            }),
            None,
        ));
    }

    // NTFS records how much of the stream was ever written: `init_size`, the
    // valid data length. Everything past it is zeros the format defines, not
    // whatever the clusters held before the file was created. A stream with
    // init_size 0 was never written at all, so its whole content is zeros.
    let n = a.data_size;
    let valid = a.init_size.min(a.data_size);
    if n == 0 {
        // Created, never replaced: an empty file is still a file that was there.
        crate::safeio::write_new(path, &[])?;
        return Ok((
            Some(hex::encode(Sha256::digest([]))),
            None,
            Some(path.to_path_buf()),
        ));
    }

    if a.is_compressed() {
        let (digest, note) = extract_compressed(reader, &a, bitmap, path, n)?;
        let written = if digest.is_some() {
            Some(path.to_path_buf())
        } else {
            None
        };
        return Ok((digest, note, written));
    }

    let cluster_bytes = reader.boot.cluster_size as u64;
    let mut hasher = Sha256::new();
    let mut file: Option<crate::safeio::Staged> = None;
    let mut written = 0u64;
    let mut kept = 0u64;
    let mut taken = 0u64;
    let mut unjudged = 0u64;
    // Byte ranges where the stream's own bytes are gone because another file
    // owns them. The zeros written there keep every later byte at the offset
    // the stream says it has, and the ranges are what the report calls a gap.
    let mut gaps: Vec<(u64, u64)> = Vec::new();

    for run in &a.runs {
        match run.lcn {
            None => {
                // A sparse run is a hole: zeros, exactly as the stream defines it.
                let mut left = run.clusters * cluster_bytes;
                let zeros = vec![0u8; EXTRACT_CHUNK_BYTES.min(left.max(1)) as usize];
                while left > 0 && written < valid {
                    let want = left.min(zeros.len() as u64).min(valid - written);
                    let buf = zeros[..want as usize].to_vec();
                    write_chunk(path, &mut file, &buf, &mut hasher, &mut written)?;
                    left -= want;
                }
            }
            Some(lcn) => {
                // Walk the run and keep only the clusters that are still free.
                let mut c = lcn;
                let end = lcn + run.clusters as i64;
                while c < end {
                    match cluster_state(bitmap, c) {
                        AllocState::Allocated => {
                            // Another file owns these clusters now. Their bytes
                            // are not written, but their place is kept: skipping
                            // them would move every later byte earlier and hand
                            // out a file that is not the file that was there.
                            let gap_start = written;
                            let mut gap_clusters = 0u64;
                            while c < end
                                && matches!(cluster_state(bitmap, c), AllocState::Allocated)
                            {
                                gap_clusters += 1;
                                c += 1;
                            }
                            taken += gap_clusters;
                            let mut left = gap_clusters * cluster_bytes;
                            while left > 0 && written < valid {
                                let want = left.min(EXTRACT_CHUNK_BYTES).min(valid - written);
                                let zeros = vec![0u8; want as usize];
                                write_chunk(path, &mut file, &zeros, &mut hasher, &mut written)?;
                                left -= want;
                            }
                            gaps.push((gap_start, written - gap_start));
                            continue;
                        }
                        AllocState::Unknown if !extract_unknown => {
                            // The bitmap cannot say whether these bytes are still
                            // the file's. Reading them anyway is how another
                            // file's content ends up under this file's name.
                            unjudged += 1;
                            c += 1;
                            continue;
                        }
                        _ => {}
                    }
                    let start = c;
                    while c < end {
                        match cluster_state(bitmap, c) {
                            AllocState::Allocated => break,
                            AllocState::Unknown if !extract_unknown => break,
                            _ => c += 1,
                        }
                    }
                    let clusters = (c - start) as u64;
                    kept += clusters;
                    let mut offset = start as u64 * cluster_bytes;
                    let mut left = clusters * cluster_bytes;
                    while left > 0 && written < valid {
                        let want = left.min(EXTRACT_CHUNK_BYTES).min(valid - written);
                        let buf = reader.read_checked(offset, want as usize)?;
                        write_chunk(path, &mut file, &buf, &mut hasher, &mut written)?;
                        offset += want;
                        left -= want;
                    }
                }
            }
        }
    }

    // The bytes between the valid data length and the data size are zeros by
    // definition, so they are written as zeros rather than left out: a file that
    // stops at its valid length is a shorter file, not the file that was there.
    if unjudged == 0 {
        while written < n {
            let want = (n - written).min(EXTRACT_CHUNK_BYTES);
            let zeros = vec![0u8; want as usize];
            write_chunk(path, &mut file, &zeros, &mut hasher, &mut written)?;
        }
    }

    if unjudged > 0 {
        // Nothing is left behind and no hash is offered: a file built from
        // clusters whose owner is unknown is not this file's content, and a
        // refusal that leaves half a file on disk is not a refusal.
        let _ = kept;
        // Dropping the staged file removes the temporary copy; the real name was
        // never used.
        drop(file);
        let _ = std::fs::remove_file(path);
        prune_invented_dirs(path);
        return Ok((
            None,
            Some(ExtractNote {
                code: "ntfs.refused.unknown_allocation",
                text: format!(
                    "{unjudged} of {} clusters are outside what $Bitmap covers, so nothing was \
                     written: those bytes may belong to another file",
                    unjudged + taken + kept
                ),
                params: vec![
                    ("unjudged", unjudged.to_string()),
                    ("total", (unjudged + taken + kept).to_string()),
                ],
            }),
            None,
        ));
    }

    let note = if taken > 0 {
        Some(ExtractNote {
            code: "ntfs.extract_partial",
            text: format!(
                "{taken} of {} clusters now belong to another file and were not written; {kept} written",
                kept + taken
            ),
            params: vec![
                ("taken", taken.to_string()),
                ("total", (kept + taken).to_string()),
                ("kept", kept.to_string()),
            ],
        })
    } else if written < n {
        Some(ExtractNote {
            code: "ntfs.extract_short_read",
            text: format!("short read: {} of {} bytes", written, n),
            params: vec![("got", written.to_string()), ("want", n.to_string())],
        })
    } else if n > EXTRACT_CHUNK_BYTES {
        Some(ExtractNote {
            code: "ntfs.extract_chunked",
            text: format!(
                "{n} bytes is larger than the {EXTRACT_CHUNK_BYTES} byte working buffer, so the file was read, hashed and written in chunks; the bytes are the file's, unchanged"
            ),
            params: vec![
                ("size", n.to_string()),
                ("chunk", EXTRACT_CHUNK_BYTES.to_string()),
            ],
        })
    } else {
        None
    };

    if kept == 0 && taken > 0 {
        // Every cluster was taken: no file, no hash, and the note says why.
        drop(file);
        return Ok((None, note, None));
    }

    // Publish under the recovered name only when the content is whole. A file
    // with gaps in it is published as `<name>.partial`, which is the name that
    // says a person cannot take it at face value, and it carries no hash: a
    // hash of a file with substituted zeros is not the hash of the file that
    // was deleted.
    let final_path = if gaps.is_empty() {
        path.to_path_buf()
    } else {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".partial");
        path.with_file_name(name)
    };
    if let Some(staged) = file.take() {
        staged.publish_to(&final_path)?;
    }
    let digest = if gaps.is_empty() {
        Some(hex::encode(hasher.finalize()))
    } else {
        None
    };
    Ok((digest, note, Some(final_path)))
}

fn record_output(
    dir: &Path,
    path: &str,
    name: &str,
    record: u32,
    sequence: u16,
    policy: crate::safeio::ConflictPolicy,
) -> Result<Option<PathBuf>> {
    let safe = crate::safeio::safe_path(path, name);
    crate::safeio::resolve(dir, &safe.parts, record, sequence, policy)
}

/// What the bitmap says about one cluster, with the two ways of not knowing
/// folded into one answer.
fn cluster_state(bitmap: Option<&ClusterBitmap>, cluster: i64) -> AllocState {
    match (bitmap, cluster) {
        (_, c) if c < 0 => AllocState::Unknown,
        (Some(bm), c) => bm.state(c as u64),
        (None, _) => AllocState::Unknown,
    }
}

/// Append one chunk to the output, hashing exactly the bytes written.
fn write_chunk(
    path: &Path,
    file: &mut Option<crate::safeio::Staged>,
    buf: &[u8],
    hasher: &mut Sha256,
    written: &mut u64,
) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    if file.is_none() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Staged: the bytes land in a temporary file and only move to the
        // recovered name when the record's content is whole.
        *file = Some(crate::safeio::Staged::create(path)?);
    }
    if let Some(f) = file.as_mut() {
        f.write_all(buf)?;
    }
    hasher.update(buf);
    *written += buf.len() as u64;
    Ok(())
}

/// Decode a compressed stream, unit by unit, and write what comes back.
///
/// An NTFS compressed stream is a run of compression units: `2^compression_unit`
/// clusters of the stream holding an LZNT1 stream of at most that many bytes of
/// plaintext. A unit with no allocated clusters is a hole and reads as zeros,
/// which is how NTFS stores a run of them.
///
/// Nothing is left behind unless the whole stream decodes. A half-decoded file
/// under the deleted file's name would be the one failure this tool exists to
/// prevent, so a refusal removes what was written before it.
fn extract_compressed(
    reader: &mut MftReader<'_>,
    a: &ntfs::Attribute,
    bitmap: Option<&ClusterBitmap>,
    path: &Path,
    n: u64,
) -> Result<(Option<String>, Option<ExtractNote>)> {
    let mut hasher = Sha256::new();
    let mut file: Option<crate::safeio::Staged> = None;
    let mut written = 0u64;
    let outcome = {
        let mut sink = |buf: &[u8]| write_chunk(path, &mut file, buf, &mut hasher, &mut written);
        decode_compressed(reader, a, bitmap, n, &mut sink)?
    };
    match outcome {
        Ok(decoded) => {
            // The decoded bytes are whole only now, so only now do they take
            // the recovered name.
            if let Some(staged) = file.take() {
                staged.publish()?;
            }
            let mut text = format!(
                "the stream was stored in {} compression unit(s) and decoded from them; the bytes \
                 are the file's, not the compression units read as clusters",
                decoded.units
            );
            if decoded.zero_filled > 0 {
                // The one place this decoder writes bytes the image does not
                // hold, so the record says how many and why.
                text.push_str(&format!(
                    "; {} bytes of a compression unit were zeros the stream did not carry, which is \
                     how this format stores a run of zeros, and are written as zeros",
                    decoded.zero_filled
                ));
            }
            Ok((
                Some(hex::encode(hasher.finalize())),
                Some(ExtractNote {
                    code: "ntfs.compression_decoded",
                    text,
                    params: vec![("units", decoded.units.to_string())],
                }),
            ))
        }
        Err(reason) => {
            // Dropping the staged file removes the temporary copy; nothing was
            // ever published under the recovered name.
            drop(file);
            prune_invented_dirs(path);
            Ok((
                None,
                Some(ExtractNote {
                    code: "ntfs.refused.compression",
                    text: reason,
                    params: Vec::new(),
                }),
            ))
        }
    }
}

/// What decoding a compressed stream has to report about itself.
struct DecodedStream {
    /// How many compression units the stream was stored in.
    units: u64,
    /// How many bytes of a frame the stream did not carry and that were
    /// written as zeros, which is what this format means by a run of zeros.
    zero_filled: u64,
}

/// The units of a compressed stream, decoded in order and handed to `sink`.
///
/// The outer result is an I/O failure; the inner one is the reason the stream
/// cannot be decoded, which is a refusal rather than an error because a damaged
/// stream is an answer about the volume, not a fault in the tool.
fn decode_compressed(
    reader: &mut MftReader<'_>,
    a: &ntfs::Attribute,
    bitmap: Option<&ClusterBitmap>,
    n: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<std::result::Result<DecodedStream, String>> {
    let cluster_bytes = reader.boot.cluster_size as u64;
    let unit_clusters = match a.compression_unit {
        1..=16 => 1u64 << a.compression_unit,
        other => {
            return Ok(Err(format!(
                "the record does not say how many clusters a compression unit is ({other}), \
                 so the stream cannot be divided into units"
            )))
        }
    };
    let unit_bytes = unit_clusters * cluster_bytes;

    // The stream's clusters in order, with a hole where a run is sparse.
    let mut clusters: Vec<Option<i64>> = Vec::new();
    for run in &a.runs {
        for i in 0..run.clusters {
            clusters.push(run.lcn.map(|lcn| lcn + i as i64));
        }
    }

    let mut written = 0u64;
    let mut unit = 0u64;
    let mut zero_filled = 0u64;
    while written < n {
        let start = (unit * unit_clusters) as usize;
        if start >= clusters.len() {
            return Ok(Err(format!(
                "the runlist covers {} clusters and the stream needs {n} bytes, so it ends \
                 after {written}",
                clusters.len()
            )));
        }
        let end = ((unit + 1) * unit_clusters).min(clusters.len() as u64) as usize;
        let slice = &clusters[start..end];
        // A unit is an allocated prefix and then a sparse tail, or nothing at
        // all. Anything else is a layout NTFS does not write.
        let allocated = slice.iter().take_while(|c| c.is_some()).count();
        if slice[allocated..].iter().any(|c| c.is_some()) {
            return Ok(Err(format!(
                "compression unit {unit} has allocated clusters after a sparse one, which is \
                 not a layout NTFS writes"
            )));
        }
        for lcn in slice[..allocated].iter().flatten() {
            // No $Bitmap means no way to tell whose clusters these are now. A
            // compressed unit decoded from another file's clusters is exactly
            // the wrong-content-under-the-right-name failure, so it is not
            // decoded at all rather than decoded on a guess.
            if bitmap.is_none() {
                return Ok(Err(format!(
                    "compression unit {unit} sits on cluster {lcn}, and the volume's $Bitmap could                      not be read, so the unit cannot be judged and is not decoded"
                )));
            }
            if let Some(bm) = bitmap {
                match cluster_state(Some(bm), *lcn) {
                    AllocState::Allocated => {
                        return Ok(Err(format!(
                            "compression unit {unit} sits on cluster {lcn}, which now belongs to \
                             another file, so the unit cannot be decoded"
                        )))
                    }
                    AllocState::Unknown => {
                        return Ok(Err(format!(
                            "compression unit {unit} sits on cluster {lcn}, which $Bitmap does not \
                             cover, so the unit cannot be judged and is not decoded"
                        )))
                    }
                    AllocState::Free => {}
                }
            }
        }
        let want = (n - written).min(unit_bytes) as usize;
        let mut plain = if allocated == 0 {
            vec![0u8; want]
        } else {
            let mut raw = Vec::with_capacity(allocated * cluster_bytes as usize);
            for lcn in slice[..allocated].iter().flatten() {
                let bytes = reader
                    .image()
                    .read_at(*lcn as u64 * cluster_bytes, cluster_bytes as usize)?;
                raw.extend_from_slice(&bytes);
            }
            match crate::lznt1::decompress(&raw, unit_bytes as usize) {
                Ok(plain) => plain,
                Err(e) => {
                    return Ok(Err(format!(
                        "compression unit {unit} does not decode as LZNT1: {e}"
                    )))
                }
            }
        };
        // A compression unit is a whole frame of plaintext, and the record's
        // data size says where the file ends inside the last one: a writer
        // compresses the frame, not the file, so the last unit decodes past the
        // bytes that belong to it. The two readers that ship in an operating
        // system - ntfs-3g's ntfs_compressed_attr_pread and the Linux ntfs3
        // driver's ni_read_frame - both decode the frame and copy only the
        // bytes the data size asks for, and neither requires the decode to be
        // that long. Requiring it here refused every file whose size is not a
        // whole number of frames, which is most of them.
        if plain.len() > want {
            plain.truncate(want);
        } else if plain.len() < want {
            // The stream ended before the frame did. In this format that means
            // the rest of the frame is zeros: a run of zeros is stored as no
            // chunks at all. Both of those readers fill it the same way, and
            // the record says how much of the file was filled.
            zero_filled += (want - plain.len()) as u64;
            plain.resize(want, 0);
        }
        sink(&plain)?;
        written += want as u64;
        unit += 1;
    }
    Ok(Ok(DecodedStream {
        units: unit,
        zero_filled,
    }))
}

/// Read an attribute's bytes as they sit on the volume, flag or no flag.
///
/// `extract_attr` refuses a compressed or encrypted attribute, which is right
/// for extraction and wrong for the two things EFS needs: the `$EFS` stream and
/// the ciphertext of the file it protects.
fn read_attribute_bytes(
    reader: &mut MftReader<'_>,
    attr: &ntfs::Attribute,
) -> Result<Option<Vec<u8>>> {
    if !attr.non_resident {
        return Ok(Some(attr.value.clone()));
    }
    let n = if attr.data_size > 0 {
        attr.data_size
    } else {
        attr.init_size
    };
    if n == 0 {
        return Ok(Some(Vec::new()));
    }
    let cluster_bytes = reader.boot.cluster_size as u64;
    let mut out = Vec::with_capacity(n as usize);
    let mut written = 0u64;
    for run in &attr.runs {
        if written >= n {
            break;
        }
        let want = (run.clusters * cluster_bytes).min(n - written);
        match run.lcn {
            None => out.extend(std::iter::repeat(0u8).take(want as usize)),
            Some(lcn) => {
                let bytes = reader
                    .image()
                    .read_at(lcn as u64 * cluster_bytes, want as usize)?;
                out.extend_from_slice(&bytes);
            }
        }
        written += want;
    }
    Ok(Some(out))
}

/// Extract one attribute's bytes, with the same cluster rules as the file's own
/// stream: a cluster another file owns is not read out.
fn extract_attr(
    reader: &mut MftReader<'_>,
    attr: &ntfs::Attribute,
    bitmap: Option<&ClusterBitmap>,
    extract_unknown: bool,
) -> Result<Option<Vec<u8>>> {
    if attr.is_encrypted() {
        return Ok(None);
    }
    // An alternate stream is still a stream: the same rule about a cluster
    // another file owns, and the same refusal when the bitmap cannot say.
    for run in &attr.runs {
        if let Some(lcn) = run.lcn {
            for i in 0..run.clusters {
                match cluster_state(bitmap, lcn.saturating_add(i as i64)) {
                    AllocState::Allocated => return Ok(None),
                    AllocState::Unknown if !extract_unknown => return Ok(None),
                    _ => {}
                }
            }
        }
    }

    if !attr.non_resident {
        return Ok(Some(attr.value.clone()));
    }
    let n = if attr.init_size > 0 {
        attr.init_size
    } else {
        attr.data_size
    };
    if n == 0 {
        return Ok(Some(Vec::new()));
    }
    if attr.is_compressed() {
        let mut out = Vec::new();
        let outcome = {
            let mut sink = |buf: &[u8]| {
                out.extend_from_slice(buf);
                Ok(())
            };
            decode_compressed(reader, attr, None, n, &mut sink)?
        };
        return Ok(match outcome {
            Ok(_) => Some(out),
            Err(_) => None,
        });
    }
    let cluster_bytes = reader.boot.cluster_size as u64;
    let mut out = Vec::new();
    let mut written = 0u64;
    for run in &attr.runs {
        if written >= n {
            break;
        }
        let want = (run.clusters * cluster_bytes).min(n - written);
        match run.lcn {
            None => out.extend(std::iter::repeat(0u8).take(want as usize)),
            Some(lcn) => {
                let bytes = reader
                    .image()
                    .read_at(lcn as u64 * cluster_bytes, want as usize)?;
                out.extend_from_slice(&bytes);
            }
        }
        written += want;
    }
    Ok(Some(out))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_covers_the_three_states() {
        // owned, marked_allocated, marked_free, unknown, shared, total, extent_problem
        assert_eq!(classify(0, 0, 25, 0, 0, 25, false), RecoveryState::Intact, "nothing reused");
        assert_eq!(classify(0, 4, 6, 0, 0, 10, false), RecoveryState::Partial, "some reused");
        assert_eq!(classify(0, 25, 0, 0, 0, 25, false), RecoveryState::Overwritten, "all reused");
        assert_eq!(classify(0, 0, 0, 0, 0, 0, false), RecoveryState::NoData, "no clusters");
    }

    #[test]
    fn an_unjudged_cluster_is_never_intact() {
        assert_eq!(classify(0, 0, 0, 25, 0, 25, false), RecoveryState::Unknown);
        assert_eq!(classify(0, 0, 5, 20, 0, 25, false), RecoveryState::Unknown);
        assert_eq!(classify(0, 1, 5, 19, 0, 25, false), RecoveryState::Partial);
    }

    #[test]
    fn a_live_file_owning_the_clusters_beats_a_free_bit() {
        assert_eq!(classify(25, 0, 0, 0, 0, 25, false), RecoveryState::Overwritten);
        assert_eq!(classify(5, 0, 20, 0, 0, 25, false), RecoveryState::Partial);
    }

    #[test]
    fn two_deleted_records_on_one_set_of_clusters_are_not_intact() {
        assert_eq!(classify(0, 0, 25, 0, 25, 25, false), RecoveryState::Unknown);
    }

    #[test]
    fn an_extent_that_cannot_be_trusted_is_unknown() {
        assert_eq!(classify(0, 0, 25, 0, 0, 25, true), RecoveryState::Unknown);
    }

    #[test]
    fn cluster_state_folds_both_unknowns_together() {
        let bm = ClusterBitmap::from_bytes(vec![0b0000_0001], 64);
        assert_eq!(cluster_state(Some(&bm), 0), AllocState::Allocated);
        assert_eq!(cluster_state(Some(&bm), 1), AllocState::Free);
        assert_eq!(cluster_state(Some(&bm), 40), AllocState::Unknown, "past the bitmap");
        assert_eq!(cluster_state(None, 0), AllocState::Unknown, "no bitmap at all");
        assert_eq!(cluster_state(Some(&bm), -1), AllocState::Unknown);
    }
}
