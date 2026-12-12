//! The scan: find deleted records, rebuild their paths, judge their clusters,
//! extract what can be extracted.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::carve::{self, CarveOptions};
use crate::error::Result;
use crate::mft::{ClusterBitmap, MftReader};
use crate::ntfs::{self, MftRecord, FIRST_USER_RECORD, ROOT_RECORD};
use crate::report::{
    CarveSummary, CarvedItem, JournalEvidence, JournalSummary, RecordKind, RecoveredRecord,
    RecoveryState, RunDetail, VolumeInfo,
};
use crate::usn;
use crate::usn_source;
use crate::Image;

/// A sink the caller hands the scan so it can show work as it happens, record by
/// record, instead of waiting for the whole volume. The desktop app uses it to
/// fill its extraction log while the engine is still writing.
pub type RecordSink = Arc<dyn Fn(&RecoveredRecord) + Send + Sync>;

#[derive(Clone)]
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
    /// Read `$UsnJrnl:$J` and use it to rebuild paths and rename history.
    pub use_journal: bool,
    /// Cap on how much of `$J` to read, in bytes. 0 means no cap.
    pub journal_max_bytes: u64,
    /// Carve files out of free space when no record is left to name them.
    pub carve: bool,
    /// Cap on how much free space the carve pass reads, in bytes.
    pub carve_max_bytes: u64,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            include_metadata: false,
            extract_dir: None,
            min_confidence: None,
            skip_dirs: false,
            on_record: None,
            use_journal: true,
            journal_max_bytes: 64 * 1024 * 1024,
            carve: false,
            carve_max_bytes: carve::DEFAULT_MAX_BYTES,
        }
    }
}

impl std::fmt::Debug for ScanOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanOptions")
            .field("include_metadata", &self.include_metadata)
            .field("extract_dir", &self.extract_dir)
            .field("min_confidence", &self.min_confidence)
            .field("skip_dirs", &self.skip_dirs)
            .field("on_record", &self.on_record.as_ref().map(|_| "<sink>"))
            .field("use_journal", &self.use_journal)
            .field("journal_max_bytes", &self.journal_max_bytes)
            .field("carve", &self.carve)
            .field("carve_max_bytes", &self.carve_max_bytes)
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
        out
    }
}

pub fn scan_image(path: &Path, opts: &ScanOptions) -> Result<ScanReport> {
    let mut img = Image::open(path)?;
    let mut reader = MftReader::open(&mut img)?;
    let bitmap = reader.load_bitmap()?;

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
        volume_serial: reader.boot.serial,
        clusters_allocated: bitmap.as_ref().map(|b| b.allocated_count()),
    };

    // The journal is read once, before the record loop: replaying it per record
    // would re-parse the same megabyte a few hundred times.
    let journal_read = if opts.use_journal {
        usn_source::read_journal(&mut reader, opts.journal_max_bytes)?
    } else {
        None
    };
    let journal_summary = journal_read.as_ref().map(|jr| {
        let window = jr.journal.window();
        JournalSummary {
            record_in_mft: jr.record,
            records: jr.journal.len() as u64,
            stream_size: jr.stream_size,
            bytes_read: jr.bytes_read,
            capped: jr.capped,
            first_usn: window.as_ref().map(|w| w.0),
            last_usn: window.as_ref().map(|w| w.1),
            first_time: window.as_ref().and_then(|w| w.2.clone()),
            last_time: window.as_ref().and_then(|w| w.3.clone()),
            deletions: jr.journal.deletions().len() as u64,
        }
    });

    let mut records = Vec::new();
    for index in 0..reader.record_count {
        if index < FIRST_USER_RECORD && !opts.include_metadata {
            continue;
        }
        let rec = match reader.record(index)? {
            Some(r) => r,
            None => continue,
        };
        if rec.torn || rec.in_use || rec.filenames.is_empty() {
            continue;
        }
        let fn0 = match rec.primary_name() {
            Some(f) => f.clone(),
            None => continue,
        };
        if rec.is_dir && opts.skip_dirs {
            continue;
        }
        let (mft_path, mut notes) = path_of(&mut reader, index, 0, &mut HashSet::new())?;

        // The journal remembers names the table has forgotten: a file renamed
        // or moved before deletion, and a record reused afterwards. Use it when
        // it resolves all the way to the root, and fall back to the table
        // otherwise rather than reporting a half path as the whole one.
        let frn = ((rec.sequence as u64) << 48) | index as u64;
        let mut path_str = mft_path.clone();
        let mut path_source = Some("mft".to_string());
        let mut evidence: Option<JournalEvidence> = None;
        if let Some(jr) = journal_read.as_ref() {
            let resolved = jr.journal.deleted_path(frn);
            let delete_rec = jr.journal.deleted_record(frn);
            if let Some(rp) = resolved.as_ref() {
                let mft_lost = mft_path.contains("<?");
                if rp.complete {
                    path_str = rp.path.clone();
                    path_source = Some("usn".to_string());
                    if mft_lost {
                        notes.push(
                            "path rebuilt from the change journal: the table record no longer \
                             resolves to the root"
                                .to_string(),
                        );
                    }
                } else if mft_lost {
                    path_str = rp.path.clone();
                    path_source = Some("usn-partial".to_string());
                    notes.push(
                        "change journal resolved only part of the path; the rest of the parent \
                         chain is outside the journal's window"
                            .to_string(),
                    );
                }
                evidence = Some(JournalEvidence {
                    record: usn::record_number(frn),
                    sequence: usn::sequence_number(frn),
                    usn: delete_rec
                        .map(|r| r.usn)
                        .or_else(|| rp.used.last().map(|u| u.usn))
                        .unwrap_or(0),
                    deleted_at: delete_rec.and_then(|r| r.timestamp_string()),
                    reasons: delete_rec
                        .map(|r| {
                            r.reason_words()
                                .into_iter()
                                .map(|w| w.to_string())
                                .collect()
                        })
                        .unwrap_or_default(),
                    names: rp.history.clone(),
                    path_complete: rp.complete,
                });
            }
        }

        let data = rec.data();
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

        // One pass over the runs, because the totals and the per-extent detail
        // must agree: the interface draws the extents and the band draws the
        // total, and two loops could drift.
        let cluster_bytes = reader.boot.cluster_size as u64;
        let (mut total, mut allocated) = (0u64, 0u64);
        let mut run_details: Vec<RunDetail> = Vec::new();
        let mut stream_offset = 0u64;
        if let Some(a) = data {
            if a.non_resident {
                for run in &a.runs {
                    let mut run_allocated = 0u64;
                    if let Some(lcn) = run.lcn {
                        for c in lcn..lcn + run.clusters as i64 {
                            total += 1;
                            if let Some(bm) = bitmap.as_ref() {
                                if c >= 0 && bm.is_allocated(c as u64) {
                                    allocated += 1;
                                    run_allocated += 1;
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
                    stream_offset += run.clusters * cluster_bytes;
                }
            }
        }

        let state = state_of(&rec, data.is_some(), total, allocated);
        let verdict = verdict_of(&rec, data.is_some(), total, allocated);
        let confidence = if rec.is_dir {
            0.0
        } else {
            confidence(&rec, data.is_some(), &notes, total, allocated, &fn0)
        };

        if let Some(min) = opts.min_confidence {
            if confidence < min {
                continue;
            }
        }

        let mut sha256 = None;
        let mut extracted = None;
        if let Some(dir) = opts.extract_dir.as_ref() {
            if !rec.is_dir {
                let outcome = extract(&mut reader, &rec, bitmap.as_ref())?;
                if let Some(note) = outcome.note {
                    notes.push(note);
                }
                if let Some(bytes) = outcome.bytes {
                    sha256 = Some(hex::encode(Sha256::digest(&bytes)));
                    std::fs::create_dir_all(dir)?;
                    let safe = sanitize(&fn0.name);
                    let out = dir.join(format!("{:05}_{}", index, safe));
                    std::fs::write(&out, &bytes)?;
                    extracted = Some(out.display().to_string());
                }
            }
        }

        let times = rec.si.clone();
        records.push(RecoveredRecord {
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
            clusters_reallocated: allocated,
            state,
            runs: run_details,
            verdict,
            confidence: (confidence * 100.0).round() / 100.0,
            notes,
            created: ntfs::filetime_string(
                times.as_ref().map(|t| t.created).unwrap_or(fn0.created),
            ),
            modified: ntfs::filetime_string(
                times.as_ref().map(|t| t.modified).unwrap_or(fn0.modified),
            ),
            mft_changed: ntfs::filetime_string(
                times
                    .as_ref()
                    .map(|t| t.mft_changed)
                    .unwrap_or(fn0.mft_changed),
            ),
            sha256,
            extracted,
            path_source,
            journal: evidence,
        });
        if let Some(sink) = opts.on_record.as_ref() {
            if let Some(rec) = records.last() {
                sink(rec);
            }
        }
    }

    records.sort_by(|a, b| a.path.cmp(&b.path).then(a.mft_record.cmp(&b.mft_record)));

    // Carving runs last and only over free clusters: a cluster another file
    // owns is that file's, and reading it as a carved candidate would be a
    // claim the image cannot support.
    let mut carved = Vec::new();
    let mut carve_summary = None;
    if opts.carve {
        if let Some(bitmap) = bitmap.as_ref() {
            let carve_opts = CarveOptions {
                max_bytes: opts.carve_max_bytes,
                ..Default::default()
            };
            let outcome = carve::carve(&mut reader, bitmap, &carve_opts)?;
            carved = outcome.items;
            if let Some(dir) = opts.extract_dir.as_ref() {
                let target = dir.join("carved");
                for item in carved.iter_mut().filter(|i| i.complete) {
                    if let Ok(bytes) = reader.image().read_at(item.offset, item.size as usize) {
                        std::fs::create_dir_all(&target)?;
                        let name = format!(
                            "carved_{:012}_{}.{}",
                            item.offset,
                            &item.sha256.clone().unwrap_or_default()[..8],
                            item.kind
                        );
                        let path = target.join(name);
                        std::fs::write(&path, &bytes)?;
                        item.extracted = Some(path.display().to_string());
                    }
                }
            }
            carve_summary = Some(CarveSummary {
                free_clusters: outcome.free_clusters,
                free_bytes: outcome.free_bytes,
                bytes_scanned: outcome.bytes_scanned,
                runs_scanned: outcome.runs_scanned,
                capped: outcome.capped,
                found: carved.len() as u64,
                complete: carved.iter().filter(|i| i.complete).count() as u64,
            });
        }
    }

    Ok(ScanReport {
        volume,
        records,
        journal: journal_summary,
        carved,
        carve: carve_summary,
    })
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
) -> Result<(String, Vec<String>)> {
    if depth > 64 || !seen.insert(index) {
        return Ok((String::new(), vec!["parent chain loops".to_string()]));
    }
    if index == ROOT_RECORD {
        return Ok((String::new(), Vec::new()));
    }
    let rec = match reader.record(index)? {
        Some(r) if !r.filenames.is_empty() => r,
        _ => {
            return Ok((
                String::new(),
                vec![format!("MFT record {index} unreadable")],
            ))
        }
    };
    let fn0 = match rec.primary_name() {
        Some(f) => f.clone(),
        None => {
            return Ok((
                String::new(),
                vec![format!("MFT record {index} unreadable")],
            ))
        }
    };

    let parent = reader.record(fn0.parent_ref as u32)?;
    let parent = match parent {
        Some(p) if !p.filenames.is_empty() => p,
        _ => {
            return Ok((
                format!("\\{}", fn0.name),
                vec![format!("parent MFT record {} unreadable", fn0.parent_ref)],
            ))
        }
    };

    let mut notes = Vec::new();
    if parent.sequence != fn0.parent_seq {
        if parent.in_use {
            notes.push(format!(
                "parent MFT record {} was reused by a later file (sequence {} -> {}); the original path is lost",
                fn0.parent_ref, fn0.parent_seq, parent.sequence
            ));
            return Ok((format!("<?{}>\\{}", fn0.parent_ref, fn0.name), notes));
        }
        let pname = parent
            .primary_name()
            .map(|f| f.name.clone())
            .unwrap_or_default();
        notes.push(format!(
            "parent directory MFT record {} ('{}') is deleted; path rebuilt from its surviving record (sequence {} -> {})",
            fn0.parent_ref, pname, fn0.parent_seq, parent.sequence
        ));
    }

    let (parent_path, mut parent_notes) = path_of(reader, fn0.parent_ref as u32, depth + 1, seen)?;
    notes.append(&mut parent_notes);
    let joined = if parent_path.is_empty() {
        format!("\\{}", fn0.name)
    } else {
        format!("{}\\{}", parent_path.trim_end_matches('\\'), fn0.name)
    };
    Ok((joined, notes))
}

/// The same judgement as [`verdict_of`], as a value the interface can switch on.
fn state_of(rec: &MftRecord, has_data: bool, total: u64, allocated: u64) -> RecoveryState {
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
    classify(allocated, total)
}

/// The cluster-count half of the judgement, separated so it can be tested
/// without inventing an MFT record.
fn classify(allocated: u64, total: u64) -> RecoveryState {
    if total == 0 {
        return RecoveryState::NoData;
    }
    if allocated == 0 {
        RecoveryState::Intact
    } else if allocated >= total {
        RecoveryState::Overwritten
    } else {
        RecoveryState::Partial
    }
}

fn verdict_of(rec: &MftRecord, has_data: bool, total: u64, allocated: u64) -> String {
    if rec.is_dir {
        return "directory record (no data stream)".to_string();
    }
    if !has_data {
        return "no $DATA attribute left".to_string();
    }
    let a = rec.data().unwrap();
    if !a.non_resident {
        return "resident in MFT record (content survived in the record)".to_string();
    }
    if total == 0 {
        return "no data runs".to_string();
    }
    if allocated == 0 {
        "clusters still free (content likely intact)".to_string()
    } else if allocated == total {
        "clusters reallocated (content overwritten)".to_string()
    } else {
        format!("{allocated}/{total} clusters reallocated (partial)")
    }
}

/// Every factor below is observable in the image, so a user can be told why a
/// file scored what it scored.
fn confidence(
    rec: &MftRecord,
    has_data: bool,
    notes: &[String],
    total: u64,
    allocated: u64,
    fn0: &ntfs::FileName,
) -> f64 {
    let mut score = 0.20; // the record parsed and its fixup array verified
    if let Some(a) = rec.data() {
        let _ = has_data;
        score += 0.15;
        if a.data_size == fn0.real_size {
            score += 0.10;
        }
        if notes.is_empty() {
            score += 0.25;
        }
        if total > 0 {
            score += 0.30 * (1.0 - allocated as f64 / total as f64);
        } else if !a.non_resident {
            score += 0.30;
        }
    }
    score.min(1.0)
}

/// What an extraction actually produced.
///
/// The bytes are `None` when nothing could honestly be written. A cluster that
/// now belongs to another file is never read into the output: writing those
/// bytes would hand the user another file's content under the deleted file's
/// name, which is the one failure this tool exists to prevent.
struct ExtractOutcome {
    bytes: Option<Vec<u8>>,
    note: Option<String>,
}

fn extract(
    reader: &mut MftReader<'_>,
    rec: &MftRecord,
    bitmap: Option<&ClusterBitmap>,
) -> Result<ExtractOutcome> {
    let a = match rec.data() {
        Some(a) => a.clone(),
        None => {
            return Ok(ExtractOutcome {
                bytes: None,
                note: Some("no $DATA attribute left: nothing extracted".to_string()),
            })
        }
    };
    if !a.non_resident {
        return Ok(ExtractOutcome {
            bytes: Some(a.value.clone()),
            note: None,
        });
    }

    let n = if a.init_size > 0 {
        a.init_size
    } else {
        a.data_size
    };
    if n == 0 {
        return Ok(ExtractOutcome {
            bytes: Some(Vec::new()),
            note: None,
        });
    }

    let cluster_bytes = reader.boot.cluster_size as u64;
    let mut out: Vec<u8> = Vec::new();
    let mut kept = 0u64;
    let mut taken = 0u64;

    for run in &a.runs {
        match run.lcn {
            None => {
                // a sparse run is a hole: zeros, exactly as the stream defines it
                out.extend(std::iter::repeat(0u8).take((run.clusters * cluster_bytes) as usize));
            }
            Some(lcn) => {
                // Walk the run and keep only the clusters that are still free, so
                // a reused cluster is skipped instead of being read out.
                let mut c = lcn;
                let end = lcn + run.clusters as i64;
                while c < end {
                    let free = match bitmap {
                        Some(bm) => !(c >= 0 && bm.is_allocated(c as u64)),
                        None => true,
                    };
                    if free {
                        let start = c;
                        while c < end {
                            let still_free = match bitmap {
                                Some(bm) => !(c >= 0 && bm.is_allocated(c as u64)),
                                None => true,
                            };
                            if !still_free {
                                break;
                            }
                            c += 1;
                        }
                        let clusters = (c - start) as u64;
                        let offset = start as u64 * cluster_bytes;
                        let want = (clusters * cluster_bytes) as usize;
                        let bytes = reader.image().read_at(offset, want)?;
                        out.extend_from_slice(&bytes);
                        kept += clusters;
                    } else {
                        taken += 1;
                        c += 1;
                    }
                }
            }
        }
    }

    if out.len() as u64 > n {
        out.truncate(n as usize);
    }

    let note = if taken > 0 {
        Some(format!(
            "{taken} of {} clusters now belong to another file and were not written; {kept} written",
            kept + taken
        ))
    } else if (out.len() as u64) < n {
        Some(format!("short read: {} of {} bytes", out.len(), n))
    } else {
        None
    };

    Ok(ExtractOutcome {
        bytes: if kept == 0 && taken > 0 {
            None
        } else {
            Some(out)
        },
        note,
    })
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_covers_the_three_states() {
        assert_eq!(classify(0, 25), RecoveryState::Intact, "nothing reused");
        assert_eq!(classify(4, 10), RecoveryState::Partial, "some reused");
        assert_eq!(classify(25, 25), RecoveryState::Overwritten, "all reused");
        assert_eq!(
            classify(0, 0),
            RecoveryState::NoData,
            "no clusters to judge"
        );
    }

    #[test]
    fn sanitize_strips_path_separators() {
        assert_eq!(sanitize("a\\b/c:d"), "a_b_c_d");
        assert_eq!(sanitize("تقرير.docx"), "تقرير.docx");
    }
}
