//! The output contract: one [`RecoveredRecord`] per deleted record, serialised
//! as a single JSON object per line.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// A mapping-pairs entry: `lcn = None` is a sparse (hole) run.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataRun {
    pub lcn: Option<i64>,
    pub clusters: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordKind {
    File,
    Dir,
}

impl std::fmt::Display for RecordKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordKind::File => f.write_str("FILE"),
            RecordKind::Dir => f.write_str("DIR"),
        }
    }
}

/// What happened to a record's data, in the terms the interface draws.
///
/// `verdict` stays the human sentence and the stable phrase a script matches on.
/// This is the same judgement as a machine value, so a consumer does not have to
/// pattern-match prose to decide which of the three states to paint.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryState {
    /// Every cluster is still free: the content is probably intact.
    Intact,
    /// Some clusters were reused, some are still free.
    Partial,
    /// Every cluster now belongs to another file.
    Overwritten,
    /// The content lives inside the MFT record itself, not in clusters.
    Resident,
    /// The stream is still there, but this build cannot decode it: NTFS
    /// compression or EFS encryption. Nothing is written, and the record says
    /// why, because "intact" would read as "recoverable" and it is not.
    Refused,
    /// No `$DATA` attribute left, or no runs to judge.
    NoData,
    /// The available metadata cannot say: `$Bitmap` does not cover this file's
    /// clusters, or the record's own attribute walk stopped early. This is not a
    /// weaker kind of intact: it is the absence of an answer, and it is never
    /// shown as one.
    Unknown,
    /// A deleted directory record: there is no data stream.
    Directory,
}

/// One extent of a record's data stream, with what became of it.
///
/// A file's runs are what a fragmented record actually is: two or more
/// non-contiguous extents. Judging them only in total hides the interesting
/// case, where one extent was handed to another file and the next one was not.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunDetail {
    /// Byte offset of this extent's first byte within the data stream.
    pub offset: u64,
    /// First cluster of the extent, or null for a sparse run.
    pub lcn: Option<i64>,
    pub clusters: u64,
    /// Clusters in this extent that `$Bitmap` now marks allocated to another file.
    pub clusters_reallocated: u64,
}

/// One data stream of a record. A file's unnamed stream is the file itself;
/// every other entry is an alternate data stream (`file.txt:hidden`), which the
/// table stores as a separate `$DATA` attribute on the same record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamInfo {
    /// Empty for the unnamed stream that is the file's own content.
    pub name: String,
    pub size: u64,
    pub resident: bool,
    pub clusters_total: u64,
    pub clusters_reallocated: u64,
    /// True when the stream is stored in NTFS compression units.
    pub compressed: bool,
    pub encrypted: bool,
    /// Present only for a stream whose bytes were written out.
    pub sha256: Option<String>,
    pub extracted: Option<String>,
}

/// A note's stable code, and the values its sentence needs.
///
/// The English sentence stays in `notes`; this says which localized sentence
/// belongs in its place and what to put in it. The codes are part of the JSONL
/// contract, so they change only with a contract version bump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteCode {
    /// Position in the record's `notes` array.
    pub index: usize,
    /// Stable identifier, e.g. `exfat.extent_assumed_fragmented`.
    pub code: String,
    /// Values the localized sentence needs, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

/// Builds a record's notes and their codes together, so the index in a code
/// cannot drift from the sentence it explains.
#[derive(Debug, Default, Clone)]
pub struct Notes {
    texts: Vec<String>,
    codes: Vec<NoteCode>,
}

impl Notes {
    pub fn new() -> Self {
        Self::default()
    }

    /// A note with no code: the sentence is shown as written.
    pub fn push(&mut self, text: impl Into<String>) {
        self.texts.push(text.into());
    }

    /// A note the UI can localize.
    pub fn coded(&mut self, code: &str, text: impl Into<String>) {
        self.coded_with(code, text, &[]);
    }

    /// A note the UI can localize, with the values its sentence needs.
    pub fn coded_with(&mut self, code: &str, text: impl Into<String>, params: &[(&str, String)]) {
        let mut map = BTreeMap::new();
        for (name, value) in params {
            map.insert((*name).to_string(), value.clone());
        }
        self.codes.push(NoteCode {
            index: self.texts.len(),
            code: code.to_string(),
            params: map,
        });
        self.texts.push(text.into());
    }

    /// Append another record's notes, keeping every code pointing at its own
    /// sentence after the shift.
    pub fn append(&mut self, mut other: Notes) {
        let base = self.texts.len();
        for mut code in other.codes.drain(..) {
            code.index += base;
            self.codes.push(code);
        }
        self.texts.append(&mut other.texts);
    }

    pub fn texts(&self) -> &[String] {
        &self.texts
    }

    pub fn len(&self) -> usize {
        self.texts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.texts.is_empty()
    }

    pub fn into_parts(self) -> (Vec<String>, Vec<NoteCode>) {
        (self.texts, self.codes)
    }
}

/// The named parts of a record's confidence score.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ConfidenceParts {
    /// The record parsed and its fixup array verified.
    pub record: f64,
    /// A $DATA attribute is there and its size agrees with the file name.
    pub size: f64,
    /// No caveat was raised about this record.
    pub notes: f64,
    /// The clusters are free and nobody else claims them.
    pub allocation: f64,
}

impl ConfidenceParts {
    pub fn total(&self) -> f64 {
        self.record + self.size + self.notes + self.allocation
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveredRecord {
    pub mft_record: u32,
    pub sequence: u16,
    #[serde(rename = "type")]
    pub kind: RecordKind,
    pub name: String,
    /// MFT record number of the parent directory, as the record itself names it.
    pub parent_record: u64,
    /// Sequence of that parent reference: a reused parent record changes it,
    /// which is how a broken path is detected rather than guessed at.
    pub parent_sequence: u16,
    /// Full path rebuilt from parent references. `<?N>\name` means the parent
    /// record was reused by a different file and the original path is lost.
    pub path: String,
    pub size: u64,
    pub alloc_size: u64,
    pub namespace: u8,
    pub resident: bool,
    /// Serialised as `[[lcn, clusters], ...]`, matching the Python reference.
    pub data_runs: Vec<(Option<i64>, u64)>,
    pub clusters_total: u64,
    pub clusters_reallocated: u64,
    /// The same judgement as `verdict`, as a value: intact, partial, overwritten,
    /// resident, no_data or directory.
    pub state: RecoveryState,
    /// Per-extent detail, in stream order. Empty when the record has no runs.
    pub runs: Vec<RunDetail>,
    pub verdict: String,
    pub confidence: f64,
    /// What the confidence number is made of, named.
    ///
    /// The single number was a heuristic wearing the clothes of a measurement.
    /// These are the parts it is summed from, so a reader can see which one is
    /// carrying the score instead of trusting the total.
    #[serde(default)]
    pub confidence_parts: ConfidenceParts,
    pub notes: Vec<String>,
    /// A stable code for each note the UI can localize, with the position of
    /// the sentence it explains in `notes`. A note without a code (a paid
    /// stage's free text, say) has no entry here and the UI shows `notes`
    /// itself, so a new note can never render blank.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub note_codes: Vec<NoteCode>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub mft_changed: Option<String>,
    pub sha256: Option<String>,
    pub extracted: Option<String>,
    /// Where this record's own stream would be written, relative to the
    /// extraction destination and `/`-separated, with the same safe-path rules
    /// the write itself uses. Reported whether or not extraction ran, so the
    /// extraction screen can say how many files a run would collide with
    /// before it starts. `None` for a record with no name to write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_rel: Option<String>,
    /// Where `path` came from: `mft` (parent references in the table) or
    /// `usn` (the change journal, which also survives a reused record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_source: Option<String>,
    /// What the change journal says about this file, when it says anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<JournalEvidence>,
    /// Every data stream on the record, the unnamed one first. Alternate data
    /// streams are reported here rather than being silently dropped.
    #[serde(default)]
    pub streams: Vec<StreamInfo>,
    /// True when the file's own stream is NTFS-compressed: its bytes are not
    /// extracted, because reading compression units as plain clusters is noise.
    #[serde(default)]
    pub compressed: bool,
    /// Why content was not extracted, when it was not. Empty when it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extract_refused: Option<String>,
    /// What an EFS-encrypted record needs before its bytes mean anything.
    ///
    /// Present only when the record's `$DATA` is EFS-encrypted and its `$EFS`
    /// stream could be read. It names the certificate the file's key was
    /// encrypted to, which is what a person has to go and find.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub efs: Option<crate::efs::EfsStream>,
    /// What came out when a key file opened that stream.
    ///
    /// Present only when the stream was decrypted: it names the certificate
    /// whose private key unwrapped the file's key, the algorithm, and the hash
    /// of the bytes written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub efs_decrypted: Option<crate::efs::EfsDecryption>,
    /// What the `$LogFile` replay did to this record, when it did anything.
    ///
    /// Present only for a record whose bytes came from the log rather than from
    /// the volume. It names the direction the log was applied and the LSN of
    /// the change, so a reader of the report can go back to the log and check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayEvidence>,
}

/// The log record that put a recovered record's bytes in front of this scan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayEvidence {
    /// `redo` (the state the log says the volume should be in) or `undo` (the
    /// state before the logged change).
    pub mode: String,
    /// LSN of the log record that was applied.
    pub lsn: u64,
    /// The operation, by the name the format gives it.
    pub operation: String,
}

/// One name a file had while the change journal remembered it.
///
/// This is a data type, not the journal reader: it lives here because the JSONL
/// contract carries it, and the free build serialises an empty journal section
/// without knowing how to read `$J`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalName {
    pub name: String,
    pub parent_frn: u64,
    pub usn: i64,
    pub timestamp: Option<String>,
    pub reason: u32,
}

/// The journal's account of one file: when it was deleted, and every name it
/// had while the journal remembered it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEvidence {
    /// File reference as the journal records it: record number and sequence.
    pub record: u64,
    pub sequence: u16,
    pub usn: i64,
    pub deleted_at: Option<String>,
    /// The reason flags of the delete record, as words.
    pub reasons: Vec<String>,
    /// Distinct names in journal order, oldest first: a rename or a move adds
    /// an entry here, which is the whole point of reading the journal.
    pub names: Vec<JournalName>,
    /// True when the parent walk reached the volume root.
    pub path_complete: bool,
}

/// One file found in free space by carving.
///
/// Carving has no record behind it, so there is no name, no owner, no date and
/// no path: the fields that are empty here are empty because nobody knows them,
/// not because the engine lost them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarvedItem {
    /// Byte offset in the image where the signature was found.
    pub offset: u64,
    /// `jpeg`, `png`, `pdf` or `zip`.
    pub kind: String,
    /// Bytes from the signature to the format's end marker. 0 when unfinished.
    pub size: u64,
    /// Clusters the file covers, rounded up.
    pub clusters: u64,
    /// True only when the bytes came out of one free run and the end marker
    /// was found inside the read window. False when the end marker was not
    /// found, and false for a joined item whatever its bytes hash to: pieces
    /// from separate free runs cannot be shown to be whole.
    pub complete: bool,
    pub sha256: Option<String>,
    pub extracted: Option<String>,
    /// Free runs this file's bytes were joined from, in disk order. 0 when its
    /// data was contiguous in free space and needed no joining.
    ///
    /// A joined file is not a weaker finding by accident: the free clusters on
    /// each side are read in the order they appear on disk, so the bytes are
    /// this file's, but another file's data sits between its pieces. Whether
    /// anything of the file was lost cannot be told from free space alone, and
    /// `gap_bytes` says how much allocated data is in between.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub stitched_gaps: u32,
    /// Bytes of allocated data between those pieces.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub gap_bytes: u64,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// What the carve pass covered, so nobody has to guess how complete it was.
///
/// A carved item is in exactly one of three states, and these counts say how
/// many items are in each: whole ([`complete`](Self::complete)), joined across
/// a gap ([`stitched`](Self::stitched)), or unfinished (the rest, which the
/// interface works out as `found - complete - stitched`). The states are
/// exclusive because a joined item is never whole: its bytes came from more
/// than one free run, with another file's data between them, so nothing read
/// from free space can promise that none of it was lost.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarveSummary {
    pub free_clusters: u64,
    pub free_bytes: u64,
    pub bytes_scanned: u64,
    pub runs_scanned: u64,
    pub capped: bool,
    pub found: u64,
    /// Items whose bytes came out of one free run and whose end marker was
    /// found: the pass can say they are whole.
    pub complete: u64,
    /// Items whose bytes had to be joined across a gap, because their data was
    /// not contiguous in free space. Counted here, never in `complete`.
    #[serde(default)]
    pub stitched: u64,
}

impl CarveSummary {
    /// Check this header against the items it describes.
    ///
    /// The three states are exclusive and the counts have to match the items,
    /// so a report cannot call a joined file whole, count one item in two
    /// states, or claim a gap it did not cross. The scan runs this after the
    /// paid stage fills the section: a header that disagrees with its own items
    /// stops the scan instead of reaching the user.
    pub fn check(&self, items: &[CarvedItem]) -> Result<()> {
        if self.found != items.len() as u64 {
            return Err(Error::Other(format!(
                "carve header says {} signature(s), the report carries {}",
                self.found,
                items.len()
            )));
        }
        for item in items {
            if item.stitched_gaps > 0 && item.complete {
                return Err(Error::Other(format!(
                    "the {} at 0x{:x} is joined across {} gap(s) and is reported complete; \
                     a file put back together from separate free runs cannot be called whole",
                    item.kind, item.offset, item.stitched_gaps
                )));
            }
            if item.stitched_gaps > 0 && item.gap_bytes == 0 {
                return Err(Error::Other(format!(
                    "the {} at 0x{:x} is joined across {} gap(s) of no bytes",
                    item.kind, item.offset, item.stitched_gaps
                )));
            }
            if item.stitched_gaps == 0 && item.gap_bytes > 0 {
                return Err(Error::Other(format!(
                    "the {} at 0x{:x} is not joined but reports {} byte(s) of gap",
                    item.kind, item.offset, item.gap_bytes
                )));
            }
        }
        let whole = items.iter().filter(|i| i.complete).count() as u64;
        let joined = items.iter().filter(|i| i.stitched_gaps > 0).count() as u64;
        if self.complete != whole {
            return Err(Error::Other(format!(
                "carve header says {} whole, the report carries {whole}",
                self.complete
            )));
        }
        if self.stitched != joined {
            return Err(Error::Other(format!(
                "carve header says {} joined, the report carries {joined}",
                self.stitched
            )));
        }
        Ok(())
    }
}

/// Volume-level facts about the journal, for the scan header.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalSummary {
    pub record_in_mft: u32,
    pub records: u64,
    pub stream_size: u64,
    pub bytes_read: u64,
    pub capped: bool,
    pub first_usn: Option<i64>,
    pub last_usn: Option<i64>,
    pub first_time: Option<String>,
    pub last_time: Option<String>,
    pub deletions: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub path: String,
    /// Which copy of `$MFT` record 0 the scan read: `primary`, or `mirror` when
    /// the table's own copy would not read and `$MFTMirr` was used instead.
    #[serde(default)]
    pub mft_source: String,
    pub image_size: u64,
    pub bytes_per_sector: u16,
    pub cluster_size: u32,
    pub cluster_count: u64,
    pub mft_lcn: u64,
    pub mft_record_size: u32,
    pub mft_records: u32,
    pub mft_runs: usize,
    pub volume_serial: u64,
    pub clusters_allocated: Option<u64>,
    /// Which decoder read this volume: `ntfs`, `fat12`, `fat16`, `fat32` or
    /// `exfat`. The interface uses it for wording, so a FAT directory entry is
    /// never called an MFT record.
    #[serde(default)]
    pub filesystem: String,
    /// Where the volume starts inside the image file. 0 for a volume image;
    /// the partition's offset when the image is a whole disk.
    #[serde(default)]
    pub partition_offset: u64,
    /// 1-based index of the volume in the image's partition table, 0 when the
    /// image is a volume and has no table.
    #[serde(default)]
    pub partition_index: u32,
    /// `mbr` or `gpt`, empty when the image is a volume.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub partition_scheme: String,
    /// Clusters the volume's `$Bitmap` can actually speak for. Absent when the
    /// bitmap could not be read at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitmap_clusters: Option<u64>,
    /// True only when `$Bitmap` covers every cluster of the volume.
    #[serde(default)]
    pub bitmap_complete: bool,
    /// `complete`, `truncated` or `missing`: what the scan could say about
    /// cluster allocation at all, so a reader knows how far the states in the
    /// record list can be trusted.
    #[serde(default)]
    pub bitmap_state: String,
}
