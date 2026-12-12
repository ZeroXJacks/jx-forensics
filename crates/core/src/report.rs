//! The output contract: one [`RecoveredRecord`] per deleted record, serialised
//! as a single JSON object per line.

use serde::{Deserialize, Serialize};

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
    /// No `$DATA` attribute left, or no runs to judge.
    NoData,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveredRecord {
    pub mft_record: u32,
    pub sequence: u16,
    #[serde(rename = "type")]
    pub kind: RecordKind,
    pub name: String,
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
    pub notes: Vec<String>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub mft_changed: Option<String>,
    pub sha256: Option<String>,
    pub extracted: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub path: String,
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
}
