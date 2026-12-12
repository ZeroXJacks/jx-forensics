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
