//! The seam between the free engine and the paid stage.
//!
//! The free build compiles without any implementation of these traits. The
//! change-journal reader and the carver live in a separate component that this
//! crate never depends on, so a free binary contains none of that code: not
//! disabled, not gated at runtime, absent from the executable.
//!
//! A paid build supplies an implementation through [`ScanOptions::pro`]. The
//! scan asks it for a journal resolver before the record loop, and hands it the
//! volume once the records are collected. What it produces lands in the same
//! report and the same JSONL contract as everything else.
//!
//! When there is no implementation - the free build, or a paid build that was
//! started without a valid licence - [`ProStatus`] says so in the output, with
//! the reason, so a consumer never has to guess whether an empty journal section
//! means "no journal on this volume" or "this build cannot read one".

use std::path::Path;
use std::sync::Arc;

use crate::error::Result;
use crate::mft::{ClusterBitmap, MftReader};
use crate::report::{JournalEvidence, JournalSummary};
use crate::scan::ScanReport;

/// What the caller asked the paid stage to do, taken from the command line.
#[derive(Debug, Clone, Default)]
pub struct ProRequest {
    /// Read `$UsnJrnl:$J` and use it to rebuild paths and rename history.
    pub journal: bool,
    /// Cap on how much of `$J` to read, in bytes. 0 means no cap.
    pub journal_max_bytes: u64,
    /// Carve files out of free space where no record is left.
    pub carve: bool,
    /// Cap on how much free space the carve pass reads, in bytes.
    pub carve_max_bytes: u64,
}

/// Why a paid stage could not be built. The message is shown to the user as is.
#[derive(Debug, Clone)]
pub struct ProRefusal {
    pub message: String,
}

impl ProRefusal {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Builds a stage for one scan. The paid binary implements this on top of a
/// verified licence; the free binary has no implementation at all.
pub trait ProFactory: Send + Sync {
    fn build(&self, request: &ProRequest) -> std::result::Result<Arc<dyn ProStage>, ProRefusal>;
}

/// One paid stage, alive for the length of one scan.
pub trait ProStage: Send + Sync {
    /// What this stage will actually do, for the report.
    fn status(&self) -> ProStatus;
    /// Read whatever volume-wide data the journal needs, once, before the loop.
    fn open_journal(&self, reader: &mut MftReader) -> Result<Option<Box<dyn JournalResolver>>>;
    /// Run after the records are collected: carve free space, fill the report.
    fn carve(
        &self,
        reader: &mut MftReader,
        bitmap: Option<&ClusterBitmap>,
        report: &mut ScanReport,
        extract_dir: Option<&Path>,
    ) -> Result<()>;
}

/// What the change journal knows about one file, as the core needs it.
pub struct JournalLookup {
    /// Path rebuilt from the journal.
    pub path: String,
    /// True when the walk reached the volume root.
    pub complete: bool,
    /// Deletion time, reason flags and every name the file had.
    pub evidence: JournalEvidence,
}

/// The per-record view of the journal, built once per scan.
pub trait JournalResolver: Send + Sync {
    fn summary(&self) -> JournalSummary;
    fn lookup(&self, file_reference: u64) -> Option<JournalLookup>;
}

/// Whether one paid capability ran, and why not when it did not.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Capability {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Capability {
    pub fn yes() -> Self {
        Self {
            available: true,
            reason: None,
        }
    }

    pub fn no(reason: impl Into<String>) -> Self {
        Self {
            available: false,
            reason: Some(reason.into()),
        }
    }
}

/// The paid stage's account of itself, reported next to the records.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ProStatus {
    pub journal: Capability,
    pub carve: Capability,
}

impl ProStatus {
    /// The free build: the code is not in this executable at all.
    pub fn not_in_this_build() -> Self {
        let reason = "not in this build: the change-journal reader and the carver are part of the paid edition";
        Self {
            journal: Capability::no(reason),
            carve: Capability::no(reason),
        }
    }

    /// A paid build that has the code but no usable licence.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        Self {
            journal: Capability::no(reason.clone()),
            carve: Capability::no(reason),
        }
    }

    pub fn both() -> Self {
        Self {
            journal: Capability::yes(),
            carve: Capability::yes(),
        }
    }
}

impl Default for ProStatus {
    fn default() -> Self {
        Self::not_in_this_build()
    }
}
