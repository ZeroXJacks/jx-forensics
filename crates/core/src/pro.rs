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
use crate::Volume;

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
    /// Read a shadow copy instead of the volume as it is now.
    pub shadow: bool,
    /// Which copy, 1-based as the catalogue lists them. `Some(0)` and `None`
    /// both mean the newest, which is the only one that can be read on its own.
    pub shadow_index: Option<u32>,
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

/// What the licence is, in the terms the interface draws.
///
/// Four states, and they are different answers, not shades of one: licensed,
/// no licence file at all, a file that was found and refused, and a build that
/// cannot check a licence because it carries no verifier. A screen that said
/// "free edition" for the last one would be telling the user something false
/// about their own file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LicenseReport {
    /// This executable carries a licence verifier. It is not the same question
    /// as `state`: a paid build with no licence is `verifier: true, state:
    /// no_license`, and that is what tells the screen its import button can do
    /// something. Without this bit the screen has to guess from a message.
    #[serde(default)]
    pub verifier: bool,
    /// `licensed`, `no_license`, `refused` or `not_in_this_build`.
    pub state: String,
    /// `personal` or `commercial`, when there is a licence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// The terms the licence was sold on, in one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_id: Option<String>,
    /// Seconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
    /// Absent when the licence does not expire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// What to tell the user, when there is no licence or it was refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The refusal code the interface turns into its own words: `E_MACHINE`,
    /// `E_SIG`, `E_EXPIRED` and the rest of the verifier's codes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl LicenseReport {
    pub fn licensed(
        edition: String,
        terms: String,
        issued_at: u64,
        expires_at: Option<u64>,
        features: Vec<String>,
        license_id: String,
    ) -> Self {
        Self {
            verifier: true,
            state: "licensed".to_string(),
            edition: Some(edition),
            terms: Some(terms),
            license_id: Some(license_id),
            issued_at: Some(issued_at),
            expires_at,
            features,
            message: None,
            code: None,
        }
    }

    /// No licence file anywhere the app looks. `message` says where one goes.
    pub fn no_license(message: impl Into<String>) -> Self {
        Self {
            verifier: true,
            state: "no_license".to_string(),
            edition: None,
            terms: None,
            license_id: None,
            issued_at: None,
            expires_at: None,
            features: Vec::new(),
            message: Some(message.into()),
            code: None,
        }
    }

    /// A file was found and did not verify.
    pub fn refused(message: impl Into<String>) -> Self {
        Self {
            verifier: true,
            state: "refused".to_string(),
            edition: None,
            terms: None,
            license_id: None,
            issued_at: None,
            expires_at: None,
            features: Vec::new(),
            message: Some(message.into()),
            code: None,
        }
    }

    /// This build carries no verifier, so it cannot say what the licence is.
    pub fn not_in_this_build() -> Self {
        // The free edition: no verifier, so this is the one state that is not a
        // statement about the buyer's file.
        Self {
            verifier: false,
            // Its own state, not "refused": a build with no verifier is not
            // saying anything about the buyer's file, and the screen must not
            // tell a free-edition user their licence was rejected.
            state: "not_in_this_build".to_string(),
            ..Self::refused(
                "not in this build: the licence verifier is part of the paid edition, and this \
                 build contains no paid code",
            )
        }
    }

    /// Name the refusal with the verifier's code.
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    pub fn is_licensed(&self) -> bool {
        self.state == "licensed"
    }
}

/// Builds a stage for one scan. The paid binary implements this on top of a
/// verified licence; the free binary has no implementation at all.
pub trait ProFactory: Send + Sync {
    fn build(&self, request: &ProRequest) -> std::result::Result<Arc<dyn ProStage>, ProRefusal>;

    /// The licence this build is running under, for the interface. The default
    /// is the honest answer for a build with no verifier in it.
    fn license_report(&self) -> LicenseReport {
        LicenseReport::not_in_this_build()
    }

    /// Check a licence file before it is installed, so a buyer learns that a
    /// file is wrong before it replaces the one that worked. The default says
    /// this build cannot check one.
    fn license_report_for(&self, _text: &str) -> LicenseReport {
        LicenseReport::not_in_this_build()
    }
}

/// A volume the paid stage supplied in place of the image, for the report.
///
/// The scan does not know what the layer above it is; this is what the stage
/// says about it, so a report can name the snapshot it read instead of leaving
/// a reader to assume it read the volume as it is now.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct SubstitutedVolume {
    /// What supplied the bytes. `shadow_copy` today.
    pub kind: String,
    /// 1-based position in the set the layer holds, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
    /// The identifier the volume states for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// When it was taken, as the volume states it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// What could not be applied, in the same shape a record's notes take.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// One paid stage, alive for the length of one scan.
pub trait ProStage: Send + Sync {
    /// What this stage will actually do, for the report.
    fn status(&self) -> ProStatus;

    /// A volume to read instead of the image, when the request asked for one.
    ///
    /// `at` says where the volume sits in the image, because a shadow copy is a
    /// copy of a volume and not of a disk. The default is `None`: the scan reads
    /// the image.
    fn substitute_volume(
        &self,
        _path: &Path,
        _at: &crate::scan::Location,
    ) -> Result<Option<Box<dyn Volume>>> {
        Ok(None)
    }

    /// What that volume was, for the report. Read after the scan.
    fn substituted_volume(&self) -> Option<SubstitutedVolume> {
        None
    }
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
    /// Reading a shadow copy as a volume. Named here even in the free build:
    /// a consumer that finds no shadow-copy section has to be able to tell
    /// "this build cannot read one" from "this volume has none".
    pub vss: Capability,
}

impl ProStatus {
    /// The free build: the code is not in this executable at all.
    pub fn not_in_this_build() -> Self {
        let reason = "not in this build: the change-journal reader and the carver are part of the paid edition";
        Self {
            journal: Capability::no(reason),
            carve: Capability::no(reason),
            vss: Capability::no(
                "not in this build: the shadow copy reader is part of the paid edition",
            ),
        }
    }

    /// A paid build that has the code but no usable licence.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        Self {
            journal: Capability::no(reason.clone()),
            carve: Capability::no(reason.clone()),
            vss: Capability::no(reason),
        }
    }

    pub fn both() -> Self {
        Self {
            journal: Capability::yes(),
            carve: Capability::yes(),
            vss: Capability::yes(),
        }
    }
}

impl Default for ProStatus {
    fn default() -> Self {
        Self::not_in_this_build()
    }
}
