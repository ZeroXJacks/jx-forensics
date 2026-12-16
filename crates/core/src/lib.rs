//! Deleted-record recovery core for NTFS images.
//!
//! Stage 2 of the JX Forensics pipeline: read the boot sector, walk `$MFT`,
//! report every record that is no longer in use, and decide whether its data
//! clusters have been handed to another file since (via `$Bitmap`).
//!
//! The output contract is documented in `docs/jsonl-contract.md` and is the
//! same contract the Python reference implementation produced, field for
//! field. That is deliberate: the Python tool and this crate are checked
//! against each other on the same image.

pub mod efs;
pub mod error;
pub mod ewf;
pub mod exfat;
pub mod fat;
pub mod license_path;
pub mod logfile;
pub mod lznt1;
pub mod machine;
pub mod mft;
pub mod ntfs;
pub mod pro;
pub mod report;
pub mod scan;
pub mod timefmt;

pub use error::{Error, Result};
pub use mft::{ClusterBitmap, MftReader};
pub use pro::{
    Capability, JournalLookup, JournalResolver, ProFactory, ProRefusal, ProRequest, ProStage,
    ProStatus,
};
pub use report::{DataRun, RecordKind, RecoveredRecord, RecoveryState, VolumeInfo};
pub use scan::{scan_image, ScanOptions, ScanReport};

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// A read-only disk image, raw or inside an E01 container.
///
/// There is no write path in this type at all. That is the image-first rule
/// expressed as an API: the recovery engine cannot modify the source even by
/// accident.
pub struct Image {
    source: Source,
    len: u64,
    path: PathBuf,
}

/// A read-only byte stream the decoders read a volume through.
///
/// `Image` is one: the volume's own bytes, raw or unwrapped from an E01. The
/// trait exists so that a layer which *derives* a volume's bytes can sit in the
/// same place, and everything above this trait (`$MFT`, `$Bitmap`, the path
/// walk, extraction) reads it without knowing which it has. There is no write
/// method, and there will not be one: the source is never modified, whichever
/// layer is asked.
pub trait Volume {
    fn path(&self) -> &Path;
    fn len(&self) -> u64;
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>>;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Volume for Image {
    fn path(&self) -> &Path {
        Image::path(self)
    }

    fn len(&self) -> u64 {
        Image::len(self)
    }

    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        Image::read_at(self, offset, len)
    }
}

enum Source {
    Raw(File),
    Ewf(Box<ewf::Ewf>),
}

impl Image {
    /// Open a raw image, or a container that needs no password.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_password(path, None)
    }

    /// Open a raw image, or an E01/Ex01 container. `password` is what an
    /// AD-encrypted container needs; it is ignored for everything else.
    pub fn open_with_password(path: &Path, password: Option<&str>) -> Result<Self> {
        // An E01 is a container, not a filesystem: unwrap it here so every
        // decoder above this line sees the same flat byte stream.
        if ewf::is_ewf(path)? {
            let container = ewf::Ewf::open_with_password(path, password)?;
            let len = container.len();
            return Ok(Self {
                source: Source::Ewf(Box::new(container)),
                len,
                path: path.to_path_buf(),
            });
        }
        let file = File::open(path).map_err(|e| Error::Open {
            path: path.display().to_string(),
            source: e,
        })?;
        let len = file.metadata()?.len();
        Ok(Self {
            source: Source::Raw(file),
            len,
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        if offset.saturating_add(len as u64) > self.len {
            return Err(Error::ShortRead {
                offset,
                wanted: len,
                got: self.len.saturating_sub(offset) as usize,
            });
        }
        match &mut self.source {
            Source::Raw(file) => {
                file.seek(SeekFrom::Start(offset))?;
                let mut buf = vec![0u8; len];
                file.read_exact(&mut buf)?;
                Ok(buf)
            }
            Source::Ewf(container) => container.read_at(offset, len),
        }
    }
}
