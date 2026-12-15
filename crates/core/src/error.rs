use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("cannot open {path}: {source}")]
    Open {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("not an NTFS volume: OEM id is not \"NTFS    \"")]
    NotNtfs,

    /// Sector 0 is a partition table, not a volume: a whole-disk image.
    #[error("{0}")]
    WholeDisk(String),

    #[error("boot sector rejected: {0}")]
    BadBoot(&'static str),

    #[error("short read at offset {offset}: wanted {wanted} bytes, got {got}")]
    ShortRead {
        offset: u64,
        wanted: usize,
        got: usize,
    },

    #[error("malformed on-disk structure: {0}")]
    Malformed(String),

    #[error("update sequence array mismatch (torn record)")]
    TornRecord,

    #[error("{0}")]
    Other(String),
}
