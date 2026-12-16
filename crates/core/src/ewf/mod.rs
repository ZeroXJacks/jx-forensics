//! Expert Witness Format containers: `.E01` (EWF version 1) and `.Ex01`
//! (EWF version 2), one segment or a set of them, optionally wrapped in
//! AccessData AD encryption.
//!
//! A container is a chain of sections describing a disk image, with the image's
//! sectors stored in compressed chunks. This reader opens a set and presents the
//! sectors as one flat byte stream, so everything above it - the NTFS, FAT32 and
//! exFAT decoders, the carver - works on a container exactly as it works on a
//! raw `.dd`.
//!
//! What it reads:
//!
//! - EWF version 1 (`.E01`, `.E02` ...), one segment or a set, with zlib chunks
//!   and stored chunks. Segment sets written by libewf's `ewfacquire` and by
//!   EnCase's own writer share this layout.
//! - EWF version 2 (`.Ex01`, `.Ex02` ...), one segment or a set, with deflate
//!   chunks, stored chunks and pattern-fill chunks.
//! - AccessData AD encryption around either of the above, with the password.
//!
//! What it refuses, by name and with a reason rather than a guess:
//!
//! - Logical evidence files (`.L01`, `.Lx01`): they hold files and directories,
//!   not a disk image, so there are no sectors to present.
//! - bzip2 chunks in an EWF2 container: the compression method is named and the
//!   chunk is not read. bzip2 is part of EWF2 and this build does not decode it.
//! - Any other compression method value, including ones no published EWF
//!   implementation defines: the number is reported. EWF has no LZ4 chunk
//!   compression - the format defines none, deflate and bzip2 are the only
//!   methods it names - so an "LZ4 E01" is not a thing this reader can be asked
//!   for; a file that declares an unknown method is a file from an unknown
//!   writer.
//! - EnCase's own EWF2 encryption (the `encryption keys` section and the
//!   encrypted-data flag): Guidance never published the scheme.
//! - AD encryption sealed to a certificate instead of a password, and AD
//!   encryption unlocked by a raw key file: both need key material this build
//!   cannot take.
//!
//! Every section descriptor and every chunk table carries a checksum, and this
//! reader verifies them, because a container damaged in transit is exactly the
//! kind of thing a forensic tool must not read past silently.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use flate2::read::ZlibDecoder;

use crate::error::{Error, Result};

pub mod adcrypt;
mod v1;
mod v2;

/// The eight bytes an EWF version 1 image (`.E01`) starts with.
pub const SIGNATURE_V1: &[u8; 8] = b"EVF\x09\x0d\x0a\xff\x00";
/// The eight bytes an EWF version 1 logical evidence file (`.L01`) starts with.
pub const SIGNATURE_V1_LOGICAL: &[u8; 8] = b"LVF\x09\x0d\x0a\xff\x00";
/// The eight bytes an EWF version 2 image (`.Ex01`) starts with.
pub const SIGNATURE_V2: &[u8; 8] = b"EVF2\r\n\x81\x00";
/// The eight bytes an EWF version 2 logical evidence file (`.Lx01`) starts with.
pub const SIGNATURE_V2_LOGICAL: &[u8; 8] = b"LEF2\r\n\x81\x00";
/// The eight bytes an AccessData AD-encrypted file starts with.
pub const SIGNATURE_ADCRYPT: &[u8; 8] = b"ADCRYPT\x00";

/// Size of an EWF version 1 section descriptor.
pub(crate) const SECTION_HEADER_LEN: usize = 76;
/// Size of an EWF version 1 chunk table header.
pub(crate) const TABLE_HEADER_LEN: usize = 24;
/// Size of the volume section body FTK Imager and EnCase 1 to 7 write.
pub(crate) const VOLUME_LEN: usize = 1052;
/// Size of an EWF version 2 section descriptor.
pub(crate) const SECTION_V2_LEN: usize = 64;
/// The largest chunk the format allows: 32768 sectors of 4096 bytes. A volume
/// section claiming more than this is refused rather than allocated for.
pub(crate) const MAX_CHUNK_BYTES: u64 = 32_768 * 4096;

pub(crate) fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

pub(crate) fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

pub(crate) fn u64le(b: &[u8], o: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(v)
}

pub(crate) fn adler32(bytes: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for byte in bytes {
        a = (a + *byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// Which generation of the format a container is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// EWF version 1: the `.E01` layout EnCase 1 to 7, FTK Imager and libewf
    /// write.
    V1,
    /// EWF version 2: the `.Ex01` layout EnCase 7 introduced.
    V2,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::V1 => "EWF version 1",
            Format::V2 => "EWF version 2",
        }
    }
}

/// One section descriptor, as the container lists it.
#[derive(Debug, Clone)]
pub struct Section {
    pub kind: String,
    /// Where the section starts, from the start of the segment file that holds
    /// it. For EWF version 2 the descriptor sits at the end of the section, so
    /// this is the start of its data.
    pub offset: u64,
    pub size: u64,
}

/// A random-access byte source: a plain segment file, or a decrypted AD segment.
pub(crate) trait Source {
    fn len(&self) -> u64;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// One segment file of a set, opened for reading.
pub(crate) struct Segment {
    pub source: Box<dyn Source>,
    pub path: PathBuf,
    pub len: u64,
}

impl Segment {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if offset.saturating_add(buf.len() as u64) > self.len {
            return Err(Error::Ewf(format!(
                "{} is {} bytes and the container asks for {} bytes at offset {}",
                self.path.display(),
                self.len,
                buf.len(),
                offset
            )));
        }
        self.source.read_at(offset, buf)
    }
}

/// A plain segment file on disk.
pub(crate) struct FileSource {
    file: File,
    len: u64,
}

impl FileSource {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(|e| Error::Open {
            path: path.display().to_string(),
            source: e,
        })?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl Source for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)?;
        Ok(())
    }
}

/// How a chunk's bytes are stored in its segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChunkKind {
    /// A zlib stream.
    Deflate,
    /// Stored as-is, with an Adler-32 after it when `checksum` is set.
    Stored { checksum: bool },
    /// A repeated eight-byte pattern, which EWF2 calls a pattern fill.
    Pattern(u64),
    /// Nothing stored: the chunk is a run of zeros.
    Zero,
}

/// Where one chunk lives and how to turn it back into sectors.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Chunk {
    /// Index into the segment list.
    pub segment: u32,
    pub offset: u64,
    /// Bytes stored in the segment, padding excluded.
    pub stored: u32,
    pub kind: ChunkKind,
}

/// What the format parsers hand back to [`Ewf`].
pub(crate) struct Layout {
    pub sections: Vec<Section>,
    pub chunks: Vec<Chunk>,
    pub sectors_per_chunk: u32,
    pub bytes_per_sector: u32,
    pub sector_count: u64,
    pub media_type: u8,
    pub media_flags: u8,
}

/// An open container, presented as a flat byte stream.
pub struct Ewf {
    segments: Vec<Segment>,
    pub format: Format,
    /// Sections in the order the set holds them, segment by segment.
    pub sections: Vec<Section>,
    pub chunk_count: u64,
    pub sectors_per_chunk: u32,
    pub bytes_per_sector: u32,
    pub sector_count: u64,
    /// Media type byte from the volume (v1) or device (v2) information: 0x00
    /// removable, 0x01 fixed, 0x03 optical, 0x10 memory (RAM or a process).
    pub media_type: u8,
    /// Media flags byte: bit 0 image, bit 1 physical.
    pub media_flags: u8,
    /// True when the segments were wrapped in AccessData AD encryption.
    pub ad_encrypted: bool,
    /// One entry per chunk, in image order.
    table: Vec<Chunk>,
    chunk_bytes: u64,
    len: u64,
    /// The last chunk decoded, so a sequential scan decompresses each once.
    cache: Option<(usize, Vec<u8>)>,
}

/// Does this file look like an EWF container? `Err` for a read failure, so a
/// caller can tell "not a container" from "could not read it".
pub fn is_ewf(path: &Path) -> Result<bool> {
    let mut file = File::open(path).map_err(|e| Error::Open {
        path: path.display().to_string(),
        source: e,
    })?;
    let mut head = [0u8; 8];
    match file.read_exact(&mut head) {
        Ok(()) => Ok(is_signature(&head)),
        Err(_) => Ok(false),
    }
}

fn is_signature(head: &[u8; 8]) -> bool {
    head == SIGNATURE_V1
        || head == SIGNATURE_V2
        || head == SIGNATURE_V1_LOGICAL
        || head == SIGNATURE_V2_LOGICAL
        || head == SIGNATURE_ADCRYPT
}

/// Every file of the set `path` belongs to, in segment order.
///
/// A set is found by name, not by guessing the next extension: every file in
/// the same folder with the same stem and an extension of the same shape
/// (`E01`, `E02` ... or `Ex01`, `Ex02` ...) is a candidate, and the segment
/// number each one carries in its own header is what puts it in order. Sorting
/// the names is enough to read a set that stops at 99 segments, because the
/// scheme continues `E99` -> `EAA` -> `FAA` and digits sort before letters.
fn set_members(path: &Path) -> Result<Vec<PathBuf>> {
    let single = vec![path.to_path_buf()];
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = match path.file_name() {
        Some(n) => n.to_string_lossy().into_owned(),
        None => return Ok(single),
    };
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), e.to_string()),
        None => return Ok(single),
    };
    // `E01` and `Ex01` are the two shapes: a letter, an optional `x`, two
    // characters of segment number.
    if ext.len() < 3 || ext.len() > 4 || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Ok(single);
    }
    let first = ext.chars().next().unwrap_or('E');
    let mut found = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return Ok(single),
    };
    for entry in entries.flatten() {
        let entry_name = entry.file_name().to_string_lossy().into_owned();
        let (candidate_stem, candidate_ext) = match entry_name.rsplit_once('.') {
            Some((s, e)) => (s, e),
            None => continue,
        };
        if candidate_stem != stem || candidate_ext.len() != ext.len() {
            continue;
        }
        if !candidate_ext.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let candidate_first = candidate_ext.chars().next().unwrap_or('E');
        if !candidate_first.eq_ignore_ascii_case(&first) {
            continue;
        }
        found.push(entry.path());
    }
    if found.is_empty() {
        return Ok(single);
    }
    found.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(found)
}

impl std::fmt::Debug for Ewf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ewf")
            .field("format", &self.format)
            .field("segments", &self.segments.len())
            .field("len", &self.len)
            .field("chunk_count", &self.chunk_count)
            .field("sectors_per_chunk", &self.sectors_per_chunk)
            .field("bytes_per_sector", &self.bytes_per_sector)
            .field("ad_encrypted", &self.ad_encrypted)
            .finish()
    }
}

impl Ewf {
    /// Open a container from any segment of the set. Encrypted containers need
    /// [`Ewf::open_with_password`].
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_password(path, None)
    }

    /// Open a container, with the password when it is AD-encrypted.
    pub fn open_with_password(path: &Path, password: Option<&str>) -> Result<Self> {
        let mut head = [0u8; 8];
        let mut file = File::open(path).map_err(|e| Error::Open {
            path: path.display().to_string(),
            source: e,
        })?;
        let read = file.read(&mut head)?;
        drop(file);
        if read < 8 {
            return Err(Error::Ewf(format!(
                "{} is {read} bytes, shorter than the eight-byte signature every EWF \
                 container starts with",
                path.display()
            )));
        }
        if &head == SIGNATURE_ADCRYPT {
            return Self::open_ad_encrypted(path, password);
        }
        if &head == SIGNATURE_V1_LOGICAL || &head == SIGNATURE_V2_LOGICAL {
            return Err(Error::Ewf(format!(
                "{} is a logical evidence file ({}), which holds files and directories \
                 rather than the sectors of a disk. This build reads disk images: open the \
                 image the logical file was made from, or extract the files with the tool \
                 that wrote it",
                path.display(),
                if &head == SIGNATURE_V1_LOGICAL {
                    "EWF-L01"
                } else {
                    "EWF2-Lx01"
                }
            )));
        }
        let format = if &head == SIGNATURE_V1 {
            Format::V1
        } else if &head == SIGNATURE_V2 {
            Format::V2
        } else {
            return Err(Error::Ewf(format!(
                "{} is not an Expert Witness container: it starts with {:02x?}, not the \
                 EVF or EVF2 signature",
                path.display(),
                &head[0..4]
            )));
        };
        let mut segments = Self::open_segments(path)?;
        let layout = match format {
            Format::V1 => v1::parse(&mut segments)?,
            Format::V2 => v2::parse(&mut segments)?,
        };
        Self::assemble(format, segments, layout, false)
    }

    fn open_segments(path: &Path) -> Result<Vec<Segment>> {
        let mut segments = Vec::new();
        for member in set_members(path)? {
            let source = FileSource::open(&member)?;
            let len = source.len();
            segments.push(Segment {
                source: Box::new(source),
                path: member,
                len,
            });
        }
        Ok(segments)
    }

    fn open_ad_encrypted(path: &Path, password: Option<&str>) -> Result<Self> {
        let password = password.ok_or_else(|| {
            Error::Ewf(format!(
                "{} is an AccessData AD-encrypted container, and AD encryption covers the \
                 whole file: its EWF headers and its sectors are one AES stream. Nothing in \
                 it can be read without the password the acquisition was encrypted with \
                 (--password or --password-file)",
                path.display()
            ))
        })?;
        let key = adcrypt::unlock(path, password)?;
        let mut segments = Vec::new();
        for (index, member) in set_members(path)?.iter().enumerate() {
            let source = adcrypt::SegmentSource::open(member, &key, index as u64)?;
            let len = source.len();
            segments.push(Segment {
                source: Box::new(source),
                path: member.clone(),
                len,
            });
        }
        let mut head = [0u8; 8];
        segments[0].read_exact_at(0, &mut head)?;
        let format = if &head == SIGNATURE_V1 {
            Format::V1
        } else if &head == SIGNATURE_V2 {
            Format::V2
        } else {
            return Err(Error::Ewf(format!(
                "the AD-encrypted set in {} decrypted with that password, but what it holds \
                 is not an EWF container: the first bytes are {:02x?}, not EVF or EVF2. The \
                 password opened the container, so the set is not an EWF image, or it is \
                 an AD-encrypted container of another format",
                path.display(),
                &head[0..4]
            )));
        };
        let layout = match format {
            Format::V1 => v1::parse(&mut segments)?,
            Format::V2 => v2::parse(&mut segments)?,
        };
        Self::assemble(format, segments, layout, true)
    }

    fn assemble(
        format: Format,
        segments: Vec<Segment>,
        layout: Layout,
        ad_encrypted: bool,
    ) -> Result<Self> {
        if layout.bytes_per_sector == 0 || layout.sectors_per_chunk == 0 || layout.sector_count == 0
        {
            return Err(Error::Ewf(
                "the container's geometry has a zero sector size, chunk size or sector count"
                    .to_string(),
            ));
        }
        let chunk_bytes = layout.sectors_per_chunk as u64 * layout.bytes_per_sector as u64;
        if chunk_bytes > MAX_CHUNK_BYTES {
            return Err(Error::Ewf(format!(
                "the container says {} sectors of {} bytes per chunk, {chunk_bytes} bytes, \
                 which is larger than the {MAX_CHUNK_BYTES} the format allows",
                layout.sectors_per_chunk, layout.bytes_per_sector
            )));
        }
        let len = layout.sector_count * layout.bytes_per_sector as u64;
        let needed = len.div_ceil(chunk_bytes);
        if layout.chunks.len() as u64 != needed {
            return Err(Error::Ewf(format!(
                "the container describes {len} bytes of image in {chunk_bytes}-byte chunks, \
                 which is {needed} chunks, and its tables hold {}",
                layout.chunks.len()
            )));
        }
        Ok(Self {
            segments,
            format,
            sections: layout.sections,
            chunk_count: layout.chunks.len() as u64,
            sectors_per_chunk: layout.sectors_per_chunk,
            bytes_per_sector: layout.bytes_per_sector,
            sector_count: layout.sector_count,
            media_type: layout.media_type,
            media_flags: layout.media_flags,
            ad_encrypted,
            table: layout.chunks,
            chunk_bytes,
            len,
            cache: None,
        })
    }

    /// The size of the disk image inside the container, in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// How many segment files the set holds.
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// The segment files, in order.
    pub fn segment_paths(&self) -> Vec<&Path> {
        self.segments.iter().map(|s| s.path.as_path()).collect()
    }

    fn chunk_bytes(&self) -> u64 {
        self.chunk_bytes
    }

    /// Decode one chunk. `None` means the table has no such chunk.
    fn chunk(&mut self, index: usize) -> Result<Vec<u8>> {
        if let Some((cached, bytes)) = &self.cache {
            if *cached == index {
                return Ok(bytes.clone());
            }
        }
        let entry = *self.table.get(index).ok_or_else(|| {
            Error::Ewf(format!(
                "the container's chunk table has no entry for chunk {index}"
            ))
        })?;
        let chunk_bytes = self.chunk_bytes as usize;
        let bytes = match entry.kind {
            ChunkKind::Zero => vec![0u8; chunk_bytes],
            ChunkKind::Pattern(pattern) => {
                let mut out = Vec::with_capacity(chunk_bytes);
                while out.len() < chunk_bytes {
                    out.extend_from_slice(&pattern.to_le_bytes());
                }
                out.truncate(chunk_bytes);
                out
            }
            ChunkKind::Stored { checksum } => {
                let mut raw = vec![0u8; entry.stored as usize];
                self.segments[entry.segment as usize].read_exact_at(entry.offset, &mut raw)?;
                if checksum {
                    if raw.len() < 4 {
                        return Err(Error::Ewf(format!(
                            "chunk {index} is stored as {} bytes, too few to hold the checksum \
                             a stored chunk ends with",
                            raw.len()
                        )));
                    }
                    let stored = u32le(&raw, raw.len() - 4);
                    let data = raw[..raw.len() - 4].to_vec();
                    if stored != 0 && stored != adler32(&data) {
                        return Err(Error::Ewf(format!(
                            "chunk {index} fails its Adler-32 check"
                        )));
                    }
                    data
                } else {
                    raw
                }
            }
            ChunkKind::Deflate => {
                let mut raw = vec![0u8; entry.stored as usize];
                self.segments[entry.segment as usize].read_exact_at(entry.offset, &mut raw)?;
                let mut out = Vec::with_capacity(chunk_bytes);
                ZlibDecoder::new(&raw[..])
                    .read_to_end(&mut out)
                    .map_err(|e| Error::Ewf(format!("chunk {index} does not decompress: {e}")))?;
                out
            }
        };
        if bytes.len() > chunk_bytes {
            return Err(Error::Ewf(format!(
                "chunk {index} decoded to {} bytes, more than the {chunk_bytes} bytes its \
                 geometry allows",
                bytes.len()
            )));
        }
        self.cache = Some((index, bytes.clone()));
        Ok(bytes)
    }

    /// Read a byte range of the image inside the container.
    pub fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let chunk_bytes = self.chunk_bytes();
        let mut at = offset;
        let end = offset + len as u64;
        while at < end {
            let index = (at / chunk_bytes) as usize;
            let within = (at % chunk_bytes) as usize;
            let chunk = self.chunk(index)?;
            if within >= chunk.len() {
                return Err(Error::Ewf(format!(
                    "chunk {index} is {} bytes, shorter than the offset {within} asked for",
                    chunk.len()
                )));
            }
            let take = ((end - at) as usize).min(chunk.len() - within);
            out.extend_from_slice(&chunk[within..within + take]);
            at += take as u64;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler32_matches_the_reference_value() {
        // The classic check value for "123456789".
        assert_eq!(adler32(b"123456789"), 0x091E_01DE);
        assert_eq!(adler32(b""), 1);
    }
}
