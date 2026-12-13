//! Expert Witness Format (`.E01`) reading.
//!
//! An E01 is a container: a chain of sections describing a disk image, with the
//! image's sectors stored in compressed chunks. This reader opens a single
//! segment and presents the sectors as one flat byte stream, so everything above
//! it - the NTFS and FAT32 decoders, the carver - works on an E01 exactly as it
//! works on a raw `.dd`.
//!
//! What it reads: EWF version 1, one segment, zlib chunks (the format's default).
//! What it refuses, with a reason rather than a guess: multi-segment sets
//! (`.E02`, `.E03` ...), EWF version 2 (`LVF`), LZ4 chunks, and encrypted
//! segments. Those are real parts of the format and are not implemented.
//!
//! Every section descriptor carries an Adler-32 checksum, and so do the chunk
//! table's header and its offset array; all three are verified here, because a
//! container that has been damaged in transit is exactly the kind of thing a
//! forensic tool must not read past silently.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::ZlibDecoder;

use crate::error::{Error, Result};

/// The eight bytes every E01 file starts with.
pub const SIGNATURE: &[u8; 8] = b"EVF\x09\x0d\x0a\xff\x00";
/// EWF version 2, which this reader does not implement.
pub const SIGNATURE_V2: &[u8; 8] = b"LVF\x09\x0d\x0a\xff\x00";

const SECTION_HEADER_LEN: usize = 76;
const TABLE_HEADER_LEN: usize = 24;
const VOLUME_LEN: usize = 1052;
/// The largest chunk the format allows: 32768 sectors of 4096 bytes. A volume
/// section claiming more than this is refused rather than allocated for.
const MAX_CHUNK_BYTES: u64 = 32_768 * 4096;

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn u64le(b: &[u8], o: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(v)
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for byte in bytes {
        a = (a + *byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// Does this file start with an E01 signature? `Err` for a read failure, so a
/// caller can tell "not an E01" from "could not read it".
pub fn is_ewf(path: &Path) -> Result<bool> {
    let mut file = File::open(path).map_err(|e| Error::Open {
        path: path.display().to_string(),
        source: e,
    })?;
    let mut head = [0u8; 8];
    match file.read_exact(&mut head) {
        Ok(()) => Ok(&head == SIGNATURE || &head == SIGNATURE_V2),
        Err(_) => Ok(false),
    }
}

/// One section descriptor.
#[derive(Debug, Clone)]
pub struct Section {
    pub kind: String,
    pub offset: u64,
    pub size: u64,
}

/// An open E01 segment, presented as a flat byte stream.
pub struct Ewf {
    file: File,
    len: u64,
    /// Sections in the order the file holds them.
    pub sections: Vec<Section>,
    pub chunk_count: u64,
    pub sectors_per_chunk: u32,
    pub bytes_per_sector: u32,
    pub sector_count: u64,
    /// Media type byte from the volume section: 0x00 removable, 0x01 fixed,
    /// 0x03 optical, 0x10 memory (RAM or a process).
    pub media_type: u8,
    /// Media flags byte from the volume section: bit 0 image, bit 1 physical.
    pub media_flags: u8,
    /// One entry per chunk: absolute file offset, the bytes stored there (an
    /// uncompressed chunk ends with its own Adler-32) and whether it is
    /// compressed.
    table: Vec<(u64, u32, bool)>,
    /// The last chunk decoded, so a sequential scan decompresses each once.
    cache: Option<(usize, Vec<u8>)>,
}

impl Ewf {
    /// Open a single-segment E01. Anything this reader cannot handle is an
    /// error naming what it was, not a partial read.
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path).map_err(|e| Error::Open {
            path: path.display().to_string(),
            source: e,
        })?;
        let file_len = file.metadata()?.len();
        let mut header = [0u8; 13];
        file.read_exact(&mut header)?;
        if &header[0..8] == SIGNATURE_V2 {
            return Err(Error::Malformed(
                "this is an EWF version 2 (LVF) image; this build reads version 1 only".to_string(),
            ));
        }
        if &header[0..8] != SIGNATURE {
            return Err(Error::Malformed(
                "not an Expert Witness image: the signature is not EVF".to_string(),
            ));
        }
        let segment_number = u16::from_le_bytes([header[9], header[10]]);
        if segment_number != 1 {
            return Err(Error::Malformed(format!(
                "this is segment {segment_number} of a split E01 set; open the .E01 segment, and note that this build reads single-segment images only"
            )));
        }

        // Walk the section chain. The first section starts straight after the
        // 13-byte file header: the header's fields_start byte is the constant 1,
        // not an offset, and every writer starts the chain at 13.
        let mut sections = Vec::new();
        let mut at: u64 = header.len() as u64;
        while at + SECTION_HEADER_LEN as u64 <= file_len {
            let mut buf = [0u8; SECTION_HEADER_LEN];
            file.seek(SeekFrom::Start(at))?;
            file.read_exact(&mut buf)?;
            let raw_kind = &buf[0..16];
            let end = raw_kind.iter().position(|b| *b == 0).unwrap_or(16);
            let kind = String::from_utf8_lossy(&raw_kind[..end]).to_string();
            let next = u64le(&buf, 16);
            let size = u64le(&buf, 24);
            let checksum = u32le(&buf, 72);
            if checksum != 0 && checksum != adler32(&buf[0..72]) {
                return Err(Error::Malformed(format!(
                    "section '{kind}' at offset {at} fails its Adler-32 check"
                )));
            }
            if kind.is_empty() {
                break;
            }
            // A section says both where the next one starts and how big it is,
            // and the two have to agree: a container that disagrees with itself
            // is how a dual image is built, where one reader sees one image and
            // another sees a second.
            if next > at && size != 0 && size != next - at {
                return Err(Error::Malformed(format!(
                    "section '{kind}' at offset {at} says it is {size} bytes and the next section \
                     starts {} bytes later; the container disagrees with itself",
                    next - at
                )));
            }
            if next > at && size < SECTION_HEADER_LEN as u64 {
                return Err(Error::Malformed(format!(
                    "section '{kind}' at offset {at} says it is {size} bytes, shorter than the \
                     {SECTION_HEADER_LEN}-byte descriptor it starts with"
                )));
            }
            sections.push(Section {
                kind: kind.clone(),
                offset: at,
                size,
            });
            if kind == "done" || next == 0 || next <= at {
                break;
            }
            at = next;
        }

        let volume = sections
            .iter()
            .find(|s| s.kind == "volume" || s.kind == "disk")
            .cloned()
            .ok_or_else(|| {
                Error::Malformed(
                    "the E01 has no volume section, so its geometry is unknown".to_string(),
                )
            })?;
        // The volume section is 1052 bytes in the layout FTK Imager and EnCase 1
        // to 7 write: media type at 0, chunk count at 4, sectors per chunk at 8,
        // bytes per sector at 12, sector count at 16, media flags at 36, and the
        // Adler-32 of the first 1048 at 1048. The original specification's
        // 94-byte form keeps the same four values at 4, 8, 12 and 16, but it is
        // the shape the SMART format (EWF-S01) uses, which stores its chunks in
        // the table section instead of a sectors section. The section's size
        // field counts its own 76-byte descriptor, so 1128 bytes is the smallest
        // a section holding this body can be, and padding can make it larger.
        let volume_body = volume.size.saturating_sub(SECTION_HEADER_LEN as u64);
        if volume.size != 0 && volume_body < VOLUME_LEN as u64 {
            if volume_body == 94 {
                return Err(Error::Malformed(
                    "this E01's volume section is the 94-byte form the original specification \
                     defines, which the SMART format (EWF-S01) uses: that format keeps its \
                     chunks in the table section rather than a sectors section, and this build \
                     does not read that layout"
                        .to_string(),
                ));
            }
            return Err(Error::Malformed(format!(
                "the E01's volume section holds {volume_body} bytes, and the layout FTK Imager \
                 and EnCase 1 to 7 write is {VOLUME_LEN}"
            )));
        }
        let mut vbuf = vec![0u8; VOLUME_LEN];
        file.seek(SeekFrom::Start(volume.offset + SECTION_HEADER_LEN as u64))?;
        file.read_exact(&mut vbuf)?;
        let media_type = vbuf[0];
        let chunk_count = u32le(&vbuf, 4) as u64;
        let sectors_per_chunk = u32le(&vbuf, 8);
        let bytes_per_sector = u32le(&vbuf, 12);
        let sector_count = u64le(&vbuf, 16);
        let media_flags = vbuf[36];
        if bytes_per_sector == 0 || sectors_per_chunk == 0 || sector_count == 0 {
            return Err(Error::Malformed(
                "the E01's volume section has a zero sector size, chunk size or sector count"
                    .to_string(),
            ));
        }
        let chunk_bytes = sectors_per_chunk as u64 * bytes_per_sector as u64;
        if chunk_bytes > MAX_CHUNK_BYTES {
            return Err(Error::Malformed(format!(
                "the E01's volume section says {sectors_per_chunk} sectors of {bytes_per_sector} \
                 bytes per chunk, {chunk_bytes} bytes, which is larger than the {MAX_CHUNK_BYTES} \
                 the format allows"
            )));
        }
        let stored_checksum = u32le(&vbuf, VOLUME_LEN - 4);
        if stored_checksum != 0 && stored_checksum != adler32(&vbuf[0..VOLUME_LEN - 4]) {
            return Err(Error::Malformed(
                "the E01's volume section fails its Adler-32 check".to_string(),
            ));
        }

        // The chunk table that follows the sectors section.
        let sectors = sections
            .iter()
            .find(|s| s.kind == "sectors")
            .cloned()
            .ok_or_else(|| Error::Malformed("the E01 has no sectors section".to_string()))?;
        let table_section = sections
            .iter()
            .find(|s| s.kind == "table" && s.offset > sectors.offset)
            .cloned()
            .ok_or_else(|| Error::Malformed("the E01 has no chunk table".to_string()))?;
        let mut thead = [0u8; TABLE_HEADER_LEN];
        file.seek(SeekFrom::Start(
            table_section.offset + SECTION_HEADER_LEN as u64,
        ))?;
        file.read_exact(&mut thead)?;
        let entries = u32le(&thead, 0) as usize;
        let base_offset = u64le(&thead, 8);
        let header_checksum = u32le(&thead, 20);
        if header_checksum != 0 && header_checksum != adler32(&thead[0..20]) {
            return Err(Error::Malformed(
                "the E01's chunk table header fails its Adler-32 check".to_string(),
            ));
        }
        if entries as u64 != chunk_count {
            return Err(Error::Malformed(format!(
                "the chunk table lists {entries} chunks but the volume section says {chunk_count}"
            )));
        }
        // An entry is four bytes: the chunk's offset from the table's base
        // offset, with the most significant bit saying the chunk is compressed.
        // A chunk runs until the next entry, and the last until its sectors
        // section ends, so no length is stored anywhere.
        let mut entry_bytes = vec![0u8; entries * 4];
        file.read_exact(&mut entry_bytes)?;
        let mut starts = Vec::with_capacity(entries);
        for i in 0..entries {
            let word = u32le(&entry_bytes, i * 4);
            starts.push((
                base_offset + (word & 0x7FFF_FFFF) as u64,
                word & 0x8000_0000 != 0,
            ));
        }
        let sectors_end = sectors.offset + sectors.size;
        let mut table = Vec::with_capacity(entries);
        for (i, (start, compressed)) in starts.iter().enumerate() {
            let end = match starts.get(i + 1) {
                Some((next, _)) => *next,
                None => sectors_end,
            };
            if end < *start {
                return Err(Error::Malformed(format!(
                    "the E01's chunk table puts chunk {i} at {start} and the one after it at \
                     {end}, which is behind it"
                )));
            }
            table.push((*start, (end - *start) as u32, *compressed));
        }
        // The table's footer is the Adler-32 of the offset array alone. Read it
        // when the section is large enough to hold one, which every table
        // written by the tools that define this layout is.
        let body_len = table_section.size.saturating_sub(SECTION_HEADER_LEN as u64);
        if body_len >= TABLE_HEADER_LEN as u64 + (entries as u64) * 4 + 4 {
            let mut footer = [0u8; 4];
            file.read_exact(&mut footer)?;
            let footer_checksum = u32le(&footer, 0);
            if footer_checksum != 0 && footer_checksum != adler32(&entry_bytes) {
                return Err(Error::Malformed(format!(
                    "the E01's chunk table fails its Adler-32 check over its {entries} entries"
                )));
            }
        }

        let len = sector_count * bytes_per_sector as u64;
        Ok(Self {
            file,
            len,
            sections,
            chunk_count,
            sectors_per_chunk,
            bytes_per_sector,
            sector_count,
            media_type,
            media_flags,
            table,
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

    fn chunk_bytes(&self) -> u64 {
        self.sectors_per_chunk as u64 * self.bytes_per_sector as u64
    }

    /// Decompress one chunk. `None` means the chunk is beyond the table.
    fn chunk(&mut self, index: usize) -> Result<Vec<u8>> {
        if let Some((cached, bytes)) = &self.cache {
            if *cached == index {
                return Ok(bytes.clone());
            }
        }
        let (offset, stored, compressed) = match self.table.get(index) {
            Some(entry) => *entry,
            None => {
                return Err(Error::Malformed(format!(
                    "the E01 chunk table has no entry for chunk {index}"
                )))
            }
        };
        let stored = stored as usize;
        if stored == 0 {
            // An empty chunk is a run of zeros, which the format allows.
            let zeros = vec![0u8; self.chunk_bytes() as usize];
            self.cache = Some((index, zeros.clone()));
            return Ok(zeros);
        }
        self.file.seek(SeekFrom::Start(offset))?;
        let mut raw = vec![0u8; stored];
        self.file.read_exact(&mut raw)?;
        let bytes = if compressed {
            let mut out = Vec::with_capacity(self.chunk_bytes() as usize);
            ZlibDecoder::new(&raw[..])
                .read_to_end(&mut out)
                .map_err(|e| {
                    Error::Malformed(format!("E01 chunk {index} does not decompress: {e}"))
                })?;
            out
        } else {
            // A stored chunk ends with the Adler-32 of the bytes before it.
            if raw.len() < 4 {
                return Err(Error::Malformed(format!(
                    "E01 chunk {index} is stored as {} bytes, too few to hold the checksum a \
                     stored chunk ends with",
                    raw.len()
                )));
            }
            let stored_checksum = u32le(&raw, raw.len() - 4);
            let data = raw[..raw.len() - 4].to_vec();
            if stored_checksum != 0 && stored_checksum != adler32(&data) {
                return Err(Error::Malformed(format!(
                    "E01 chunk {index} fails its Adler-32 check"
                )));
            }
            data
        };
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
                return Err(Error::Malformed(format!(
                    "E01 chunk {index} is {} bytes, shorter than the offset {within} asked for",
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
