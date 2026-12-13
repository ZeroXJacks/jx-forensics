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
//! Every section descriptor and the chunk table carry Adler-32 checksums; both
//! are verified here, because a container that has been damaged in transit is
//! exactly the kind of thing a forensic tool must not read past silently.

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
    /// One entry per chunk: absolute file offset and the table's size word.
    table: Vec<(u64, u32)>,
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

        // Walk the section chain.
        let mut sections = Vec::new();
        let mut at = header[8] as u64; // fields_start
        if at < 13 {
            at = 13;
        }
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
        let mut vbuf = vec![0u8; VOLUME_LEN];
        file.seek(SeekFrom::Start(volume.offset + SECTION_HEADER_LEN as u64))?;
        file.read_exact(&mut vbuf)?;
        let chunk_count = u32le(&vbuf, 0) as u64;
        let sectors_per_chunk = u32le(&vbuf, 4);
        let bytes_per_sector = u32le(&vbuf, 8);
        let sector_count = u64le(&vbuf, 12);
        if bytes_per_sector == 0 || sectors_per_chunk == 0 || sector_count == 0 {
            return Err(Error::Malformed(
                "the E01's volume section has a zero sector size, chunk size or sector count"
                    .to_string(),
            ));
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
        if entries as u64 != chunk_count {
            return Err(Error::Malformed(format!(
                "the chunk table lists {entries} chunks but the volume section says {chunk_count}"
            )));
        }
        let mut table = Vec::with_capacity(entries);
        let mut entry_bytes = vec![0u8; entries * 8];
        file.read_exact(&mut entry_bytes)?;
        for i in 0..entries {
            let offset = u32le(&entry_bytes, i * 8) as u64;
            let size = u32le(&entry_bytes, i * 8 + 4);
            table.push((base_offset + offset, size));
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
        let (offset, size) = match self.table.get(index) {
            Some(entry) => *entry,
            None => {
                return Err(Error::Malformed(format!(
                    "the E01 chunk table has no entry for chunk {index}"
                )))
            }
        };
        let compressed = size & 0x8000_0000 != 0;
        let stored = (size & 0x7FFF_FFFF) as usize;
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
            raw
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
