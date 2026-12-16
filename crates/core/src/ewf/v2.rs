//! EWF version 2: the `.Ex01` layout EnCase 7 introduced.
//!
//! A segment file is a 32-byte file header followed by sections whose
//! descriptors sit at the *end* of each section and point back at the previous
//! one, so the set is walked from the last descriptor in the file. Every segment
//! carries its own device information and case data, a sector data section and a
//! sector table; the table's header names the first chunk number it covers, so
//! the segments stitch together by chunk number rather than by position.
//!
//! What is read here: deflate chunks, stored chunks (with the Adler-32 the
//! format puts after them) and pattern-fill chunks. What is refused by name:
//! bzip2 chunks, any other compression method number, and Guidance's own
//! encryption of the sections.

use super::{
    adler32, u16le, u32le, u64le, Chunk, ChunkKind, Layout, Section, Segment, SECTION_V2_LEN,
};
use crate::error::{Error, Result};

/// The 32-byte file header every EWF version 2 segment starts with.
const FILE_HEADER_LEN: u64 = 32;

const SECTION_DEVICE_INFORMATION: u32 = 0x01;
const SECTION_CASE_DATA: u32 = 0x02;
const SECTION_SECTOR_DATA: u32 = 0x03;
const SECTION_SECTOR_TABLE: u32 = 0x04;
const SECTION_MD5_HASH: u32 = 0x08;
const SECTION_SHA1_HASH: u32 = 0x09;
const SECTION_ENCRYPTION_KEYS: u32 = 0x0b;
const SECTION_NEXT: u32 = 0x0d;
const SECTION_DONE: u32 = 0x0f;

/// `data flags` bit 1: the section's data is encrypted.
const DATA_FLAG_ENCRYPTED: u32 = 0x02;

/// Chunk data flags in a sector table entry.
const CHUNK_COMPRESSED: u32 = 0x01;
const CHUNK_CHECKSUMED: u32 = 0x02;
const CHUNK_PATTERN_FILL: u32 = 0x04;

pub(crate) fn parse(segments: &mut [Segment]) -> Result<Layout> {
    let mut sections = Vec::new();
    let mut indexed: Vec<(u64, Chunk)> = Vec::new();
    let mut geometry: Option<Geometry> = None;
    let mut guid: Option<[u8; 16]> = None;
    let mut ended_with_done = false;

    for index in 0..segments.len() {
        let number = index as u32 + 1;
        let mut header = [0u8; FILE_HEADER_LEN as usize];
        segments[index].read_exact_at(0, &mut header)?;
        if &header[0..8] != super::SIGNATURE_V2 {
            return Err(Error::Ewf(format!(
                "{} does not start with the EVF2 signature, so it is not an EWF version 2 \
                 segment",
                segments[index].path.display()
            )));
        }
        let major = header[8];
        let minor = header[9];
        if major != 2 {
            return Err(Error::Ewf(format!(
                "{} says it is EWF version {major}.{minor}; this build reads version 2",
                segments[index].path.display()
            )));
        }
        let compression = u16le(&header, 10);
        check_compression_method(compression, &segments[index].path)?;
        let file_number = u32le(&header, 12);
        if file_number != number {
            return Err(Error::Ewf(format!(
                "{} says it is segment {file_number} of the set, and it is segment {number} \
                 of the set by name: the set is not complete, or a file from another set is \
                 sitting beside it",
                segments[index].path.display()
            )));
        }
        let mut file_guid = [0u8; 16];
        file_guid.copy_from_slice(&header[16..32]);
        match &guid {
            Some(first) => {
                if first != &file_guid {
                    return Err(Error::Ewf(format!(
                        "{} belongs to a different segment set than the first segment: the \
                         two carry different set identifiers, so they are not one image",
                        segments[index].path.display()
                    )));
                }
            }
            None => guid = Some(file_guid),
        }

        let walked = walk(&mut segments[index], compression)?;
        if geometry.is_none() {
            geometry = walked.geometry;
        }
        for (chunk_number, mut chunk) in walked.chunks {
            chunk.segment = index as u32;
            indexed.push((chunk_number, chunk));
        }
        sections.extend(walked.sections);
        let ends_with_done = walked.ends_with_done;
        ended_with_done = ends_with_done;
        if !ends_with_done && index + 1 == segments.len() {
            return Err(Error::Ewf(format!(
                "segment {number} ({}) ends by saying the set continues, and segment {} is \
                 not beside it: the image is incomplete",
                segments[index].path.display(),
                number + 1
            )));
        }
    }
    let _ = ended_with_done;

    let geometry = geometry.ok_or_else(|| {
        Error::Ewf(
            "the set carries no device information section, so its geometry and sector count \
             are unknown"
                .to_string(),
        )
    })?;

    indexed.sort_by_key(|(number, _)| *number);
    for (expected, (number, _)) in indexed.iter().enumerate() {
        if *number != expected as u64 {
            return Err(Error::Ewf(format!(
                "the sector tables jump from chunk {} to chunk {number}: the image has a hole \
                 in it, so it is not read",
                expected.wrapping_sub(1)
            )));
        }
    }
    Ok(Layout {
        sections,
        chunks: indexed.into_iter().map(|(_, chunk)| chunk).collect(),
        sectors_per_chunk: geometry.sectors_per_chunk,
        bytes_per_sector: geometry.bytes_per_sector,
        sector_count: geometry.sector_count,
        media_type: geometry.media_type,
        media_flags: geometry.media_flags,
    })
}

/// Refuse a compression method this build cannot decode, naming the method.
///
/// EWF2 defines exactly three: 0 none, 1 deflate and 2 bzip2. bzip2 is real and
/// is refused here because this build has no bzip2 decoder; anything else is a
/// method no published EWF implementation defines, and the number is reported so
/// the caller can see what the writer asked for.
fn check_compression_method(method: u16, path: &std::path::Path) -> Result<()> {
    match method {
        0 | 1 => Ok(()),
        2 => Err(Error::Ewf(format!(
            "{} is an Ex01 container whose chunks are compressed with bzip2. bzip2 is part of \
             EWF version 2, and this build does not decode it: the container is refused rather \
             than read as if its chunks were stored",
            path.display()
        ))),
        other => Err(Error::Ewf(format!(
            "{} declares compression method {other} in its file header. EWF version 2 defines \
             0 (none), 1 (deflate) and 2 (bzip2); {other} is not one of them, so the writer is \
             unknown and its chunks are not guessed at",
            path.display()
        ))),
    }
}

struct Geometry {
    sectors_per_chunk: u32,
    bytes_per_sector: u32,
    sector_count: u64,
    media_type: u8,
    media_flags: u8,
}

/// What one segment's section walk produced.
struct Walked {
    /// Sections in the order the file holds them.
    sections: Vec<Section>,
    /// Chunks with the number the image gives them, which is what stitches the
    /// segments together.
    chunks: Vec<(u64, Chunk)>,
    geometry: Option<Geometry>,
    ends_with_done: bool,
}

/// Walk one segment's sections from the last descriptor back to the first.
fn walk(segment: &mut Segment, compression: u16) -> Result<Walked> {
    if segment.len < FILE_HEADER_LEN + SECTION_V2_LEN as u64 {
        return Err(Error::Ewf(format!(
            "{} is {} bytes, too short to hold an EWF version 2 header and a section",
            segment.path.display(),
            segment.len
        )));
    }
    let mut sections = Vec::new();
    let mut chunks = Vec::new();
    let mut geometry: Option<Geometry> = None;
    let mut ends_with_done = false;
    let mut at = segment.len - SECTION_V2_LEN as u64;
    let mut seen = 0usize;
    loop {
        let mut d = [0u8; SECTION_V2_LEN];
        segment.read_exact_at(at, &mut d)?;
        let kind = u32le(&d, 0);
        let flags = u32le(&d, 4);
        let previous = u64le(&d, 8);
        let data_size = u64le(&d, 16);
        let checksum = u32le(&d, 60);
        if checksum != 0 && checksum != adler32(&d[0..60]) {
            return Err(Error::Ewf(format!(
                "the section descriptor at offset {at} of {} fails its Adler-32 check",
                segment.path.display()
            )));
        }
        if flags & DATA_FLAG_ENCRYPTED != 0 {
            return Err(Error::Ewf(format!(
                "{} holds an encrypted section (type {kind}). Guidance never published the \
                 EWF version 2 encryption scheme, so this build cannot decrypt it; the \
                 container is refused rather than read as if the section were plain",
                segment.path.display()
            )));
        }
        if kind == SECTION_ENCRYPTION_KEYS {
            return Err(Error::Ewf(format!(
                "{} carries an EWF version 2 encryption keys section: the image is encrypted \
                 with EnCase's own scheme, which was never published. This build reads \
                 unencrypted Ex01 containers, and AD-encrypted ones, but not these",
                segment.path.display()
            )));
        }
        let body_start = at.checked_sub(data_size).ok_or_else(|| {
            Error::Ewf(format!(
                "the section descriptor at offset {at} of {} says its data is {data_size} \
                 bytes, which runs off the front of the file",
                segment.path.display()
            ))
        })?;
        if body_start < FILE_HEADER_LEN {
            return Err(Error::Ewf(format!(
                "the section descriptor at offset {at} of {} puts its data at {body_start}, \
                 inside the file header",
                segment.path.display()
            )));
        }
        let name = section_name(kind);
        sections.push(Section {
            kind: name.to_string(),
            offset: body_start,
            size: data_size,
        });
        match kind {
            SECTION_DEVICE_INFORMATION => {
                let info = object(segment, body_start, data_size)?;
                geometry = Some(geometry_from_device(&info, geometry)?);
            }
            SECTION_CASE_DATA => {
                let info = object(segment, body_start, data_size)?;
                geometry = Some(geometry_from_case(&info, geometry)?);
            }
            SECTION_SECTOR_DATA => {}
            SECTION_SECTOR_TABLE => {
                chunks.extend(read_table(segment, body_start, data_size, compression)?);
            }
            SECTION_DONE => ends_with_done = true,
            _ => {}
        }
        seen += 1;
        if previous == 0 {
            break;
        }
        if previous >= at {
            return Err(Error::Ewf(format!(
                "the section descriptor at offset {at} of {} points back at {previous}, which \
                 is not behind it",
                segment.path.display()
            )));
        }
        at = previous;
        if seen > 100_000 {
            return Err(Error::Ewf(
                "the section chain does not end: 100000 sections read".to_string(),
            ));
        }
    }
    sections.reverse();
    Ok(Walked {
        sections,
        chunks,
        geometry,
        ends_with_done,
    })
}

fn section_name(kind: u32) -> &'static str {
    match kind {
        SECTION_DEVICE_INFORMATION => "device",
        SECTION_CASE_DATA => "case",
        SECTION_SECTOR_DATA => "sector",
        SECTION_SECTOR_TABLE => "sector_table",
        0x05 => "error_table",
        0x06 => "session_table",
        0x07 => "increment_data",
        SECTION_MD5_HASH => "md5",
        SECTION_SHA1_HASH => "sha1",
        0x0a => "restart_data",
        SECTION_ENCRYPTION_KEYS => "encryption_keys",
        0x0c => "memory_extents",
        SECTION_NEXT => "next",
        0x0e => "final_information",
        SECTION_DONE => "done",
        0x10 => "analytical_data",
        _ => "unknown",
    }
}

/// Read one sector table: the chunk number it starts at, and where each chunk is.
fn read_table(
    segment: &mut Segment,
    body_start: u64,
    data_size: u64,
    compression: u16,
) -> Result<Vec<(u64, Chunk)>> {
    // The header is 20 bytes and is followed by 12 bytes of alignment padding;
    // each entry is 16 bytes; the footer is four bytes and 12 bytes of padding.
    const HEADER: u64 = 20;
    const PAD: u64 = 12;
    const ENTRY: u64 = 16;
    if data_size < HEADER + PAD + 4 {
        return Err(Error::Ewf(format!(
            "a sector table in {} is {data_size} bytes, too short to hold its header and \
             footer",
            segment.path.display()
        )));
    }
    let mut head = [0u8; HEADER as usize];
    segment.read_exact_at(body_start, &mut head)?;
    let first_chunk = u64le(&head, 0);
    let entries = u32le(&head, 8) as u64;
    let checksum = u32le(&head, 16);
    if checksum != 0 && checksum != adler32(&head[0..16]) {
        return Err(Error::Ewf(format!(
            "a sector table header in {} fails its Adler-32 check",
            segment.path.display()
        )));
    }
    let entries_start = body_start + HEADER + PAD;
    let needed = HEADER + PAD + entries * ENTRY + 4;
    if data_size < needed {
        return Err(Error::Ewf(format!(
            "a sector table in {} says it holds {entries} chunks, which needs {needed} bytes, \
             and the section holds {data_size}",
            segment.path.display()
        )));
    }
    let mut raw = vec![0u8; (entries * ENTRY) as usize];
    segment.read_exact_at(entries_start, &mut raw)?;
    let mut footer = [0u8; 4];
    segment.read_exact_at(entries_start + entries * ENTRY, &mut footer)?;
    let footer_checksum = u32le(&footer, 0);
    if footer_checksum != 0 && footer_checksum != adler32(&raw) {
        return Err(Error::Ewf(format!(
            "a sector table in {} fails its Adler-32 check over its {entries} entries",
            segment.path.display()
        )));
    }
    let mut chunks = Vec::with_capacity(entries as usize);
    for i in 0..entries {
        let base = (i * ENTRY) as usize;
        let offset = u64le(&raw, base);
        let size = u32le(&raw, base + 8);
        let flags = u32le(&raw, base + 12);
        let kind = if flags & CHUNK_PATTERN_FILL != 0 && flags & CHUNK_COMPRESSED != 0 {
            // A pattern fill stores no data: the entry's offset field is the
            // eight-byte pattern the chunk is filled with. libewf writes the
            // pattern's length as the size and the specification says the size is
            // zero; neither is used, because the chunk's length comes from the
            // geometry.
            ChunkKind::Pattern(offset)
        } else if size == 0 {
            ChunkKind::Zero
        } else if flags & CHUNK_COMPRESSED != 0 {
            if compression != 1 {
                return Err(Error::Ewf(format!(
                    "a chunk in {} is marked compressed and its file header names compression \
                     method {compression}, which is not deflate",
                    segment.path.display()
                )));
            }
            ChunkKind::Deflate
        } else {
            ChunkKind::Stored {
                checksum: flags & CHUNK_CHECKSUMED != 0,
            }
        };
        chunks.push((
            first_chunk + i,
            Chunk {
                segment: 0,
                offset,
                stored: size,
                kind,
            },
        ));
    }
    Ok(chunks)
}

/// Decompress a section that holds a serialized object: zlib-compressed UTF-16LE
/// text, one tag per tab-separated column.
fn object(segment: &mut Segment, body_start: u64, data_size: u64) -> Result<Vec<(String, String)>> {
    if data_size > 4 * 1024 * 1024 {
        return Err(Error::Ewf(format!(
            "a metadata section in {} claims {data_size} bytes, more than a case or device \
             section can hold",
            segment.path.display()
        )));
    }
    let mut raw = vec![0u8; data_size as usize];
    segment.read_exact_at(body_start, &mut raw)?;
    let mut plain = Vec::new();
    flate2::read::ZlibDecoder::new(&raw[..])
        .read_to_end(&mut plain)
        .map_err(|e| {
            Error::Ewf(format!(
                "a metadata section in {} does not decompress: {e}",
                segment.path.display()
            ))
        })?;
    let mut units = Vec::with_capacity(plain.len() / 2);
    for pair in plain.chunks_exact(2) {
        units.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    let text = String::from_utf16_lossy(&units);
    let text = text.trim_start_matches('\u{feff}');
    let mut lines = text.split('\n');
    // Line 1 is the number of objects, line 2 the object's name, line 3 the
    // tags and line 4 the values.
    let _count = lines.next().unwrap_or("");
    let _name = lines.next().unwrap_or("");
    let tags: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
    let values: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
    let mut out = Vec::new();
    for (i, tag) in tags.iter().enumerate() {
        let tag = tag.trim();
        if tag.is_empty() {
            continue;
        }
        let value = values.get(i).copied().unwrap_or("").trim().to_string();
        out.push((tag.to_string(), value));
    }
    Ok(out)
}

use std::io::Read;

fn value<'a>(info: &'a [(String, String)], tag: &str) -> Option<&'a str> {
    info.iter()
        .find(|(t, _)| t == tag)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

fn number(info: &[(String, String)], tag: &str, what: &str) -> Result<Option<u64>> {
    match value(info, tag) {
        Some(v) => v.parse::<u64>().map(Some).map_err(|_| {
            Error::Ewf(format!(
                "the device information says {what} is \"{v}\", which is not a number"
            ))
        }),
        None => Ok(None),
    }
}

/// The device information section: the sector count, the sector size and the
/// kind of media.
fn geometry_from_device(info: &[(String, String)], previous: Option<Geometry>) -> Result<Geometry> {
    let mut geometry = previous.unwrap_or(Geometry {
        sectors_per_chunk: 0,
        bytes_per_sector: 0,
        sector_count: 0,
        media_type: 0x01,
        media_flags: 0x01,
    });
    if let Some(sectors) = number(info, "ts", "the sector count")? {
        geometry.sector_count = sectors;
    }
    if let Some(bytes) = number(info, "bp", "the sector size")? {
        geometry.bytes_per_sector = bytes as u32;
    }
    if let Some(kind) = value(info, "dt") {
        // The drive type, as one letter. This is the closest EWF2 has to the
        // media type byte EWF version 1 stores.
        geometry.media_type = match kind {
            "f" => 0x01,
            "r" => 0x00,
            "c" => 0x03,
            "m" | "p" => 0x10,
            _ => geometry.media_type,
        };
    }
    if let Some(physical) = value(info, "ph") {
        // Bit 0 says image, bit 1 says physical media, the same two bits the
        // EWF version 1 volume section carries.
        geometry.media_flags = if physical == "1" { 0x03 } else { 0x01 };
    }
    Ok(geometry)
}

/// The case data section: the sectors per chunk.
fn geometry_from_case(info: &[(String, String)], previous: Option<Geometry>) -> Result<Geometry> {
    let mut geometry = previous.unwrap_or(Geometry {
        sectors_per_chunk: 0,
        bytes_per_sector: 0,
        sector_count: 0,
        media_type: 0x01,
        media_flags: 0x01,
    });
    if let Some(sectors) = number(info, "sb", "the sectors per chunk")? {
        geometry.sectors_per_chunk = sectors as u32;
    }
    Ok(geometry)
}
