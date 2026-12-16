//! EWF version 1: the `.E01` layout.
//!
//! A segment file is a 13-byte file header followed by a forward-chained list of
//! sections. The first segment carries the volume section with the geometry and
//! the sector count; every segment carries a sectors section with its chunks and
//! a table section listing where they are. The set is stitched back together
//! here: the chunk tables of the segments are concatenated in segment order, so
//! chunk *n* of the image is found wherever the set happens to put it.
//!
//! Section layout, chunk table layout and the four-byte table entries are
//! documented in `documentation/Expert Witness Compression Format (EWF)` in the
//! libewf project, which is what this parser is built from. The container this
//! was checked against was written by libewf's own `ewfacquire`, which is the
//! reference implementation of the format.

use super::{
    adler32, u32le, u64le, Chunk, ChunkKind, Layout, Section, Segment, SECTION_HEADER_LEN,
    TABLE_HEADER_LEN, VOLUME_LEN,
};
use crate::error::{Error, Result};

/// The 13-byte file header every EWF version 1 segment starts with: the
/// signature, a fields-start byte, the segment number and a fields-end word.
const FILE_HEADER_LEN: u64 = 13;

pub(crate) fn parse(segments: &mut [Segment]) -> Result<Layout> {
    let mut sections = Vec::new();
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut geometry: Option<Geometry> = None;
    let mut last_was_done = false;

    for index in 0..segments.len() {
        let number = index as u32 + 1;
        let segment_sections = walk(&mut segments[index])?;
        let mut has_sectors = false;
        let mut has_table = false;
        let mut ends_with_done = false;
        for section in &segment_sections {
            match section.kind.as_str() {
                "volume" | "disk" => {
                    if index == 0 {
                        geometry = Some(read_volume(&mut segments[0], section)?);
                    }
                }
                "sectors" => has_sectors = true,
                "table" => has_table = true,
                "done" => ends_with_done = true,
                _ => {}
            }
        }
        if !has_sectors {
            return Err(Error::Ewf(format!(
                "segment {number} ({}) has no sectors section, so it holds no image data",
                segments[index].path.display()
            )));
        }
        if !has_table {
            return Err(Error::Ewf(format!(
                "segment {number} ({}) has no chunk table, so its chunks cannot be located",
                segments[index].path.display()
            )));
        }
        let mut segment_chunks = read_table(&mut segments[index], &segment_sections)?;
        for chunk in &mut segment_chunks {
            chunk.segment = index as u32;
        }
        chunks.extend(segment_chunks);
        last_was_done = ends_with_done;
        if !ends_with_done && index + 1 == segments.len() {
            // A segment that ends with "next" says another one follows. If the
            // set ends here, the file is missing, and reading what is there
            // would present a truncated image as a whole one.
            return Err(Error::Ewf(format!(
                "segment {number} ({}) ends by saying the set continues, and segment {} is \
                 not beside it: the image is incomplete",
                segments[index].path.display(),
                number + 1
            )));
        }
        sections.extend(segment_sections);
    }
    let _ = last_was_done;

    let geometry = geometry.ok_or_else(|| {
        Error::Ewf(
            "the set has no volume section, so its geometry and sector count are unknown"
                .to_string(),
        )
    })?;

    if chunks.len() as u64 != geometry.chunk_count {
        return Err(Error::Ewf(format!(
            "the volume section says the image holds {} chunks and the segment tables hold {}",
            geometry.chunk_count,
            chunks.len()
        )));
    }
    Ok(Layout {
        sections,
        chunks,
        sectors_per_chunk: geometry.sectors_per_chunk,
        bytes_per_sector: geometry.bytes_per_sector,
        sector_count: geometry.sector_count,
        media_type: geometry.media_type,
        media_flags: geometry.media_flags,
    })
}

struct Geometry {
    sectors_per_chunk: u32,
    bytes_per_sector: u32,
    sector_count: u64,
    chunk_count: u64,
    media_type: u8,
    media_flags: u8,
}

/// Walk the section chain of one segment.
fn walk(segment: &mut Segment) -> Result<Vec<Section>> {
    let mut header = [0u8; FILE_HEADER_LEN as usize];
    segment.read_exact_at(0, &mut header)?;
    if &header[0..8] != super::SIGNATURE_V1 {
        return Err(Error::Ewf(format!(
            "{} does not start with the EVF signature, so it is not an EWF version 1 \
             segment",
            segment.path.display()
        )));
    }
    let mut sections = Vec::new();
    let mut at = FILE_HEADER_LEN;
    while at + SECTION_HEADER_LEN as u64 <= segment.len {
        let mut buf = [0u8; SECTION_HEADER_LEN];
        segment.read_exact_at(at, &mut buf)?;
        let raw_kind = &buf[0..16];
        let end = raw_kind.iter().position(|b| *b == 0).unwrap_or(16);
        let kind = String::from_utf8_lossy(&raw_kind[..end]).to_string();
        let next = u64le(&buf, 16);
        let size = u64le(&buf, 24);
        let checksum = u32le(&buf, 72);
        if checksum != 0 && checksum != adler32(&buf[0..72]) {
            return Err(Error::Ewf(format!(
                "section '{kind}' at offset {at} of {} fails its Adler-32 check",
                segment.path.display()
            )));
        }
        if kind.is_empty() {
            break;
        }
        // A section says both where the next one starts and how big it is, and
        // the two have to agree: a container that disagrees with itself is how a
        // dual image is built, where one reader sees one image and another sees
        // a second.
        if next > at && size != 0 && size != next - at {
            return Err(Error::Ewf(format!(
                "section '{kind}' at offset {at} of {} says it is {size} bytes and the next \
                 section starts {} bytes later; the container disagrees with itself",
                segment.path.display(),
                next - at
            )));
        }
        if next > at && size < SECTION_HEADER_LEN as u64 {
            return Err(Error::Ewf(format!(
                "section '{kind}' at offset {at} of {} says it is {size} bytes, shorter than \
                 the {SECTION_HEADER_LEN}-byte descriptor it starts with",
                segment.path.display()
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
    Ok(sections)
}

/// Read the volume section: the geometry, the sector count and the total chunk
/// count of the whole set.
fn read_volume(segment: &mut Segment, volume: &Section) -> Result<Geometry> {
    // The volume section is 1052 bytes in the layout FTK Imager and EnCase 1 to
    // 7 write: media type at 0, chunk count at 4, sectors per chunk at 8, bytes
    // per sector at 12, sector count at 16, media flags at 36, and the Adler-32
    // of the first 1048 at 1048. The original specification's 94-byte form keeps
    // the same four values at 4, 8, 12 and 16, but it is the shape the SMART
    // format (EWF-S01) uses, which stores its chunks in the table section
    // instead of a sectors section. The section's size field counts its own
    // 76-byte descriptor, so 1128 bytes is the smallest a section holding this
    // body can be, and padding can make it larger.
    let body_len = volume.size.saturating_sub(SECTION_HEADER_LEN as u64);
    if volume.size != 0 && body_len < VOLUME_LEN as u64 {
        if body_len == 94 {
            return Err(Error::Ewf(
                "this container's volume section is the 94-byte form the original \
                 specification defines, which the SMART format (EWF-S01) uses: that format \
                 keeps its chunks in the table section rather than a sectors section, and \
                 this build does not read that layout"
                    .to_string(),
            ));
        }
        return Err(Error::Ewf(format!(
            "the volume section holds {body_len} bytes, and the layout FTK Imager and EnCase \
             1 to 7 write is {VOLUME_LEN}"
        )));
    }
    let mut vbuf = vec![0u8; VOLUME_LEN];
    segment.read_exact_at(volume.offset + SECTION_HEADER_LEN as u64, &mut vbuf)?;
    let media_type = vbuf[0];
    let chunk_count = u32le(&vbuf, 4) as u64;
    let sectors_per_chunk = u32le(&vbuf, 8);
    let bytes_per_sector = u32le(&vbuf, 12);
    let sector_count = u64le(&vbuf, 16);
    let media_flags = vbuf[36];
    let stored_checksum = u32le(&vbuf, VOLUME_LEN - 4);
    if stored_checksum != 0 && stored_checksum != adler32(&vbuf[0..VOLUME_LEN - 4]) {
        return Err(Error::Ewf(
            "the volume section fails its Adler-32 check".to_string(),
        ));
    }
    Ok(Geometry {
        sectors_per_chunk,
        bytes_per_sector,
        sector_count,
        chunk_count,
        media_type,
        media_flags,
    })
}

/// Read the chunk table of one segment and turn it into chunk locations.
fn read_table(segment: &mut Segment, sections: &[Section]) -> Result<Vec<Chunk>> {
    let sectors = sections
        .iter()
        .find(|s| s.kind == "sectors")
        .ok_or_else(|| Error::Ewf("the segment has no sectors section".to_string()))?;
    let table_section = sections
        .iter()
        .find(|s| s.kind == "table" && s.offset > sectors.offset)
        .ok_or_else(|| Error::Ewf("the segment has no chunk table".to_string()))?;
    let mut thead = [0u8; TABLE_HEADER_LEN];
    segment.read_exact_at(table_section.offset + SECTION_HEADER_LEN as u64, &mut thead)?;
    let entries = u32le(&thead, 0) as usize;
    let base_offset = u64le(&thead, 8);
    let header_checksum = u32le(&thead, 20);
    if header_checksum != 0 && header_checksum != adler32(&thead[0..20]) {
        return Err(Error::Ewf(format!(
            "the chunk table header in {} fails its Adler-32 check",
            segment.path.display()
        )));
    }
    // An entry is four bytes: the chunk's offset from the table's base offset,
    // with the most significant bit saying the chunk is compressed. A chunk runs
    // until the next entry, and the last until its sectors section ends, so no
    // length is stored anywhere.
    let mut entry_bytes = vec![0u8; entries * 4];
    segment.read_exact_at(
        table_section.offset + SECTION_HEADER_LEN as u64 + TABLE_HEADER_LEN as u64,
        &mut entry_bytes,
    )?;
    let mut starts = Vec::with_capacity(entries);
    for i in 0..entries {
        let word = u32le(&entry_bytes, i * 4);
        starts.push((
            base_offset + (word & 0x7FFF_FFFF) as u64,
            word & 0x8000_0000 != 0,
        ));
    }
    let sectors_end = sectors.offset + sectors.size;
    let mut chunks = Vec::with_capacity(entries);
    for (i, (start, compressed)) in starts.iter().enumerate() {
        let end = match starts.get(i + 1) {
            Some((next, _)) => *next,
            None => sectors_end,
        };
        if end < *start {
            return Err(Error::Ewf(format!(
                "the chunk table in {} puts chunk {i} at {start} and the one after it at \
                 {end}, which is behind it",
                segment.path.display()
            )));
        }
        let stored = (end - *start) as u32;
        let kind = if stored == 0 {
            // An empty chunk is a run of zeros, which the format allows.
            ChunkKind::Zero
        } else if *compressed {
            ChunkKind::Deflate
        } else {
            // A stored chunk ends with the Adler-32 of the bytes before it.
            ChunkKind::Stored { checksum: true }
        };
        chunks.push(Chunk {
            segment: 0,
            offset: *start,
            stored,
            kind,
        });
    }
    // The table's footer is the Adler-32 of the offset array alone. Read it when
    // the section is large enough to hold one, which every table written by the
    // tools that define this layout is.
    let body_len = table_section.size.saturating_sub(SECTION_HEADER_LEN as u64);
    if body_len >= TABLE_HEADER_LEN as u64 + (entries as u64) * 4 + 4 {
        let mut footer = [0u8; 4];
        segment.read_exact_at(
            table_section.offset
                + SECTION_HEADER_LEN as u64
                + TABLE_HEADER_LEN as u64
                + (entries as u64) * 4,
            &mut footer,
        )?;
        let footer_checksum = u32le(&footer, 0);
        if footer_checksum != 0 && footer_checksum != adler32(&entry_bytes) {
            return Err(Error::Ewf(format!(
                "the chunk table in {} fails its Adler-32 check over its {entries} entries",
                segment.path.display()
            )));
        }
    }
    Ok(chunks)
}
