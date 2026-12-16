//! Partition tables: MBR, its extended chain, and GPT.
//!
//! A forensic acquisition is usually a whole disk, not a single volume, so an
//! engine that only reads a boot sector at offset 0 is refusing the normal case.
//! This module finds the partitions and says where they are; which one to scan
//! is the caller's decision, and the scan refuses rather than picks when a disk
//! holds more than one volume it could read.
//!
//! Everything here is a decode of the documented layout, and the GPT is checked
//! against both of its CRCs before a single entry is believed: a table that does
//! not checksum is reported as a table that does not validate, not as a table
//! with the entries it happens to contain.

use crate::error::{Error, Result};
use crate::Volume;

/// One partition, as the image's table describes it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Partition {
    /// 1-based position in the table, in the order the table lists them.
    pub index: u32,
    /// `mbr` or `gpt`.
    pub scheme: &'static str,
    /// Byte offset from the start of the image.
    pub offset: u64,
    /// Length in bytes, 0 when the table does not say (an MBR entry with no
    /// sector count, or one that runs past the end of the image).
    pub length: u64,
    /// The raw type: an MBR type byte as `0x07`, or a GPT type GUID.
    pub type_id: String,
    /// What that type is, in words, when this build knows it.
    pub type_name: String,
    pub bootable: bool,
    /// The GPT entry's name. Empty for MBR, which has no name field.
    pub label: String,
}

impl Partition {
    pub fn end(&self) -> u64 {
        if self.length == 0 {
            u64::MAX
        } else {
            self.offset.saturating_add(self.length)
        }
    }
}

/// Read the image's partition table.
///
/// Returns an empty list when the image has no table at all, which is what a
/// volume image looks like. A table that is present but does not validate is an
/// error, because an image with a broken table is not the same thing as an image
/// with no table.
pub fn read_table(img: &mut dyn Volume) -> Result<Vec<Partition>> {
    if img.len() < 512 {
        return Ok(Vec::new());
    }
    let sector = img.read_at(0, 512)?;
    if sector[510] != 0x55 || sector[511] != 0xAA {
        return Ok(Vec::new());
    }

    // A protective MBR means the real table is the GPT behind it.
    if is_protective(&sector) {
        if let Some(table) = read_gpt(img)? {
            return Ok(table);
        }
        // A protective entry with no readable GPT header: report the protective
        // partition rather than nothing, and let the caller see the type.
    }
    read_mbr(img, &sector)
}

fn is_protective(sector: &[u8]) -> bool {
    (0..4).any(|i| sector[0x1BE + 16 * i + 4] == 0xEE)
}

/// One MBR entry.
struct MbrEntry {
    bootable: bool,
    kind: u8,
    start_lba: u64,
    sectors: u64,
}

fn mbr_entries(sector: &[u8]) -> Vec<MbrEntry> {
    let mut out = Vec::new();
    for i in 0..4 {
        let at = 0x1BE + 16 * i;
        let kind = sector[at + 4];
        let start = u32::from_le_bytes([
            sector[at + 8],
            sector[at + 9],
            sector[at + 10],
            sector[at + 11],
        ]) as u64;
        let count = u32::from_le_bytes([
            sector[at + 12],
            sector[at + 13],
            sector[at + 14],
            sector[at + 15],
        ]) as u64;
        out.push(MbrEntry {
            bootable: sector[at] == 0x80,
            kind,
            start_lba: start,
            sectors: count,
        });
    }
    out
}

fn read_mbr(img: &mut dyn Volume, sector: &[u8]) -> Result<Vec<Partition>> {
    let mut out = Vec::new();
    let mut extended: Option<u64> = None;
    for entry in mbr_entries(sector) {
        if entry.kind == 0 || entry.sectors == 0 {
            continue;
        }
        if matches!(entry.kind, 0x05 | 0x0F | 0x85) {
            extended = Some(entry.start_lba);
            continue;
        }
        out.push(Partition {
            index: out.len() as u32 + 1,
            scheme: "mbr",
            offset: entry.start_lba * 512,
            length: entry.sectors * 512,
            type_id: format!("0x{:02x}", entry.kind),
            type_name: mbr_type_name(entry.kind).to_string(),
            bootable: entry.bootable,
            label: String::new(),
        });
    }

    // Logical partitions: each link in the chain is an extended boot record
    // whose first entry is the partition and whose second entry points at the
    // next link, relative to the extended partition's own start.
    let base = match extended {
        Some(base) => base,
        None => return Ok(out),
    };
    let mut link = base;
    let mut seen = std::collections::HashSet::new();
    let mut links = 0;
    while link != 0 && links < 64 && seen.insert(link) {
        links += 1;
        let at = link * 512;
        if at + 512 > img.len() {
            break;
        }
        let raw = img.read_at(at, 512)?;
        if raw[510] != 0x55 || raw[511] != 0xAA {
            break;
        }
        let entries = mbr_entries(&raw);
        if let Some(first) = entries.first() {
            if first.kind != 0 && first.sectors > 0 {
                out.push(Partition {
                    index: out.len() as u32 + 1,
                    scheme: "mbr",
                    offset: (link + first.start_lba) * 512,
                    length: first.sectors * 512,
                    type_id: format!("0x{:02x}", first.kind),
                    type_name: mbr_type_name(first.kind).to_string(),
                    bootable: first.bootable,
                    label: String::new(),
                });
            }
        }
        link = match entries.get(1) {
            Some(next) if next.kind != 0 && next.sectors > 0 => base + next.start_lba,
            _ => 0,
        };
    }
    Ok(out)
}

fn mbr_type_name(kind: u8) -> &'static str {
    match kind {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x07 => "NTFS or exFAT",
        0x0B | 0x0C => "FAT32",
        0x05 | 0x0F | 0x85 => "extended",
        0x27 => "Windows recovery",
        0x42 => "Windows dynamic disk",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x8E => "Linux LVM",
        0xA5 => "FreeBSD",
        0xAF => "macOS HFS",
        0xEE => "GPT protective",
        0xEF => "EFI system",
        _ => "unrecognised",
    }
}

/// Read the GPT behind a protective MBR.
///
/// `Ok(None)` means no GPT header validated at any sector size this build tries.
fn read_gpt(img: &mut dyn Volume) -> Result<Option<Vec<Partition>>> {
    for sector_size in [512u64, 4096, 1024, 2048] {
        if let Some(table) = read_gpt_at(img, sector_size)? {
            return Ok(Some(table));
        }
    }
    Ok(None)
}

fn read_gpt_at(img: &mut dyn Volume, sector_size: u64) -> Result<Option<Vec<Partition>>> {
    let header_at = sector_size;
    if header_at + 92 > img.len() {
        return Ok(None);
    }
    let header = img.read_at(header_at, 92)?;
    if &header[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let header_size = u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if !(92..=sector_size as usize).contains(&header_size) {
        return Err(Error::Malformed(format!(
            "GPT header at {header_at:#x} declares a size of {header_size} bytes"
        )));
    }
    let mut full = img.read_at(header_at, header_size)?;
    let stated_crc = u32::from_le_bytes([full[16], full[17], full[18], full[19]]);
    // The CRC covers the header with its own checksum field taken as zero.
    full[16..20].copy_from_slice(&[0, 0, 0, 0]);
    if crc32(&full) != stated_crc {
        return Err(Error::Malformed(format!(
            "GPT header at {header_at:#x} does not match its own CRC-32 \
             (stated {stated_crc:#010x}, computed {:#010x})",
            crc32(&full)
        )));
    }

    let entries_lba = u64::from_le_bytes(full[72..80].try_into().unwrap());
    let entry_count = u32::from_le_bytes(full[80..84].try_into().unwrap()) as u64;
    let entry_size = u32::from_le_bytes(full[84..88].try_into().unwrap()) as u64;
    let entries_crc = u32::from_le_bytes(full[88..92].try_into().unwrap());
    if entry_size < 128 || entry_count == 0 || entry_count > 4096 {
        return Err(Error::Malformed(format!(
            "GPT header declares {entry_count} entries of {entry_size} bytes"
        )));
    }
    let table_at = entries_lba * sector_size;
    let table_len = entry_count * entry_size;
    if table_at + table_len > img.len() {
        return Err(Error::Malformed(format!(
            "GPT entry array at {table_at:#x} ({table_len} bytes) runs past the end of the image"
        )));
    }
    let entries = img.read_at(table_at, table_len as usize)?;
    if crc32(&entries) != entries_crc {
        return Err(Error::Malformed(
            "the GPT entry array does not match its own CRC-32".to_string(),
        ));
    }

    let mut out = Vec::new();
    for i in 0..entry_count {
        let at = (i * entry_size) as usize;
        let entry = &entries[at..at + entry_size as usize];
        let kind = match guid_text(entry, 0) {
            Some(kind) => kind,
            None => continue,
        };
        if kind == "00000000-0000-0000-0000-000000000000" {
            continue;
        }
        let first = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let last = u64::from_le_bytes(entry[40..48].try_into().unwrap());
        if last < first {
            continue;
        }
        let label = utf16_name(&entry[56..entry_size as usize]);
        out.push(Partition {
            index: out.len() as u32 + 1,
            scheme: "gpt",
            offset: first * sector_size,
            length: (last - first + 1) * sector_size,
            type_name: gpt_type_name(&kind).to_string(),
            type_id: kind,
            bootable: false,
            label,
        });
    }
    Ok(Some(out))
}

fn gpt_type_name(guid: &str) -> &'static str {
    match guid.to_ascii_uppercase().as_str() {
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft basic data",
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI system",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft reserved",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows recovery",
        "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3" => "LDM metadata",
        "AF9B60A0-1431-4F62-BC68-3311714A69AD" => "LDM data",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
        "48465300-0000-11AA-AA11-00306543ECAC" => "macOS HFS+",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "macOS APFS",
        _ => "unrecognised",
    }
}

/// A GUID as Windows prints it: three fields little-endian, the rest as they lie.
fn guid_text(b: &[u8], off: usize) -> Option<String> {
    let g = b.get(off..off + 16)?;
    let a = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let b1 = u16::from_le_bytes([g[4], g[5]]);
    let c = u16::from_le_bytes([g[6], g[7]]);
    Some(format!(
        "{a:08x}-{b1:04x}-{c:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    ))
}

fn utf16_name(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

/// CRC-32 as the GPT defines it (the same polynomial zlib uses).
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Result;
    use std::path::Path;

    /// A volume that is nothing but the bytes handed to it, so a table can be
    /// built in a test without an image file on disk.
    struct Bytes(Vec<u8>);

    impl Volume for Bytes {
        fn path(&self) -> &Path {
            Path::new("<memory>")
        }
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
            let start = offset as usize;
            Ok(self.0[start..start + len].to_vec())
        }
    }

    fn mbr(entries: &[(u8, u32, u32)]) -> Vec<u8> {
        let mut disk = vec![0u8; 1 << 20];
        for (i, (kind, start, count)) in entries.iter().enumerate() {
            let at = 0x1BE + 16 * i;
            disk[at] = 0x80;
            disk[at + 4] = *kind;
            disk[at + 8..at + 12].copy_from_slice(&start.to_le_bytes());
            disk[at + 12..at + 16].copy_from_slice(&count.to_le_bytes());
        }
        disk[510] = 0x55;
        disk[511] = 0xAA;
        disk
    }

    #[test]
    fn an_mbr_entry_is_reported_with_its_offset_and_length() {
        let disk = mbr(&[(0x07, 2048, 4096), (0x0C, 6144, 2048)]);
        let table = read_table(&mut Bytes(disk)).expect("the table reads");
        assert_eq!(table.len(), 2);
        assert_eq!(table[0].offset, 2048 * 512);
        assert_eq!(table[0].length, 4096 * 512);
        assert_eq!(table[0].type_id, "0x07");
        assert_eq!(table[0].type_name, "NTFS or exFAT");
        assert!(table[0].bootable);
        assert_eq!(table[1].index, 2);
        assert_eq!(table[1].type_name, "FAT32");
    }

    #[test]
    fn an_image_with_no_table_is_an_empty_list_not_an_error() {
        let disk = vec![0u8; 4096];
        assert!(read_table(&mut Bytes(disk))
            .expect("no table is not a failure")
            .is_empty());
    }

    #[test]
    fn the_extended_chain_is_followed() {
        // The primary table names one extended partition at LBA 100; the chain
        // from there holds two logical partitions.
        let mut disk = mbr(&[(0x0F, 100, 500)]);
        let first_ebr = 100 * 512;
        let second_ebr = (100 + 200) * 512;
        for (at, start, count, next) in
            [(first_ebr, 63u32, 100u32, 200u32), (second_ebr, 63, 80, 0)]
        {
            disk[at + 0x1BE + 4] = 0x07;
            disk[at + 0x1BE + 8..at + 0x1BE + 12].copy_from_slice(&start.to_le_bytes());
            disk[at + 0x1BE + 12..at + 0x1BE + 16].copy_from_slice(&count.to_le_bytes());
            if next != 0 {
                disk[at + 0x1CE + 4] = 0x0F;
                disk[at + 0x1CE + 8..at + 0x1CE + 12].copy_from_slice(&next.to_le_bytes());
                disk[at + 0x1CE + 12..at + 0x1CE + 16].copy_from_slice(&80u32.to_le_bytes());
            }
            disk[at + 510] = 0x55;
            disk[at + 511] = 0xAA;
        }
        let table = read_table(&mut Bytes(disk)).expect("the table reads");
        assert_eq!(table.len(), 2, "both logical partitions are listed");
        assert_eq!(table[0].offset, (100 + 63) * 512);
        assert_eq!(table[1].offset, (100 + 200 + 63) * 512);
    }

    fn gpt_disk(sector_size: u64, entries: &[(u32, u64, u64)]) -> Vec<u8> {
        let mut disk = vec![0u8; 64 * 1024 * 1024];
        // Protective MBR.
        disk[0x1BE + 4] = 0xEE;
        disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&1u32.to_le_bytes());
        disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&0xFFFFu32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        let entry_size = 128u64;
        let mut table = vec![0u8; (entries.len() as u64 * entry_size) as usize];
        for (i, (kind, first, last)) in entries.iter().enumerate() {
            let at = i * 128;
            // Type GUIDs are stored little-endian like every Windows GUID; a
            // made-up one is enough for a test that checks offsets.
            let guid = match kind {
                7 => [
                    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7,
                    0x26, 0x99, 0xC7,
                ],
                _ => [0xAA; 16],
            };
            table[at..at + 16].copy_from_slice(&guid);
            table[at + 32..at + 40].copy_from_slice(&first.to_le_bytes());
            table[at + 40..at + 48].copy_from_slice(&last.to_le_bytes());
            let name: Vec<u16> = "DATA".encode_utf16().collect();
            for (j, unit) in name.iter().enumerate() {
                table[at + 56 + j * 2..at + 58 + j * 2].copy_from_slice(&unit.to_le_bytes());
            }
        }
        let entries_lba = 2u64;
        let table_at = (entries_lba * sector_size) as usize;
        disk[table_at..table_at + table.len()].copy_from_slice(&table);

        let mut header = vec![0u8; 92];
        header[0..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[24..32].copy_from_slice(&1u64.to_le_bytes());
        header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        header[80..84].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        header[84..88].copy_from_slice(&(entry_size as u32).to_le_bytes());
        header[88..92].copy_from_slice(&crc32(&table).to_le_bytes());
        let crc = crc32(&header);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        let at = sector_size as usize;
        disk[at..at + header.len()].copy_from_slice(&header);
        disk
    }

    #[test]
    fn a_gpt_entry_is_reported_with_its_offsets_and_label() {
        let disk = gpt_disk(512, &[(7, 2048, 4095), (7, 4096, 8191)]);
        let table = read_table(&mut Bytes(disk)).expect("the table reads");
        assert_eq!(table.len(), 2);
        assert_eq!(table[0].scheme, "gpt");
        assert_eq!(table[0].offset, 2048 * 512);
        assert_eq!(table[0].length, (4095 - 2048 + 1) * 512);
        assert_eq!(table[0].type_name, "Microsoft basic data");
        assert_eq!(table[0].label, "DATA");
        assert_eq!(table[1].index, 2);
    }

    #[test]
    fn a_gpt_whose_entries_do_not_checksum_is_an_error_not_a_table() {
        let mut disk = gpt_disk(512, &[(7, 2048, 4095)]);
        // Change one byte of the entry array, leaving both stated CRCs alone.
        disk[2 * 512 + 40] ^= 0xFF;
        let error = read_table(&mut Bytes(disk)).expect_err("a bad table is not a table");
        assert!(
            format!("{error}").contains("CRC-32"),
            "the error names the check that failed: {error}"
        );
    }

    #[test]
    fn a_gpt_header_that_does_not_checksum_is_an_error() {
        let mut disk = gpt_disk(512, &[(7, 2048, 4095)]);
        disk[512 + 40] ^= 0xFF; // a byte inside the header
        let error = read_table(&mut Bytes(disk)).expect_err("a bad header is not a header");
        assert!(format!("{error}").contains("CRC-32"), "{error}");
    }
}
