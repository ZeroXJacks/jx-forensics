//! NTFS `$LogFile` reader.
//!
//! `$LogFile` is the volume's metadata transaction log. It is not a list of
//! deletions and this reader does not pretend it is: it is a circular buffer of
//! log records, each one a client's redo/undo payload for a change to the
//! volume's own metadata. What it can honestly give a recovery tool is:
//!
//! * proof that the log is there, how big it is, and which LSN range it still
//!   holds - a log that has wrapped has overwritten its oldest records;
//! * every log record it can decode, with its LSN, type and client;
//! * for records written by the `$MFT` client, the record number and byte
//!   offset the change was applied to, so a change can be attributed to a
//!   specific MFT record.
//!
//! Every page and every record is validated before it is believed: the update
//! sequence array is checked, the page signature is checked, and a record whose
//! declared length runs past its page is not read. A log is a place where a
//! parser can invent evidence very easily, so the rule here is that anything
//! that does not validate is counted as skipped and reported as skipped.

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::mft::MftReader;

const RESTART_MAGIC: &[u8; 4] = b"RSTR";
const PAGE_MAGIC: &[u8; 4] = b"RCRD";

/// One decoded log record, as much of it as this reader believes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogRecord {
    /// Log sequence number of this record.
    pub lsn: u64,
    /// LSN of the client's previous record for the same client.
    pub previous_lsn: u64,
    /// NTFS record type: 1 is a client record, 2 a client restart, 3 a client
    /// end-of-record, 4/5 are client data variants.
    pub record_type: u32,
    /// Which client wrote it, as an index into the restart area's client list.
    pub client_id: u16,
    /// Name of that client when the restart area named it, such as `$MFT`.
    pub client_name: String,
    /// Length of the client's own payload.
    pub client_data_length: u32,
    /// For an `$MFT` client record: the MFT record number the change applied
    /// to, when the payload carries one this reader can decode.
    pub target_record: Option<u32>,
    /// For an `$MFT` client record: the byte offset inside that record.
    pub target_offset: Option<u16>,
    /// For an `$MFT` client record: the first bytes of the payload, hex, so a
    /// caller can see what changed without this module inventing a meaning.
    pub payload_head: String,
}

/// What the log held, and what this reader could not use.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogFileSummary {
    /// `$LogFile`'s MFT record number (2 on every NTFS volume).
    pub record_in_mft: u32,
    /// Size of the log stream in bytes.
    pub stream_size: u64,
    /// Bytes actually read (the whole stream, or the cap).
    pub bytes_read: u64,
    /// True when a cap stopped the read short.
    pub capped: bool,
    /// Restart page version, major and minor, when one parsed.
    pub version: Option<String>,
    /// Page size the restart page declares.
    pub page_size: u32,
    /// The system page size the restart page declares. NTFS writes log pages of
    /// `page_size`; this is the size of the page the restart area itself sits
    /// in, and the two are usually equal but are separate fields.
    pub system_page_size: u32,
    /// Number of log pages walked.
    pub pages: u64,
    /// Pages whose signature or fixup did not validate.
    pub pages_rejected: u64,
    /// Log records decoded.
    pub records: u64,
    /// Records whose declared length ran past their page or failed a check.
    pub records_rejected: u64,
    /// Lowest and highest LSN still in the log.
    pub first_lsn: Option<u64>,
    pub last_lsn: Option<u64>,
    /// The restart area's current LSN: where the next write goes.
    pub current_lsn: Option<u64>,
    /// Client names the restart area holds, in order, such as `$MFT`.
    pub clients: Vec<String>,
    /// Decoded records, newest last. Capped so a big log cannot flood a report.
    pub sample: Vec<LogRecord>,
    /// Why nothing was decoded, when nothing was.
    pub note: Option<String>,
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn u64le(b: &[u8], o: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(v)
}

/// Undo the update sequence array in place, the same protection the rest of the
/// engine applies to MFT records. Returns false when the array does not check
/// out, which means the page was torn or is not what it claims to be.
fn apply_fixup(buf: &mut [u8], sector_size: usize) -> bool {
    if buf.len() < 8 {
        return false;
    }
    let usa_off = u16le(buf, 4) as usize;
    let usa_count = u16le(buf, 6) as usize;
    if usa_count < 2 || usa_off + usa_count * 2 > buf.len() {
        return false;
    }
    let usn = [buf[usa_off], buf[usa_off + 1]];
    for i in 1..usa_count {
        let pos = i * sector_size;
        if pos < 2 || pos > buf.len() {
            return false;
        }
        if buf[pos - 2] != usn[0] || buf[pos - 1] != usn[1] {
            return false;
        }
        buf[pos - 2] = buf[usa_off + i * 2];
        buf[pos - 1] = buf[usa_off + i * 2 + 1];
    }
    true
}

/// Read the restart page: the page that says how big the log's pages are, where
/// the restart area sits and what the current LSN is.
fn parse_restart(page: &[u8], sector_size: usize) -> Option<Restart> {
    let mut buf = page.to_vec();
    if &buf[0..4] != RESTART_MAGIC || !apply_fixup(&mut buf, sector_size) {
        return None;
    }
    let system_page_size = u32le(&buf, 0x10);
    let log_page_size = u32le(&buf, 0x14);
    let restart_area_offset = u16le(&buf, 0x18) as usize;
    let minor = buf[0x1C];
    let major = buf[0x1D];
    if log_page_size == 0 || restart_area_offset + 0x20 > buf.len() {
        return None;
    }
    let area = &buf[restart_area_offset..];
    if area.len() < 0x20 {
        return None;
    }
    let current_lsn = u64le(area, 0x00);
    let log_clients = u16le(area, 0x08) as usize;
    let client_array_offset = u16le(area, 0x10) as usize;
    // Client records follow the restart area itself.
    let mut clients = Vec::new();
    let client_base = restart_area_offset + client_array_offset;
    for i in 0..log_clients {
        let off = client_base + i * 0xA0;
        if off + 0xA0 > buf.len() {
            break;
        }
        let name_len = u16le(&buf, off + 0x14) as usize;
        let name_off = u16le(&buf, off + 0x16) as usize;
        let start = off + name_off;
        if name_len == 0 || start + name_len * 2 > buf.len() {
            clients.push(String::new());
            continue;
        }
        let units: Vec<u16> = buf[start..start + name_len * 2]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        clients.push(String::from_utf16_lossy(&units));
    }
    Some(Restart {
        current_lsn,
        log_page_size,
        system_page_size,
        version: format!("{major}.{minor}"),
        clients,
    })
}

struct Restart {
    current_lsn: u64,
    log_page_size: u32,
    system_page_size: u32,
    version: String,
    clients: Vec<String>,
}

/// One log record's header, before its payload is looked at.
struct RecordHeader {
    this_lsn: u64,
    previous_lsn: u64,
    record_type: u32,
    client_id: u16,
    client_data_length: u32,
    data_offset: usize,
    total_length: usize,
}

fn parse_record(buf: &[u8], pos: usize) -> Option<RecordHeader> {
    if pos + 0x30 > buf.len() {
        return None;
    }
    let this_lsn = u64le(buf, pos);
    let previous_lsn = u64le(buf, pos + 0x08);
    let client_data_length = u32le(buf, pos + 0x18);
    let client_id = u16le(buf, pos + 0x1C);
    let record_type = u32le(buf, pos + 0x20);
    // The client's payload follows the record header, aligned to 8 bytes.
    let data_offset = (pos + 0x30 + 7) & !7;
    let total = data_offset - pos + client_data_length as usize;
    if total < 0x30 || data_offset + client_data_length as usize > buf.len() {
        return None;
    }
    Some(RecordHeader {
        this_lsn,
        previous_lsn,
        record_type,
        client_id,
        client_data_length,
        data_offset,
        total_length: (total + 7) & !7,
    })
}

/// Read the volume's `$LogFile`.
///
/// The log is read whole unless `cap_bytes` is smaller. Nothing here mutates the
/// image: it is opened read-only like everything else in this engine.
pub fn read(reader: &mut MftReader<'_>, cap_bytes: u64) -> Result<LogFileSummary> {
    let mut summary = LogFileSummary {
        record_in_mft: 2,
        ..LogFileSummary::default()
    };
    let record = match reader.record(2)? {
        Some(r) => r,
        None => {
            summary.note = Some("$LogFile's own MFT record could not be read".to_string());
            return Ok(summary);
        }
    };
    let data = match record.data() {
        Some(a) if a.non_resident => a.clone(),
        Some(_) => {
            summary.note =
                Some("$LogFile's $DATA is resident, which no real volume has".to_string());
            return Ok(summary);
        }
        None => {
            summary.note = Some("$LogFile has no $DATA stream".to_string());
            return Ok(summary);
        }
    };
    summary.stream_size = data.data_size;
    let want = if cap_bytes == 0 {
        data.data_size
    } else {
        data.data_size.min(cap_bytes)
    };
    summary.capped = want < data.data_size;

    // Read the stream through its runlist, in run-sized pieces.
    let cluster_bytes = reader.boot.cluster_size as u64;
    let mut stream: Vec<u8> = Vec::with_capacity(want as usize);
    for run in &data.runs {
        if stream.len() as u64 >= want {
            break;
        }
        match run.lcn {
            None => {
                let zeros = (run.clusters * cluster_bytes).min(want - stream.len() as u64);
                stream.extend(std::iter::repeat(0u8).take(zeros as usize));
            }
            Some(lcn) => {
                let take = (run.clusters * cluster_bytes).min(want - stream.len() as u64);
                let bytes = reader
                    .image()
                    .read_at(lcn as u64 * cluster_bytes, take as usize)?;
                stream.extend_from_slice(&bytes);
            }
        }
    }
    summary.bytes_read = stream.len() as u64;
    if stream.len() < 1024 {
        summary.note = Some("the log stream is too small to hold a restart page".to_string());
        return Ok(summary);
    }

    let sector_size = reader.boot.bytes_per_sector as usize;
    // Two restart pages are kept, at the start and at the middle of the log.
    // The restart page is a full page; read the largest page NTFS uses so the
    // header, its update sequence array and the restart area are all in hand.
    let head_len = 4096.min(stream.len());
    let mut restart = parse_restart(&stream[0..head_len], sector_size);
    if restart.is_none() && stream.len() > 1024 {
        let mid = (stream.len() / 2) & !511;
        let take = 4096.min(stream.len() - mid);
        if take >= 512 {
            restart = parse_restart(&stream[mid..mid + take], sector_size);
        }
    }
    let restart = match restart {
        Some(r) => r,
        None => {
            summary.note = Some(
                "no restart page validated: the log is empty, or its pages are torn".to_string(),
            );
            return Ok(summary);
        }
    };
    summary.version = Some(restart.version.clone());
    summary.page_size = restart.log_page_size;
    summary.system_page_size = restart.system_page_size;
    summary.current_lsn = Some(restart.current_lsn);
    summary.clients = restart.clients.clone();

    let page_size = restart.log_page_size as usize;
    if page_size < 512 || page_size > stream.len() {
        summary.note = Some(format!(
            "restart page declares an unusable page size ({page_size})"
        ));
        return Ok(summary);
    }

    let mut pos = 0usize;
    let mut sample: Vec<LogRecord> = Vec::new();
    while pos + page_size <= stream.len() {
        let mut page = stream[pos..pos + page_size].to_vec();
        pos += page_size;
        if &page[0..4] == RESTART_MAGIC {
            // The two restart pages live in the same stream. They were read
            // once, at the top, and are not log pages.
            continue;
        }
        if &page[0..4] != PAGE_MAGIC {
            // A page that was never written starts with zeros: not an error.
            if page.iter().all(|b| *b == 0) {
                continue;
            }
            summary.pages_rejected += 1;
            continue;
        }
        if !apply_fixup(&mut page, sector_size) {
            summary.pages_rejected += 1;
            continue;
        }
        summary.pages += 1;
        let next_record_offset = u16le(&page, 0x18) as usize;
        // The page header is 0x28 bytes, the update sequence array follows it,
        // and the records start after that array, aligned to 8 bytes.
        let usa_end = u16le(&page, 0x04) as usize + u16le(&page, 0x06) as usize * 2;
        let mut at = ((usa_end + 7) & !7).max(0x28);
        let limit = if next_record_offset > 0x28 && next_record_offset <= page_size {
            next_record_offset
        } else {
            page_size
        };
        while at + 0x30 <= limit {
            let header = match parse_record(&page, at) {
                Some(h) => h,
                None => {
                    summary.records_rejected += 1;
                    break;
                }
            };
            if header.this_lsn == 0 {
                break;
            }
            summary.records += 1;
            summary.first_lsn = Some(match summary.first_lsn {
                Some(v) => v.min(header.this_lsn),
                None => header.this_lsn,
            });
            summary.last_lsn = Some(match summary.last_lsn {
                Some(v) => v.max(header.this_lsn),
                None => header.this_lsn,
            });
            let client_name = restart
                .clients
                .get(header.client_id as usize)
                .cloned()
                .unwrap_or_default();
            // An $MFT client record carries the target record number and the
            // byte offset inside it before the changed bytes.
            let (target_record, target_offset) =
                if client_name == "$MFT" && header.client_data_length >= 8 {
                    let d = &page[header.data_offset..];
                    let vcn = u64le(d, 0);
                    let rec = (vcn & 0x0000_FFFF_FFFF) as u32;
                    let off = (vcn >> 40) as u16;
                    (Some(rec), Some(off))
                } else {
                    (None, None)
                };
            let head_len = (header.client_data_length as usize).min(16);
            if sample.len() < 64 {
                sample.push(LogRecord {
                    lsn: header.this_lsn,
                    previous_lsn: header.previous_lsn,
                    record_type: header.record_type,
                    client_id: header.client_id,
                    client_name,
                    client_data_length: header.client_data_length,
                    target_record,
                    target_offset,
                    payload_head: hex::encode(
                        &page[header.data_offset..header.data_offset + head_len],
                    ),
                });
            }
            at += header.total_length.max(0x30);
        }
    }
    summary.sample = sample;
    if summary.records == 0 {
        summary.note = Some("pages validated but no log record did".to_string());
    }
    Ok(summary)
}
