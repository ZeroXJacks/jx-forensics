//! NTFS `$LogFile` reader, and the replay that applies what it holds.
//!
//! `$LogFile` is the volume's metadata transaction log: a circular buffer of
//! log records, each one a client's redo/undo payload for a change to the
//! volume's own metadata. What it can honestly give a recovery tool is:
//!
//! * proof that the log is there, how big it is, and which LSN range it still
//!   holds - a log that has wrapped has overwritten its oldest records;
//! * every log record it can decode, with its LSN, type and client;
//! * for records written by the `$MFT` client, the MFT record and the byte
//!   offset inside it that the change was applied to;
//! * with [`replay`], the record bytes the log holds, applied in memory.
//!
//! Every page and every record is validated before it is believed: the update
//! sequence array is checked, the page signature is checked, the restart area
//! is checked against the size of the log, and a record whose declared length
//! runs past its page is not read. A log is a place where a parser can invent
//! evidence very easily, so anything that does not validate is counted and
//! reported, and the replay refuses rather than guesses.
//!
//! The field offsets here follow the structures the Linux `ntfs3` driver uses
//! to replay logs Windows wrote (`fs/ntfs3/fslog.c`: `RESTART_HDR`,
//! `RESTART_AREA`, `CLIENT_REC`, `LFS_RECORD_HDR`, `RECORD_PAGE_HDR`,
//! `LOG_REC_HDR`), and the acceptance rules libntfs-3g applies in
//! `ntfs_check_logfile()`: two restart pages plus at least `0x30` log record
//! pages, `seq_number_bits` equal to 67 minus the bit length of the log size,
//! and every page in the ring carrying a valid page magic.
//!
//! No log written by Windows has been tested against this reader yet. What has
//! been tested is a log written by `tools/fixture/mklogfile.py` in that same
//! layout, and - separately - that ntfs-3g's own replay tool accepts that log
//! and agrees about the records in it. See `tests/fixtures/README.md`.

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::mft::MftReader;

pub mod replay;

pub const RESTART_MAGIC: &[u8; 4] = b"RSTR";
pub const CHKD_MAGIC: &[u8; 4] = b"CHKD";
pub const PAGE_MAGIC: &[u8; 4] = b"RCRD";

/// The page size NTFS uses when nothing better is known.
pub const DEFAULT_PAGE_SIZE: u32 = 4096;
/// A log holds at least this many log record pages, besides the two restart
/// pages. libntfs-3g refuses anything smaller, and so does this reader.
pub const MIN_LOG_RECORD_PAGES: u64 = 0x30;
/// `LFS_RECORD_HDR` is this long; the client's payload follows it.
pub const RECORD_HEADER_LEN: usize = 0x30;
/// `LOG_REC_HDR`, the header an `$MFT` client record's payload opens with.
pub const CLIENT_HEADER_LEN: usize = 0x20;
/// Log records start at this offset in a page.
pub const PAGE_DATA_OFFSET: usize = 0x40;

/// One decoded log record, as much of it as this reader believes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogRecord {
    /// Log sequence number of this record.
    pub lsn: u64,
    /// LSN of the client's previous record for the same client.
    pub previous_lsn: u64,
    /// LSN to undo to next, for a client that keeps an undo chain.
    pub undo_next_lsn: u64,
    /// NTFS record type: 1 is a client record, 2 a client restart.
    pub record_type: u32,
    /// Which client wrote it, as an index into the restart area's client list.
    pub client_id: u16,
    /// Name of that client when the restart area named it, such as `$MFT`.
    pub client_name: String,
    /// The transaction this record belongs to.
    pub transaction_id: u32,
    /// Length of the client's own payload.
    pub client_data_length: u32,
    /// For an `$MFT` client record: the MFT record number the change applied
    /// to, when the payload carries one this reader can decode.
    pub target_record: Option<u32>,
    /// For an `$MFT` client record: the byte offset inside that record.
    pub target_offset: Option<u16>,
    /// For an `$MFT` client record: the redo and undo operations, by name.
    pub redo_op: Option<String>,
    pub undo_op: Option<String>,
    /// For an `$MFT` client record: the first bytes of the payload, hex.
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
    /// The system page size the restart page declares.
    pub system_page_size: u32,
    /// Byte offset of the restart page this reader used.
    pub restart_page_offset: u64,
    /// Log pages walked.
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
    /// Per client, the oldest LSN it still has records for and the LSN it can
    /// restart from. Same order as `clients`.
    pub client_oldest_lsn: Vec<u64>,
    pub client_restart_lsn: Vec<u64>,
    /// Decoded records, newest last. Capped so a big log cannot flood a report.
    pub sample: Vec<LogRecord>,
    /// Why nothing was decoded, when nothing was.
    pub note: Option<String>,
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64le(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| {
        let mut v = [0u8; 8];
        v.copy_from_slice(s);
        u64::from_le_bytes(v)
    })
}

fn align8(v: usize) -> usize {
    (v + 7) & !7
}

/// Undo the update sequence array in place. Returns false when the array does
/// not check out, which means the page was torn or is not what it claims.
fn apply_fixup(buf: &mut [u8], sector_size: usize) -> bool {
    if buf.len() < 8 {
        return false;
    }
    let (usa_off, usa_count) = match (u16le(buf, 4), u16le(buf, 6)) {
        (Some(a), Some(b)) => (a as usize, b as usize),
        _ => return false,
    };
    if usa_count < 2 || usa_off + usa_count * 2 > buf.len() || usa_off < 8 {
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

/// One client as the restart area records it.
///
/// `prev`, `next` and `seq` are decoded because they are what the format puts
/// there; the replay walks the client array in order.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub(crate) struct ClientRecord {
    pub oldest_lsn: u64,
    pub restart_lsn: u64,
    pub prev: u16,
    pub next: u16,
    pub seq: u16,
    pub name: String,
}

/// The restart area: where the log says it is, and who writes to it.
///
/// Every field is decoded so the consistency checks can use them; the ones the
/// checks do not read are kept rather than dropped, because a reader that
/// silently ignores half a header is how a parser starts inventing evidence.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub(crate) struct RestartArea {
    pub current_lsn: u64,
    pub log_clients: u16,
    pub client_free: u16,
    pub client_in_use: u16,
    pub flags: u16,
    pub seq_num_bits: u32,
    pub ra_len: u16,
    pub client_off: u16,
    pub l_size: u64,
    pub last_lsn_data_len: u32,
    pub rec_hdr_len: u16,
    pub data_off: u16,
    pub open_log_count: u32,
    pub clients: Vec<ClientRecord>,
}

impl RestartArea {
    /// The index of a client by name, when the restart area names it.
    pub(crate) fn client_index(&self, name: &str) -> Option<usize> {
        self.clients.iter().position(|c| c.name == name)
    }
}

/// A restart page, parsed and checked.
pub(crate) struct RestartPage {
    pub system_page_size: u32,
    pub page_size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub area: RestartArea,
    pub offset: u64,
}

/// One log record, exactly as it sits in its page.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct RawRecord {
    /// Index of the page it sits in, counting from the start of the log.
    pub page: u64,
    /// Byte offset of the record inside that page.
    pub offset_in_page: u32,
    pub this_lsn: u64,
    pub prev_lsn: u64,
    pub undo_next_lsn: u64,
    pub client_seq: u16,
    pub client_idx: u16,
    pub record_type: u32,
    pub transaction_id: u32,
    pub flags: u16,
    /// The client's payload, copied out of the page.
    pub client_data: Vec<u8>,
}

/// Everything one pass over the log can establish.
pub(crate) struct ParsedLog {
    pub page_size: u32,
    pub system_page_size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub restart_page_offset: u64,
    pub area: RestartArea,
    pub pages: u64,
    pub pages_rejected: u64,
    pub records: Vec<RawRecord>,
    pub records_rejected: u64,
}

/// Parse a restart page at `offset` of the stream, when one is there.
fn parse_restart(stream: &[u8], offset: u64, sector_size: usize) -> Option<RestartPage> {
    let off = offset as usize;
    let head = stream.get(off..off + 512)?;
    if &head[0..4] != RESTART_MAGIC && &head[0..4] != CHKD_MAGIC {
        return None;
    }
    let system_page_size = u32le(head, 0x10)?;
    let page_size = u32le(head, 0x14)?;
    let ra_off = u16le(head, 0x18)? as usize;
    let version_minor = u16le(head, 0x1A)?;
    let version_major = u16le(head, 0x1C)?;
    if page_size < 512
        || !page_size.is_power_of_two()
        || system_page_size < 512
        || !system_page_size.is_power_of_two()
    {
        return None;
    }
    // The page has to be here in full before its fixup can be checked.
    let page_len = (system_page_size as usize).min(stream.len().saturating_sub(off));
    if page_len < 512 {
        return None;
    }
    let mut buf = stream[off..off + page_len].to_vec();
    if !apply_fixup(&mut buf, sector_size) {
        return None;
    }
    if ra_off + 0x40 > buf.len() {
        return None;
    }
    let a = &buf[ra_off..];
    let area = RestartArea {
        current_lsn: u64le(a, 0x00)?,
        log_clients: u16le(a, 0x08)?,
        client_free: u16le(a, 0x0A)?,
        client_in_use: u16le(a, 0x0C)?,
        flags: u16le(a, 0x0E)?,
        seq_num_bits: u32le(a, 0x10)?,
        ra_len: u16le(a, 0x14)?,
        client_off: u16le(a, 0x16)?,
        l_size: u64le(a, 0x18)?,
        last_lsn_data_len: u32le(a, 0x20)?,
        rec_hdr_len: u16le(a, 0x24)?,
        data_off: u16le(a, 0x26)?,
        open_log_count: u32le(a, 0x28)?,
        clients: Vec::new(),
    };
    // The client array follows the restart area, `0xA0` bytes per client.
    let mut clients = Vec::new();
    let client_base = ra_off + area.client_off as usize;
    for i in 0..area.log_clients as usize {
        let at = client_base + i * 0xA0;
        if at + 0xA0 > buf.len() {
            break;
        }
        let name_bytes = u32le(&buf, at + 0x1C).unwrap_or(0) as usize;
        let name = if (2..=64 * 2).contains(&name_bytes) {
            let start = at + 0x20;
            let units: Vec<u16> = buf[start..start + name_bytes]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::new()
        };
        clients.push(ClientRecord {
            oldest_lsn: u64le(&buf, at).unwrap_or(0),
            restart_lsn: u64le(&buf, at + 0x08).unwrap_or(0),
            prev: u16le(&buf, at + 0x10).unwrap_or(0xFFFF),
            next: u16le(&buf, at + 0x12).unwrap_or(0xFFFF),
            seq: u16le(&buf, at + 0x14).unwrap_or(0),
            name,
        });
    }
    let mut area = area;
    area.clients = clients;
    Some(RestartPage {
        system_page_size,
        page_size,
        version_major,
        version_minor,
        area,
        offset,
    })
}

/// The restart area checks libntfs-3g applies, which a log that Windows wrote
/// passes and a log assembled by hand does not by accident.
fn area_is_consistent(area: &RestartArea) -> bool {
    if area.log_clients == 0 || area.log_clients > 64 {
        return false;
    }
    for idx in [area.client_free, area.client_in_use] {
        if idx != 0xFFFF && idx >= area.log_clients {
            return false;
        }
    }
    // seq_number_bits is a function of the log's own size.
    let mut bits = 0u32;
    let mut size = area.l_size;
    while size > 0 {
        size >>= 1;
        bits += 1;
    }
    if bits == 0 || area.seq_num_bits != 67u32.saturating_sub(bits) {
        return false;
    }
    area.rec_hdr_len as usize % 8 == 0 && area.rec_hdr_len as usize >= PAGE_DATA_OFFSET
}

/// Walk the log: the restart page, then every page of the ring.
///
/// `stream` is the whole `$LogFile` stream (or the capped prefix of it), read
/// straight from the image. Nothing here mutates it.
pub(crate) fn parse(stream: &[u8], sector_size: usize) -> ParsedLog {
    let mut out = ParsedLog {
        page_size: 0,
        system_page_size: 0,
        version_major: 0,
        version_minor: 0,
        restart_page_offset: 0,
        area: RestartArea::default(),
        pages: 0,
        pages_rejected: 0,
        records: Vec::new(),
        records_rejected: 0,
    };
    if stream.len() < 1024 {
        return out;
    }
    // Both implementations look for a restart page at 0 and then at doubling
    // offsets, because the second copy sits at a power-of-two offset in the
    // log. Do the same, and keep the newest one that validates.
    let mut best: Option<RestartPage> = None;
    let mut offset = 0u64;
    while offset + 512 <= stream.len() as u64 {
        if let Some(page) = parse_restart(stream, offset, sector_size) {
            if area_is_consistent(&page.area) {
                let newer = best
                    .as_ref()
                    .map(|b: &RestartPage| page.area.current_lsn > b.area.current_lsn)
                    .unwrap_or(true);
                if newer {
                    best = Some(page);
                }
            }
        }
        offset = if offset == 0 { 512 } else { offset * 2 };
    }
    let restart = match best {
        Some(r) => r,
        None => return out,
    };
    out.page_size = restart.page_size;
    out.system_page_size = restart.system_page_size;
    out.version_major = restart.version_major;
    out.version_minor = restart.version_minor;
    out.restart_page_offset = restart.offset;
    out.area = restart.area.clone();

    let page_size = restart.page_size as usize;
    // The log's usable size comes from the restart area; the stream may be
    // longer (a capped read keeps the tail) and never shorter in practice.
    let usable = (restart.area.l_size as usize).min(stream.len());
    if usable < page_size {
        return out;
    }
    let rec_hdr_len = (restart.area.rec_hdr_len as usize).max(PAGE_DATA_OFFSET);

    let mut pos = 0usize;
    let mut page_index = 0u64;
    while pos + page_size <= usable {
        let page = &stream[pos..pos + page_size];
        let magic = &page[0..4];
        if magic == RESTART_MAGIC || magic == CHKD_MAGIC {
            // A restart page inside the ring: it holds no log records.
            pos += page_size;
            page_index += 1;
            continue;
        }
        if page.iter().all(|b| *b == 0) {
            // Never written. Not an error, and not a log page either.
            pos += page_size;
            page_index += 1;
            continue;
        }
        if magic != PAGE_MAGIC {
            out.pages_rejected += 1;
            pos += page_size;
            page_index += 1;
            continue;
        }
        let mut buf = page.to_vec();
        if !apply_fixup(&mut buf, sector_size) {
            out.pages_rejected += 1;
            pos += page_size;
            page_index += 1;
            continue;
        }
        out.pages += 1;
        let next_record = u16le(&buf, 0x18).unwrap_or(0) as usize;
        let limit = if next_record > rec_hdr_len && next_record <= page_size {
            next_record
        } else {
            page_size
        };
        let mut at = rec_hdr_len;
        while at + RECORD_HEADER_LEN <= limit {
            let this_lsn = match u64le(&buf, at) {
                Some(v) => v,
                None => break,
            };
            if this_lsn == 0 {
                break;
            }
            let data_len = u32le(&buf, at + 0x18).unwrap_or(0) as usize;
            let data_at = at + RECORD_HEADER_LEN;
            if data_at + data_len > limit || data_len > page_size {
                out.records_rejected += 1;
                break;
            }
            out.records.push(RawRecord {
                page: page_index,
                offset_in_page: at as u32,
                this_lsn,
                prev_lsn: u64le(&buf, at + 0x08).unwrap_or(0),
                undo_next_lsn: u64le(&buf, at + 0x10).unwrap_or(0),
                client_seq: u16le(&buf, at + 0x1C).unwrap_or(0),
                client_idx: u16le(&buf, at + 0x1E).unwrap_or(0),
                record_type: u32le(&buf, at + 0x20).unwrap_or(0),
                transaction_id: u32le(&buf, at + 0x24).unwrap_or(0),
                flags: u16le(&buf, at + 0x28).unwrap_or(0),
                client_data: buf[data_at..data_at + data_len].to_vec(),
            });
            at += align8(RECORD_HEADER_LEN + data_len);
        }
        pos += page_size;
        page_index += 1;
    }
    out.records.sort_by_key(|r| r.this_lsn);
    out
}

/// Read the volume's `$LogFile` and report what it holds.
///
/// The log is read whole unless `cap_bytes` is smaller. Nothing here mutates the
/// image: it is opened read-only like everything else in this engine.
pub fn read(reader: &mut MftReader<'_>, cap_bytes: u64) -> Result<LogFileSummary> {
    let mut summary = LogFileSummary {
        record_in_mft: 2,
        ..LogFileSummary::default()
    };
    let (stream, stream_size, capped) = match read_stream(reader, cap_bytes)? {
        Some(v) => v,
        None => {
            summary.note = Some("$LogFile's $DATA stream could not be read".to_string());
            return Ok(summary);
        }
    };
    summary.stream_size = stream_size;
    summary.bytes_read = stream.len() as u64;
    summary.capped = capped;
    if stream.len() < 1024 {
        summary.note = Some("the log stream is too small to hold a restart page".to_string());
        return Ok(summary);
    }

    let sector_size = reader.boot.bytes_per_sector as usize;
    let parsed = parse(&stream, sector_size);
    if parsed.page_size == 0 {
        summary.note =
            Some("no restart page validated: the log is empty, or its pages are torn".to_string());
        return Ok(summary);
    }
    summary.version = Some(format!("{}.{}", parsed.version_major, parsed.version_minor));
    summary.page_size = parsed.page_size;
    summary.system_page_size = parsed.system_page_size;
    summary.restart_page_offset = parsed.restart_page_offset;
    summary.current_lsn = Some(parsed.area.current_lsn);
    summary.clients = parsed.area.clients.iter().map(|c| c.name.clone()).collect();
    summary.client_oldest_lsn = parsed.area.clients.iter().map(|c| c.oldest_lsn).collect();
    summary.client_restart_lsn = parsed.area.clients.iter().map(|c| c.restart_lsn).collect();
    summary.pages = parsed.pages;
    summary.pages_rejected = parsed.pages_rejected;
    summary.records = parsed.records.len() as u64;
    summary.records_rejected = parsed.records_rejected;

    for rec in &parsed.records {
        summary.first_lsn = Some(match summary.first_lsn {
            Some(v) => v.min(rec.this_lsn),
            None => rec.this_lsn,
        });
        summary.last_lsn = Some(match summary.last_lsn {
            Some(v) => v.max(rec.this_lsn),
            None => rec.this_lsn,
        });
        if summary.sample.len() >= 64 {
            continue;
        }
        let client_name = parsed
            .area
            .clients
            .get(rec.client_idx as usize)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        let decoded = replay::decode_client_header(&rec.client_data);
        let cluster_bits = reader.boot.cluster_size.trailing_zeros();
        let record_bits = reader.boot.mft_record_size.trailing_zeros();
        let target = decoded
            .as_ref()
            .and_then(|h| h.target(cluster_bits, record_bits));
        let head_len = rec.client_data.len().min(16);
        summary.sample.push(LogRecord {
            lsn: rec.this_lsn,
            previous_lsn: rec.prev_lsn,
            undo_next_lsn: rec.undo_next_lsn,
            record_type: rec.record_type,
            client_id: rec.client_idx,
            client_name: client_name.clone(),
            transaction_id: rec.transaction_id,
            client_data_length: rec.client_data.len() as u32,
            target_record: target.map(|(r, _)| r),
            target_offset: target.map(|(_, o)| o),
            redo_op: decoded.as_ref().map(|h| replay::op_name(h.redo_op)),
            undo_op: decoded.as_ref().map(|h| replay::op_name(h.undo_op)),
            payload_head: hex::encode(&rec.client_data[..head_len]),
        });
    }
    if summary.records == 0 {
        summary.note = Some("pages validated but no log record did".to_string());
    }
    Ok(summary)
}

/// Read `$LogFile`'s `$DATA` stream through its runlist.
///
/// Returns the bytes, the stream's declared size, and whether the cap cut it
/// short. `None` means the stream is not there in a shape this reader can use,
/// with the reason left in the summary by the caller.
pub(crate) fn read_stream(
    reader: &mut MftReader<'_>,
    cap_bytes: u64,
) -> Result<Option<(Vec<u8>, u64, bool)>> {
    let record = match reader.record(2)? {
        Some(r) => r,
        None => return Ok(None),
    };
    let data = match record.data() {
        Some(a) if a.non_resident => a.clone(),
        _ => return Ok(None),
    };
    let want = if cap_bytes == 0 {
        data.data_size
    } else {
        data.data_size.min(cap_bytes)
    };
    let capped = want < data.data_size;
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
    Ok(Some((stream, data.data_size, capped)))
}
