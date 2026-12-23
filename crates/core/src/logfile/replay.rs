//! Applying a `$LogFile`'s records, in memory.
//!
//! Replay is the step that makes a log evidence about record *content* rather
//! than a list of events. NTFS writes metadata changes to the log before it
//! writes them to the volume, so at any moment the log can hold a newer state
//! of an MFT record than the record itself does. Applying a record's redo data
//! brings that record forward; applying its undo data puts the record back the
//! way it was before the change, which is what a deletion looks like from the
//! other side.
//!
//! The rules this module keeps:
//!
//! * **In memory only.** [`Replay::view`] is a map of record number to record
//!   bytes. Nothing is written to the image, and nothing here can write to it:
//!   the engine's `Image` has no write method.
//! * **All or nothing.** A replay that cannot account for every record it needs
//!   refuses. A missing link in the client's LSN chain, a torn page, an
//!   operation this module does not implement, a target record that does not
//!   hold what the log says it holds: each of those refuses the whole replay
//!   with the reason, because a half-applied log is a plausible volume that
//!   never existed.
//! * **Only operations with exact semantics.** A record's payload is applied
//!   only for operations whose effect on an MFT record is defined byte for byte
//!   by the format. Everything else is refused by name rather than approximated.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{parse, read_stream, RawRecord, CLIENT_HEADER_LEN};
use crate::error::Result;
use crate::mft::MftReader;
use crate::ntfs;

/// `NTFS_LOG_OPERATION` values this module knows by name.
pub fn op_name(op: u16) -> String {
    let name = match op {
        0x00 => "Noop",
        0x01 => "CompensationLogRecord",
        0x02 => "InitializeFileRecordSegment",
        0x03 => "DeallocateFileRecordSegment",
        0x04 => "WriteEndOfFileRecordSegment",
        0x05 => "CreateAttribute",
        0x06 => "DeleteAttribute",
        0x07 => "UpdateResidentValue",
        0x08 => "UpdateNonresidentValue",
        0x09 => "UpdateMappingPairs",
        0x0A => "DeleteDirtyClusters",
        0x0B => "SetNewAttributeSizes",
        0x0C => "AddIndexEntryRoot",
        0x0D => "DeleteIndexEntryRoot",
        0x0E => "AddIndexEntryAllocation",
        0x0F => "DeleteIndexEntryAllocation",
        0x10 => "WriteEndOfIndexBuffer",
        0x11 => "SetIndexEntryVcnRoot",
        0x12 => "SetIndexEntryVcnAllocation",
        0x13 => "UpdateFileNameRoot",
        0x14 => "UpdateFileNameAllocation",
        0x15 => "SetBitsInNonresidentBitMap",
        0x16 => "ClearBitsInNonresidentBitMap",
        0x17 => "HotFix",
        0x18 => "EndTopLevelAction",
        0x19 => "PrepareTransaction",
        0x1A => "CommitTransaction",
        0x1B => "ForgetTransaction",
        0x1C => "OpenNonresidentAttribute",
        0x1D => "OpenAttributeTableDump",
        0x1E => "AttributeNamesDump",
        0x1F => "DirtyPageTableDump",
        0x20 => "TransactionTableDump",
        0x21 => "UpdateRecordDataRoot",
        0x22 => "UpdateRecordDataAllocation",
        0x23 => "UpdateRelativeDataInIndex",
        0x24 => "UpdateRelativeDataInIndex2",
        0x25 => "ZeroEndOfFileRecord",
        _ => return format!("unknown({op:#x})"),
    };
    name.to_string()
}

/// The operations this replay applies, and no others.
fn op_is_implemented(op: u16) -> bool {
    matches!(
        op,
        0x00 // Noop
            | 0x01 // CompensationLogRecord
            | 0x02 // InitializeFileRecordSegment
            | 0x03 // DeallocateFileRecordSegment
            | 0x05 // CreateAttribute
            | 0x06 // DeleteAttribute
            | 0x25 // ZeroEndOfFileRecord
    )
}

/// Which way the log is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayMode {
    /// Apply each record's redo data: the state the log says the volume should
    /// be in. This is the direction a crash needs.
    Redo,
    /// Apply each record's undo data, newest first: the state the volume was in
    /// before those changes. This is the direction a deletion needs.
    Undo,
}

impl ReplayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayMode::Redo => "redo",
            ReplayMode::Undo => "undo",
        }
    }
}

/// The `LOG_REC_HDR` an `$MFT` client record's payload opens with.
#[derive(Debug, Clone, Copy)]
pub struct ClientHeader {
    pub redo_op: u16,
    pub undo_op: u16,
    pub redo_off: u16,
    pub redo_len: u16,
    pub undo_off: u16,
    pub undo_len: u16,
    pub target_attr: u16,
    pub lcns_follow: u16,
    pub record_off: u16,
    pub attr_off: u16,
    pub cluster_off: u16,
    pub target_vcn: u64,
}

impl ClientHeader {
    /// The MFT record this change applies to, and the offset of the change
    /// inside it.
    ///
    /// The record is addressed the way the format addresses it: a virtual byte
    /// offset of `target_vcn` clusters plus `cluster_off` sectors, shifted down
    /// by the record size. `record_off` is then the byte offset of the change
    /// inside that record.
    pub fn target(&self, cluster_bits: u32, record_bits: u32) -> Option<(u32, u16)> {
        let vbo = (self.target_vcn << cluster_bits) + ((self.cluster_off as u64) << 9);
        let record = vbo >> record_bits;
        if record > u32::MAX as u64 {
            return None;
        }
        Some((record as u32, self.record_off))
    }
}

/// Decode the client header of an `$MFT` client record's payload.
pub(crate) fn decode_client_header(data: &[u8]) -> Option<ClientHeader> {
    if data.len() < CLIENT_HEADER_LEN {
        return None;
    }
    let u16_at = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
    let mut vcn = [0u8; 8];
    vcn.copy_from_slice(&data[0x18..0x20]);
    Some(ClientHeader {
        redo_op: u16_at(0x00),
        undo_op: u16_at(0x02),
        redo_off: u16_at(0x04),
        redo_len: u16_at(0x06),
        undo_off: u16_at(0x08),
        undo_len: u16_at(0x0A),
        target_attr: u16_at(0x0C),
        lcns_follow: u16_at(0x0E),
        record_off: u16_at(0x10),
        attr_off: u16_at(0x12),
        cluster_off: u16_at(0x14),
        target_vcn: u64::from_le_bytes(vcn),
    })
}

/// One applied change, kept for the report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedChange {
    /// The MFT record the change was applied to.
    pub mft_record: u32,
    /// The log record's LSN.
    pub lsn: u64,
    /// The operation, by name.
    pub operation: String,
    /// Byte offset inside the record.
    pub offset: u16,
    /// Bytes written.
    pub bytes: u16,
    /// Whether the record is in use after the change.
    pub in_use_after: bool,
    /// The record's primary name after the change, when it has one.
    pub name_after: Option<String>,
}

/// What the replay did, or why it did not happen.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub mode: Option<String>,
    /// Why the replay refused. When this is set, nothing was applied.
    pub refused: Option<String>,
    /// Log records the log held, all clients.
    pub log_records: u64,
    /// Log records written by the `$MFT` client.
    pub mft_records: u64,
    /// `$MFT` records that were at or below the client's restart LSN, so the
    /// volume already has them.
    pub already_on_volume: u64,
    /// Changes applied.
    pub applied: u64,
    /// Distinct MFT records changed.
    pub mft_records_touched: u32,
    pub first_lsn: Option<u64>,
    pub last_lsn: Option<u64>,
    /// The LSN the `$MFT` client can restart from.
    pub restart_lsn: Option<u64>,
    /// The restart area's current LSN.
    pub current_lsn: Option<u64>,
    /// A sample of the changes, in the order they were applied.
    pub changes: Vec<AppliedChange>,
    pub notes: Vec<String>,
}

/// A replay that happened: the summary and the record bytes it produced.
#[derive(Debug, Clone)]
pub struct Replay {
    pub summary: ReplaySummary,
    /// Record number to the record's bytes after replay, protected by its
    /// update sequence array exactly as the volume stores them.
    pub view: BTreeMap<u32, Vec<u8>>,
    /// Every change that was applied, by record number. The last change to a
    /// record is the one that decided its bytes.
    pub evidence: BTreeMap<u32, AppliedChange>,
}

/// The result of asking for a replay.
#[derive(Debug, Clone)]
pub enum ReplayOutcome {
    Applied(Replay),
    Refused(Replay),
}

impl ReplayOutcome {
    pub fn summary(&self) -> &ReplaySummary {
        match self {
            ReplayOutcome::Applied(r) | ReplayOutcome::Refused(r) => &r.summary,
        }
    }

    pub fn view(&self) -> Option<&BTreeMap<u32, Vec<u8>>> {
        match self {
            ReplayOutcome::Applied(r) => Some(&r.view),
            ReplayOutcome::Refused(_) => None,
        }
    }
}

fn refused(mode: ReplayMode, reason: String) -> ReplayOutcome {
    let mut summary = ReplaySummary {
        mode: Some(mode.as_str().to_string()),
        ..ReplaySummary::default()
    };
    summary.refused = Some(reason);
    ReplayOutcome::Refused(Replay {
        summary,
        view: BTreeMap::new(),
        evidence: BTreeMap::new(),
    })
}

/// Re-apply the update sequence array to a record whose bytes were patched.
///
/// A record on disk stores the last two bytes of each sector in the array and
/// the update sequence number in their place. The bytes a log record carries
/// are the real ones, so after patching the array has to be rebuilt from them.
fn protect_record(rec: &mut [u8], sector_size: usize) -> bool {
    if rec.len() < 8 {
        return false;
    }
    let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    if usa_count < 2 || usa_off + usa_count * 2 > rec.len() {
        return false;
    }
    let usn = [rec[usa_off], rec[usa_off + 1]];
    for i in 1..usa_count {
        let pos = i * sector_size;
        if pos < 2 || pos > rec.len() {
            return false;
        }
        let tail = [rec[pos - 2], rec[pos - 1]];
        rec[usa_off + i * 2] = tail[0];
        rec[usa_off + i * 2 + 1] = tail[1];
        rec[pos - 2] = usn[0];
        rec[pos - 1] = usn[1];
    }
    true
}

fn record_used(rec: &[u8]) -> usize {
    u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]) as usize
}

fn set_record_used(rec: &mut [u8], used: usize) {
    rec[0x18..0x1C].copy_from_slice(&(used as u32).to_le_bytes());
}

/// Apply one log record's payload to one record's bytes.
///
/// Returns the number of bytes the operation wrote, and whether it changed the
/// record's in-use flag. Every operation is bounds-checked against the record
/// before anything is written.
fn apply_operation(
    rec: &mut [u8],
    header: &ClientHeader,
    op: u16,
    data: &[u8],
    record_off: usize,
) -> std::result::Result<(u16, bool), String> {
    let record_size = rec.len();
    match op {
        // Nothing to do: a marker, a no-op, or a compensation for a change that
        // was itself undone.
        0x00 | 0x01 => Ok((0, false)),
        // A whole record image, or the record's first bytes.
        0x02 => {
            if record_off + data.len() > record_size {
                return Err(format!(
                    "a {}-byte change at {record_off:#x} runs past the {record_size}-byte record",
                    data.len()
                ));
            }
            rec[record_off..record_off + data.len()].copy_from_slice(data);
            Ok((data.len() as u16, false))
        }
        // Zeroing the tail of a record, which is how a record is emptied.
        0x25 => {
            let len = header.redo_len.max(header.undo_len) as usize;
            if record_off + len > record_size {
                return Err(format!(
                    "a {len}-byte zeroing at {record_off:#x} runs past the record"
                ));
            }
            for b in rec[record_off..record_off + len].iter_mut() {
                *b = 0;
            }
            Ok((len as u16, false))
        }
        // Freeing a record: the in-use flag goes and the sequence number moves,
        // which is what makes the record's old identity unavailable on disk.
        0x03 => {
            let flags = u16::from_le_bytes([rec[0x16], rec[0x17]]);
            rec[0x16..0x18].copy_from_slice(&(flags & !1u16).to_le_bytes());
            let seq = u16::from_le_bytes([rec[0x10], rec[0x11]]);
            rec[0x10..0x12].copy_from_slice(&seq.wrapping_add(1).to_le_bytes());
            Ok((4, true))
        }
        // Inserting an attribute: the payload is the attribute itself, and the
        // record's attribute area moves up by its size.
        0x05 => {
            if data.len() < 0x18 {
                return Err("a CreateAttribute payload is shorter than an attribute header".into());
            }
            let asize = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
            if asize < 0x18 || asize % 8 != 0 || asize > data.len() {
                return Err(format!(
                    "a CreateAttribute payload declares an impossible attribute size ({asize})"
                ));
            }
            let used = record_used(rec);
            if used > record_size || record_off > used || record_size - used < asize {
                return Err("a CreateAttribute payload does not fit in the record".into());
            }
            let tail = rec[record_off..used].to_vec();
            rec[record_off + asize..used + asize].copy_from_slice(&tail);
            rec[record_off..record_off + asize].copy_from_slice(&data[..asize]);
            set_record_used(rec, used + asize);
            Ok((asize as u16, false))
        }
        // Removing an attribute: its size comes from the record itself, and the
        // attribute area below it moves down.
        0x06 => {
            let used = record_used(rec);
            if record_off + 0x18 > used || used > record_size {
                return Err(format!(
                    "a DeleteAttribute offset {record_off:#x} is not inside the record's attributes"
                ));
            }
            let asize = u32::from_le_bytes([
                rec[record_off + 4],
                rec[record_off + 5],
                rec[record_off + 6],
                rec[record_off + 7],
            ]) as usize;
            if asize < 0x18 || asize > used - record_off {
                return Err(format!(
                    "a DeleteAttribute at {record_off:#x} declares a size that runs past the record"
                ));
            }
            rec.copy_within(record_off + asize..used, record_off);
            set_record_used(rec, used - asize);
            Ok((asize as u16, false))
        }
        other => Err(format!(
            "operation {} is not implemented by this replay",
            op_name(other)
        )),
    }
}

/// Replay the volume's `$LogFile` in memory.
///
/// `cap_bytes` bounds how much of the log is read; a log larger than the cap is
/// refused rather than partly applied, because the records beyond the cap are
/// the oldest ones and the chain would not be complete.
pub fn run(reader: &mut MftReader<'_>, mode: ReplayMode, cap_bytes: u64) -> Result<ReplayOutcome> {
    let (stream, _stream_size, capped) = match read_stream(reader, cap_bytes)? {
        Some(v) => v,
        None => {
            // Say why the stream is not there: a record whose own attribute walk
            // stopped early reads as "no $DATA", and the reason is the useful part.
            let reason = match reader.record(2)? {
                Some(rec) => match rec.parse_error.as_ref() {
                    Some(err) => {
                        format!("$LogFile has no readable non-resident $DATA stream: {err}")
                    }
                    None => "$LogFile has no non-resident $DATA stream to read".to_string(),
                },
                None => "$LogFile record 2 is not in the table".to_string(),
            };
            return Ok(refused(mode, reason));
        }
    };
    if capped {
        return Ok(refused(
            mode,
            format!(
                "the log is larger than the {cap_bytes}-byte read cap, so its oldest records are \
                 not in hand and the chain cannot be checked"
            ),
        ));
    }
    let sector_size = reader.boot.bytes_per_sector as usize;
    let record_size = reader.boot.mft_record_size;
    let record_bits = record_size.trailing_zeros();
    let cluster_bits = reader.boot.cluster_size.trailing_zeros();
    let parsed = parse(&stream, sector_size);

    if parsed.page_size == 0 {
        return Ok(refused(
            mode,
            "no restart page validated: the log is empty, or its pages are torn".to_string(),
        ));
    }
    if parsed.pages_rejected > 0 {
        return Ok(refused(
            mode,
            format!(
                "{} page(s) of the log did not validate, so the ring has a hole this replay \
                 cannot account for",
                parsed.pages_rejected
            ),
        ));
    }
    let client_index = match parsed.area.client_index("$MFT") {
        Some(i) => i,
        None => {
            return Ok(refused(
                mode,
                "the restart area names no $MFT client, so the log has no MFT records".to_string(),
            ))
        }
    };
    let client = parsed.area.clients[client_index].clone();

    let mut summary = ReplaySummary {
        mode: Some(mode.as_str().to_string()),
        log_records: parsed.records.len() as u64,
        restart_lsn: Some(client.restart_lsn),
        current_lsn: Some(parsed.area.current_lsn),
        ..ReplaySummary::default()
    };
    for rec in &parsed.records {
        summary.first_lsn = Some(match summary.first_lsn {
            Some(v) => v.min(rec.this_lsn),
            None => rec.this_lsn,
        });
        summary.last_lsn = Some(match summary.last_lsn {
            Some(v) => v.max(rec.this_lsn),
            None => rec.this_lsn,
        });
    }

    let mut mft: Vec<&RawRecord> = parsed
        .records
        .iter()
        .filter(|r| r.client_idx as usize == client_index)
        .collect();
    summary.mft_records = mft.len() as u64;
    mft.sort_by_key(|r| r.this_lsn);

    if mft.is_empty() {
        summary
            .notes
            .push("the log holds no $MFT records, so there is nothing to replay".to_string());
        return Ok(ReplayOutcome::Applied(Replay {
            summary,
            view: BTreeMap::new(),
            evidence: BTreeMap::new(),
        }));
    }

    // Records at or below the client's restart LSN are already on the volume.
    let pending: Vec<&RawRecord> = mft
        .iter()
        .copied()
        .filter(|r| r.this_lsn > client.restart_lsn)
        .collect();
    summary.already_on_volume = mft.len() as u64 - pending.len() as u64;

    if pending.is_empty() {
        summary.notes.push(format!(
            "every $MFT record in the log is at or below the restart LSN {:#x}, so the volume \
             already holds them",
            client.restart_lsn
        ));
        return Ok(ReplayOutcome::Applied(Replay {
            summary,
            view: BTreeMap::new(),
            evidence: BTreeMap::new(),
        }));
    }

    // The chain has to be complete from the restart LSN to the last record.
    let oldest = pending[0];
    if oldest.prev_lsn != client.restart_lsn && client.restart_lsn != 0 {
        return Ok(refused(
            mode,
            format!(
                "the log wrapped past the $MFT restart LSN {:#x}: the record that follows it \
                 ({:#x}) points back at {:#x}, so records this replay needs are gone",
                client.restart_lsn, oldest.this_lsn, oldest.prev_lsn
            ),
        ));
    }

    let mut ordered: Vec<&RawRecord> = pending.clone();
    if mode == ReplayMode::Undo {
        ordered.reverse();
    }
    for pair in ordered.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let ok = match mode {
            ReplayMode::Redo => b.prev_lsn == a.this_lsn,
            ReplayMode::Undo => a.prev_lsn == b.this_lsn,
        };
        if !ok {
            return Ok(refused(
                mode,
                format!(
                    "the $MFT client's LSN chain is broken between {:#x} and {:#x}",
                    a.this_lsn, b.this_lsn
                ),
            ));
        }
    }

    let mut view: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut evidence: BTreeMap<u32, AppliedChange> = BTreeMap::new();
    for raw in ordered {
        let header = match decode_client_header(&raw.client_data) {
            Some(h) => h,
            None => {
                return Ok(refused(
                    mode,
                    format!(
                        "the $MFT record at LSN {:#x} is shorter than the client header",
                        raw.this_lsn
                    ),
                ))
            }
        };
        let (op, data_off, data_len) = match mode {
            ReplayMode::Redo => (
                header.redo_op,
                header.redo_off as usize,
                header.redo_len as usize,
            ),
            ReplayMode::Undo => (
                header.undo_op,
                header.undo_off as usize,
                header.undo_len as usize,
            ),
        };
        if !op_is_implemented(op) {
            return Ok(refused(
                mode,
                format!(
                    "the $MFT record at LSN {:#x} carries operation {}, which this replay does \
                     not implement; applying the rest would produce a volume state that never \
                     existed",
                    raw.this_lsn,
                    op_name(op)
                ),
            ));
        }
        let data: &[u8] = if op == 0x00 || op == 0x01 || op == 0x03 || op == 0x25 {
            // These take their length from the record, not from the payload.
            &[]
        } else {
            if data_len == 0 {
                return Ok(refused(
                    mode,
                    format!(
                        "the $MFT record at LSN {:#x} declares a {} with no data",
                        raw.this_lsn,
                        op_name(op)
                    ),
                ));
            }
            if data_off + data_len > raw.client_data.len() {
                return Ok(refused(
                    mode,
                    format!(
                        "the $MFT record at LSN {:#x} points its payload past the end of the record",
                        raw.this_lsn
                    ),
                ));
            }
            &raw.client_data[data_off..data_off + data_len]
        };

        let (record_no, record_off) = match header.target(cluster_bits, record_bits) {
            Some(v) => (v.0, v.1 as usize),
            None => {
                return Ok(refused(
                    mode,
                    format!("the $MFT record at LSN {:#x} names no target", raw.this_lsn),
                ))
            }
        };
        if record_no >= reader.record_count {
            return Ok(refused(
                mode,
                format!(
                    "the $MFT record at LSN {:#x} targets record {record_no}, past the end of \
                     $MFT ({})",
                    raw.this_lsn, reader.record_count
                ),
            ));
        }
        let mut bytes = match view.get(&record_no) {
            Some(b) => b.clone(),
            None => match reader.record_raw(record_no)? {
                Some(b) => b,
                None => {
                    return Ok(refused(
                        mode,
                        format!(
                            "record {record_no}, which the log at LSN {:#x} changes, is not in \
                             $MFT",
                            raw.this_lsn
                        ),
                    ))
                }
            },
        };
        if bytes.len() != record_size as usize || &bytes[0..4] != b"FILE" {
            return Ok(refused(
                mode,
                format!(
                    "record {record_no} does not hold an MFT record before the change at LSN \
                     {:#x}, so the log does not describe this volume",
                    raw.this_lsn
                ),
            ));
        }
        let (written, _) = match apply_operation(&mut bytes, &header, op, data, record_off) {
            Ok(v) => v,
            Err(reason) => {
                return Ok(refused(
                    mode,
                    format!(
                        "the change at LSN {:#x} to record {record_no} cannot be applied: {reason}",
                        raw.this_lsn
                    ),
                ))
            }
        };
        if !protect_record(&mut bytes, sector_size) {
            return Ok(refused(
                mode,
                format!(
                    "record {record_no} has no usable update sequence array after the change at \
                     LSN {:#x}",
                    raw.this_lsn
                ),
            ));
        }
        let parsed_record = ntfs::parse_record(&bytes, record_no, sector_size)?;
        if parsed_record.torn {
            return Ok(refused(
                mode,
                format!(
                    "record {record_no} does not parse after the change at LSN {:#x}",
                    raw.this_lsn
                ),
            ));
        }
        summary.applied += 1;
        let change = AppliedChange {
            mft_record: record_no,
            lsn: raw.this_lsn,
            operation: op_name(op),
            offset: record_off as u16,
            bytes: written,
            in_use_after: parsed_record.in_use,
            name_after: parsed_record.primary_name().map(|f| f.name.clone()),
        };
        if summary.changes.len() < 64 {
            summary.changes.push(change.clone());
        }
        evidence.insert(record_no, change);
        view.insert(record_no, bytes);
    }
    summary.mft_records_touched = view.len() as u32;
    summary.notes.push(format!(
        "applied {} change(s) to {} MFT record(s) in memory; the image was not touched",
        summary.applied, summary.mft_records_touched
    ));
    Ok(ReplayOutcome::Applied(Replay {
        summary,
        view,
        evidence,
    }))
}
