#![no_main]
//! Attribute parsing: every byte string must produce a list plus a reason, or a
//! list and no reason. Never a panic, and never an attribute whose fields were
//! read from outside its own declared length.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    // The first two bytes choose where the walk starts, so the fuzzer reaches
    // both "first attribute at 0x38" and every misaligned offset.
    let first = u16::from_le_bytes([data[0], data[1]]) as usize % data.len();
    let used = data.len();
    let _ = jx_forensics_core::ntfs::parse_attributes(&data[2..], first.min(used - 2), used - 2);
});
