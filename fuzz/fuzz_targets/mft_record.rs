#![no_main]
//! Whole MFT records, including the update sequence array and the attribute walk.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = jx_forensics_core::ntfs::parse_record(data, 1, 512);
    let _ = jx_forensics_core::ntfs::parse_record(data, 2, 4096);
});
