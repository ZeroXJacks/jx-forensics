#![no_main]
//! Mapping-pairs decoding: field widths, sign extension, LCN accumulation.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(runs) = jx_forensics_core::ntfs::decode_runs(data, 0, data.len()) {
        // A decoded runlist must also survive the volume check.
        let _ = jx_forensics_core::ntfs::validate_runs(&runs, 1 << 20);
    }
});
