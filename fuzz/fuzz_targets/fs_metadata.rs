#![no_main]
//! Boot sectors and filesystem probes: an image that claims to be NTFS, FAT or
//! exFAT must be refused or read, never crash the decoder that probed it.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 512 {
        return;
    }
    let _ = jx_forensics_core::ntfs::BootSector::parse(&data[..512]);
    let _ = jx_forensics_core::fat::Boot::probe(&data[..512]);
    let _ = jx_forensics_core::exfat::Boot::probe(&data[..512]);
});
