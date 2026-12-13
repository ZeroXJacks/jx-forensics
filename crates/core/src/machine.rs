//! This computer's machine code.
//!
//! One implementation, and it lives in the engine. The code is what a licence
//! file is bound to, so a second implementation in the interface would be a
//! second thing that can disagree with this one.
//!
//! What the code is: a SHA-256 over a version prefix and the stable machine
//! facts this platform offers, written as `name=value` lines in a fixed order,
//! printed as `UPRO1-` and eight groups of eight uppercase hex digits.
//!
//! What it is not: a secret, and not a hardware identifier. The raw values never
//! leave this module, only the digest, and a digest cannot be turned back into
//! them. The version prefix is hashed first, so a later scheme can hash
//! different inputs without any chance of a code from the old scheme colliding
//! with a new one.
//!
//! A fact that cannot be read is left out of the digest rather than hashed as
//! empty, so a machine that gains a readable DMI UUID later reads as a different
//! machine instead of silently matching an older code.

use sha2::{Digest, Sha256};

/// The prefix on every code: the product, then the scheme version.
pub const PREFIX: &str = "UPRO1";

/// Hashed before anything else, so changing the inputs later cannot produce a
/// code that a machine could also have produced under the old scheme.
const SCHEME: &[u8] = b"jx-forensics/machine-code/v1";

#[derive(Debug, thiserror::Error)]
pub enum MachineCodeError {
    #[error("this system offered no stable machine identity to hash")]
    NoIdentity,
}

/// The machine facts this platform offers, as `(name, value)` pairs in the order
/// they are hashed. Empty on a platform this build has no reader for.
pub fn fingerprint() -> Vec<(&'static str, String)> {
    platform_facts()
}

/// The code for a set of facts. Values are trimmed and lowercased so the same
/// machine reads the same whichever case its sources use, and an empty value is
/// dropped instead of being hashed as blank.
pub fn code_from(parts: &[(&str, String)]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SCHEME);
    hasher.update(b"\n");
    for (name, value) in parts {
        let value = value.trim().to_lowercase();
        if value.is_empty() {
            continue;
        }
        hasher.update(name.as_bytes());
        hasher.update(b"=");
        hasher.update(value.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hex::encode_upper(hasher.finalize());
    let mut code = String::from(PREFIX);
    for chunk in digest.as_bytes().chunks(8) {
        code.push('-');
        code.push_str(std::str::from_utf8(chunk).expect("hex is ascii"));
    }
    code
}

/// This computer's machine code.
pub fn machine_code() -> Result<String, MachineCodeError> {
    let parts = platform_facts();
    if parts.iter().all(|(_, value)| value.trim().is_empty()) {
        return Err(MachineCodeError::NoIdentity);
    }
    Ok(code_from(&parts))
}

#[cfg(target_os = "linux")]
fn platform_facts() -> Vec<(&'static str, String)> {
    let mut facts = Vec::new();
    // The kernel's own id, stable across reboots and unique per install.
    if let Some(value) = read_first(&["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
        facts.push(("machine-id", value));
    }
    // The board's UUID. Absent in most containers and on some virtual machines.
    if let Some(value) = read_first(&["/sys/class/dmi/id/product_uuid"]) {
        facts.push(("product-uuid", value));
    }
    // The filesystem the system booted from, so a machine-id copied from an
    // image onto another disk does not read as the same machine.
    if let Some(value) = root_filesystem_uuid() {
        facts.push(("root-fs-uuid", value));
    }
    facts
}

#[cfg(target_os = "linux")]
fn read_first(paths: &[&str]) -> Option<String> {
    for path in paths {
        if let Ok(text) = std::fs::read_to_string(path) {
            let text = text.trim();
            if !text.is_empty() {
                return Some(text.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn root_filesystem_uuid() -> Option<String> {
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    let device = mounts.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let device = fields.next()?;
        let mount = fields.next()?;
        if mount == "/" && device.starts_with("/dev/") {
            Some(device.to_string())
        } else {
            None
        }
    })?;
    let device = std::fs::canonicalize(&device).ok()?;
    let entries = std::fs::read_dir("/dev/disk/by-uuid").ok()?;
    for entry in entries.flatten() {
        let link = entry.path();
        if let Ok(target) = std::fs::canonicalize(&link) {
            if target == device {
                return entry.file_name().to_str().map(|name| name.to_string());
            }
        }
    }
    None
}

#[cfg(windows)]
fn platform_facts() -> Vec<(&'static str, String)> {
    let mut facts = Vec::new();
    if let Some(value) = windows_identity::machine_guid() {
        facts.push(("machine-guid", value));
    }
    if let Some(value) = windows_identity::system_volume_serial() {
        facts.push(("system-volume-serial", value));
    }
    facts
}

#[cfg(windows)]
mod windows_identity {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid: set when Windows was
    /// installed, and the same for every user on the machine.
    pub(super) fn machine_guid() -> Option<String> {
        let subkey = wide("SOFTWARE\\Microsoft\\Cryptography");
        let name = wide("MachineGuid");
        let mut buffer = [0u16; 128];
        let mut bytes = std::mem::size_of_val(&buffer) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        // The returned size counts the terminating NUL.
        let units = (bytes as usize / 2).saturating_sub(1);
        Some(String::from_utf16_lossy(&buffer[..units.min(buffer.len())]))
    }

    /// The serial number the system volume was formatted with.
    pub(super) fn system_volume_serial() -> Option<String> {
        let root = wide("C:\\");
        let mut serial: u32 = 0;
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        if ok == 0 {
            return None;
        }
        Some(format!("{serial:08x}"))
    }
}

#[cfg(target_os = "macos")]
fn platform_facts() -> Vec<(&'static str, String)> {
    let mut facts = Vec::new();
    // IOPlatformUUID is the Mac's own hardware id; there is no file for it, so
    // it comes from ioreg, which every macOS install ships.
    if let Ok(output) = std::process::Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some((_, rest)) = line.split_once("IOPlatformUUID") {
                let value = rest
                    .trim_start_matches([' ', '=', '"'])
                    .trim_end_matches('"');
                if !value.is_empty() {
                    facts.push(("platform-uuid", value.to_string()));
                    break;
                }
            }
        }
    }
    facts
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn platform_facts() -> Vec<(&'static str, String)> {
    Vec::new()
}
