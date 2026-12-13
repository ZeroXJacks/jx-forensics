//! Machine identity: what a license is bound to.
//!
//! A license names the machine it was activated on, so copying the license file
//! to another computer does not work. Three stable identifiers, all per machine
//! and none per user:
//!
//! * `os_machine_id` — Linux `/etc/machine-id`; Windows `MachineGuid`
//! * `dmi_product_uuid` — SMBIOS system UUID
//! * `dmi_board_serial` — mainboard serial number
//!
//! Two must match (all of them when fewer are readable), so an OS reinstall or a
//! mainboard swap keeps a legitimate buyer working while a different computer
//! does not. The license carries a truncated SHA-256 of each identifier, never
//! the identifier itself. The wire format is docs/machine-code-spec.md, and
//! `shared_test_vector` below pins it to the issuer's implementation.
//!
//! The encoding here is the same as `licensing/machine.py`; the fixtures assert
//! that both produce the same code for the same identifiers.
//!
//! Honest limit: this stops the license file being passed around. It does not
//! stop a determined person patching the binary. See `docs/machine-binding.md`.

use std::collections::BTreeMap;
use std::fmt;
#[cfg(windows)]
use std::process::Command;

use sha2::{Digest, Sha256};

/// Fingerprint algorithm name, carried inside the license.
pub const MACHINE_ALGO: &str = "fp1";
/// Prefix of the machine code the app shows the buyer.
pub const CODE_PREFIX: &str = "UPRO1";
/// Machine-code encoding version.
pub const CODE_VERSION: u8 = 1;
/// Components in their fixed order; the order is part of the code encoding.
/// New components are appended, never inserted, so old codes keep parsing.
pub const COMPONENTS: [&str; 4] = [
    "os_machine_id",
    "dmi_product_uuid",
    "dmi_board_serial",
    "system_volume_id",
];
/// Components grouped into independent hardware facts. A fact matches only when
/// every component of it that the licence names is present and equal now. The
/// firmware pair is one fact on purpose: two machines from the same batch really
/// do ship identical SMBIOS values, and counting them separately would let such
/// a copy match two components on its own.
pub const FACTS: [&[&str]; 3] = [
    &["os_machine_id"],
    &["dmi_product_uuid", "dmi_board_serial"],
    &["system_volume_id"],
];

/// Bytes of SHA-256 kept per component.
pub const HASH_BYTES: usize = 8;
/// How many components must match, when that many exist.
pub const DEFAULT_THRESHOLD: usize = 2;

const PLACEHOLDERS: [&str; 18] = [
    "",
    "none",
    "unknown",
    "not specified",
    "not applicable",
    "n/a",
    "na",
    "default string",
    "system serial number",
    "to be filled by o.e.m.",
    "to be filled by oem",
    "o.e.m.",
    "chassis serial number",
    "base board serial number",
    "0",
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "123456789",
];

/// A machine code that could not be read or built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineError(pub String);

impl fmt::Display for MachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MachineError {}

/// The component hashes of one machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Components {
    hashes: BTreeMap<String, String>,
}

impl Components {
    /// The components of this computer, hashed.
    pub fn collect() -> Components {
        let raw = raw_components();
        Components::from_raw(raw.iter().map(|(name, value)| (*name, value.as_str())))
    }

    /// Hash raw identifier values (used by `collect` and by tests).
    pub fn from_raw<'a, I>(pairs: I) -> Components
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut hashes = BTreeMap::new();
        for (name, value) in pairs {
            let normalized = normalize(value);
            if normalized.is_empty() || !COMPONENTS.contains(&name) {
                continue;
            }
            hashes.insert(name.to_string(), hash_component(name, &normalized));
        }
        Components { hashes }
    }

    /// Build directly from component hashes, as read out of a machine code.
    pub fn from_hashes<'a, I>(pairs: I) -> Result<Components, MachineError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut hashes = BTreeMap::new();
        for (name, digest) in pairs {
            if !COMPONENTS.contains(&name) {
                return Err(MachineError(format!("unknown machine component {name:?}")));
            }
            if digest.len() != HASH_BYTES * 2 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(MachineError(format!("component {name:?} is not a hash")));
            }
            hashes.insert(name.to_string(), digest.to_ascii_lowercase());
        }
        if hashes.is_empty() {
            return Err(MachineError("no machine components".to_string()));
        }
        Ok(Components { hashes })
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.hashes.get(name).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.hashes.keys().map(String::as_str)
    }

    /// The facts this set actually names, in FACTS order.
    pub fn facts_present(&self) -> usize {
        FACTS
            .iter()
            .filter(|fact| fact.iter().any(|name| self.hashes.contains_key(*name)))
            .count()
    }

    /// How many facts must match for this set: two, or all if fewer exist.
    pub fn threshold(&self) -> usize {
        DEFAULT_THRESHOLD.min(self.facts_present()).max(1)
    }

    /// The short pasteable code for these components.
    pub fn code(&self) -> Result<String, MachineError> {
        let present: Vec<&str> = COMPONENTS
            .iter()
            .copied()
            .filter(|name| self.hashes.contains_key(*name))
            .collect();
        if present.is_empty() {
            return Err(MachineError(
                "no machine components were readable, so there is no machine code".to_string(),
            ));
        }
        let mut blob = vec![CODE_VERSION, present.len() as u8];
        for name in present {
            let index = COMPONENTS
                .iter()
                .position(|candidate| *candidate == name)
                .expect("component is in COMPONENTS");
            blob.push(index as u8);
            let digest = &self.hashes[name];
            let bytes = decode_hex(digest)
                .ok_or_else(|| MachineError(format!("component {name:?} is not hex")))?;
            blob.extend_from_slice(&bytes);
        }
        let digits: String = blob.iter().map(|byte| format!("{byte:02X}")).collect();
        let groups: Vec<String> = digits
            .as_bytes()
            .chunks(8)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect();
        Ok(format!("{CODE_PREFIX}-{}", groups.join("-")))
    }

    /// Read a machine code back into components.
    pub fn parse_code(text: &str) -> Result<Components, MachineError> {
        let cleaned: String = text
            .trim()
            .to_uppercase()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !cleaned.starts_with(CODE_PREFIX) {
            return Err(MachineError(format!(
                "machine code must start with {CODE_PREFIX}-"
            )));
        }
        let digits: String = cleaned[CODE_PREFIX.len()..]
            .chars()
            .filter(|c| *c != '-')
            .collect();
        let blob = decode_hex(&digits)
            .ok_or_else(|| MachineError("machine code body is not valid hex".to_string()))?;
        if blob.len() < 2 {
            return Err(MachineError("machine code is too short".to_string()));
        }
        if blob[0] != CODE_VERSION {
            return Err(MachineError(format!(
                "machine code version {} is not supported (this build reads {CODE_VERSION})",
                blob[0]
            )));
        }
        let count = blob[1] as usize;
        if count == 0 || count > COMPONENTS.len() {
            return Err(MachineError(format!(
                "machine code claims {count} components"
            )));
        }
        let expected = 2 + count * (1 + HASH_BYTES);
        if blob.len() != expected {
            return Err(MachineError(format!(
                "machine code is {} bytes, {expected} expected for {count} components",
                blob.len()
            )));
        }
        let mut hashes = BTreeMap::new();
        let mut offset = 2;
        for _ in 0..count {
            let index = blob[offset] as usize;
            let name = COMPONENTS
                .get(index)
                .ok_or_else(|| MachineError(format!("machine code names component {index}")))?;
            let digest: String = blob[offset + 1..offset + 1 + HASH_BYTES]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            if hashes.insert(name.to_string(), digest).is_some() {
                return Err(MachineError(format!(
                    "machine code repeats component {name:?}"
                )));
            }
            offset += 1 + HASH_BYTES;
        }
        Ok(Components { hashes })
    }

    /// How many of `other`'s hardware facts this machine satisfies.
    ///
    /// A fact counts only when every component of it that `other` names is
    /// present here and equal. The firmware pair is one fact, so two machines
    /// with identical SMBIOS values cannot satisfy two facts between them.
    pub fn matched(&self, other: &Components) -> usize {
        FACTS
            .iter()
            .filter(|fact| {
                let named: Vec<&&str> = fact
                    .iter()
                    .filter(|name| other.hashes.contains_key(**name))
                    .collect();
                !named.is_empty()
                    && named
                        .iter()
                        .all(|name| self.hashes.get(**name) == other.hashes.get(**name))
            })
            .count()
    }
}

/// Fold a raw identifier to the form that gets hashed.
pub fn normalize(value: &str) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let lowered = collapsed.to_lowercase();
    if PLACEHOLDERS.contains(&lowered.as_str()) {
        String::new()
    } else {
        lowered
    }
}

/// Truncated SHA-256 of one component, matching `licensing/machine.py`.
pub fn hash_component(name: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{MACHINE_ALGO}:{name}:{value}").as_bytes());
    let digest = hasher.finalize();
    digest[..HASH_BYTES]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

/// The raw (unhashed) identifiers this computer exposes.
pub fn raw_components() -> BTreeMap<&'static str, String> {
    let mut raw: BTreeMap<&'static str, String> = BTreeMap::new();
    if cfg!(windows) {
        raw.insert("os_machine_id", windows_machine_guid());
        raw.insert(
            "dmi_product_uuid",
            windows_command("(Get-CimInstance Win32_ComputerSystemProduct).UUID"),
        );
        raw.insert(
            "dmi_board_serial",
            windows_command("(Get-CimInstance Win32_BaseBoard).SerialNumber"),
        );
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        raw.insert(
            "system_volume_id",
            windows_command(&format!(
                "(Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='{drive}'\").VolumeSerialNumber"
            )),
        );
    } else {
        raw.insert(
            "os_machine_id",
            read_first(&["/etc/machine-id", "/var/lib/dbus/machine-id"]),
        );
        raw.insert(
            "dmi_product_uuid",
            read_first(&["/sys/class/dmi/id/product_uuid"]),
        );
        raw.insert(
            "dmi_board_serial",
            read_first(&["/sys/class/dmi/id/board_serial"]),
        );
        raw.insert("system_volume_id", linux_root_volume_uuid());
    }
    raw
}

/// The filesystem UUID of the volume mounted at `/`.
///
/// Matches the major:minor of `/` from `/proc/self/mountinfo` against the
/// devices under `/dev/disk/by-uuid`. Empty when that cannot be resolved
/// (containers, unusual layouts), which only means one component fewer.
#[cfg(not(windows))]
fn linux_root_volume_uuid() -> String {
    use std::os::unix::fs::MetadataExt;

    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut major_minor = String::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() > 4 && fields[4] == "/" && fields[2].contains(':') {
            major_minor = fields[2].to_string();
            break;
        }
    }
    if major_minor.is_empty() {
        return String::new();
    }
    let Ok(entries) = std::fs::read_dir("/dev/disk/by-uuid") else {
        return String::new();
    };
    for entry in entries.flatten() {
        let Ok(metadata) = std::fs::metadata(entry.path()) else {
            continue;
        };
        let device = metadata.rdev();
        let major = ((device >> 8) & 0xfff) | ((device >> 32) & !0xfff);
        let minor = (device & 0xff) | ((device >> 12) & !0xff);
        if format!("{major}:{minor}") == major_minor {
            return entry.file_name().to_string_lossy().into_owned();
        }
    }
    String::new()
}

#[cfg(windows)]
fn linux_root_volume_uuid() -> String {
    String::new()
}

fn read_first(paths: &[&str]) -> String {
    for path in paths {
        if let Ok(bytes) = std::fs::read(path) {
            let text = String::from_utf8_lossy(&bytes).trim().to_string();
            if !text.is_empty() {
                return text;
            }
        }
    }
    String::new()
}

#[cfg(windows)]
fn windows_machine_guid() -> String {
    windows_command(r"reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid")
        .lines()
        .last()
        .and_then(|line| line.split_whitespace().last())
        .unwrap_or_default()
        .to_string()
}

#[cfg(not(windows))]
fn windows_machine_guid() -> String {
    String::new()
}

#[cfg(windows)]
fn windows_command(script: &str) -> String {
    let mut command = Command::new("powershell");
    command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    run_capture(&mut command)
}

#[cfg(not(windows))]
fn windows_command(_script: &str) -> String {
    String::new()
}

#[cfg(windows)]
fn run_capture(command: &mut Command) -> String {
    match command.output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THIS: [(&str, &str); 4] = [
        ("os_machine_id", "8f3c1e2a9b7d4c5e8f1a2b3c4d5e6f70"),
        ("dmi_product_uuid", "4C4C4544-0037-3010-8051-B4C04F4E4E31"),
        ("dmi_board_serial", "PF2AB1C2"),
        ("system_volume_id", "a4f1c2d3-5b6e-4f70-8192-a3b4c5d6e7f8"),
    ];

    #[test]
    fn code_round_trips() {
        let components = Components::from_raw(THIS);
        let code = components.code().expect("code");
        assert!(code.starts_with("UPRO1-"));
        let parsed = Components::parse_code(&code).expect("parse");
        assert_eq!(parsed, components);
        assert_eq!(parsed.threshold(), 2);
    }

    #[test]
    fn code_matches_the_python_fixture() {
        // fixtures/expected.json is generated by fixtures/make_fixtures.py; the
        // fixture test asserts the same strings, so a drift between the two
        // implementations fails the build.
        let components = Components::from_raw(THIS);
        assert_eq!(
            components.code().unwrap(),
            "UPRO1-01040098-692EBC06-D5B16D01-E806271E-E23163EA-024AAAD0-3521371C-DA0309DE-D9F6610D-FFE3"
        );
    }

    #[test]
    fn placeholder_values_are_not_identity() {
        let components = Components::from_raw([
            ("os_machine_id", "  8F3C1E2A9B7D4C5E8F1A2B3C4D5E6F70 "),
            ("dmi_product_uuid", "To be filled by O.E.M."),
            ("dmi_board_serial", "0"),
        ]);
        assert_eq!(components.len(), 1);
        assert!(components.get("dmi_product_uuid").is_none());
        assert_eq!(components.threshold(), 1);
    }

    #[test]
    fn a_reinstalled_os_still_matches_two_facts() {
        let mine = Components::from_raw(THIS);
        let reinstalled = Components::from_raw([
            ("os_machine_id", "b1a2c3d4e5f60718293a4b5c6d7e8f90"),
            ("dmi_product_uuid", "4C4C4544-0037-3010-8051-B4C04F4E4E31"),
            ("dmi_board_serial", "PF2AB1C2"),
            ("system_volume_id", "a4f1c2d3-5b6e-4f70-8192-a3b4c5d6e7f8"),
        ]);
        assert_eq!(mine.matched(&reinstalled), 2);
    }

    /// The four cases the matching rule exists for. Each one is a test in the
    /// issuer too: tests/test_machine.py, class FactMatching.
    #[test]
    fn a_reformatted_system_volume_keeps_the_licence_working() {
        let mine = Components::from_raw(THIS);
        let reformatted = Components::from_raw([
            ("os_machine_id", "8f3c1e2a9b7d4c5e8f1a2b3c4d5e6f70"),
            ("dmi_product_uuid", "4C4C4544-0037-3010-8051-B4C04F4E4E31"),
            ("dmi_board_serial", "PF2AB1C2"),
            ("system_volume_id", "ffff1111-2222-4333-8444-555566667777"),
        ]);
        assert_eq!(mine.matched(&reformatted), 2);
        assert!(mine.matched(&reformatted) >= mine.threshold());
    }

    #[test]
    fn a_replaced_mainboard_keeps_the_licence_working() {
        let mine = Components::from_raw(THIS);
        let new_board = Components::from_raw([
            ("os_machine_id", "8f3c1e2a9b7d4c5e8f1a2b3c4d5e6f70"),
            ("dmi_product_uuid", "4C4C4544-0037-3010-8051-B4C04F4E4E99"),
            ("dmi_board_serial", "PF2AB1C3"),
            ("system_volume_id", "a4f1c2d3-5b6e-4f70-8192-a3b4c5d6e7f8"),
        ]);
        assert_eq!(mine.matched(&new_board), 2);
        assert!(mine.matched(&new_board) >= mine.threshold());
    }

    #[test]
    fn a_batch_sibling_with_the_same_firmware_is_refused() {
        let mine = Components::from_raw(THIS);
        let sibling = Components::from_raw([
            ("os_machine_id", "5e6f708192a3b4c5d6e7f8091a2b3c4d"),
            ("dmi_product_uuid", "4C4C4544-0037-3010-8051-B4C04F4E4E31"),
            ("dmi_board_serial", "PF2AB1C2"),
            ("system_volume_id", "c6f3e4d5-7d80-4192-a3b4-c5d6e7f80912"),
        ]);
        // identical firmware is one fact, not two
        assert_eq!(mine.matched(&sibling), 1);
        assert!(mine.matched(&sibling) < mine.threshold());
    }

    #[test]
    fn an_unrelated_machine_matches_nothing() {
        let mine = Components::from_raw(THIS);
        let unrelated = Components::from_raw([
            ("os_machine_id", "0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f6"),
            ("dmi_product_uuid", "03000200-0400-0500-0006-000700080009"),
            ("dmi_board_serial", "CZC1234XYZ"),
            ("system_volume_id", "b5e2d3c4-6c7f-4081-92a3-b4c5d6e7f809"),
        ]);
        assert_eq!(mine.matched(&unrelated), 0);
    }

    #[test]
    fn malformed_codes_are_refused() {
        assert!(Components::parse_code("").is_err());
        assert!(Components::parse_code("UPRO1").is_err());
        assert!(Components::parse_code("XXXX-0101").is_err());
        assert!(Components::parse_code("UPRO1-ZZZZ").is_err());
        // right prefix, wrong length for the declared count
        assert!(Components::parse_code("UPRO1-0103AABB").is_err());
    }
    /// The vector the issuer must reproduce byte for byte.
    ///
    /// Same values and same expected strings as tests/test_machine.py and
    /// docs/machine-code-spec.md. If they disagree, the app and the issuer
    /// produce different codes for the same machine.
    #[test]
    fn shared_test_vector() {
        let raw = [
            ("os_machine_id", "0123456789abcdef0123456789abcdef"),
            ("dmi_product_uuid", "4C4C4544-0038-3110-8043-B4C04F4A4E32"),
            ("dmi_board_serial", "PF2XK3J7"),
            ("system_volume_id", "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"),
        ];
        let four = Components::from_raw(raw);
        assert_eq!(four.len(), 4);
        assert_eq!(
            four.code().unwrap(),
            "UPRO1-010400D7-8A772157-37DCE201-9A0B9AE2-67D51B56-0277EEAA-A2563332-E803309E-35FC47F3-CB28"
        );

        let three = Components::from_raw(raw[..3].to_vec());
        assert_eq!(
            three.code().unwrap(),
            "UPRO1-010300D7-8A772157-37DCE201-9A0B9AE2-67D51B56-0277EEAA-A2563332-E8"
        );

        // a new OS install on a reformatted volume: only the firmware fact
        // survives, which is one fact of three, so this needs a re-issue
        let mut after = raw;
        after[0].1 = "ffffffffffffffffffffffffffffffff";
        after[3].1 = "99999999-8888-7777-6666-555544443333";
        let after = Components::from_raw(after);
        assert_eq!(four.matched(&after), 1);
        assert!(four.matched(&after) < four.threshold());
    }
}
