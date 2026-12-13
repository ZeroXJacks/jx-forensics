//! Offline verification of UNDELETE PRO license files.
//!
//! The paid build calls [`verify_license`] with the license text, the current
//! unix time and its own major version. Verification needs no network: the
//! signing key is embedded in the binary as a public key, and a license is a
//! self-contained signed document.
//!
//! ```no_run
//! use undelete_license::verify_license;
//!
//! let text = std::fs::read_to_string("my.license").unwrap();
//! match verify_license(&text, 1_797_120_000, 1) {
//!     Ok(license) => {
//!         if license.has_feature("scan.carve") {
//!             // unlock carving
//!         }
//!     }
//!     Err(error) => eprintln!("license rejected: {error}"),
//! }
//! ```
//!
//! The format is documented in `docs/license-format.md`, and the machine
//! binding in `docs/machine-binding.md`.

pub mod machine;

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Product identifier that must appear inside the license.
pub const PRODUCT: &str = "undelete-pro";
/// Editions this build honours. Both unlock the same features; they differ in
/// the right to use the software, which the license states in `terms`.
pub const EDITIONS: [&str; 2] = ["personal", "commercial"];
/// Format version this build understands (2 adds the machine binding).
pub const FORMAT_VERSION: u8 = 2;
/// Leading bytes of every signed message.
pub const MAGIC: &[u8; 16] = b"UNDELETE-PRO-LIC";
/// magic(16) + version(1) + key id(1) + payload length(4).
pub const HEADER_LEN: usize = 22;
/// Ed25519 signature length.
pub const SIGNATURE_LEN: usize = 64;

/// The public keys a paid build trusts: (key id, hex encoded Ed25519 key).
///
/// Rotating a key means shipping a build with the new key added here. Never
/// remove an old key while licenses signed with it are still in the wild.
pub const EMBEDDED_PUBLIC_KEYS: &[(u8, &str)] = &[(
    1,
    "d56939a2ff39f16f0012c25dde23624f12512be1a0f5dce2d285aa4ebc829eff",
)];

/// Everything a caller needs after a license verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct License {
    pub license_id: String,
    pub edition: String,
    /// The licence terms in the buyer's words, exactly as signed.
    pub terms: String,
    pub product: String,
    pub features: Vec<String>,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
    pub max_major_version: u32,
    pub email_sha256: String,
    pub order_ref: String,
    /// The machine this license was activated on.
    pub machine: machine::Components,
    /// How many of those components must match: two, or all when fewer exist.
    pub machine_threshold: usize,
}

impl License {
    /// Does this license grant `feature`? Feature names are namespaced strings
    /// such as `scan.carve` or `export.audit-log`.
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|granted| granted == feature)
    }
}

/// Why a license was refused. `code()` is stable and matches the Python client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseError {
    Container(&'static str),
    Magic,
    Version(u8),
    UnknownKey(u8),
    BadSignature,
    NonCanonical,
    Fields(&'static str),
    WrongProduct(String),
    EmailMismatch,
    Expired { expires_at: u64, checked_at: u64 },
    AppVersionTooNew { covered: u32, app: u32 },
    WrongMachine { matched: usize, required: usize },
    UnknownEdition(String),
}

impl LicenseError {
    pub fn code(&self) -> &'static str {
        match self {
            LicenseError::Container(_) => "E_CONTAINER",
            LicenseError::Magic => "E_MAGIC",
            LicenseError::Version(_) => "E_VERSION",
            LicenseError::UnknownKey(_) => "E_KEY",
            LicenseError::BadSignature => "E_SIG",
            LicenseError::NonCanonical => "E_CANON",
            LicenseError::Fields(_) => "E_FIELDS",
            LicenseError::WrongProduct(_) => "E_PRODUCT",
            LicenseError::EmailMismatch => "E_EMAIL",
            LicenseError::Expired { .. } => "E_EXPIRED",
            LicenseError::AppVersionTooNew { .. } => "E_APPVERSION",
            LicenseError::WrongMachine { .. } => "E_MACHINE",
            LicenseError::UnknownEdition(_) => "E_EDITION",
        }
    }
}

impl fmt::Display for LicenseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LicenseError::Container(detail) => write!(f, "E_CONTAINER: {detail}"),
            LicenseError::Magic => write!(f, "E_MAGIC: not an UNDELETE PRO license"),
            LicenseError::Version(version) => write!(
                f,
                "E_VERSION: license format version {version} is newer than this build reads ({FORMAT_VERSION})"
            ),
            LicenseError::UnknownKey(id) => write!(
                f,
                "E_KEY: license is signed with key id {id}, which this build does not trust"
            ),
            LicenseError::BadSignature => write!(
                f,
                "E_SIG: signature does not verify: the license was edited, or it was signed with another key"
            ),
            LicenseError::NonCanonical => write!(f, "E_CANON: payload is not in canonical form"),
            LicenseError::Fields(detail) => write!(f, "E_FIELDS: {detail}"),
            LicenseError::WrongProduct(product) => {
                write!(f, "E_PRODUCT: license is for {product:?}, not {PRODUCT:?}")
            }
            LicenseError::EmailMismatch => {
                write!(f, "E_EMAIL: this license was issued to a different email address")
            }
            LicenseError::Expired { expires_at, checked_at } => write!(
                f,
                "E_EXPIRED: license expired at {expires_at} (unix time), checked at {checked_at}"
            ),
            LicenseError::AppVersionTooNew { covered, app } => write!(
                f,
                "E_APPVERSION: license covers major version {covered}, this build is {app}.x"
            ),
            LicenseError::WrongMachine { matched, required } => write!(
                f,
                "E_MACHINE: this license was activated on a different machine ({matched} of the {required} required hardware facts match)"
            ),
            LicenseError::UnknownEdition(edition) => write!(
                f,
                "E_EDITION: license edition {edition:?} is not one this build honours ({})",
                EDITIONS.join(", ")
            ),
        }
    }
}

impl std::error::Error for LicenseError {}

/// The set of public keys a build trusts.
#[derive(Debug, Clone)]
pub struct Keyring {
    keys: Vec<(u8, VerifyingKey)>,
}

impl Keyring {
    /// The keys compiled into this build.
    pub fn embedded() -> Self {
        Self::from_hex(EMBEDDED_PUBLIC_KEYS).expect("embedded public keys are valid")
    }

    /// Build a keyring from `(key id, hex public key)` pairs, for tests and for
    /// a build that loads its trust anchor from configuration.
    pub fn from_hex(pairs: &[(u8, &str)]) -> Result<Self, LicenseError> {
        let mut keys = Vec::with_capacity(pairs.len());
        for (id, hex) in pairs {
            let bytes = decode_hex(hex).ok_or(LicenseError::Fields("public key is not hex"))?;
            let array: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| LicenseError::Fields("public key is not 32 bytes"))?;
            let key = VerifyingKey::from_bytes(&array)
                .map_err(|_| LicenseError::Fields("public key is not a valid Ed25519 point"))?;
            keys.push((*id, key));
        }
        Ok(Self { keys })
    }

    pub fn get(&self, key_id: u8) -> Option<&VerifyingKey> {
        self.keys
            .iter()
            .find(|(id, _)| *id == key_id)
            .map(|(_, key)| key)
    }
}

/// Verify a license against the keys compiled into this build, and against this
/// computer: a license minted for another machine is refused. This is the call
/// the paid build makes, and it cannot skip the machine check by accident.
pub fn verify_license(text: &str, now_unix: u64, app_major: u32) -> Result<License, LicenseError> {
    let this_machine = machine::Components::collect();
    verify_license_with(
        text,
        &Keyring::embedded(),
        now_unix,
        app_major,
        None,
        Some(&this_machine),
    )
}

/// Verify a license, optionally also checking the buyer's email address and the
/// machine binding. `this_machine: None` skips the binding check: for inspecting
/// a file that was minted for another computer, never for granting features.
pub fn verify_license_with(
    text: &str,
    keyring: &Keyring,
    now_unix: u64,
    app_major: u32,
    email: Option<&str>,
    this_machine: Option<&machine::Components>,
) -> Result<License, LicenseError> {
    // 1. container
    let text = text.trim_start_matches('\u{feff}'); // a Windows editor may save a UTF-8 BOM
    let body: String = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    if body.is_empty() {
        return Err(LicenseError::Container("license has no base64 body"));
    }
    let normalised: String = body
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let padded = match normalised.len() % 4 {
        0 => normalised,
        remainder => format!("{normalised}{}", "=".repeat(4 - remainder)),
    };
    let blob = base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|_| LicenseError::Container("license body is not valid base64"))?;
    if blob.len() <= HEADER_LEN + SIGNATURE_LEN {
        return Err(LicenseError::Container("license blob is too short"));
    }
    let (message, signature_bytes) = blob.split_at(blob.len() - SIGNATURE_LEN);

    // 2. header
    if &message[..16] != MAGIC {
        return Err(LicenseError::Magic);
    }
    let version = message[16];
    if version != FORMAT_VERSION {
        return Err(LicenseError::Version(version));
    }
    let key_id = message[17];
    let declared =
        u32::from_be_bytes([message[18], message[19], message[20], message[21]]) as usize;
    let payload_bytes = &message[HEADER_LEN..];
    if declared != payload_bytes.len() {
        return Err(LicenseError::Container(
            "payload length in the header does not match the file",
        ));
    }

    // 3. signature
    let verifying_key = keyring
        .get(key_id)
        .ok_or(LicenseError::UnknownKey(key_id))?;
    let signature_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| LicenseError::Container("signature is not 64 bytes"))?;
    let signature = Signature::from_bytes(&signature_array);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| LicenseError::BadSignature)?;

    // 4. canonical payload
    let payload_text = std::str::from_utf8(payload_bytes)
        .map_err(|_| LicenseError::Fields("payload is not UTF-8"))?;
    let value: Value = serde_json::from_str(payload_text)
        .map_err(|_| LicenseError::Fields("payload is not valid JSON"))?;
    if !value.is_object() {
        return Err(LicenseError::Fields("payload is not a JSON object"));
    }
    let mut canonical = String::new();
    write_canonical(&value, &mut canonical)?;
    if canonical != payload_text {
        return Err(LicenseError::NonCanonical);
    }

    // 5. fields
    let payload: Payload = serde_json::from_str(payload_text)
        .map_err(|_| LicenseError::Fields("payload fields are missing or have the wrong type"))?;
    if payload.v != u32::from(FORMAT_VERSION) {
        return Err(LicenseError::Fields(
            "payload version does not match the container version",
        ));
    }
    if payload.product != PRODUCT {
        return Err(LicenseError::WrongProduct(payload.product));
    }
    if !EDITIONS.contains(&payload.edition.as_str()) {
        return Err(LicenseError::UnknownEdition(payload.edition));
    }
    if payload.terms.is_empty() || payload.terms.len() > 200 {
        return Err(LicenseError::Fields(
            "payload terms must be between 1 and 200 characters",
        ));
    }
    if payload.email_sha256.len() != 64 {
        return Err(LicenseError::Fields(
            "email_sha256 must be 64 hex characters",
        ));
    }
    if let Some(address) = email {
        if hash_email(address) != payload.email_sha256 {
            return Err(LicenseError::EmailMismatch);
        }
    }

    // 6. machine binding
    let binding = payload.machine;
    if binding.algo != machine::MACHINE_ALGO {
        return Err(LicenseError::Fields(
            "machine binding has an unknown algorithm",
        ));
    }
    if binding.components.is_empty() {
        return Err(LicenseError::Fields("machine binding has no components"));
    }
    for (name, digest) in &binding.components {
        if !machine::COMPONENTS.contains(&name.as_str()) {
            return Err(LicenseError::Fields(
                "machine binding names an unknown component",
            ));
        }
        if digest.len() != machine::HASH_BYTES * 2 || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(LicenseError::Fields("machine component is not a hash"));
        }
    }
    let stored_threshold = binding.threshold as usize;
    if stored_threshold == 0 {
        return Err(LicenseError::Fields(
            "machine binding threshold must be at least 1",
        ));
    }
    if let Some(this_machine) = this_machine {
        let stored = machine::Components::from_hashes(
            binding
                .components
                .iter()
                .map(|(name, digest)| (name.as_str(), digest.as_str())),
        )
        .map_err(|_| LicenseError::Fields("machine binding is malformed"))?;
        // Counted in hardware facts, not components: the firmware pair is one
        // fact. The recorded threshold is clamped to the facts this binding
        // names, so a licence minted under the component rule still verifies.
        let required = stored_threshold.min(stored.facts_present()).max(1);
        let matched = this_machine.matched(&stored);
        if matched < required {
            return Err(LicenseError::WrongMachine { matched, required });
        }
    }

    // 7. policy
    if let Some(expires_at) = payload.exp {
        if now_unix >= expires_at {
            return Err(LicenseError::Expired {
                expires_at,
                checked_at: now_unix,
            });
        }
    }
    if app_major > payload.max_major_version {
        return Err(LicenseError::AppVersionTooNew {
            covered: payload.max_major_version,
            app: app_major,
        });
    }

    Ok(License {
        license_id: payload.lid,
        edition: payload.edition,
        terms: payload.terms,
        product: payload.product,
        features: payload.features,
        issued_at: payload.iat,
        expires_at: payload.exp,
        max_major_version: payload.max_major_version,
        email_sha256: payload.email_sha256,
        order_ref: payload.order_ref,
        machine: machine::Components::from_hashes(
            binding
                .components
                .iter()
                .map(|(name, digest)| (name.as_str(), digest.as_str())),
        )
        .map_err(|_| LicenseError::Fields("machine binding is malformed"))?,
        machine_threshold: stored_threshold,
    })
}

/// SHA-256 of the normalised address, lowercase hex. The license stores this,
/// never the address.
pub fn hash_email(email: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(email.trim().to_lowercase().as_bytes());
    let digest = hasher.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Deserialize)]
struct Payload {
    v: u32,
    product: String,
    edition: String,
    terms: String,
    lid: String,
    iat: u64,
    #[serde(default)]
    exp: Option<u64>,
    max_major_version: u32,
    email_sha256: String,
    #[serde(rename = "ref")]
    order_ref: String,
    features: Vec<String>,
    machine: MachinePayload,
}

#[derive(Debug, Deserialize)]
struct MachinePayload {
    algo: String,
    components: BTreeMap<String, String>,
    threshold: u32,
}

/// Serialise exactly the way the signer did: sorted keys, no whitespace, ASCII only.
fn write_canonical(value: &Value, out: &mut String) -> Result<(), LicenseError> {
    match value {
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                out.push_str(&unsigned.to_string());
            } else if let Some(signed) = number.as_i64() {
                out.push_str(&signed.to_string());
            } else {
                return Err(LicenseError::Fields("non-integer number in payload"));
            }
        }
        Value::String(text) => write_canonical_string(text, out)?,
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            // serde_json's default map is a BTreeMap, so keys come out sorted.
            for (index, (key, item)) in map.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical_string(key, out)?;
                out.push(':');
                write_canonical(item, out)?;
            }
            out.push('}');
        }
        Value::Null => return Err(LicenseError::Fields("null in payload")),
    }
    Ok(())
}

fn write_canonical_string(text: &str, out: &mut String) -> Result<(), LicenseError> {
    out.push('"');
    for character in text.chars() {
        let code = character as u32;
        if !(0x20..=0x7e).contains(&code) {
            return Err(LicenseError::Fields("non-ASCII character in payload"));
        }
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(())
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
