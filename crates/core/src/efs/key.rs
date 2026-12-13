//! The key half of EFS: a certificate's private key, the file key it unwraps,
//! and the bytes that come out.
//!
//! An EFS-encrypted file's `$DATA` is encrypted with a random file encryption
//! key. That key is stored in the file's `$EFS` stream, wrapped with RSA for
//! every certificate allowed to read the file. So the only way in is the
//! private half of one of those certificates, and the only honest things this
//! module can do are:
//!
//! * take that private key from a file the user supplies: a PKCS#8 or PKCS#1
//!   private key (PEM or DER), or the `.pfx` (PKCS#12) Windows exports, opened
//!   with its export password and only after the file's own MAC verifies (see
//!   `pfx`);
//! * unwrap the file key with it, and say which certificate matched;
//! * decrypt the data, 512 bytes at a time, with the IV the format derives from
//!   each sector's offset.
//!
//! The password is a secret. It is read from a file or the environment, never
//! from a command line argument, and it is never written into a report, a note
//! or an error message: `describe` exists so an error can name the key file
//! without the material.
//!
//! What this cannot do is check the plaintext. EFS carries no integrity tag, so
//! a key that unwraps to a plausible file key produces bytes that look like
//! anything. The only defence the format offers is that unwrapping is RSA
//! PKCS#1 v1.5, whose padding check fails for the wrong key with overwhelming
//! probability, and that the file key carries its own size and algorithm. Both
//! are checked here before a byte is decrypted, and the report names the
//! certificate that matched rather than saying "decrypted".

use std::path::Path;

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

use super::{EfsEntry, EfsStream};

/// AES-256, the algorithm every current Windows uses for EFS.
pub const CALG_AES_256: u32 = 0x6610;
/// Triple DES, for files encrypted before AES became the default.
pub const CALG_3DES: u32 = 0x6603;
/// DESX, the oldest variant, reported and refused rather than guessed at.
pub const CALG_DESX: u32 = 0x6604;
/// Plain DES, likewise.
pub const CALG_DES: u32 = 0x6601;

/// EFS encrypts in 512-byte sectors, each with its own IV.
pub const DATA_UNIT: usize = 512;

/// IV bases, from the format: each sector's IV is one of these plus the sector's
/// byte offset in the file, as a little-endian 64-bit addend.
const AES_IV_A: u64 = 0x5816_657b_e916_1312;
const AES_IV_B: u64 = 0x1989_adbe_4491_8961;
const DES_IV: u64 = 0x1691_1962_9891_ad13;

/// A private key supplied by the user, and where it came from.
pub struct EfsKey {
    key: RsaPrivateKey,
    /// A label for reports: the file name, never its contents.
    pub label: String,
}

impl std::fmt::Debug for EfsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the key material, not even in a debug dump.
        f.debug_struct("EfsKey")
            .field("label", &self.label)
            .finish()
    }
}

impl EfsKey {
    /// Load a private key from a file: PKCS#12 when a password is given and the
    /// bytes look like it, otherwise PKCS#8 or PKCS#1, PEM or DER.
    pub fn from_file(path: &Path, password: Option<&str>) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| Error::Open {
            path: path.display().to_string(),
            source: e,
        })?;
        let label = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "key".to_string());
        // A password means a PKCS#12 export, which is what Windows writes. The
        // MAC is checked before anything is decrypted, and a file whose MAC
        // does not match is refused with that reason rather than with a
        // decryption error from somewhere deeper.
        if let Some(password) = password {
            match super::pfx::private_key(&bytes, password) {
                Ok(key) => return Ok(Self { key, label }),
                Err(e) => {
                    // Fall through to the plain-key path: a PEM file can carry
                    // a password too, and a PKCS#8 parse will say so.
                    if let Ok(key) = Self::from_pkcs8(&bytes) {
                        return Ok(Self { key, label });
                    }
                    return Err(e);
                }
            }
        }
        if let Ok(key) = Self::from_pkcs8(&bytes) {
            return Ok(Self { key, label });
        }
        Err(Error::Other(format!(
            "{} does not hold a private key this build can read without a password. This build \
             reads a PKCS#8 or PKCS#1 private key, PEM or DER, and a Windows .pfx (PKCS#12) \
             when its export password is given with --efs-password-file. A .pfx also converts \
             with: openssl pkcs12 -in <key>.pfx -nodes -passin file:<password-file> -out \
             efs-key.pem. The file was not modified.",
            path.display()
        )))
    }

    fn from_pkcs8(bytes: &[u8]) -> Result<RsaPrivateKey> {
        if let Ok(text) = std::str::from_utf8(bytes) {
            if text.contains("-----BEGIN") {
                if let Ok(key) = RsaPrivateKey::from_pkcs8_pem(text) {
                    return Ok(key);
                }
                if let Ok(key) = rsa::pkcs1::DecodeRsaPrivateKey::from_pkcs1_pem(text) {
                    return Ok(key);
                }
            }
        }
        RsaPrivateKey::from_pkcs8_der(bytes)
            .or_else(|_| rsa::pkcs1::DecodeRsaPrivateKey::from_pkcs1_der(bytes))
            .map_err(|_| Error::Other("the private key does not parse as PKCS#8 or PKCS#1".into()))
    }
}

/// A file's own key, once unwrapped.
pub struct FileKey {
    /// The CryptoAPI algorithm the stream names.
    pub algorithm: u32,
    /// The key bytes.
    pub key: Vec<u8>,
    /// The certificate entry that unwrapped it.
    pub entry: EfsEntry,
}

impl FileKey {
    pub fn algorithm_name(&self) -> &'static str {
        match self.algorithm {
            CALG_AES_256 => "AES-256-CBC",
            CALG_3DES => "3DES-CBC",
            CALG_DESX => "DESX",
            CALG_DES => "DES",
            _ => "unknown",
        }
    }

    fn is_supported(&self) -> bool {
        matches!(self.algorithm, CALG_AES_256 | CALG_3DES)
    }
}

/// Try every entry in the stream until one unwraps with this key.
///
/// The entries are tried in stream order: the user's own fields first, then the
/// recovery agents'. A failure on one entry is expected when the key belongs to
/// a different party, so only the absence of any match is an error.
pub fn unwrap_file_key(stream: &EfsStream, raw: &[u8], key: &EfsKey) -> Result<FileKey> {
    let mut tried = 0usize;
    for entry in stream.entries() {
        if entry.fek_at == 0 || entry.encrypted_key_bytes == 0 {
            continue;
        }
        let start = entry.fek_at;
        let end = start + entry.encrypted_key_bytes as usize;
        if end > raw.len() {
            continue;
        }
        tried += 1;
        // The wrapped key is stored little-endian, so the bytes are reversed
        // before the RSA operation.
        let mut blob = raw[start..end].to_vec();
        blob.reverse();
        let plain = match key.key.decrypt(rsa::Pkcs1v15Encrypt, &blob) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if plain.len() < 16 {
            continue;
        }
        let key_size = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
        let algorithm = u32::from_le_bytes([plain[8], plain[9], plain[10], plain[11]]);
        if key_size == 0 || key_size > 32 || 16 + key_size > plain.len() {
            continue;
        }
        let key_bytes = plain[16..16 + key_size].to_vec();
        let expected = match algorithm {
            CALG_AES_256 => Some(32),
            CALG_3DES => Some(24),
            CALG_DESX => Some(16),
            CALG_DES => Some(8),
            _ => None,
        };
        match expected {
            Some(n) if n == key_size => {
                return Ok(FileKey {
                    algorithm,
                    key: key_bytes,
                    entry: entry.clone(),
                })
            }
            _ => continue,
        }
    }
    Err(Error::Other(if tried == 0 {
        "the $EFS stream holds no wrapped key to try".to_string()
    } else {
        format!(
            "none of the {tried} wrapped key(s) in the $EFS stream opened with {}: the key file \
             belongs to a different certificate than the ones this file was encrypted to",
            key.label
        )
    }))
}

/// Decrypt an encrypted `$DATA` stream, one 512-byte sector at a time.
///
/// Returns the plaintext at the stream's full length, padding included; the
/// caller trims to the file's size, because EFS pads the last sector and does
/// not record how much of it is real.
pub fn decrypt_stream(file_key: &FileKey, ciphertext: &[u8]) -> Result<Vec<u8>> {
    if !file_key.is_supported() {
        return Err(Error::Other(format!(
            "the file's key is {}, which this build does not implement; AES-256 and 3DES are",
            file_key.algorithm_name()
        )));
    }
    let mut out = Vec::with_capacity(ciphertext.len());
    for (index, sector) in ciphertext.chunks(DATA_UNIT).enumerate() {
        let offset = (index * DATA_UNIT) as u64;
        let mut plain = sector.to_vec();
        if plain.len() < DATA_UNIT {
            // A short final sector cannot be decrypted as one block; the stream
            // was cut, and inventing the rest would be a guess.
            return Err(Error::Other(format!(
                "the encrypted stream ends with a {}-byte sector, not the {DATA_UNIT} bytes the \
                 format encrypts; the stream is truncated",
                plain.len()
            )));
        }
        match file_key.algorithm {
            CALG_AES_256 => {
                let mut iv = [0u8; 16];
                iv[..8].copy_from_slice(&AES_IV_A.wrapping_add(offset).to_le_bytes());
                iv[8..].copy_from_slice(&AES_IV_B.wrapping_add(offset).to_le_bytes());
                let dec = cbc::Decryptor::<aes::Aes256>::new_from_slices(&file_key.key, &iv)
                    .map_err(|e| Error::Other(format!("the AES key or IV was rejected: {e}")))?;
                dec.decrypt_padded_mut::<NoPadding>(&mut plain)
                    .map_err(|_| Error::Other("AES decryption failed".to_string()))?;
            }
            CALG_3DES => {
                let mut iv = [0u8; 8];
                iv.copy_from_slice(&DES_IV.wrapping_add(offset).to_le_bytes());
                let dec = cbc::Decryptor::<des::TdesEde3>::new_from_slices(&file_key.key, &iv)
                    .map_err(|e| Error::Other(format!("the 3DES key or IV was rejected: {e}")))?;
                dec.decrypt_padded_mut::<NoPadding>(&mut plain)
                    .map_err(|_| Error::Other("3DES decryption failed".to_string()))?;
            }
            other => {
                return Err(Error::Other(format!(
                    "algorithm {other:#x} is not implemented"
                )))
            }
        }
        out.extend_from_slice(&plain);
    }
    Ok(out)
}

/// The SHA-256 of a decrypted stream, for the report.
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_iv_constants_are_the_format_s() {
        // Sector 0 of an AES-256 file uses the constants themselves.
        assert_eq!(AES_IV_A.to_le_bytes()[0], 0x12);
        assert_eq!(AES_IV_B.to_le_bytes()[0], 0x61);
        assert_eq!(DES_IV.to_le_bytes()[0], 0x13);
    }

    #[test]
    fn a_truncated_stream_is_refused_rather_than_padded() {
        let file_key = FileKey {
            algorithm: CALG_AES_256,
            key: vec![0u8; 32],
            entry: EfsEntry {
                kind: super::super::EfsEntryKind::Ddf,
                user_name: None,
                sid: None,
                thumbprint: String::new(),
                container: None,
                provider: None,
                encrypted_key_bytes: 0,
                fek_at: 0,
            },
        };
        assert!(decrypt_stream(&file_key, &[0u8; 100]).is_err());
        assert!(decrypt_stream(&file_key, &[0u8; 1024]).is_ok());
    }
}
