//! AccessData AD encryption: the wrapper FTK Imager puts around an acquisition.
//!
//! AD encryption is not part of EWF. FTK Imager writes the EWF (or raw, or AD1)
//! bytes and then encrypts the whole file with AES in counter mode, prepending a
//! 512-byte header that holds the image key wrapped with a key derived from the
//! password. Only the first segment carries the header; every later segment is
//! the same key with its own counter, so the set has to be decrypted segment by
//! segment before the EWF inside it can be read.
//!
//! The layout implemented here is the one in the libewf project's format
//! description, "AD encryption":
//!
//! ```text
//! 0   8   "ADCRYPT\0"
//! 8   4   version, 1
//! 12  4   header size, the offset of the encrypted data
//! 16  2   number of passwords, minus one (or -1)
//! 18  2   number of raw keys, minus one (or -1)
//! 20  2   number of certificates, minus one (or -1)
//! 22  2   reserved
//! 24  4   cipher: 1 AES-128, 2 AES-192, 3 AES-256
//! 28  4   hash: 1 SHA-256, 2 SHA-512
//! 32  4   PBKDF2 iteration count
//! 36  4   salt length
//! 40  4   key length
//! 44  4   HMAC length
//! 48  S   salt (ESALT), then the wrapped key (EKEY), then the HMAC of EKEY
//! ```
//!
//! The key is made in two steps: the password is hashed with the header's hash,
//! that digest is the PBKDF2 password, and PBKDF2's own PRF is HMAC-SHA-1. The
//! unwrapped image key then decrypts the file with AES-CTR whose 128-bit counter
//! starts at `segment index << 64` and counts up little-endian.
//!
//! What is refused, by name: a container sealed to a certificate (that needs the
//! certificate's private key), and one unlocked by a raw key file (that needs the
//! file). Neither can be opened from a password.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use aes::cipher::{BlockEncrypt, KeyInit};

use super::Source;
use crate::error::{Error, Result};

/// The eight bytes an AD-encrypted file starts with.
pub const SIGNATURE: &[u8; 8] = b"ADCRYPT\x00";
const HEADER_LEN: usize = 48;
/// A salt at least this long is an RSA block rather than a plain salt.
const SEALED_SALT: u32 = 64;
/// A cap on the PBKDF2 work a header can ask for: the images seen use 4000, and
/// a header asking for millions would stall the tool rather than open it.
const MAX_ITERATIONS: u32 = 50_000_000;

/// Which AES key size the container uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes128,
    Aes192,
    Aes256,
}

impl Cipher {
    fn key_len(self) -> usize {
        match self {
            Cipher::Aes128 => 16,
            Cipher::Aes192 => 24,
            Cipher::Aes256 => 32,
        }
    }
}

/// Which SHA-2 digest the container uses for the password hash and the HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha512,
}

impl Hash {
    fn block_len(self) -> usize {
        match self {
            Hash::Sha256 => 64,
            Hash::Sha512 => 128,
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha512 => 64,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Hash::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }
}

/// An AES block cipher, whichever key size the container names.
enum Aes {
    A128(Box<aes::Aes128>),
    A192(Box<aes::Aes192>),
    A256(Box<aes::Aes256>),
}

impl Aes {
    fn new(cipher: Cipher, key: &[u8]) -> Result<Self> {
        if key.len() != cipher.key_len() {
            return Err(Error::Ewf(format!(
                "an AES-{} key is {} bytes and the container handed over {}",
                cipher.key_len() * 8,
                cipher.key_len(),
                key.len()
            )));
        }
        Ok(match cipher {
            Cipher::Aes128 => Aes::A128(Box::new(aes::Aes128::new_from_slice(key).map_err(
                |_| Error::Ewf("the AD encryption key is not an AES-128 key".to_string()),
            )?)),
            Cipher::Aes192 => Aes::A192(Box::new(aes::Aes192::new_from_slice(key).map_err(
                |_| Error::Ewf("the AD encryption key is not an AES-192 key".to_string()),
            )?)),
            Cipher::Aes256 => Aes::A256(Box::new(aes::Aes256::new_from_slice(key).map_err(
                |_| Error::Ewf("the AD encryption key is not an AES-256 key".to_string()),
            )?)),
        })
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut b = aes::cipher::generic_array::GenericArray::clone_from_slice(block);
        match self {
            Aes::A128(c) => c.encrypt_block(&mut b),
            Aes::A192(c) => c.encrypt_block(&mut b),
            Aes::A256(c) => c.encrypt_block(&mut b),
        }
        block.copy_from_slice(&b);
    }
}

/// AES in counter mode as AD encryption uses it: a 128-bit little-endian
/// counter, so byte 0 is the lowest byte of the counter and the segment index
/// sits in the top eight bytes.
fn ctr_xor(cipher: &Aes, base: u128, data: &mut [u8]) {
    let mut block_index: u128 = 0;
    let mut at = 0;
    while at < data.len() {
        let mut counter = (base.wrapping_add(block_index)).to_le_bytes();
        cipher.encrypt_block(&mut counter);
        let end = (at + 16).min(data.len());
        for (byte, stream) in data[at..end].iter_mut().zip(counter.iter()) {
            *byte ^= *stream;
        }
        at = end;
        block_index += 1;
    }
}

/// HMAC over one of the two SHA-2 digests.
fn hmac(hash: Hash, key: &[u8], data: &[u8]) -> Vec<u8> {
    let block_len = hash.block_len();
    let mut key_block = if key.len() > block_len {
        hash.digest(key)
    } else {
        key.to_vec()
    };
    key_block.resize(block_len, 0);
    let mut inner = Vec::with_capacity(block_len + data.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner = hash.digest(&inner);
    let mut outer = Vec::with_capacity(block_len + inner.len());
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner);
    hash.digest(&outer)
}

/// PBKDF2 with HMAC-SHA-1 as the pseudo-random function, which is what AD
/// encryption uses.
fn pbkdf2_sha1(password: &[u8], salt: &[u8], iterations: u32, key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len);
    let mut block: u32 = 1;
    while out.len() < key_len {
        let mut message = Vec::with_capacity(salt.len() + 4);
        message.extend_from_slice(salt);
        message.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac_sha1(password, &message);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac_sha1(password, &u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(key_len);
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    use sha1::{Digest, Sha1};
    const BLOCK: usize = 64;
    let mut key_block = if key.len() > BLOCK {
        Sha1::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    key_block.resize(BLOCK, 0);
    let mut inner = Vec::with_capacity(BLOCK + data.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner = Sha1::digest(&inner).to_vec();
    let mut outer = Vec::with_capacity(BLOCK + inner.len());
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner);
    Sha1::digest(&outer).to_vec()
}

/// The unlocked key of an AD-encrypted set.
pub struct Key {
    key: Vec<u8>,
    cipher_kind: Cipher,
    hash: Hash,
    iterations: u32,
    /// Offset of the encrypted data in the first segment.
    pub header_len: u64,
}

impl Key {
    /// What the header said, for a report: the cipher, the hash and the work
    /// factor.
    pub fn description(&self) -> String {
        format!(
            "AD encryption, AES-{}, {}, {} PBKDF2 iterations",
            self.cipher_kind.key_len() * 8,
            match self.hash {
                Hash::Sha256 => "SHA-256",
                Hash::Sha512 => "SHA-512",
            },
            self.iterations
        )
    }
}

/// Read an AD encryption header and unlock the image key with `password`.
pub fn unlock(path: &Path, password: &str) -> Result<Key> {
    let mut file = File::open(path).map_err(|e| Error::Open {
        path: path.display().to_string(),
        source: e,
    })?;
    let mut head = [0u8; HEADER_LEN];
    file.read_exact(&mut head).map_err(|_| {
        Error::Ewf(format!(
            "{} is shorter than the {HEADER_LEN}-byte AD encryption header",
            path.display()
        ))
    })?;
    if &head[0..8] != SIGNATURE {
        return Err(Error::Ewf(format!(
            "{} has no AD encryption header",
            path.display()
        )));
    }
    let version = u32le(&head, 8);
    if version != 1 {
        return Err(Error::Ewf(format!(
            "{} is AD encryption version {version}; this build reads version 1",
            path.display()
        )));
    }
    let header_len = u32le(&head, 12) as u64;
    let passwords = i16::from_le_bytes([head[16], head[17]]);
    let raw_keys = i16::from_le_bytes([head[18], head[19]]);
    let certificates = i16::from_le_bytes([head[20], head[21]]);
    let cipher_kind = match u32le(&head, 24) {
        1 => Cipher::Aes128,
        2 => Cipher::Aes192,
        3 => Cipher::Aes256,
        other => {
            return Err(Error::Ewf(format!(
                "{} names AD encryption cipher {other}; the format defines 1 (AES-128), \
                 2 (AES-192) and 3 (AES-256)",
                path.display()
            )))
        }
    };
    let hash = match u32le(&head, 28) {
        1 => Hash::Sha256,
        2 => Hash::Sha512,
        other => {
            return Err(Error::Ewf(format!(
                "{} names AD encryption hash {other}; the format defines 1 (SHA-256) and \
                 2 (SHA-512)",
                path.display()
            )))
        }
    };
    let iterations = u32le(&head, 32);
    let salt_len = u32le(&head, 36);
    let key_len = u32le(&head, 40) as usize;
    let hmac_len = u32le(&head, 44) as usize;
    if key_len != cipher_kind.key_len() || hmac_len != hash.digest_len() {
        return Err(Error::Ewf(format!(
            "{}'s AD encryption header says a {key_len}-byte key and a {hmac_len}-byte HMAC, \
             which do not fit AES-{} and {}",
            path.display(),
            cipher_kind.key_len() * 8,
            match hash {
                Hash::Sha256 => "SHA-256",
                Hash::Sha512 => "SHA-512",
            }
        )));
    }
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(Error::Ewf(format!(
            "{}'s AD encryption header asks for {iterations} PBKDF2 iterations",
            path.display()
        )));
    }
    let needed = HEADER_LEN as u64 + salt_len as u64 + key_len as u64 + hmac_len as u64;
    if salt_len == 0 || salt_len > 512 || header_len < needed {
        return Err(Error::Ewf(format!(
            "{}'s AD encryption header says its data starts at {header_len} and its salt, key \
             and HMAC need {needed} bytes",
            path.display()
        )));
    }
    // The counts are stored as one less than the number present, and -1 when
    // there are none.
    let certificate_count = certificates.saturating_add(1).max(0);
    let password_count = passwords.saturating_add(1).max(0);
    let raw_key_count = raw_keys.saturating_add(1).max(0);
    if certificate_count > 0 || salt_len >= SEALED_SALT {
        return Err(Error::Ewf(format!(
            "{} is AD-encrypted and sealed to a certificate: the image key is wrapped with \
             that certificate's public key and unwraps only with its private key. This build \
             opens AD-encrypted containers with a password, not a certificate",
            path.display()
        )));
    }
    if password_count == 0 && raw_key_count > 0 {
        return Err(Error::Ewf(format!(
            "{} is AD-encrypted and its image key is wrapped with a raw key file rather than \
             a password. This build opens AD-encrypted containers with a password, not with a \
             key file",
            path.display()
        )));
    }
    let mut rest = vec![0u8; salt_len as usize + key_len + hmac_len];
    file.read_exact(&mut rest).map_err(|_| {
        Error::Ewf(format!(
            "{} ends inside its AD encryption header: the salt, key and HMAC need {} bytes \
             and the file does not hold them",
            path.display(),
            rest.len()
        ))
    })?;
    let salt = &rest[..salt_len as usize];
    let wrapped = &rest[salt_len as usize..salt_len as usize + key_len];
    let stored_hmac = &rest[salt_len as usize + key_len..];

    // The password is hashed with the header's hash first; that digest is what
    // PBKDF2 stretches, with HMAC-SHA-1 as its pseudo-random function.
    let secret = hash.digest(password.as_bytes());
    let pkey = pbkdf2_sha1(&secret, salt, iterations, key_len);
    let made = hmac(hash, &pkey, wrapped);
    if !constant_time_eq(&made, stored_hmac) {
        return Err(Error::Ewf(format!(
            "the password does not open {}: the HMAC of the wrapped key does not match the \
             one the container stores",
            path.display()
        )));
    }
    let mut image_key = wrapped.to_vec();
    let cipher = Aes::new(cipher_kind, &pkey)?;
    ctr_xor(&cipher, 0, &mut image_key);
    Ok(Key {
        key: image_key,
        cipher_kind,
        hash,
        iterations,
        header_len,
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        difference |= x ^ y;
    }
    difference == 0
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// One segment of an AD-encrypted set, decrypted on demand.
pub struct SegmentSource {
    file: File,
    cipher: Aes,
    /// The counter base: `segment index << 64`.
    base: u128,
    /// Where the encrypted data starts in this file.
    start: u64,
    len: u64,
}

impl SegmentSource {
    /// Open segment `index` (0 for the first) of the set that `path` belongs to.
    pub fn open(path: &Path, key: &Key, index: u64) -> Result<Self> {
        let file = File::open(path).map_err(|e| Error::Open {
            path: path.display().to_string(),
            source: e,
        })?;
        let total = file.metadata()?.len();
        // Only the first segment carries the AD encryption header; every later
        // one is ciphertext from its first byte.
        let start = if index == 0 { key.header_len } else { 0 };
        if total < start {
            return Err(Error::Ewf(format!(
                "{} is {total} bytes, shorter than the {start}-byte AD encryption header",
                path.display()
            )));
        }
        Ok(Self {
            file,
            cipher: Aes::new(key.cipher_kind, &key.key)?,
            base: (index as u128) << 64,
            start,
            len: total - start,
        })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Source for SegmentSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if offset.saturating_add(buf.len() as u64) > self.len {
            return Err(Error::Ewf(format!(
                "the AD-encrypted segment holds {} bytes and the container asks for {} at \
                 offset {offset}",
                self.len,
                buf.len()
            )));
        }
        let first_block = offset / 16;
        let skip = (offset % 16) as usize;
        let mut raw = vec![0u8; skip + buf.len()];
        self.file
            .seek(SeekFrom::Start(self.start + first_block * 16))?;
        self.file.read_exact(&mut raw)?;
        ctr_xor(
            &self.cipher,
            self.base.wrapping_add(first_block as u128),
            &mut raw,
        );
        buf.copy_from_slice(&raw[skip..]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn aes_matches_the_fips_197_vectors() {
        // FIPS 197, appendix C: the same plaintext under AES-128 and AES-256.
        let plain = unhex("00112233445566778899aabbccddeeff");
        for (key, expected) in [
            (
                "000102030405060708090a0b0c0d0e0f",
                "69c4e0d86a7b0430d8cdb78070b4c55a",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ] {
            let key = unhex(key);
            let kind = if key.len() == 16 {
                Cipher::Aes128
            } else {
                Cipher::Aes256
            };
            let cipher = Aes::new(kind, &key).expect("key");
            let mut block = [0u8; 16];
            block.copy_from_slice(&plain);
            cipher.encrypt_block(&mut block);
            assert_eq!(hex(&block), expected);
        }
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        // RFC 4231, test case 2.
        let data = b"what do ya want for nothing?";
        assert_eq!(
            hex(&hmac(Hash::Sha256, b"Jefe", data)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac(Hash::Sha512, b"Jefe", data)),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
    }

    #[test]
    fn pbkdf2_matches_rfc_6070() {
        // RFC 6070: PBKDF2 with HMAC-SHA-1, password "password", salt "salt".
        for (iterations, expected) in [
            (1u32, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
            (2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
            (4096, "4b007901b765489abead49d926f721d065a429c1"),
        ] {
            let made = pbkdf2_sha1(b"password", b"salt", iterations, 20);
            assert_eq!(hex(&made), expected, "{iterations} iterations");
        }
    }

    #[test]
    fn the_counter_is_a_little_endian_128_bit_number() {
        // AES-CTR as AD encryption uses it, checked against the same keystream
        // computed with an independent AES implementation (`cryptography`): a
        // 32-byte run of zeros encrypted from counter 0, and again from counter
        // `1 << 64`, which is where segment 1 of a set starts.
        let key: Vec<u8> = (0..32).collect();
        let cipher = Aes::new(Cipher::Aes256, &key).expect("key");
        let mut first = vec![0u8; 32];
        ctr_xor(&cipher, 0, &mut first);
        assert_eq!(
            hex(&first),
            "f29000b62a499fd0a9f39a6add2e7780c7b519846a11411cd6ac07cb03f801a8"
        );
        let mut second = vec![0u8; 32];
        ctr_xor(&cipher, 1u128 << 64, &mut second);
        assert_eq!(
            hex(&second),
            "90f10a18df1dcf11647a2a929dd45c78740e38b759dcf13b5376f3f32ffcca0b"
        );
    }
}
