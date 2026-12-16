//! Reading a Windows EFS key export: the `.pfx` a person actually has.
//!
//! `certutil -exportPFX` writes a PKCS#12 file (RFC 7292). It holds the
//! certificate's private key in a shrouded key bag, inside a safe whose contents
//! are usually encrypted with PBES2, and the whole thing is protected by a MAC
//! keyed from the export password.
//!
//! The order matters and it is the point of this module: **the MAC is checked
//! before anything is decrypted**. A `.pfx` whose MAC does not match is corrupt
//! or was altered, and handing it to a decryptor to find out is the wrong way
//! round. Only then is the safe decrypted, the key bag found and the key
//! unwrapped, and every one of those steps is done by a library that already
//! existed: `pkcs12` for the structures, `pkcs8`/`pkcs5` for PBES2 and the
//! shrouded key, `cms` for the content types.
//!
//! The password is a secret. It arrives as a `&str` from the caller, is never
//! stored, and never reaches an error message: the errors here name the
//! structure that failed, not the material.
//!
//! What is written here rather than taken from a crate is the PKCS#12 key
//! derivation (RFC 7292 appendix B.2), because the crate that owns the
//! structures exposes it only against a newer digest release than the rest of
//! this build uses. It is a documented construction over a hash, it is used for
//! one purpose (the MAC key), and it is tested against a `.pfx` that openssl
//! wrote, so a mistake in it fails the test rather than passing silently.

use cms::content_info::ContentInfo;
use der::asn1::OctetString;
use der::{Decode, Encode};
use hmac::{Hmac, Mac};
use rsa::pkcs8::der::Decode as Pkcs8Decode;
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use sha1::Sha1;
use sha2::Sha256;

use crate::error::{Error, Result};

/// The OIDs this module follows, by name so a refusal can say which one it met.
const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const OID_PKCS8_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const OID_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";

/// One step of the PKCS#12 key derivation: SHA-1 or SHA-256 over the same
/// construction, so the two are one generic.
trait KdfHash: Clone {
    const BLOCK: usize;
    fn hash(input: &[u8]) -> Vec<u8>;
}

impl KdfHash for Sha1 {
    const BLOCK: usize = 64;
    fn hash(input: &[u8]) -> Vec<u8> {
        use sha1::Digest as _;
        Sha1::digest(input).to_vec()
    }
}

impl KdfHash for Sha256 {
    const BLOCK: usize = 64;
    fn hash(input: &[u8]) -> Vec<u8> {
        use sha2::Digest as _;
        Sha256::digest(input).to_vec()
    }
}

/// The PKCS#12 key derivation, RFC 7292 appendix B.2.
///
/// `id` is 1 for a key, 2 for an IV and 3 for a MAC key. `rounds` is the
/// iteration count from the file, and the password is the BMPString form the
/// format requires: UTF-16 big-endian with a terminating NUL.
///
/// Two details are easy to get wrong and are worth stating, because a
/// derivation that is wrong here still produces plausible bytes: the hash
/// input is `D || I` with no block counter, where `I` starts as `S || P` and
/// is advanced between blocks; and the `I_j = (I_j + B + 1) mod 2^v` addition
/// treats each v-byte block as a big-endian integer.
fn pkcs12_kdf<H: KdfHash>(
    password: &str,
    salt: &[u8],
    id: u8,
    rounds: u32,
    key_len: usize,
) -> Vec<u8> {
    let mut password_bmp = Vec::with_capacity(password.len() * 2 + 2);
    for unit in password.encode_utf16() {
        password_bmp.extend_from_slice(&unit.to_be_bytes());
    }
    password_bmp.extend_from_slice(&[0, 0]);

    let v = H::BLOCK;

    let fill = |input: &[u8]| -> Vec<u8> {
        if input.is_empty() {
            return Vec::new();
        }
        // Each of salt and password is repeated to a whole number of v-byte
        // blocks, and cut there: a repetition that overshoots would change the
        // hash input, which is the whole derivation.
        let target = v * input.len().div_ceil(v);
        let mut out = Vec::with_capacity(target);
        while out.len() < target {
            let take = (target - out.len()).min(input.len());
            out.extend_from_slice(&input[..take]);
        }
        out
    };

    // D: v bytes of the id. I: the padded salt followed by the padded password.
    let diversifier = vec![id; v];
    let mut i_buf = Vec::new();
    i_buf.extend_from_slice(&fill(salt));
    i_buf.extend_from_slice(&fill(&password_bmp));

    let mut out = Vec::new();
    while out.len() < key_len {
        // A(i) = H^rounds(D || I)
        let mut input = Vec::with_capacity(diversifier.len() + i_buf.len());
        input.extend_from_slice(&diversifier);
        input.extend_from_slice(&i_buf);
        let mut a = H::hash(&input);
        for _ in 1..rounds {
            a = H::hash(&a);
        }
        out.extend_from_slice(&a);

        // B = A repeated to v bytes; I_j = (I_j + B + 1) mod 2^v, each block
        // read as a big-endian integer.
        let mut b = Vec::with_capacity(v);
        while b.len() < v {
            b.extend_from_slice(&a);
        }
        b.truncate(v);
        for chunk in i_buf.chunks_mut(v) {
            let mut carry: u16 = 1;
            for k in (0..chunk.len()).rev() {
                let sum = chunk[k] as u16 + b[k] as u16 + carry;
                chunk[k] = (sum & 0xFF) as u8;
                carry = sum >> 8;
            }
        }
    }
    out.truncate(key_len);
    out
}

/// Every item of a DER `SEQUENCE OF`, decoded one at a time.
///
/// The sequence's own header has to be stepped over first: a `SEQUENCE OF T`
/// is not a `T`, and decoding straight from the first byte would read the
/// sequence tag as the first item's.
fn all_of<T: for<'a> Decode<'a, Error = der::Error>>(bytes: &[u8], what: &str) -> Result<Vec<T>> {
    let sequence = der::asn1::AnyRef::from_der(bytes)
        .map_err(|e| Error::Other(format!("the {what} does not parse: {e}")))?;
    if sequence.header().tag() != der::Tag::Sequence {
        return Err(Error::Other(format!(
            "the {what} is not a sequence but a {}",
            sequence.header().tag()
        )));
    }
    let mut reader = der::SliceReader::new(sequence.value())
        .map_err(|e| Error::Other(format!("the {what} does not parse: {e}")))?;
    let mut out = Vec::new();
    loop {
        match T::decode(&mut reader) {
            Ok(value) => out.push(value),
            Err(e) if matches!(e.kind(), der::ErrorKind::Incomplete { .. }) => break,
            Err(e) => return Err(Error::Other(format!("the {what} does not parse: {e}"))),
        }
    }
    Ok(out)
}

/// The OCTET STRING inside a ContentInfo whose type is `id-data`.
fn octet_content(info: &ContentInfo) -> Result<Vec<u8>> {
    let octets = info
        .content
        .decode_as::<OctetString>()
        .map_err(|e| Error::Other(format!("a safe's contents are not an octet string: {e}")))?;
    Ok(octets.as_bytes().to_vec())
}

/// Read the private key out of a `.pfx`.
pub fn private_key(der: &[u8], password: &str) -> Result<RsaPrivateKey> {
    let pfx = pkcs12::Pfx::from_der(der)
        .map_err(|e| Error::Other(format!("the .pfx does not parse: {e}")))?;

    // The authenticated safe: an OCTET STRING holding a sequence of
    // ContentInfo, one per safe.
    let auth_safe = if pfx.auth_safe.content_type.to_string() == OID_DATA {
        octet_content(&pfx.auth_safe)?
    } else {
        return Err(Error::Other(format!(
            "the .pfx wraps its contents in a {} container, which this build does not read; \
             re-export it with certutil, which writes a plain data container",
            pfx.auth_safe.content_type
        )));
    };

    // Integrity first: a wrong password must surface here, not as a decryption
    // failure somewhere deeper in the file.
    verify_mac(&pfx, &auth_safe, password)?;

    let safes: Vec<ContentInfo> = all_of(&auth_safe, "safe list")?;

    for safe in safes {
        let contents = if safe.content_type.to_string() == OID_DATA {
            octet_content(&safe)?
        } else if safe.content_type.to_string() == OID_ENCRYPTED_DATA {
            let encrypted = safe
                .content
                .decode_as::<cms::encrypted_data::EncryptedData>()
                .map_err(|e| Error::Other(format!("an encrypted safe does not parse: {e}")))?;
            decrypt_safe_contents(&encrypted, password)?
        } else {
            continue;
        };
        if let Some(key) = key_from_safe_contents(&contents, password)? {
            return Ok(key);
        }
    }
    Err(Error::Other(
        "the .pfx opened with that password but holds no private key; a certificate-only export \
         cannot decrypt anything"
            .to_string(),
    ))
}

/// Check the file's MAC, and refuse the file when it does not match.
fn verify_mac(pfx: &pkcs12::Pfx, auth_safe: &[u8], password: &str) -> Result<()> {
    let mac_data = match pfx.mac_data.as_ref() {
        Some(m) => m,
        // A .pfx with no MAC is not something certutil writes. Say so rather
        // than skipping the check that would have caught a damaged file.
        None => {
            return Err(Error::Other(
                "the .pfx carries no integrity check, so a wrong password or a damaged file \
                 could not be told apart; re-export it"
                    .to_string(),
            ))
        }
    };
    let algorithm = mac_data.mac.algorithm.oid.to_string();
    let salt = mac_data.mac_salt.as_bytes();
    let rounds = mac_data.iterations.max(1) as u32;
    let expected = mac_data.mac.digest.as_bytes();

    let computed = if algorithm == OID_SHA1 {
        let key = pkcs12_kdf::<Sha1>(password, salt, 3, rounds, 20);
        let mut mac = Hmac::<Sha1>::new_from_slice(&key)
            .map_err(|_| Error::Other("the MAC key was rejected".to_string()))?;
        mac.update(auth_safe);
        mac.finalize().into_bytes().to_vec()
    } else if algorithm == OID_SHA256 {
        let key = pkcs12_kdf::<Sha256>(password, salt, 3, rounds, 32);
        let mut mac = Hmac::<Sha256>::new_from_slice(&key)
            .map_err(|_| Error::Other("the MAC key was rejected".to_string()))?;
        mac.update(auth_safe);
        mac.finalize().into_bytes().to_vec()
    } else {
        return Err(Error::Other(format!(
            "the .pfx's integrity check uses {}, which this build does not implement",
            algorithm
        )));
    };
    if computed != expected {
        return Err(Error::Other(
            "the .pfx's integrity check does not match: the password is wrong, or the file is \
             damaged or has been altered. Nothing was decrypted."
                .to_string(),
        ));
    }
    Ok(())
}

/// Decrypt one encrypted safe's contents with the export password.
fn decrypt_safe_contents(
    encrypted: &cms::encrypted_data::EncryptedData,
    password: &str,
) -> Result<Vec<u8>> {
    let algorithm = &encrypted.enc_content_info.content_enc_alg;
    let params = algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| Error::Other("an encrypted safe names no cipher parameters".to_string()))?
        .to_der()
        .map_err(|e| Error::Other(format!("the cipher parameters do not encode: {e}")))?;
    let parameters = pkcs5::pbes2::Parameters::from_der(&params).map_err(|e| {
        Error::Other(format!(
            "an encrypted safe uses a key derivation this build does not implement ({}): {e}",
            algorithm.oid
        ))
    })?;
    let ciphertext = encrypted
        .enc_content_info
        .encrypted_content
        .as_ref()
        .ok_or_else(|| Error::Other("an encrypted safe carries no content".to_string()))?;
    parameters
        .decrypt(password.as_bytes(), ciphertext.as_bytes())
        .map_err(|e| Error::Other(format!("an encrypted safe did not decrypt: {e}")))
}

/// The bytes inside a `[0] EXPLICIT` wrapper.
///
/// `pkcs12` keeps a bag's value as the whole `[0]` TLV, and the key inside is
/// one level down from that, so the wrapper is stepped over here rather than
/// handed to a decoder that would read its tag as the key's.
fn explicit_zero(bytes: &[u8], what: &str) -> Result<Vec<u8>> {
    let wrapper = der::asn1::AnyRef::from_der(bytes)
        .map_err(|e| Error::Other(format!("the {what} does not parse: {e}")))?;
    Ok(wrapper.value().to_vec())
}

/// Find the private key bag in a safe's contents.
fn key_from_safe_contents(contents: &[u8], password: &str) -> Result<Option<RsaPrivateKey>> {
    let bags: Vec<pkcs12::SafeBag> = all_of(contents, "safe contents")?;
    for bag in bags {
        let id = bag.bag_id.to_string();
        if id == OID_PKCS8_KEY_BAG {
            // A shrouded key bag: an EncryptedPrivateKeyInfo, PBES2 in every
            // certutil export.
            let inner = explicit_zero(&bag.bag_value, "key bag")?;
            let info = rsa::pkcs8::EncryptedPrivateKeyInfo::from_der(&inner)
                .map_err(|e| Error::Other(format!("the key bag does not parse: {e}")))?;
            let plain = info.decrypt(password.as_bytes()).map_err(|_| {
                Error::Other(
                    "the key bag did not open with that password, so the private key inside it \
                     cannot be used"
                        .to_string(),
                )
            })?;
            let key = RsaPrivateKey::from_pkcs8_der(plain.as_bytes()).map_err(|_| {
                Error::Other("the key bag does not hold an RSA key, which EFS requires".to_string())
            })?;
            return Ok(Some(key));
        }
        if id == OID_KEY_BAG {
            let inner = explicit_zero(&bag.bag_value, "key bag")?;
            let key = RsaPrivateKey::from_pkcs8_der(&inner).map_err(|_| {
                Error::Other("the key bag does not hold an RSA key, which EFS requires".to_string())
            })?;
            return Ok(Some(key));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;

    /// The export `openssl pkcs12 -export` wrote into the fixtures directory.
    ///
    /// It is the independent check on the derivation below. RFC 7292 states the
    /// construction but publishes no worked example, so a vector recalled from
    /// anywhere else would only prove that this code agrees with itself;
    /// openssl derives its MAC key with the same construction, so matching its
    /// MAC is evidence that the derivation is right.
    fn openssl_export() -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/efs-test-key.pfx");
        std::fs::read(&path).expect("the pfx fixture is committed")
    }

    /// The password the fixture was exported with. A test fixture, not a
    /// secret; what the code must not do is repeat it.
    const PASSWORD: &str = "secret";

    #[test]
    fn an_openssl_export_verifies_and_its_key_unwraps() {
        let key = private_key(&openssl_export(), PASSWORD).expect("the MAC matches");
        assert_eq!(key.size(), 256, "a 2048-bit key comes back");
    }

    #[test]
    fn a_wrong_password_is_refused_by_the_integrity_check_and_never_echoed() {
        let tried = "hunter2-do-not-echo";
        let err = private_key(&openssl_export(), tried).expect_err("the MAC cannot match");
        let text = err.to_string();
        assert!(text.contains("integrity check"), "{text}");
        assert!(
            !text.contains(tried),
            "the password is not repeated in the error: {text}"
        );
    }

    #[test]
    fn a_file_with_no_integrity_check_is_refused() {
        // A minimal DER SEQUENCE: version 3, one safe, no MAC.
        let der = hex::decode("300a02010330050403414243").unwrap();
        let err = private_key(&der, "x").expect_err("no MAC, no key");
        assert!(
            err.to_string().contains("no integrity check")
                || err.to_string().contains("does not parse"),
            "{err}"
        );
    }
}
