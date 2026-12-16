//! The `$EFS` stream: what an encrypted file needs before its bytes mean anything.
//!
//! An EFS-encrypted file has a `$LOGGED_UTILITY_STREAM` attribute named `$EFS`.
//! Its `$DATA` is encrypted with a random file encryption key (FEK), and the
//! `$EFS` stream holds that key encrypted to each party allowed to read the
//! file: one entry per user who may open it (a data decryption field, DDF) and
//! one per recovery agent (a data recovery field, DRF). Each entry names the
//! certificate it was encrypted to, by thumbprint, and the user it belongs to.
//!
//! There is no way to decrypt EFS without the private half of one of those
//! certificates. This module therefore does the thing that is useful without
//! one: it reads the stream and says, precisely, which certificate the file
//! needs and how the person holding it can produce the key file. "Encrypted,
//! cannot help you" leaves someone with nothing to go and find; a thumbprint and
//! an export command leaves them with a task.
//!
//! Layout is `include/ntfs-3g/layout.h`: `EFS_ATTR_HEADER`,
//! `EFS_DF_ARRAY_HEADER`, `EFS_DF_HEADER`, `EFS_DF_CREDENTIAL_HEADER`,
//! `EFS_DF_CERTIFICATE_THUMBPRINT_HEADER`. Every offset is checked before it is
//! followed; a stream that does not parse is reported as unreadable rather than
//! as an empty list, because "no entries" would read as "nothing to do".

use serde::{Deserialize, Serialize};

use crate::error::Result;

pub mod key;
pub mod pfx;

/// `$LOGGED_UTILITY_STREAM`, the attribute type the `$EFS` stream lives in.
pub const AT_LOGGED_UTILITY_STREAM: u32 = 0x100;
/// The name of that attribute on an encrypted file.
pub const EFS_STREAM_NAME: &str = "$EFS";
/// Whether this build can decrypt EFS when it is given a key.
///
/// The refusal is built from this, not from a sentence about what no build can
/// do: a binary that cannot decrypt must not suggest a flag it does not have,
/// and one that can must not deny it.
pub const DECRYPTS_WITH_KEY: bool = true;
/// `EFS_ATTR_HEADER` is this long: three 16-byte hashes follow the first four
/// words, then the two array offsets and a reserved word.
pub const ATTR_HEADER_LEN: usize = 0x4C;
/// The smallest stream NTFS will accept, from the same header comment.
pub const MIN_STREAM_LEN: usize = 0x54;

/// Which list an entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EfsEntryKind {
    /// A user who may open the file.
    Ddf,
    /// A recovery agent that may open the file.
    Drf,
}

impl EfsEntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EfsEntryKind::Ddf => "ddf",
            EfsEntryKind::Drf => "drf",
        }
    }
}

/// One party the file's key was encrypted to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EfsEntry {
    pub kind: EfsEntryKind,
    /// The account the entry belongs to, as the stream spells it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    /// The account's SID in `S-1-5-21-...` form, when the stream carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// SHA-1 thumbprint of the certificate the FEK was encrypted to, hex.
    pub thumbprint: String,
    /// The key container the certificate lives in, when it says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// The cryptographic provider that held the key, when it says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Size of the encrypted file encryption key in this entry.
    pub encrypted_key_bytes: u32,
    /// Where the wrapped key sits in the stream. Not reported: it is a byte
    /// offset inside one attribute, useful only to the code that unwraps it.
    #[serde(skip)]
    pub fek_at: usize,
}

/// What a file's key turned out to be, once a key file opened it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EfsDecryption {
    /// The certificate whose private key unwrapped the file's key.
    pub certificate: String,
    /// The algorithm the stream named, such as `AES-256-CBC`.
    pub algorithm: String,
    /// SHA-256 of the decrypted content, at the file's own size.
    pub plaintext_sha256: String,
    /// Bytes written.
    pub bytes: u64,
}

/// What the `$EFS` stream holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EfsStream {
    /// EFS version the stream declares.
    pub version: u32,
    /// CryptoAPI version the stream declares.
    pub crypto_api_version: u32,
    pub ddf: Vec<EfsEntry>,
    pub drf: Vec<EfsEntry>,
    /// Anything about the stream a reader should know before trusting it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl EfsStream {
    /// Every certificate the file could be opened with, in stream order.
    pub fn entries(&self) -> impl Iterator<Item = &EfsEntry> {
        self.ddf.iter().chain(self.drf.iter())
    }

    /// The certificate a person should go and find, when the stream names one.
    ///
    /// The first DDF is the user who encrypted the file, which is the one a
    /// person recovering their own file needs.
    pub fn primary(&self) -> Option<&EfsEntry> {
        self.ddf.first().or_else(|| self.drf.first())
    }

    /// The refusal, naming what is missing and how to produce it.
    ///
    /// `key_accepted` says whether this build can take a key at all: the export
    /// command is worth giving either way, but telling someone to pass a flag
    /// this binary does not have would be worse than saying nothing.
    pub fn refusal(&self, key_accepted: bool) -> String {
        let mut out = String::from("EFS-encrypted: ");
        match self.primary() {
            Some(entry) => {
                out.push_str(&format!(
                    "the file's key is encrypted to certificate {}",
                    entry.thumbprint
                ));
                if let Some(user) = entry.user_name.as_deref() {
                    out.push_str(&format!(" for {user}"));
                } else if let Some(sid) = entry.sid.as_deref() {
                    out.push_str(&format!(" for {sid}"));
                }
                out.push('.');
            }
            None => {
                out.push_str("the $EFS stream names no certificate this reader can follow.");
            }
        }
        out.push_str(&format!(
            " {} entry(ies) for users, {} for recovery agents.",
            self.ddf.len(),
            self.drf.len()
        ));
        if let Some(entry) = self.primary() {
            out.push_str(&format!(
                " Export that certificate with its private key on a machine that can open the \
                 file: certutil -exportPFX -p <password> -privatekey My {} efs-key.pfx",
                entry.thumbprint
            ));
            if key_accepted {
                out.push_str(
                    ", then either pass that .pfx with --efs-key efs-key.pfx and its \
                     password with --efs-password-file <password-file>, or convert it with: \
                     openssl pkcs12 -in efs-key.pfx -nodes -passin file:<password-file> -out \
                     efs-key.pem and pass that with --efs-key efs-key.pem. This build \
                     decrypts EFS when it is given that key, and not otherwise.",
                );
            } else {
                out.push_str(". This build cannot decrypt EFS, so the bytes are not written.");
            }
        }
        out
    }
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// A UTF-16 string at `base + offset`, when both are inside the buffer.
fn utf16_at(buf: &[u8], base: usize, offset: u32) -> Option<String> {
    if offset == 0 {
        return None;
    }
    let start = base.checked_add(offset as usize)?;
    if start + 2 > buf.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut at = start;
    while at + 2 <= buf.len() {
        let unit = u16le(buf, at)?;
        if unit == 0 {
            break;
        }
        units.push(unit);
        at += 2;
    }
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

/// A binary SID, formatted the way Windows writes it: `S-1-5-21-...`.
fn sid_at(buf: &[u8], base: usize, offset: u32) -> Option<String> {
    if offset == 0 {
        return None;
    }
    let start = base.checked_add(offset as usize)?;
    let revision = *buf.get(start)?;
    let count = *buf.get(start + 1)? as usize;
    if count > 15 || start + 8 + count * 4 > buf.len() {
        return None;
    }
    let mut authority = 0u64;
    for i in 0..6 {
        authority = (authority << 8) | *buf.get(start + 2 + i)? as u64;
    }
    let mut out = format!("S-{revision}-{authority}");
    for i in 0..count {
        let sub = u32le(buf, start + 8 + i * 4)?;
        out.push_str(&format!("-{sub}"));
    }
    Some(out)
}

/// Parse the `$EFS` stream of an encrypted file.
pub fn parse(stream: &[u8]) -> Result<EfsStream> {
    if stream.len() < MIN_STREAM_LEN {
        return Err(crate::error::Error::Malformed(format!(
            "the $EFS stream is {} bytes, shorter than the {MIN_STREAM_LEN} the format allows",
            stream.len()
        )));
    }
    let declared = u32le(stream, 0).unwrap_or(0) as usize;
    let mut out = EfsStream {
        version: u32le(stream, 8).unwrap_or(0),
        crypto_api_version: u32le(stream, 0x0C).unwrap_or(0),
        ..EfsStream::default()
    };
    if declared > stream.len() {
        out.notes.push(format!(
            "the $EFS stream declares {declared} bytes but only {} are present; offsets past the \
             end are not followed",
            stream.len()
        ));
    }
    let limit = declared.min(stream.len());
    let ddf_at = u32le(stream, 0x40).unwrap_or(0);
    let drf_at = u32le(stream, 0x44).unwrap_or(0);
    for (kind, at) in [(EfsEntryKind::Ddf, ddf_at), (EfsEntryKind::Drf, drf_at)] {
        if at == 0 {
            continue;
        }
        let base = at as usize;
        if base + 4 > limit {
            out.notes.push(format!(
                "the {} array offset {base:#x} is past the end of the stream",
                kind.as_str()
            ));
            continue;
        }
        let count = u32le(stream, base).unwrap_or(0) as usize;
        let mut field = base + 4;
        for i in 0..count {
            // Each field header says how long the whole field is, so the next
            // one is found by addition, never by a stride.
            let df_len = match u32le(stream, field) {
                Some(v) => v as usize,
                None => {
                    out.notes.push(format!(
                        "the {} entry {i} header runs past the end of the stream",
                        kind.as_str()
                    ));
                    break;
                }
            };
            if df_len < 0x14 || field + df_len > limit {
                out.notes.push(format!(
                    "the {} entry {i} declares a length of {df_len} that does not fit",
                    kind.as_str()
                ));
                break;
            }
            let cred_off = u32le(stream, field + 4).unwrap_or(0);
            let fek_size = u32le(stream, field + 8).unwrap_or(0);
            let fek_off = u32le(stream, field + 0x0C).unwrap_or(0);
            if fek_off != 0 && field + fek_off as usize + fek_size as usize > limit {
                out.notes.push(format!(
                    "the {} entry {i} points its key past the end of the field",
                    kind.as_str()
                ));
            }
            let cred = field + cred_off as usize;
            let mut entry = EfsEntry {
                kind,
                user_name: None,
                sid: None,
                thumbprint: String::new(),
                container: None,
                provider: None,
                encrypted_key_bytes: fek_size,
                fek_at: if fek_off == 0 {
                    0
                } else {
                    field + fek_off as usize
                },
            };
            if cred_off != 0 && cred + 0x1C <= limit {
                entry.sid = sid_at(stream, cred, u32le(stream, cred + 4).unwrap_or(0));
                let cred_type = u32le(stream, cred + 8).unwrap_or(0);
                // Type 3 is a certificate thumbprint, which is the only kind a
                // private key file can be matched against. The others name a
                // CryptoAPI container instead, and are reported as such.
                let thumb_hdr_off = u32le(stream, cred + 0x10).unwrap_or(0);
                if cred_type == 3 && thumb_hdr_off != 0 {
                    let thumb_hdr = cred + thumb_hdr_off as usize;
                    if thumb_hdr + 0x14 <= limit {
                        let thumb_off = u32le(stream, thumb_hdr).unwrap_or(0) as usize;
                        let thumb_len = u32le(stream, thumb_hdr + 4).unwrap_or(0) as usize;
                        if thumb_len > 0 && thumb_hdr + thumb_off + thumb_len <= limit {
                            entry.thumbprint = hex::encode(
                                &stream[thumb_hdr + thumb_off..thumb_hdr + thumb_off + thumb_len],
                            );
                        }
                        entry.container =
                            utf16_at(stream, thumb_hdr, u32le(stream, thumb_hdr + 8).unwrap_or(0));
                        entry.provider = utf16_at(
                            stream,
                            thumb_hdr,
                            u32le(stream, thumb_hdr + 0x0C).unwrap_or(0),
                        );
                        entry.user_name = utf16_at(
                            stream,
                            thumb_hdr,
                            u32le(stream, thumb_hdr + 0x10).unwrap_or(0),
                        );
                    }
                } else if cred_type != 3 {
                    out.notes.push(format!(
                        "the {} entry {i} names a credential of type {cred_type}, not a \
                         certificate thumbprint; its key cannot be matched to a key file",
                        kind.as_str()
                    ));
                }
            }
            if entry.thumbprint.is_empty() {
                out.notes.push(format!(
                    "the {} entry {i} carries no certificate thumbprint",
                    kind.as_str()
                ));
            }
            match kind {
                EfsEntryKind::Ddf => out.ddf.push(entry),
                EfsEntryKind::Drf => out.drf.push(entry),
            }
            field += df_len;
        }
    }
    if out.ddf.is_empty() && out.drf.is_empty() {
        out.notes.push(
            "the $EFS stream names no user and no recovery agent, so nothing can decrypt this \
             file, not even with a key"
                .to_string(),
        );
    }
    Ok(out)
}

/// The `$EFS` stream of a record, when it has one.
///
/// A record whose `$EFS` attribute is gone - because the record was reused, or
/// the attribute was deleted with the file - cannot be decrypted at all: the
/// file's own key lived in that stream, and no certificate brings it back. That
/// case is reported as its own answer rather than as a missing key.
pub fn stream_of(record: &crate::ntfs::MftRecord) -> Option<&crate::ntfs::Attribute> {
    record
        .attrs
        .iter()
        .find(|a| a.atype == AT_LOGGED_UTILITY_STREAM && a.name == EFS_STREAM_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal `$EFS` stream: one DDF entry for a user, no DRF.
    pub(crate) fn sample_stream(thumbprint: &[u8], user: &str) -> Vec<u8> {
        let mut out = vec![0u8; ATTR_HEADER_LEN];
        // Offsets are filled in as the pieces are laid out.
        let mut at = ATTR_HEADER_LEN;
        let ddf_at = at;
        at += 4; // the array's count
        let df_at = at;
        at += 0x14; // the field header
        let cred_at = at;
        at += 0x1C; // the credential header
        let thumb_hdr_at = at;
        at += 0x14; // the thumbprint header
        let thumb_at = at;
        at += thumbprint.len();
        at = (at + 1) & !1;
        let user_at = at;
        at += (user.encode_utf16().count() + 1) * 2;
        at = (at + 1) & !1;
        let fek_at = at;
        at += 256;

        out.resize(at, 0);
        let df_len = at - df_at;
        out[0..4].copy_from_slice(&(at as u32).to_le_bytes());
        out[8..0x0C].copy_from_slice(&2u32.to_le_bytes());
        out[0x40..0x44].copy_from_slice(&(ddf_at as u32).to_le_bytes());
        out[ddf_at..ddf_at + 4].copy_from_slice(&1u32.to_le_bytes());
        out[df_at..df_at + 4].copy_from_slice(&(df_len as u32).to_le_bytes());
        out[df_at + 4..df_at + 8].copy_from_slice(&((cred_at - df_at) as u32).to_le_bytes());
        out[df_at + 8..df_at + 0x0C].copy_from_slice(&256u32.to_le_bytes());
        out[df_at + 0x0C..df_at + 0x10].copy_from_slice(&((fek_at - df_at) as u32).to_le_bytes());
        out[cred_at..cred_at + 4].copy_from_slice(&((thumb_hdr_at - cred_at) as u32).to_le_bytes());
        out[cred_at + 8..cred_at + 0x0C].copy_from_slice(&3u32.to_le_bytes());
        out[cred_at + 0x10..cred_at + 0x14]
            .copy_from_slice(&((thumb_hdr_at - cred_at) as u32).to_le_bytes());
        out[thumb_hdr_at..thumb_hdr_at + 4].copy_from_slice(&0x14u32.to_le_bytes());
        out[thumb_hdr_at + 4..thumb_hdr_at + 8]
            .copy_from_slice(&(thumbprint.len() as u32).to_le_bytes());
        out[thumb_hdr_at + 0x10..thumb_hdr_at + 0x14]
            .copy_from_slice(&((user_at - thumb_hdr_at) as u32).to_le_bytes());
        out[thumb_at..thumb_at + thumbprint.len()].copy_from_slice(thumbprint);
        for (i, unit) in user.encode_utf16().enumerate() {
            out[user_at + i * 2..user_at + i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
        out
    }

    #[test]
    fn a_stream_names_its_certificate_and_its_user() {
        let thumb = [0xABu8; 20];
        let stream = sample_stream(&thumb, "IBRAHIM-DESKTOP\\ibrahim");
        let parsed = parse(&stream).expect("the sample parses");
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.ddf.len(), 1);
        assert!(parsed.drf.is_empty());
        let entry = &parsed.ddf[0];
        assert_eq!(entry.thumbprint, hex::encode(thumb));
        assert_eq!(entry.user_name.as_deref(), Some("IBRAHIM-DESKTOP\\ibrahim"));
        assert_eq!(entry.encrypted_key_bytes, 256);
    }

    #[test]
    fn the_refusal_names_the_certificate_and_the_export_command() {
        let stream = sample_stream(&[0x11; 20], "PC\\ibrahim");
        let parsed = parse(&stream).expect("parses");
        let text = parsed.refusal(false);
        assert!(text.contains(&hex::encode([0x11u8; 20])), "{text}");
        assert!(text.contains("PC\\ibrahim"), "{text}");
        assert!(text.contains("certutil -exportPFX"), "{text}");
        assert!(text.contains("1 entry(ies) for users"), "{text}");
        assert!(
            !text.contains("--efs-key"),
            "a build without key support must not suggest a flag it does not have: {text}"
        );
        assert!(
            text.contains("This build cannot decrypt EFS"),
            "the sentence is about this build, not about every build: {text}"
        );
        let with_key = parsed.refusal(true);
        assert!(
            with_key.contains("--efs-key efs-key.pem"),
            "a build with a decryptor says how to use it: {with_key}"
        );
        assert!(
            with_key.contains("--efs-password-file"),
            "and names the way to open a .pfx with it: {with_key}"
        );
        assert!(
            !with_key.contains("cannot decrypt"),
            "and does not deny a capability it has: {with_key}"
        );
    }

    #[test]
    fn a_stream_that_does_not_parse_is_an_error_not_an_empty_list() {
        assert!(parse(&[0u8; 8]).is_err());
        // A stream that declares a DDF array past its own end keeps a note.
        let mut stream = sample_stream(&[0x22; 20], "x");
        stream[0x40..0x44].copy_from_slice(&0xFFFFu32.to_le_bytes());
        let parsed = parse(&stream).expect("still parses");
        assert!(parsed.ddf.is_empty());
        assert!(parsed.notes.iter().any(|n| n.contains("past the end")));
    }
}
