//! Writing recovered bytes to a destination without ever replacing a file that
//! is already there, and without letting a record's own name choose where on
//! disk the bytes land.
//!
//! Two separate jobs, and both are needed:
//!
//! * the name: a deleted file's name comes off the volume, so it is attacker
//!   controlled in exactly the cases this tool exists for. Every component is
//!   reduced to one that cannot leave the destination (no `.`, no `..`, no
//!   separators, no reserved device name, no trailing dot or space) and the
//!   change is reported, because a silently renamed file is its own small lie;
//! * the write: `create_new` rather than create-and-truncate, so an existing
//!   file is a conflict the caller has to answer rather than a file that
//!   disappears.
//!
//! The directory walk refuses a symlink anywhere under the destination. That is
//! a check, not a lock: a local attacker who can create a symlink inside the
//! destination between the check and the write still wins that race. Closing it
//! needs `openat` with `O_NOFOLLOW` on a directory handle, which this crate does
//! not link against, so the limit is stated here and in the extraction report
//! instead of being implied away.

use std::fs::File;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::error::{Error, Result};

/// What to do when the destination path already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Write beside it under a name built from the record's identity.
    #[default]
    Rename,
    /// Leave the existing file alone and report the record as skipped.
    Skip,
    /// Stop the run: the caller asked not to guess, and it does not.
    Cancel,
}

impl ConflictPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            ConflictPolicy::Rename => "rename",
            ConflictPolicy::Skip => "skip",
            ConflictPolicy::Cancel => "cancel",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "rename" => Some(ConflictPolicy::Rename),
            "skip" => Some(ConflictPolicy::Skip),
            "cancel" => Some(ConflictPolicy::Cancel),
            _ => None,
        }
    }
}

/// Longest single path component written, in bytes. 255 is the usual limit on
/// both NTFS and ext4; 200 leaves room for a rename suffix.
const MAX_COMPONENT_BYTES: usize = 200;

/// Names Windows refuses whatever the directory, and that a program opening
/// them reaches as a device instead of a file.
const RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// One record's path, made safe, and whether anything had to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafePath {
    pub parts: Vec<String>,
    /// True when a component was altered: the report says so, because the file
    /// on disk then does not carry the name the record did.
    pub altered: bool,
}

/// Reduce a record's path to components that cannot leave the destination.
///
/// `raw` is the path the volume records (`\dir\sub\name`). `name` is the
/// record's own name, used when the path is empty and for the last component,
/// which is the file itself.
pub fn safe_path(raw: &str, name: &str) -> SafePath {
    let mut parts: Vec<String> = Vec::new();
    let mut altered = false;

    let raw_parts: Vec<&str> = raw.split('\\').filter(|p| !p.is_empty()).collect();
    let count = raw_parts.len();
    for (i, part) in raw_parts.iter().enumerate() {
        // The last component is the file; the record's own name is what it is
        // called, and the path only repeats it.
        let source = if i + 1 == count { name } else { part };
        let (safe, changed) = component(source);
        altered |= changed;
        parts.push(safe);
    }
    if parts.is_empty() {
        let (safe, changed) = component(name);
        altered |= changed;
        parts.push(safe);
    }
    // A record whose path is deeper than any filesystem allows is truncated
    // rather than refused: the file is still the file.
    if parts.len() > 64 {
        let tail: Vec<String> = parts.split_off(parts.len() - 64);
        parts = tail;
        altered = true;
    }
    SafePath { parts, altered }
}

/// The destination-relative path a record's own stream would be written to.
///
/// This is `safe_path` with its parts joined by `/`. It exists so a screen can
/// count how many files already exist at a destination before a run, without
/// keeping a second copy of the rules extraction writes through: the same
/// function decides the name here and at write time, so the two cannot drift.
///
/// It names the path the record would take on a clean destination. Under the
/// rename policy an existing file moves the name, and that is decided at write
/// time against the directory as it stands then, not here.
pub fn target_rel(raw: &str, name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let joined = safe_path(raw, name).parts.join("/");
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

/// One component, safe to create inside the destination.
///
/// Returns the component and whether it differs from what the volume said.
pub fn component(raw: &str) -> (String, bool) {
    let mut changed = false;
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let mapped = match ch {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => {
                changed = true;
                '_'
            }
            // Control characters have no place in a file name and some of them
            // end the string early in APIs that take a C string.
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                changed = true;
                '_'
            }
            c => c,
        };
        out.push(mapped);
    }

    // A trailing dot or space is legal here and not on Windows, where the name
    // would come back without it: strip both, so the name on disk is the name
    // reported.
    let trimmed = out.trim_end_matches(['.', ' ']).to_string();
    if trimmed.len() != out.len() {
        changed = true;
        out = trimmed;
    }
    if out.is_empty() {
        changed = true;
        out.push('_');
    }
    if out == "." || out == ".." {
        // The one case that matters: a component that is a directory reference
        // rather than a name.
        changed = true;
        out = "_".to_string();
    }
    // `CON`, `con.txt` and `CON ` all reach the console device on Windows.
    let stem = out.split('.').next().unwrap_or("").trim_end();
    if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(stem)) {
        changed = true;
        out.insert(0, '_');
    }
    if out.len() > MAX_COMPONENT_BYTES {
        changed = true;
        out = truncate_chars(&out, MAX_COMPONENT_BYTES);
    }
    (out, changed)
}

fn truncate_chars(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// A destination path for one record, or `None` when the caller chose to skip a
/// file that is already there.
///
/// The parent directories are created (and checked for symlinks) here, so a
/// caller that gets a path can open it and nothing in between can change what
/// it means.
pub fn resolve(
    root: &Path,
    parts: &[String],
    record: u32,
    sequence: u16,
    policy: ConflictPolicy,
) -> Result<Option<PathBuf>> {
    let dir = ensure_dirs(root, &parts[..parts.len().saturating_sub(1)])?;
    let name = match parts.last() {
        Some(name) => name.clone(),
        None => {
            return Err(Error::Other(
                "a record produced no file name to write".to_string(),
            ))
        }
    };
    let candidate = dir.join(&name);
    if !candidate.exists() {
        return Ok(Some(candidate));
    }
    match policy {
        ConflictPolicy::Skip => Ok(None),
        ConflictPolicy::Cancel => Err(Error::Other(format!(
            "extraction stopped: {} already exists, and the run was told to cancel on a conflict \
             rather than skip or rename",
            candidate.display()
        ))),
        ConflictPolicy::Rename => {
            // Deterministic: the same image and the same record always produce
            // the same name, so two runs of the same scan agree.
            let (stem, ext) = split_extension(&name);
            for attempt in 0..1000u32 {
                let candidate = dir.join(format!(
                    "{stem} (mft-{record}-seq-{sequence}{}){ext}",
                    if attempt == 0 {
                        String::new()
                    } else {
                        format!("-{attempt}")
                    }
                ));
                if !candidate.exists() {
                    return Ok(Some(candidate));
                }
            }
            Err(Error::Other(format!(
                "no free name for {} after 1000 attempts",
                dir.join(&name).display()
            )))
        }
    }
}

fn split_extension(name: &str) -> (String, String) {
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => (name[..i].to_string(), name[i..].to_string()),
        _ => (name.to_string(), String::new()),
    }
}

/// Create the directories a record's path needs, refusing a symlink anywhere on
/// the way and keeping the result inside `root`.
pub fn ensure_dirs(root: &Path, parts: &[String]) -> Result<PathBuf> {
    std::fs::create_dir_all(root).map_err(|e| {
        Error::Other(format!(
            "cannot create the extraction directory {}: {e}",
            root.display()
        ))
    })?;
    let root_canon = std::fs::canonicalize(root).map_err(|e| {
        Error::Other(format!(
            "cannot resolve the extraction directory {}: {e}",
            root.display()
        ))
    })?;
    let mut current = root.to_path_buf();
    for part in parts {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::Other(format!(
                    "refusing to write through the symlink {}: recovered bytes stay inside the \
                     destination directory",
                    current.display()
                )))
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(Error::Other(format!(
                    "cannot create {}: a file of that name is in the way",
                    current.display()
                )))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current).map_err(|e| {
                    Error::Other(format!("cannot create {}: {e}", current.display()))
                })?;
            }
            Err(e) => {
                return Err(Error::Other(format!(
                    "cannot inspect {}: {e}",
                    current.display()
                )))
            }
        }
    }
    let canon = std::fs::canonicalize(&current).map_err(|e| {
        Error::Other(format!("cannot resolve {}: {e}", current.display()))
    })?;
    if !canon.starts_with(&root_canon) {
        return Err(Error::Other(format!(
            "refusing to write to {}, which resolves outside the destination {}",
            canon.display(),
            root_canon.display()
        )));
    }
    Ok(current)
}

/// Open a new file, failing when the name is taken.
pub fn create_new(path: &Path) -> Result<File> {
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => Ok(file),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::Other(format!(
            "{} already exists: recovered bytes are never written over an existing file",
            path.display()
        ))),
        Err(e) => Err(Error::Other(format!(
            "cannot create {}: {e}",
            path.display()
        ))),
    }
}

/// A file being written under a temporary name in its own directory.
///
/// The bytes go to `<name>.jx-part-<pid>-<n>` and are moved to the real name
/// only when the write is complete. A crash, a panic or a refusal mid-write
/// leaves the temporary file and never a half file under the recovered name:
/// a person who sees `holiday.jpg` in the output can believe it is the whole
/// file, which is not true of a file that was still being written when the
/// process stopped.
///
/// The publish step is `rename`, which is atomic within a directory. It is not
/// `renameat2(RENAME_NOREPLACE)`, which this crate does not link against: the
/// existence check just before the rename leaves a window, so the guarantee is
/// "no file of ours is ever overwritten" and not "no file at all".
pub struct Staged {
    final_path: PathBuf,
    temp_path: PathBuf,
    file: Option<File>,
    published: bool,
}

impl Staged {
    /// Start a file that will be published at `final_path`.
    pub fn create(final_path: &Path) -> Result<Staged> {
        let dir = final_path.parent().unwrap_or_else(|| Path::new("."));
        let name = final_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "recovered".to_string());
        for attempt in 0..64u32 {
            let temp_path = dir.join(format!(
                ".{name}.jx-part-{}-{attempt}",
                std::process::id()
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
            {
                Ok(file) => {
                    return Ok(Staged {
                        final_path: final_path.to_path_buf(),
                        temp_path,
                        file: Some(file),
                        published: false,
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(Error::Other(format!(
                        "cannot create {}: {e}",
                        temp_path.display()
                    )))
                }
            }
        }
        Err(Error::Other(format!(
            "cannot find a free temporary name beside {}",
            final_path.display()
        )))
    }

    pub fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        match self.file.as_mut() {
            Some(f) => f.write_all(bytes).map_err(|e| {
                Error::Other(format!("cannot write {}: {e}", self.temp_path.display()))
            }),
            None => Err(Error::Other(format!(
                "{} was already published",
                self.temp_path.display()
            ))),
        }
    }

    /// The path the bytes are in right now, for a caller that wants to look.
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    /// Move the finished file to `path`, which must not already exist.
    pub fn publish_to(mut self, path: &Path) -> Result<()> {
        self.file = None;
        if path.exists() {
            let _ = std::fs::remove_file(&self.temp_path);
            self.published = true;
            return Err(Error::Other(format!(
                "{} already exists: recovered bytes are never written over an existing file",
                path.display()
            )));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Error::Other(format!("cannot create {}: {e}", parent.display())))?;
        }
        std::fs::rename(&self.temp_path, path).map_err(|e| {
            Error::Other(format!(
                "cannot move {} to {}: {e}",
                self.temp_path.display(),
                path.display()
            ))
        })?;
        self.published = true;
        Ok(())
    }

    /// Move the finished file to the name it was created for.
    pub fn publish(self) -> Result<()> {
        let path = self.final_path.clone();
        self.publish_to(&path)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.published {
            self.file = None;
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

/// Write a whole buffer to a new file, refusing to replace one that is there.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    // Staged: the file appears at its name only when every byte is there.
    let mut staged = Staged::create(path)?;
    staged.write_all(bytes)?;
    staged.publish()
}

/// Whether `path`, as it stands on disk, is still inside `root`.
///
/// Used by the tests and by the extraction report to state the guarantee it
/// checked rather than the one it meant.
pub fn is_inside(root: &Path, path: &Path) -> bool {
    let root = match std::fs::canonicalize(root) {
        Ok(root) => root,
        Err(_) => return false,
    };
    let parent = path.parent().unwrap_or(path);
    match std::fs::canonicalize(parent) {
        Ok(parent) => parent.starts_with(&root),
        Err(_) => false,
    }
}

/// True when every component of `path` is a plain name: no `.`, no `..`, no
/// separator and no drive prefix. A last line of defence for a caller that built
/// a path some other way.
pub fn is_plain_relative(path: &Path) -> bool {
    !path.is_absolute()
        && path.components().all(|c| match c {
            Component::Normal(_) => true,
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_staged_file_that_is_dropped_leaves_nothing() {
        let dir = std::env::temp_dir().join(format!("jx-stage-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let final_path = dir.join("recovered.bin");
        let _ = std::fs::remove_file(&final_path);
        {
            let mut staged = Staged::create(&final_path).expect("staged");
            staged.write_all(b"half a file").expect("write");
            // Dropped without publishing: what a crash or a refusal leaves.
        }
        assert!(!final_path.exists(), "nothing appears under the recovered name");
        let left: Vec<_> = std::fs::read_dir(&dir)
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "the temporary file goes too: {left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publishing_refuses_to_replace_a_file_that_is_there() {
        let dir = std::env::temp_dir().join(format!("jx-stage2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let final_path = dir.join("kept.bin");
        std::fs::write(&final_path, b"already here").expect("existing");
        let mut staged = Staged::create(&final_path).expect("staged");
        staged.write_all(b"recovered").expect("write");
        let error = staged.publish().expect_err("a taken name is refused");
        assert!(
            format!("{error}").contains("never written over"),
            "the refusal says why: {error}"
        );
        assert_eq!(
            std::fs::read(&final_path).expect("still there"),
            b"already here",
            "the existing file is untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dot_components_never_survive() {
        let safe = safe_path("\\..\\..\\etc\\passwd", "passwd");
        assert_eq!(safe.parts, vec!["_", "_", "etc", "passwd"]);
        assert!(safe.altered);
        assert!(is_plain_relative(Path::new(&safe.parts.join("/"))));
    }

    #[test]
    fn a_file_named_dot_dot_is_not_a_directory_reference() {
        let safe = safe_path("\\", "..");
        assert_eq!(safe.parts, vec!["_"]);
        assert!(safe.altered);
    }

    #[test]
    fn separators_and_drive_prefixes_are_neutralised() {
        let (name, changed) = component("C:\\Windows\\System32");
        assert_eq!(name, "C__Windows_System32");
        assert!(changed);
    }

    #[test]
    fn unc_prefix_is_not_absolute() {
        let safe = safe_path("\\\\server\\share\\x.txt", "x.txt");
        assert!(is_plain_relative(Path::new(&safe.parts.join("/"))));
        assert_eq!(safe.parts.last().unwrap(), "x.txt");
    }

    #[test]
    fn reserved_device_names_are_prefixed() {
        for raw in ["CON", "con.txt", "NUL", "COM1", "lpt9.log"] {
            let (name, changed) = component(raw);
            assert!(changed, "{raw} should be treated as reserved");
            assert!(name.starts_with('_'), "{raw} -> {name}");
        }
        assert_eq!(component("console.log").1, false);
    }

    #[test]
    fn trailing_dots_and_spaces_are_stripped() {
        assert_eq!(component("report.").0, "report");
        assert_eq!(component("report ").0, "report");
        assert_eq!(component("...").0, "_");
    }

    #[test]
    fn long_names_are_truncated_on_a_character_boundary() {
        let raw = "ت".repeat(300);
        let (name, changed) = component(&raw);
        assert!(changed);
        assert!(name.len() <= MAX_COMPONENT_BYTES);
        assert!(name.chars().all(|c| c == 'ت'));
    }
}
