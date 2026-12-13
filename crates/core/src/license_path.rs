//! Where the paid edition looks for a licence when nobody says otherwise.
//!
//! One list, in the core, so the app and the command line cannot disagree: a
//! buyer who imports a licence on the Licence screen and then runs the CLI must
//! not have to know a second path. The file name is `license.key` everywhere,
//! because that is what the engine reads and what a buyer is told to look for.

use std::path::PathBuf;

/// Every place a licence may be, in the order they are tried.
///
/// The application directory comes first: on Windows that is where the app puts
/// the file it imports. Then the user's configuration directory, then the
/// working directory, which is what a script or a test uses.
pub fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(dir) = std::env::var("APPDATA") {
        out.push(PathBuf::from(dir).join("UNDELETE PRO").join("license.key"));
    }
    if let Ok(dir) = std::env::var("XDG_CONFIG_HOME") {
        out.push(PathBuf::from(dir).join("undelete-pro").join("license.key"));
    } else if let Ok(home) = std::env::var("HOME") {
        out.push(
            PathBuf::from(home)
                .join(".config")
                .join("undelete-pro")
                .join("license.key"),
        );
    }
    out.push(PathBuf::from("license.key"));
    out
}

/// Where a licence is written when the app installs one: the user's own
/// configuration directory, never the working directory, because a licence in
/// whatever folder the app happened to start in is a licence that disappears.
pub fn default_location() -> PathBuf {
    candidates()
        .into_iter()
        .find(|path| path.components().count() > 1)
        .unwrap_or_else(|| PathBuf::from("license.key"))
}

/// Write a licence where the engine will find it next time.
///
/// Only ever called with text that already verified: installing a file that was
/// refused would leave a file behind that fails on every start, which reads as a
/// broken app rather than as a refused licence.
pub fn install(text: &str) -> std::io::Result<PathBuf> {
    let path = default_location();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&path)?.permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(&path, permissions)?;
    }
    Ok(path)
}

/// The first candidate that exists, if any.
pub fn existing() -> Option<PathBuf> {
    candidates().into_iter().find(|path| path.exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_working_directory_is_always_tried() {
        assert_eq!(candidates().last(), Some(&PathBuf::from("license.key")));
    }

    #[test]
    fn every_candidate_is_named_license_key() {
        for path in candidates() {
            assert_eq!(
                path.file_name().and_then(|n| n.to_str()),
                Some("license.key")
            );
        }
    }
}
