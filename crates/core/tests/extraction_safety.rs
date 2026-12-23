//! The extraction destination contract, exercised against a real filesystem.
//!
//! These are the cases the product brief lists by name: a `..` component, an
//! absolute path, a Windows drive path, a UNC path, a symlink escape, an
//! existing destination file, duplicate names, and the same path arriving from
//! two different records. They run on a scratch directory in the system temp
//! dir, because the thing under test is what the filesystem does, not what a
//! string function returns.

use std::path::{Path, PathBuf};

use jx_forensics_core::safeio::{
    component, create_new, ensure_dirs, is_inside, resolve, safe_path, write_new, ConflictPolicy,
};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "jx-safeio-{}-{}-{}",
        std::process::id(),
        stamp,
        name
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    Scratch(dir)
}

fn parts(raw: &str, name: &str) -> Vec<String> {
    safe_path(raw, name).parts
}

#[test]
fn a_parent_reference_never_leaves_the_destination() {
    let s = scratch("dots");
    let out = resolve(&s.0, &parts("\\..\\..\\etc", "passwd"), 7, 1, ConflictPolicy::Rename)
        .expect("resolve succeeds")
        .expect("a path is produced");
    assert!(is_inside(&s.0, &out), "{} escaped {}", out.display(), s.0.display());
    write_new(&out, b"x").expect("written");
    assert!(out.exists());
    assert!(
        !s.0.join("..").join("etc").join("passwd").exists(),
        "nothing was written outside the destination"
    );
}

#[test]
fn absolute_drive_and_unc_paths_become_plain_names() {
    let s = scratch("absolute");
    for (raw, name) in [
        ("C:\\Windows\\System32\\drivers\\etc\\hosts", "hosts"),
        ("\\\\server\\share\\file.txt", "file.txt"),
        ("/etc/shadow", "shadow"),
    ] {
        let safe = safe_path(raw, name);
        let out = resolve(&s.0, &safe.parts, 1, 0, ConflictPolicy::Rename)
            .expect("resolve")
            .expect("path");
        assert!(is_inside(&s.0, &out), "{raw} -> {}", out.display());
        assert!(
            !Path::new(&safe.parts.join("/")).is_absolute(),
            "{raw} produced an absolute path"
        );
    }
}

#[test]
fn an_existing_file_is_renamed_beside_never_replaced() {
    let s = scratch("exists");
    let p = parts("\\folder", "report.txt");
    let first = resolve(&s.0, &p, 42, 3, ConflictPolicy::Rename)
        .expect("resolve")
        .expect("path");
    write_new(&first, b"first").expect("written");

    let second = resolve(&s.0, &p, 42, 3, ConflictPolicy::Rename)
        .expect("resolve")
        .expect("path");
    assert_ne!(first, second, "the second record gets its own name");
    assert!(
        second
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains("mft-42-seq-3"),
        "the new name carries the record's identity: {}",
        second.display()
    );
    write_new(&second, b"second").expect("written");

    assert_eq!(std::fs::read(&first).unwrap(), b"first", "the first file is untouched");
    assert_eq!(std::fs::read(&second).unwrap(), b"second");
}

#[test]
fn the_same_image_produces_the_same_rename_twice() {
    let s = scratch("deterministic");
    let p = parts("\\", "notes.md");
    let a = resolve(&s.0, &p, 11, 1, ConflictPolicy::Rename).unwrap().unwrap();
    write_new(&a, b"a").unwrap();
    let b = resolve(&s.0, &p, 11, 1, ConflictPolicy::Rename).unwrap().unwrap();
    let c = {
        // A second run over the same destination reaches the same next name.
        write_new(&b, b"b").unwrap();
        resolve(&s.0, &p, 11, 1, ConflictPolicy::Rename).unwrap().unwrap()
    };
    assert!(b.file_name().unwrap().to_string_lossy().contains("mft-11-seq-1"));
    assert!(c.file_name().unwrap().to_string_lossy().contains("mft-11-seq-1"));
}

#[test]
fn skip_leaves_the_existing_file_and_writes_nothing() {
    let s = scratch("skip");
    let p = parts("\\", "photo.jpg");
    let first = resolve(&s.0, &p, 5, 0, ConflictPolicy::Rename).unwrap().unwrap();
    write_new(&first, b"original").unwrap();
    let decision = resolve(&s.0, &p, 5, 0, ConflictPolicy::Skip).unwrap();
    assert!(decision.is_none(), "skip reports no destination");
    assert_eq!(std::fs::read(&first).unwrap(), b"original");
}

#[test]
fn cancel_stops_the_run_with_a_reason() {
    let s = scratch("cancel");
    let p = parts("\\", "data.bin");
    let first = resolve(&s.0, &p, 9, 2, ConflictPolicy::Rename).unwrap().unwrap();
    write_new(&first, b"keep").unwrap();
    let err = resolve(&s.0, &p, 9, 2, ConflictPolicy::Cancel)
        .expect_err("cancel refuses to continue");
    assert!(
        err.to_string().contains("already exists"),
        "the error names the conflict: {err}"
    );
    assert_eq!(std::fs::read(&first).unwrap(), b"keep");
}

#[test]
fn writing_twice_never_replaces() {
    let s = scratch("twice");
    let p = parts("\\", "once.txt");
    let out = resolve(&s.0, &p, 1, 0, ConflictPolicy::Rename).unwrap().unwrap();
    write_new(&out, b"one").unwrap();
    let err = write_new(&out, b"two").expect_err("create_new refuses an existing file");
    assert!(err.to_string().contains("already exists"), "{err}");
    assert_eq!(std::fs::read(&out).unwrap(), b"one");
}

#[cfg(unix)]
#[test]
fn a_symlinked_directory_is_refused_rather_than_followed() {
    use std::os::unix::fs::symlink;
    let s = scratch("symlink-dir");
    let outside = s.0.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let root = s.0.join("root");
    std::fs::create_dir_all(&root).unwrap();
    // The record's path is \escape\payload.bin, and "escape" is a symlink out.
    symlink(&outside, root.join("escape")).unwrap();

    let err = resolve(
        &root,
        &parts("\\escape\\payload.bin", "payload.bin"),
        3,
        0,
        ConflictPolicy::Rename,
    )
    .expect_err("a symlink in the destination is refused");
    assert!(
        err.to_string().contains("symlink"),
        "the error says what it refused: {err}"
    );
    assert!(
        !outside.join("payload.bin").exists(),
        "nothing was written through the symlink"
    );
}

#[cfg(unix)]
#[test]
fn an_existing_symlink_at_the_file_path_is_not_written_through() {
    use std::os::unix::fs::symlink;
    let s = scratch("symlink-file");
    let target = s.0.join("target.txt");
    std::fs::write(&target, b"original").unwrap();
    let root = s.0.join("root");
    std::fs::create_dir_all(&root).unwrap();
    symlink(&target, root.join("link.txt")).unwrap();

    // create_new on the symlink's own name fails rather than following it, and
    // the resolve step sees the name as taken and renames beside it.
    let out = resolve(&root, &parts("\\", "link.txt"), 4, 1, ConflictPolicy::Rename)
        .unwrap()
        .unwrap();
    write_new(&out, b"recovered").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"original", "the target is untouched");
    assert_eq!(std::fs::read(&out).unwrap(), b"recovered");
}

#[test]
fn two_records_with_one_path_do_not_collide() {
    let s = scratch("collision");
    let p = parts("\\same\\name.txt", "name.txt");
    let a = resolve(&s.0, &p, 100, 1, ConflictPolicy::Rename).unwrap().unwrap();
    write_new(&a, b"record 100").unwrap();
    let b = resolve(&s.0, &p, 101, 1, ConflictPolicy::Rename).unwrap().unwrap();
    write_new(&b, b"record 101").unwrap();
    assert_ne!(a, b);
    assert_eq!(std::fs::read(&a).unwrap(), b"record 100");
    assert_eq!(std::fs::read(&b).unwrap(), b"record 101");
}

#[test]
fn a_component_that_would_be_a_device_name_is_not_one() {
    let s = scratch("reserved");
    let out = resolve(&s.0, &parts("\\", "CON"), 1, 0, ConflictPolicy::Rename)
        .unwrap()
        .unwrap();
    assert_eq!(component("CON").0, "_CON");
    assert!(out.to_string_lossy().contains("_CON"));
}

#[test]
fn a_deep_path_is_created_one_checked_directory_at_a_time() {
    let s = scratch("deep");
    let p = parts("\\a\\b\\c\\d\\e\\file.txt", "file.txt");
    let dir = ensure_dirs(&s.0, &p[..p.len() - 1]).expect("directories created");
    assert!(dir.ends_with("e"));
    assert!(is_inside(&s.0, &dir));
    let out = resolve(&s.0, &p, 1, 0, ConflictPolicy::Rename).unwrap().unwrap();
    write_new(&out, b"deep").unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"deep");
}

#[test]
fn a_file_where_a_directory_belongs_is_reported_not_replaced() {
    let s = scratch("file-in-the-way");
    let root = s.0.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("folder"), b"i am a file").unwrap();
    let err = resolve(
        &root,
        &parts("\\folder\\x.txt", "x.txt"),
        1,
        0,
        ConflictPolicy::Rename,
    )
        .expect_err("a file cannot become a directory");
    assert!(err.to_string().contains("in the way"), "{err}");
    assert_eq!(std::fs::read(root.join("folder")).unwrap(), b"i am a file");
}

#[test]
fn create_new_reports_the_name_it_could_not_take() {
    let s = scratch("create-new");
    let out = s.0.join("x.bin");
    create_new(&out).expect("first create succeeds");
    let err = create_new(&out).expect_err("second create fails");
    assert!(err.to_string().contains("already exists"), "{err}");
}
