use super::*;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn rel(s: &str) -> RelPath {
    RelPath::parse(s).unwrap()
}

#[test]
fn relpath_validation() {
    assert!(RelPath::parse("a/b.txt").is_ok());
    assert!(RelPath::parse("a\\b.txt").is_ok()); // backslash is a normal char
    assert!(RelPath::parse("../x").is_err());
    assert!(RelPath::parse("/abs").is_err());
    assert!(RelPath::parse("a//b").is_err() || RelPath::new(Path::new("a//b")).is_err());
    assert!(RelPath::parse("").is_err());
    assert!(RelPath::parse("a/").is_err());
    assert!(RelPath::parse("a/./b").is_err());
    assert!(RelPath::parse("a/../b").is_err());
    assert!(RelPath::parse("a\0b").is_err());
    let r = rel("a/b.txt");
    assert_eq!(r.parent().unwrap().to_string_lossy(), "a");
    assert_eq!(r.file_name(), "b.txt");
}

#[test]
fn backslash_is_regular_file_name() {
    let d = tempfile::tempdir().unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    root.write_atomic(&rel("weird\\name.txt"), b"hi").unwrap();
    assert_eq!(root.read(&rel("weird\\name.txt")).unwrap(), b"hi");
    assert!(root
        .symlink_metadata(&rel("weird\\name.txt"))
        .unwrap()
        .is_some());
}

#[test]
fn open_blocks_symlink_file_and_dir() {
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
    std::fs::create_dir(outside.path().join("outdir")).unwrap();
    std::fs::write(outside.path().join("outdir/x.txt"), b"x").unwrap();
    std::fs::write(d.path().join("real.txt"), b"ok").unwrap();
    symlink(outside.path().join("secret.txt"), d.path().join("link.txt")).unwrap();
    symlink(outside.path().join("outdir"), d.path().join("linkdir")).unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    assert!(root.open_read(&rel("link.txt")).is_err());
    assert!(root.read(&rel("link.txt")).is_err());
    assert!(root.open_read(&rel("linkdir/x.txt")).is_err());
    assert!(root.open_dir(&rel("linkdir")).is_err());
    assert!(root.read(&rel("real.txt")).is_ok());
    assert_eq!(
        root.kind(&rel("link.txt")).unwrap(),
        Some(EntryKind::Symlink)
    );
    assert_eq!(
        root.kind(&rel("linkdir")).unwrap(),
        Some(EntryKind::Symlink)
    );
}

#[test]
fn root_with_symlink_component_rejected() {
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = d.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(SafeRoot::open(&link).is_err());
    assert!(SafeRoot::open(d.path()).is_ok());
}

#[test]
fn walk_omits_symlinks() {
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("s.txt"), b"s").unwrap();
    std::fs::write(d.path().join("a.txt"), b"a").unwrap();
    std::fs::create_dir(d.path().join("sub")).unwrap();
    std::fs::write(d.path().join("sub/b.txt"), b"b").unwrap();
    symlink(outside.path().join("s.txt"), d.path().join("link.txt")).unwrap();
    symlink(outside.path(), d.path().join("linkdir")).unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    let (mut entries, unreadable) = root.walk();
    assert!(unreadable.is_empty());
    entries.sort_by(|a, b| a.0.to_string_lossy().cmp(&b.0.to_string_lossy()));
    let names: Vec<String> = entries.iter().map(|e| e.0.to_string_lossy()).collect();
    assert_eq!(names, vec!["a.txt", "sub", "sub/b.txt"]);
}

#[test]
fn write_atomic_replaces_and_is_never_partial() {
    let d = tempfile::tempdir().unwrap();
    let root = Arc::new(SafeRoot::open(d.path()).unwrap());
    root.write_atomic(&rel("f.bin"), b"hello").unwrap();
    assert_eq!(root.read(&rel("f.bin")).unwrap(), b"hello");
    // Concurrent reader sees only complete versions while writer flips content.
    let stop = Arc::new(AtomicBool::new(false));
    let root2 = Arc::clone(&root);
    let stop2 = Arc::clone(&stop);
    let reader = std::thread::spawn(move || {
        let a = vec![b'a'; 4096];
        let b = vec![b'b'; 4096];
        let initial = b"hello".to_vec();
        while !stop2.load(Ordering::Relaxed) {
            let data = root2.read(&rel("f.bin")).unwrap();
            assert!(
                data == initial || data == a || data == b,
                "partial read: {}",
                data.len()
            );
        }
    });
    let a = vec![b'a'; 4096];
    let b = vec![b'b'; 4096];
    for i in 0..200 {
        root.write_atomic(&rel("f.bin"), if i % 2 == 0 { &a } else { &b })
            .unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    reader.join().unwrap();
    // Overwriting a symlink replaces the link, never writes through it.
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim");
    std::fs::write(&victim, b"orig").unwrap();
    symlink(&victim, d.path().join("sym")).unwrap();
    root.write_atomic(&rel("sym"), b"new").unwrap();
    assert_eq!(std::fs::read(&victim).unwrap(), b"orig");
    assert_eq!(root.read(&rel("sym")).unwrap(), b"new");
}

#[test]
fn atomic_temp_file_helper_starts_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    let parent_fd = root.open_parent_fd(&rel("secret.txt")).unwrap();
    let (tmp_name, f) = create_temp_file(&parent_fd, &rel("secret.txt")).unwrap();
    let mode = std::fs::metadata(d.path().join(&tmp_name))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "temp file is group/world accessible: {mode:o}");
    // Also check through the open descriptor itself.
    let st = rustix::fs::fstat(&f).unwrap();
    assert_eq!(st.st_mode & 0o777, 0o600);
    drop(f);
    unlink_tmp(&parent_fd, &tmp_name);
}

#[test]
fn write_atomic_preserves_existing_permissions_and_defaults_new_files() {
    use std::os::unix::fs::PermissionsExt;

    let d = tempfile::tempdir().unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    let mode = |name: &str| {
        std::fs::metadata(d.path().join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };

    // New files keep the default 0644 mode.
    root.write_atomic(&rel("new.txt"), b"new").unwrap();
    assert_eq!(mode("new.txt"), 0o644);

    // Executable bit survives an atomic replacement.
    std::fs::write(d.path().join("run.sh"), b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(d.path().join("run.sh"), std::fs::Permissions::from_mode(0o755))
        .unwrap();
    root.write_atomic(&rel("run.sh"), b"#!/bin/sh\necho updated\n")
        .unwrap();
    assert_eq!(root.read(&rel("run.sh")).unwrap(), b"#!/bin/sh\necho updated\n");
    assert_eq!(mode("run.sh"), 0o755);

    // Restrictive modes such as 0600 survive too.
    std::fs::write(d.path().join("secret.txt"), b"old").unwrap();
    std::fs::set_permissions(
        d.path().join("secret.txt"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    root.write_atomic(&rel("secret.txt"), b"new").unwrap();
    assert_eq!(root.read(&rel("secret.txt")).unwrap(), b"new");
    assert_eq!(mode("secret.txt"), 0o600);

    // Replacing a symlink does not follow it and uses the new-file mode.
    std::fs::write(d.path().join("target.txt"), b"target").unwrap();
    symlink(d.path().join("target.txt"), d.path().join("link.txt")).unwrap();
    root.write_atomic(&rel("link.txt"), b"replacement").unwrap();
    assert_eq!(
        std::fs::read(d.path().join("target.txt")).unwrap(),
        b"target"
    );
    assert_eq!(root.read(&rel("link.txt")).unwrap(), b"replacement");
    assert!(std::fs::symlink_metadata(d.path().join("link.txt"))
        .unwrap()
        .file_type()
        .is_file());
    assert_eq!(mode("link.txt"), 0o644);
}

#[test]
fn toctou_swap_never_reads_outside() {
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("x.txt"), b"SECRET-OUTSIDE").unwrap();
    std::fs::create_dir(d.path().join("swap")).unwrap();
    std::fs::write(d.path().join("swap/x.txt"), b"INSIDE").unwrap();
    let inside = d.path().join("swap");
    let root = Arc::new(SafeRoot::open(d.path()).unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = Arc::clone(&stop);
    let swap_path = d.path().to_path_buf();
    let outside_path = outside.path().to_path_buf();
    let swapper = std::thread::spawn(move || {
        let sp = swap_path.join("swap");
        let real = swap_path.join("swap-real");
        while !stop2.load(Ordering::Relaxed) {
            let _ = std::fs::rename(&sp, &real);
            let _ = symlink(&outside_path, &sp);
            let _ = std::fs::remove_file(&sp);
            let _ = std::fs::rename(&real, &sp);
        }
    });
    let mut saw_secret = false;
    for _ in 0..5000 {
        if let Ok(data) = root.read(&rel("swap/x.txt")) {
            if data == b"SECRET-OUTSIDE" {
                saw_secret = true;
                break;
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    assert!(!saw_secret, "TOCTOU leaked file outside root");
    let _ = inside;
}

#[test]
fn create_dir_all_nofollow_and_rename() {
    let d = tempfile::tempdir().unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    root.create_dir_all(&rel("a/b/c")).unwrap();
    assert_eq!(root.kind(&rel("a/b/c")).unwrap(), Some(EntryKind::Dir));
    root.rename(&rel("a/b/c"), &rel("a/c2")).unwrap();
    assert_eq!(root.kind(&rel("a/b/c")).unwrap(), None);
    assert_eq!(root.kind(&rel("a/c2")).unwrap(), Some(EntryKind::Dir));
    // Symlink dir must not be traversed by create_dir_all.
    let outside = tempfile::tempdir().unwrap();
    symlink(outside.path(), d.path().join("esc")).unwrap();
    assert!(root.create_dir_all(&rel("esc/new")).is_err());
    assert!(!outside.path().join("new").exists());
}

#[test]
fn remove_dir_all_does_not_follow_symlink() {
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("keep.txt"), b"keep").unwrap();
    std::fs::create_dir(d.path().join("dir")).unwrap();
    std::fs::write(d.path().join("dir/a.txt"), b"a").unwrap();
    symlink(outside.path(), d.path().join("dir/link")).unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    root.remove_dir_all(&rel("dir")).unwrap();
    assert!(root.kind(&rel("dir")).unwrap().is_none());
    assert_eq!(
        std::fs::read(outside.path().join("keep.txt")).unwrap(),
        b"keep"
    );
}

fn tmp_entries(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp-"))
        .collect()
}

#[test]
fn rename_noreplace_conflicts_leave_both_paths_intact() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.txt"), b"A").unwrap();
    std::fs::write(d.path().join("b.txt"), b"B").unwrap();
    std::fs::create_dir(d.path().join("src-dir")).unwrap();
    std::fs::write(d.path().join("src-dir/inside.txt"), b"I").unwrap();
    std::fs::create_dir(d.path().join("dst-dir")).unwrap();
    std::fs::write(d.path().join("dst-dir/keep.txt"), b"K").unwrap();
    let root = SafeRoot::open(d.path()).unwrap();

    let err = root
        .rename_noreplace(&rel("a.txt"), &rel("b.txt"))
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(d.path().join("a.txt")).unwrap(), b"A");
    assert_eq!(std::fs::read(d.path().join("b.txt")).unwrap(), b"B");

    let err = root
        .rename_noreplace(&rel("src-dir"), &rel("dst-dir"))
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(d.path().join("src-dir/inside.txt")).unwrap(), b"I");
    assert_eq!(std::fs::read(d.path().join("dst-dir/keep.txt")).unwrap(), b"K");

    // Successful no-replace rename moves the entry.
    root.rename_noreplace(&rel("a.txt"), &rel("c.txt")).unwrap();
    assert!(root.kind(&rel("a.txt")).unwrap().is_none());
    assert_eq!(std::fs::read(d.path().join("c.txt")).unwrap(), b"A");
    assert_eq!(std::fs::read(d.path().join("b.txt")).unwrap(), b"B");
}

#[test]
fn write_atomic_noreplace_cleans_temp_on_conflict() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let root = SafeRoot::open(d.path()).unwrap();

    // New files default to 0644.
    root.write_atomic_noreplace(&rel("new.txt"), b"one").unwrap();
    assert_eq!(std::fs::read(d.path().join("new.txt")).unwrap(), b"one");
    assert_eq!(
        std::fs::metadata(d.path().join("new.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert!(tmp_entries(d.path()).is_empty());

    // Existing regular file: conflict, contents and mode untouched, no temp.
    std::fs::write(d.path().join("existing.txt"), b"old").unwrap();
    std::fs::set_permissions(
        d.path().join("existing.txt"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let err = root
        .write_atomic_noreplace(&rel("existing.txt"), b"new")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(d.path().join("existing.txt")).unwrap(), b"old");
    assert_eq!(
        std::fs::metadata(d.path().join("existing.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(tmp_entries(d.path()).is_empty());

    // Existing directory destination also conflicts cleanly.
    std::fs::create_dir(d.path().join("dir-dest")).unwrap();
    let err = root
        .write_atomic_noreplace(&rel("dir-dest"), b"x")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(root.kind(&rel("dir-dest")).unwrap() == Some(EntryKind::Dir));
    assert!(tmp_entries(d.path()).is_empty());
}

#[test]
fn copy_file_atomic_streams_preserves_mode_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    let content: Vec<u8> = (0..200_000usize).map(|i| (i % 239) as u8).collect();
    std::fs::write(d.path().join("src.bin"), &content).unwrap();

    // New destination: bytes + default mode, no temp files.
    let copied = root
        .copy_file_atomic(&rel("src.bin"), &rel("copy.bin"))
        .unwrap();
    assert_eq!(copied, content.len() as u64);
    assert_eq!(std::fs::read(d.path().join("copy.bin")).unwrap(), content);
    assert_eq!(
        std::fs::metadata(d.path().join("copy.bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert!(tmp_entries(d.path()).is_empty());

    // Existing destination mode is preserved on replacement.
    std::fs::write(d.path().join("exec.sh"), b"old").unwrap();
    std::fs::set_permissions(
        d.path().join("exec.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let copied = root
        .copy_file_atomic(&rel("src.bin"), &rel("exec.sh"))
        .unwrap();
    assert_eq!(copied, content.len() as u64);
    assert_eq!(std::fs::read(d.path().join("exec.sh")).unwrap(), content);
    assert_eq!(
        std::fs::metadata(d.path().join("exec.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert!(tmp_entries(d.path()).is_empty());

    // Missing source and symlink source fail without touching destination.
    std::fs::write(d.path().join("keep.txt"), b"KEEP").unwrap();
    assert!(root
        .copy_file_atomic(&rel("missing.bin"), &rel("keep.txt"))
        .is_err());
    symlink(d.path().join("src.bin"), d.path().join("link.bin")).unwrap();
    assert!(root
        .copy_file_atomic(&rel("link.bin"), &rel("keep.txt"))
        .is_err());
    assert_eq!(std::fs::read(d.path().join("keep.txt")).unwrap(), b"KEEP");
    assert!(tmp_entries(d.path()).is_empty());

    // Destination directory conflict cleans up the temp file.
    std::fs::create_dir(d.path().join("target-dir")).unwrap();
    assert!(root
        .copy_file_atomic(&rel("src.bin"), &rel("target-dir"))
        .is_err());
    assert!(root.kind(&rel("target-dir")).unwrap() == Some(EntryKind::Dir));
    assert!(tmp_entries(d.path()).is_empty());

    // Replacing a destination symlink does not follow it.
    std::fs::write(d.path().join("victim.txt"), b"VICTIM").unwrap();
    symlink(d.path().join("victim.txt"), d.path().join("dst-link")).unwrap();
    root.copy_file_atomic(&rel("src.bin"), &rel("dst-link")).unwrap();
    assert_eq!(std::fs::read(d.path().join("victim.txt")).unwrap(), b"VICTIM");
    assert_eq!(std::fs::read(d.path().join("dst-link")).unwrap(), content);
    assert!(std::fs::symlink_metadata(d.path().join("dst-link"))
        .unwrap()
        .file_type()
        .is_file());
}
