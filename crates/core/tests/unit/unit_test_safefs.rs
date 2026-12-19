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
