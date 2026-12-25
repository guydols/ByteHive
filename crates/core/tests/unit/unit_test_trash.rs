use super::*;
use std::os::unix::fs::symlink;

fn rel(s: &str) -> RelPath {
    RelPath::parse(s).unwrap()
}

#[test]
fn verify_copy_checks_file_kind_and_size() {
    let d = tempfile::tempdir().unwrap();
    let safe = SafeRoot::open(d.path()).unwrap();
    std::fs::write(d.path().join("src.txt"), b"hello").unwrap();
    let from = rel("src.txt");

    // Missing destination is rejected.
    assert!(verify_copy(&safe, &from, &rel("dst.txt"), EntryKind::File).is_err());

    // Size mismatch is rejected.
    std::fs::write(d.path().join("dst.txt"), b"hell").unwrap();
    let err = verify_copy(&safe, &from, &rel("dst.txt"), EntryKind::File).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Kind mismatch is rejected.
    std::fs::create_dir(d.path().join("dst-dir")).unwrap();
    let err = verify_copy(&safe, &from, &rel("dst-dir"), EntryKind::File).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Matching file passes.
    std::fs::write(d.path().join("dst.txt"), b"hello").unwrap();
    verify_copy(&safe, &from, &rel("dst.txt"), EntryKind::File).unwrap();
}

#[test]
fn verify_copy_detects_same_size_content_mismatch() {
    let d = tempfile::tempdir().unwrap();
    let safe = SafeRoot::open(d.path()).unwrap();
    std::fs::write(d.path().join("src.bin"), vec![b'a'; 128 * 1024]).unwrap();
    std::fs::write(d.path().join("dst.bin"), vec![b'a'; 128 * 1024]).unwrap();
    verify_copy(
        &safe,
        &rel("src.bin"),
        &rel("dst.bin"),
        EntryKind::File,
    )
    .unwrap();

    // Same size but one byte differs deep in the payload -> rejected.
    let mut corrupted = vec![b'a'; 128 * 1024];
    corrupted[100_000] = b'b';
    std::fs::write(d.path().join("dst.bin"), &corrupted).unwrap();
    let err = verify_copy(
        &safe,
        &rel("src.bin"),
        &rel("dst.bin"),
        EntryKind::File,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("content mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn copy_verified_streams_large_file_and_checks_tree_contents() {
    let d = tempfile::tempdir().unwrap();
    let safe = SafeRoot::open(d.path()).unwrap();
    let content: Vec<u8> = (0..300_000usize).map(|i| (i % 251) as u8).collect();
    std::fs::write(d.path().join("large.bin"), &content).unwrap();
    copy_verified(
        &safe,
        &rel("large.bin"),
        &rel("copy.bin"),
        EntryKind::File,
    )
    .unwrap();
    assert_eq!(
        std::fs::read(d.path().join("copy.bin")).unwrap(),
        content
    );
    verify_copy(
        &safe,
        &rel("large.bin"),
        &rel("copy.bin"),
        EntryKind::File,
    )
    .unwrap();

    // Recursive directory verification also checks file contents, not just
    // names/kinds/sizes.
    std::fs::create_dir_all(d.path().join("tree/sub")).unwrap();
    std::fs::write(d.path().join("tree/sub/a.bin"), &content).unwrap();
    copy_verified(&safe, &rel("tree"), &rel("tree-copy"), EntryKind::Dir).unwrap();
    verify_copy(&safe, &rel("tree"), &rel("tree-copy"), EntryKind::Dir).unwrap();
    let mut corrupted = content.clone();
    corrupted[123_456] ^= 0xFF;
    std::fs::write(d.path().join("tree-copy/sub/a.bin"), &corrupted).unwrap();
    let err = verify_copy(
        &safe,
        &rel("tree"),
        &rel("tree-copy"),
        EntryKind::Dir,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn verify_tree_copy_checks_structure_names_kinds_and_sizes() {
    let d = tempfile::tempdir().unwrap();
    let safe = SafeRoot::open(d.path()).unwrap();
    std::fs::create_dir_all(d.path().join("src/sub")).unwrap();
    std::fs::write(d.path().join("src/sub/a.txt"), b"abc").unwrap();
    let from = rel("src");
    let to = rel("dst");

    copy_verified(&safe, &from, &to, EntryKind::Dir).unwrap();
    verify_copy(&safe, &from, &to, EntryKind::Dir).unwrap();

    // Missing entry.
    std::fs::remove_file(d.path().join("dst/sub/a.txt")).unwrap();
    assert!(verify_tree_copy(&safe, &from, &to).is_err());
    std::fs::write(d.path().join("dst/sub/a.txt"), b"abc").unwrap();

    // Extra entry.
    std::fs::write(d.path().join("dst/extra.txt"), b"x").unwrap();
    assert!(verify_tree_copy(&safe, &from, &to).is_err());
    std::fs::remove_file(d.path().join("dst/extra.txt")).unwrap();

    // File size mismatch.
    std::fs::write(d.path().join("dst/sub/a.txt"), b"abcd").unwrap();
    assert!(verify_tree_copy(&safe, &from, &to).is_err());
    std::fs::write(d.path().join("dst/sub/a.txt"), b"abc").unwrap();

    // Kind mismatch.
    std::fs::remove_file(d.path().join("dst/sub/a.txt")).unwrap();
    std::fs::create_dir(d.path().join("dst/sub/a.txt")).unwrap();
    assert!(verify_tree_copy(&safe, &from, &to).is_err());

    // Restoring a matching file passes again.
    std::fs::remove_dir(d.path().join("dst/sub/a.txt")).unwrap();
    std::fs::write(d.path().join("dst/sub/a.txt"), b"abc").unwrap();
    verify_copy(&safe, &from, &to, EntryKind::Dir).unwrap();
}

#[test]
fn copy_verified_fails_on_symlink_without_touching_source() {
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), b"ORIGINAL").unwrap();
    std::fs::create_dir(d.path().join("tree")).unwrap();
    std::fs::write(d.path().join("tree/keep.txt"), b"keep").unwrap();
    symlink(
        outside.path().join("secret.txt"),
        d.path().join("tree/link.txt"),
    )
    .unwrap();
    let safe = SafeRoot::open(d.path()).unwrap();
    let err = copy_verified(
        &safe,
        &rel("tree"),
        &rel("dest"),
        EntryKind::Dir,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(std::fs::read(d.path().join("tree/keep.txt")).unwrap(), b"keep");
    assert_eq!(
        std::fs::read(outside.path().join("secret.txt")).unwrap(),
        b"ORIGINAL"
    );
}

#[test]
fn managers_for_same_root_share_the_index_lock() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let tm1 = TrashManager::new(root.clone(), Some(7));
    let tm2 = TrashManager::new(root.clone(), Some(7));
    assert!(
        Arc::ptr_eq(&tm1.lock, &tm2.lock),
        "separate TrashManager instances for one root must share a lock"
    );

    // A different root gets a distinct lock.
    let other = d.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    let tm3 = TrashManager::new(other, Some(7));
    assert!(!Arc::ptr_eq(&tm1.lock, &tm3.lock));
}

#[test]
fn concurrent_managers_for_same_root_do_not_lose_index_entries() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let total = 24usize;
    for i in 0..total {
        std::fs::write(root.join(format!("f{i}.txt")), format!("payload{i}")).unwrap();
    }
    let tm1 = TrashManager::new(root.clone(), Some(7));
    let tm2 = TrashManager::new(root.clone(), Some(7));
    let barrier = Arc::new(std::sync::Barrier::new(2));

    let mut handles = Vec::new();
    for (tm, start) in [(tm1.clone(), 0usize), (tm2.clone(), 1usize)] {
        let barrier = Arc::clone(&barrier);
        let root = root.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for i in (start..total).step_by(2) {
                tm.move_to_trash(Path::new(&root.join(format!("f{i}.txt"))), Path::new(&format!("f{i}.txt")), "tester")
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let list = tm1.list_trash();
    assert_eq!(list.len(), total, "lost trash index entries");
    let mut ids: Vec<&str> = list.iter().map(|e| e.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), total, "duplicate trash ids");
    for i in 0..total {
        let original = format!("f{i}.txt");
        assert!(
            list.iter().any(|e| e.original_path == Path::new(&original)),
            "missing entry for {original}"
        );
    }
}
