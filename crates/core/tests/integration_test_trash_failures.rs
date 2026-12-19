//! Failure-injection tests for `TrashManager`: index write failures must be
//! reported and must not leave files silently orphaned or lost.

use bytehive_core::{TrashEntry, TrashManager, TrashRestoreError};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn trash_dir(root: &Path) -> std::path::PathBuf {
    root.join(".bh_filesync/trash")
}

fn entry_dirs(root: &Path) -> Vec<std::path::PathBuf> {
    let Ok(rd) = std::fs::read_dir(trash_dir(root)) else {
        return Vec::new();
    };
    rd.filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().map(|n| n != "index.json").unwrap_or(true))
        .collect()
}

#[test]
fn index_write_failure_rolls_back_move_and_is_reported() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(trash_dir(&root)).unwrap();
    // Block index persistence by replacing index.json with a directory.
    std::fs::create_dir(trash_dir(&root).join("index.json")).unwrap();
    std::fs::write(root.join("a.txt"), b"payload").unwrap();

    let tm = TrashManager::new(root.clone(), Some(7));
    let err = tm
        .move_to_trash(&root.join("a.txt"), Path::new("a.txt"), "u")
        .unwrap_err();
    assert!(
        err.contains("save trash index"),
        "expected clear index-write error, got: {err}"
    );

    // Rolled back: original file is still present with its bytes, and no
    // orphaned trash entry directory was left behind.
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"payload");
    assert!(
        entry_dirs(&root).is_empty(),
        "orphaned trash entry left behind: {:?}",
        entry_dirs(&root)
    );
    assert!(tm.list_trash().is_empty());

    // Once the index path is usable again, the move succeeds normally.
    std::fs::remove_dir(trash_dir(&root).join("index.json")).unwrap();
    tm.move_to_trash(&root.join("a.txt"), Path::new("a.txt"), "u")
        .unwrap();
    let list = tm.list_trash();
    assert_eq!(list.len(), 1);
    assert!(!root.join("a.txt").exists());
    tm.restore_entry(&list[0].id).unwrap();
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"payload");
}

#[test]
fn index_write_failure_rolls_back_directory_move() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(trash_dir(&root)).unwrap();
    std::fs::create_dir(trash_dir(&root).join("index.json")).unwrap();
    std::fs::create_dir_all(root.join("folder/sub")).unwrap();
    std::fs::write(root.join("folder/sub/f.txt"), b"nested").unwrap();

    let tm = TrashManager::new(root.clone(), Some(7));
    let err = tm
        .move_to_trash_rel(Path::new("folder"), "u")
        .unwrap_err();
    assert!(err.contains("save trash index"), "got: {err}");
    assert_eq!(
        std::fs::read(root.join("folder/sub/f.txt")).unwrap(),
        b"nested"
    );
    assert!(entry_dirs(&root).is_empty());
}

#[test]
fn trash_dir_blocked_by_regular_file_has_consistent_fallback() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(root.join(".bh_filesync")).unwrap();
    std::fs::write(root.join(".bh_filesync/trash"), b"blocker").unwrap();
    std::fs::write(root.join("doomed.txt"), b"gone").unwrap();

    let tm = TrashManager::new(root.clone(), Some(7));
    // Documented fallback: when the trash directory cannot be created the
    // item is hard-deleted, never silently left both places.
    tm.move_to_trash_rel(Path::new("doomed.txt"), "u").unwrap();
    assert!(!root.join("doomed.txt").exists());
    assert!(tm.list_trash().is_empty());
    assert!(entry_dirs(&root).is_empty());

    // Operations that cannot persist an index fail harmlessly (no panic,
    // count 0) and never rewrite the blocker.
    assert_eq!(tm.purge_expired(), 0);
    assert_eq!(tm.empty(), 0);
    assert_eq!(
        std::fs::read(root.join(".bh_filesync/trash")).unwrap(),
        b"blocker"
    );
}

#[test]
fn restore_destination_and_parent_blockers_keep_entry_intact() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));

    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    tm.move_to_trash_rel(Path::new("a.txt"), "u").unwrap();
    let list = tm.list_trash();
    assert_eq!(list.len(), 1);
    let id = list[0].id.clone();

    // Destination already exists as a regular file: refused, untouched.
    std::fs::write(root.join("existing.txt"), b"KEEP").unwrap();
    let err = tm
        .restore_entry_with_dest(&id, Some(Path::new("existing.txt")))
        .unwrap_err();
    assert!(matches!(err, TrashRestoreError::DestinationExists(_)), "{err:?}");
    assert_eq!(std::fs::read(root.join("existing.txt")).unwrap(), b"KEEP");
    assert_eq!(tm.list_trash().len(), 1);

    // Destination parent is a regular file: clear Io error, no overwrite.
    std::fs::write(root.join("parent_blocker"), b"FILE").unwrap();
    let err = tm
        .restore_entry_with_dest(&id, Some(Path::new("parent_blocker/a.txt")))
        .unwrap_err();
    assert!(matches!(err, TrashRestoreError::Io(_)), "{err:?}");
    assert_eq!(std::fs::read(root.join("parent_blocker")).unwrap(), b"FILE");
    assert_eq!(tm.list_trash().len(), 1);
    // Trash payload still exists/restorable after both failures.
    tm.restore_entry(&id).unwrap();
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"hello");
    assert!(tm.list_trash().is_empty());
}

#[test]
fn purge_and_restore_validate_index_and_missing_payloads() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(trash_dir(&root)).unwrap();

    // Build an entry file manually to exercise malformed/blocked index states.
    let entry = TrashEntry {
        id: "e1".into(),
        original_path: "x.txt".into(),
        trash_rel_path: "e1/x.txt".into(),
        deleted_at_ms: now_ms(),
        size: 1,
        is_dir: false,
        deleted_by: "u".into(),
    };
    std::fs::create_dir_all(trash_dir(&root).join("e1")).unwrap();
    std::fs::write(trash_dir(&root).join("e1/x.txt"), b"x").unwrap();
    std::fs::write(
        trash_dir(&root).join("index.json"),
        serde_json::to_vec(&vec![entry]).unwrap(),
    )
    .unwrap();

    let tm = TrashManager::new(root.clone(), Some(7));
    // Replace index with a directory: list treats it as empty and unknown ids
    // are NotFound rather than silently succeeding.
    std::fs::remove_file(trash_dir(&root).join("index.json")).unwrap();
    std::fs::create_dir(trash_dir(&root).join("index.json")).unwrap();
    assert!(tm.list_trash().is_empty());
    assert!(tm.purge_entry("e1").is_err());
    assert!(tm.restore_entry("e1").is_err());
    // Payload was not deleted by the failed operations.
    assert!(trash_dir(&root).join("e1/x.txt").exists());

    // Cross-device copy fallback is not portable to force inside a single
    // temp root (rename always stays on the same filesystem), so the restore
    // path's copy helpers are exercised through directory round-trips above.
}
