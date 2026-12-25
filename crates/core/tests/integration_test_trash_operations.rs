use bytehive_core::{clear_ledger_covering, TrashManager, TrashRestoreError};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn write_index(root: &Path, entries: &[serde_json::Value]) {
    std::fs::create_dir_all(root.join(".bh_filesync/trash")).unwrap();
    std::fs::write(
        root.join(".bh_filesync/trash/index.json"),
        serde_json::to_vec(entries).unwrap(),
    )
    .unwrap();
}

fn entry_json(
    id: &str,
    original: &str,
    trash_rel: &str,
    deleted_at_ms: u64,
    is_dir: bool,
) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "original_path": original,
        "trash_rel_path": trash_rel,
        "deleted_at_ms": deleted_at_ms,
        "size": 0,
        "is_dir": is_dir,
        "deleted_by": "tester",
    })
}

#[test]
fn restore_dest_override_and_error_branches() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));

    // Move two files into trash.
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    std::fs::write(root.join("b.txt"), b"world").unwrap();
    tm.move_to_trash(&root.join("a.txt"), Path::new("a.txt"), "u")
        .unwrap();
    tm.move_to_trash(&root.join("b.txt"), Path::new("b.txt"), "u")
        .unwrap();
    let list = tm.list_trash();
    assert_eq!(list.len(), 2);
    let a_id = list[0].id.clone();
    let b_id = list[1].id.clone();

    // Invalid id and unknown id.
    let err = tm
        .restore_entry_with_dest("bad/id", None)
        .unwrap_err();
    assert!(matches!(err, TrashRestoreError::UnsafePath(_)), "{err:?}");
    let err = tm.restore_entry_with_dest("missing_id", None).unwrap_err();
    assert!(matches!(err, TrashRestoreError::NotFound(_)), "{err:?}");
    // Display impl for all variants.
    assert!(err.to_string().contains("missing_id"));

    // Invalid destination overrides.
    for bad in [
        Path::new(""),
        Path::new("../escape"),
        Path::new("/abs"),
        Path::new(".bh_filesync/x"),
        Path::new("a/../b"),
    ] {
        let err = tm.restore_entry_with_dest(&a_id, Some(bad)).unwrap_err();
        assert!(
            matches!(err, TrashRestoreError::UnsafePath(_)),
            "bad={bad:?} got {err:?}"
        );
    }

    // Restore to an existing file is refused and overwrites nothing.
    std::fs::write(root.join("existing.txt"), b"KEEP").unwrap();
    let err = tm
        .restore_entry_with_dest(&b_id, Some(Path::new("existing.txt")))
        .unwrap_err();
    assert!(matches!(err, TrashRestoreError::DestinationExists(_)), "{err:?}");
    assert_eq!(std::fs::read(root.join("existing.txt")).unwrap(), b"KEEP");
    assert_eq!(tm.list_trash().len(), 2);

    // Destination whose parent path component is a regular file -> Io error.
    std::fs::write(root.join("pfile"), b"x").unwrap();
    let err = tm
        .restore_entry_with_dest(&b_id, Some(Path::new("pfile/child.txt")))
        .unwrap_err();
    assert!(matches!(err, TrashRestoreError::Io(_)), "{err:?}");
    assert_eq!(tm.list_trash().len(), 2);

    // Restore to a new nested destination creates parent dirs and removes the
    // entry directory + index entry.
    let dest = tm
        .restore_entry_with_dest(&a_id, Some(Path::new("nested/dir/moved.txt")))
        .unwrap();
    assert_eq!(dest, PathBuf::from("nested/dir/moved.txt"));
    assert_eq!(
        std::fs::read(root.join("nested/dir/moved.txt")).unwrap(),
        b"hello"
    );
    assert!(!root.join("a.txt").exists());
    assert_eq!(tm.list_trash().len(), 1);
    let saved: Vec<serde_json::Value> = serde_json::from_slice(
        &std::fs::read(root.join(".bh_filesync/trash/index.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0]["id"], b_id);

    // Default restore (no override) of the remaining entry.
    tm.restore_entry(&b_id).unwrap();
    assert_eq!(std::fs::read(root.join("b.txt")).unwrap(), b"world");
    assert!(tm.list_trash().is_empty());
}

#[test]
fn restore_missing_data_and_symlink_trash_data_rejected() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    write_index(
        &root,
        &[entry_json("missing1", "gone.txt", "missing1/gone.txt", now_ms(), false)],
    );
    let tm = TrashManager::new(root.clone(), Some(7));
    assert_eq!(tm.list_trash().len(), 1);
    let err = tm.restore_entry_with_dest("missing1", None).unwrap_err();
    assert!(matches!(err, TrashRestoreError::NotFound(_)), "{err:?}");
    // Purging an entry whose data directory is already gone still succeeds.
    tm.purge_entry("missing1").unwrap();
    assert!(tm.list_trash().is_empty());
    assert!(tm.restore_entry("missing1").is_err());

    // Symlinked trash payload is rejected.
    let outside = d.path().join("outside.txt");
    std::fs::write(&outside, b"secret").unwrap();
    std::fs::create_dir_all(root.join(".bh_filesync/trash/sym1")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join(".bh_filesync/trash/sym1/a.txt")).unwrap();
    write_index(
        &root,
        &[entry_json("sym1", "out.txt", "sym1/a.txt", now_ms(), false)],
    );
    let err = tm.restore_entry_with_dest("sym1", None).unwrap_err();
    assert!(matches!(err, TrashRestoreError::UnsafePath(_)), "{err:?}");
    assert!(root.join(".bh_filesync/trash/sym1/a.txt").symlink_metadata().is_ok());

    // Corrupt index is treated as empty.
    std::fs::write(root.join(".bh_filesync/trash/index.json"), b"not json").unwrap();
    assert!(tm.list_trash().is_empty());
    assert!(matches!(
        tm.restore_entry_with_dest("sym1", None).unwrap_err(),
        TrashRestoreError::NotFound(_)
    ));
}

#[test]
fn move_edge_cases_directory_roundtrip_and_hard_delete_fallback() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));

    // Unsafe rel paths are refused with an error without touching anything.
    for bad in [Path::new("../evil"), Path::new(""), Path::new(".bh_filesync/x"), Path::new("a//b")] {
        assert!(tm.move_to_trash_rel(bad, "u").is_err(), "bad={bad:?}");
    }
    assert!(tm.list_trash().is_empty());

    // Missing path is a no-op.
    tm.move_to_trash(&root.join("nope.txt"), Path::new("nope.txt"), "u")
        .unwrap();
    assert!(tm.list_trash().is_empty());

    // Directory round-trip (is_dir=true, size=0) with nested files.
    let dir = root.join("folder/sub");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), b"nested").unwrap();
    tm.move_to_trash(&root.join("folder"), Path::new("folder"), "u")
        .unwrap();
    let list = tm.list_trash();
    assert_eq!(list.len(), 1);
    assert!(list[0].is_dir);
    assert_eq!(list[0].size, 0);
    assert!(!root.join("folder").exists());
    tm.restore_entry(&list[0].id).unwrap();
    assert_eq!(std::fs::read(root.join("folder/sub/f.txt")).unwrap(), b"nested");

    // full_path outside root falls back to the supplied rel path.
    std::fs::write(root.join("c.txt"), b"abc").unwrap();
    tm.move_to_trash(Path::new("/elsewhere/c.txt"), Path::new("c.txt"), "u")
        .unwrap();
    assert!(!root.join("c.txt").exists());
    let list = tm.list_trash();
    assert_eq!(list.len(), 1);
    tm.restore_entry(&list[0].id).unwrap();
    assert_eq!(std::fs::read(root.join("c.txt")).unwrap(), b"abc");

    // When the trash dir cannot be created, the move fails and the source is
    // preserved (no hard-delete fallback).
    let root2 = d.path().join("root2");
    std::fs::create_dir_all(root2.join(".bh_filesync")).unwrap();
    std::fs::write(root2.join(".bh_filesync/trash"), b"blocker").unwrap();
    std::fs::write(root2.join("doomed.txt"), b"gone").unwrap();
    let tm2 = TrashManager::new(root2.clone(), Some(7));
    assert!(tm2
        .move_to_trash(&root2.join("doomed.txt"), Path::new("doomed.txt"), "u")
        .is_err());
    assert_eq!(std::fs::read(root2.join("doomed.txt")).unwrap(), b"gone");
    assert!(tm2.list_trash().is_empty());
    // empty() still works (save_index cannot create trash dir -> warns, returns 0).
    assert_eq!(tm2.empty(), 0);

    // Non-existent root: list/purge/empty degrade gracefully, while a move
    // returns the open-root error instead of silently succeeding.
    let tm3 = TrashManager::new(d.path().join("does-not-exist"), Some(7));
    assert!(tm3.list_trash().is_empty());
    assert_eq!(tm3.purge_expired(), 0);
    assert_eq!(tm3.empty(), 0);
    assert!(tm3.move_to_trash_rel(Path::new("x.txt"), "u").is_err());
    assert!(matches!(
        tm3.restore_entry_with_dest("abc", None).unwrap_err(),
        TrashRestoreError::NotFound(_)
    ));
}

#[test]
fn purge_entry_purge_expired_and_empty() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    let now = now_ms();
    std::fs::create_dir_all(root.join(".bh_filesync/trash/old1")).unwrap();
    std::fs::write(root.join(".bh_filesync/trash/old1/a.txt"), b"old").unwrap();
    // old2's "entry dir" is a regular file so remove_dir_all errors (warn path).
    std::fs::write(root.join(".bh_filesync/trash/old2"), b"not a dir").unwrap();
    std::fs::create_dir_all(root.join(".bh_filesync/trash/new1")).unwrap();
    std::fs::write(root.join(".bh_filesync/trash/new1/b.txt"), b"new").unwrap();
    write_index(
        &root,
        &[
            entry_json("old1", "a.txt", "old1/a.txt", 1, false),
            entry_json("old2", "c.txt", "old2/c.txt", 2, false),
            entry_json("new1", "b.txt", "new1/b.txt", now, false),
        ],
    );

    // No expiry configured -> no-op.
    let tm_none = TrashManager::new(root.clone(), None);
    assert_eq!(tm_none.purge_expired(), 0);
    let tm_zero = TrashManager::new(root.clone(), Some(0));
    assert_eq!(tm_zero.purge_expired(), 0);
    assert_eq!(tm_none.list_trash().len(), 3);

    let tm = TrashManager::new(root.clone(), Some(7));
    assert_eq!(tm.purge_expired(), 2);
    let remaining = tm.list_trash();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, "new1");
    assert_eq!(tm.purge_expired(), 0);

    // purge_entry validation errors.
    assert!(tm.purge_entry("bad/id").is_err());
    assert!(tm.purge_entry("nope").is_err());

    // empty() clears the remaining index entries.
    assert_eq!(tm.empty(), 1);
    assert!(tm.list_trash().is_empty());
    assert_eq!(tm.empty(), 0);
    let saved: Vec<serde_json::Value> = serde_json::from_slice(
        &std::fs::read(root.join(".bh_filesync/trash/index.json")).unwrap(),
    )
    .unwrap();
    assert!(saved.is_empty());
}

#[test]
fn purge_entry_valid_and_repeat() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("p.txt"), b"xx").unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));
    tm.move_to_trash(&root.join("p.txt"), Path::new("p.txt"), "u")
        .unwrap();
    let list = tm.list_trash();
    assert_eq!(list.len(), 1);
    let id = list[0].id.clone();
    tm.purge_entry(&id).unwrap();
    assert!(tm.list_trash().is_empty());
    assert!(tm.purge_entry(&id).is_err());
}

#[test]
fn batch_move_to_trash_rolls_back_on_error_and_skips_missing() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));

    std::fs::write(root.join("b1.txt"), b"one").unwrap();
    std::fs::write(root.join("b2.txt"), b"two").unwrap();

    // A bad path after earlier moves fails the whole batch and rolls back the
    // already-moved payloads; the index is not written.
    let err = tm
        .move_to_trash_rel_batch(
            &[
                PathBuf::from("b1.txt"),
                PathBuf::from("missing.txt"),
                PathBuf::from("b2.txt"),
                PathBuf::from("../escape"),
            ],
            "batch-user",
        )
        .unwrap_err();
    assert!(err.contains("unsafe path"), "got: {err}");
    assert_eq!(std::fs::read(root.join("b1.txt")).unwrap(), b"one");
    assert_eq!(std::fs::read(root.join("b2.txt")).unwrap(), b"two");
    assert!(tm.list_trash().is_empty());
    let leftover_dirs: Vec<PathBuf> = std::fs::read_dir(root.join(".bh_filesync/trash"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.file_name().map(|n| n != "index.json").unwrap_or(true))
                .collect()
        })
        .unwrap_or_default();
    assert!(leftover_dirs.is_empty(), "orphaned trash dirs: {leftover_dirs:?}");

    // Successful batch moves present files, skips missing entries, and
    // persists every entry in one index write.
    std::fs::write(root.join("b3.txt"), b"three").unwrap();
    tm.move_to_trash_rel_batch(
        &[
            PathBuf::from("b1.txt"),
            PathBuf::from("missing.txt"),
            PathBuf::from("b2.txt"),
            PathBuf::from("b3.txt"),
        ],
        "batch-user",
    )
    .unwrap();
    for name in ["b1.txt", "b2.txt", "b3.txt"] {
        assert!(!root.join(name).exists(), "{name} should be moved");
    }
    let list = tm.list_trash();
    assert_eq!(list.len(), 3);
    assert!(list.iter().all(|e| e.deleted_by == "batch-user"));
    let on_disk: Vec<serde_json::Value> = serde_json::from_slice(
        &std::fs::read(root.join(".bh_filesync/trash/index.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(on_disk.len(), 3);
}

#[test]
fn clear_ledger_covering_shapes_and_errors() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    // Empty prefixes and missing root/ledger.
    assert_eq!(clear_ledger_covering(&root, &[]), 0);
    assert_eq!(clear_ledger_covering(&d.path().join("no-root"), &[PathBuf::from("a")]), 0);
    assert_eq!(clear_ledger_covering(&root, &[PathBuf::from("a")]), 0);

    // Corrupt JSON.
    let bh = root.join(".bh_filesync");
    let ledger = bh.join("deletion-ledger.json");
    std::fs::create_dir_all(&bh).unwrap();
    std::fs::write(&ledger, b"not json").unwrap();
    assert_eq!(clear_ledger_covering(&root, &[PathBuf::from("a")]), 0);

    // Non-object JSON.
    std::fs::write(&ledger, b"[]").unwrap();
    assert_eq!(clear_ledger_covering(&root, &[PathBuf::from("a")]), 0);

    // Ledger path is a directory -> read error other than NotFound.
    std::fs::remove_file(&ledger).unwrap();
    std::fs::create_dir_all(&ledger).unwrap();
    assert_eq!(clear_ledger_covering(&root, &[PathBuf::from("a")]), 0);
    std::fs::remove_dir_all(&ledger).unwrap();

    // Canonical {"entries": {...}} shape clears exact + child entries.
    std::fs::write(
        &ledger,
        br#"{"entries":{"a":{},"a/b/c":{},"x":{}}}"#,
    )
    .unwrap();
    assert_eq!(clear_ledger_covering(&root, &[PathBuf::from("a")]), 2);
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ledger).unwrap()).unwrap();
    assert_eq!(after["entries"].as_object().unwrap().len(), 1);
    assert!(after["entries"].get("x").is_some());

    // No matching entries -> 0 and file left unchanged.
    let before = std::fs::read_to_string(&ledger).unwrap();
    assert_eq!(clear_ledger_covering(&root, &[PathBuf::from("zzz")]), 0);
    assert_eq!(std::fs::read_to_string(&ledger).unwrap(), before);

    // Bare map shape.
    std::fs::write(&ledger, br#"{"a":{},"a/b":{},"x":{}}"#).unwrap();
    assert_eq!(clear_ledger_covering(&root, &[PathBuf::from("a")]), 2);
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ledger).unwrap()).unwrap();
    assert_eq!(after.as_object().unwrap().len(), 1);
    assert!(after.get("x").is_some());

    // "entries" key is not an object -> treated as bare map; no match -> 0.
    std::fs::write(&ledger, br#"{"entries":5}"#).unwrap();
    assert_eq!(clear_ledger_covering(&root, &[PathBuf::from("a")]), 0);

    // Multiple prefixes: any match clears.
    std::fs::write(&ledger, br#"{"entries":{"p1":{},"p2/sub":{},"other":{}}}"#).unwrap();
    assert_eq!(
        clear_ledger_covering(&root, &[PathBuf::from("p1"), PathBuf::from("p2")]),
        2
    );
}
