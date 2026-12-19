use bytehive_core::TrashManager;

#[test]
fn forged_trash_index_entries_are_skipped_and_cannot_escape() {
    let d = tempfile::tempdir().unwrap();
    let victim = d.path().join("victim");
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::write(victim.join("keep.txt"), b"keep").unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(root.join(".bh_filesync/trash")).unwrap();
    let forged = format!(
        r#"[{{"id":"../../../victim","original_path":"a.txt","trash_rel_path":"../../../victim","deleted_at_ms":0,"size":0,"is_dir":true,"deleted_by":"x"}}]"#
    );
    std::fs::write(
        root.join(".bh_filesync/trash/index.json"),
        forged.as_bytes(),
    )
    .unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));
    assert!(tm.list_trash().is_empty());
    assert!(tm.purge_entry("../../../victim").is_err());
    assert!(tm.restore_entry("../../../victim").is_err());
    assert!(victim.join("keep.txt").exists());

    // Hostile trash_rel_path with otherwise valid id is skipped too.
    std::fs::write(
        root.join(".bh_filesync/trash/index.json"),
        br#"[{"id":"ok_id","original_path":"a.txt","trash_rel_path":"../victim","deleted_at_ms":0,"size":0,"is_dir":true,"deleted_by":"x"}]"#,
    )
    .unwrap();
    assert!(tm.list_trash().is_empty());
    assert!(tm.purge_entry("ok_id").is_err());
    assert!(victim.join("keep.txt").exists());
}

#[test]
fn valid_trash_entry_roundtrips() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(root.join(".bh_filesync/trash")).unwrap();
    std::fs::write(root.join("f.txt"), b"abc").unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));
    tm.move_to_trash(&root.join("f.txt"), std::path::Path::new("f.txt"), "tester")
        .unwrap();
    let list = tm.list_trash();
    assert_eq!(list.len(), 1);
    assert!(!root.join("f.txt").exists());
    tm.restore_entry(&list[0].id).unwrap();
    assert_eq!(std::fs::read(root.join("f.txt")).unwrap(), b"abc");
    let _ = SystemTime::now().duration_since(UNIX_EPOCH);
}

#[test]
fn trash_restore_onto_symlink_rejected_and_symlink_move_does_not_follow() {
    use std::os::unix::fs::symlink;
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(root.join(".bh_filesync/trash")).unwrap();
    let outside = d.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let victim = outside.join("victim.txt");
    std::fs::write(&victim, b"ORIGINAL").unwrap();

    std::fs::write(root.join("f.txt"), b"abc").unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));
    tm.move_to_trash(&root.join("f.txt"), std::path::Path::new("f.txt"), "tester")
        .unwrap();
    let list = tm.list_trash();
    assert_eq!(list.len(), 1);

    // Restoring onto an existing symlink destination is rejected; the
    // symlink target is untouched and the trash entry survives.
    symlink(&victim, root.join("dest.txt")).unwrap();
    let err = tm
        .restore_entry_with_dest(&list[0].id, Some(std::path::Path::new("dest.txt")))
        .unwrap_err();
    assert!(
        matches!(err, bytehive_core::TrashRestoreError::UnsafePath(_)),
        "got: {err:?}"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"ORIGINAL");
    assert_eq!(tm.list_trash().len(), 1);

    // Moving a symlink to trash removes only the link itself, never follows.
    symlink(&victim, root.join("link.txt")).unwrap();
    tm.move_to_trash(&root.join("link.txt"), std::path::Path::new("link.txt"), "tester")
        .unwrap();
    assert!(std::fs::symlink_metadata(root.join("link.txt")).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"ORIGINAL");
}

#[test]
fn forged_bh_paths_in_trash_index_are_skipped() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    std::fs::create_dir_all(root.join(".bh_filesync/trash")).unwrap();
    std::fs::write(
        root.join(".bh_filesync/trash/index.json"),
        br#"[{"id":"ok_id","original_path":".bh_filesync/share-id","trash_rel_path":"ok_id/a.txt","deleted_at_ms":0,"size":1,"is_dir":false,"deleted_by":"x"}]"#,
    )
    .unwrap();
    let tm = TrashManager::new(root.clone(), Some(7));
    assert!(tm.list_trash().is_empty());
}
