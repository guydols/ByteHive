//! Regression tests for remote-applied delete/rename echoes, rescan baselines
//! after restart, and the batch delete fast path.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytehive_filesync::action_journal::JournalOp;
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::{now_ms, DeletionLedger};
use bytehive_filesync::sync_engine::SyncEngine;
use bytehive_filesync::watcher::FsEvent;

fn make_engine(root: &Path, node: &str) -> SyncEngine {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    SyncEngine::new(root.to_path_buf(), node.to_string(), ex)
}

#[test]
fn applied_batch_deletes_do_not_retrip_rescan_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    for i in 0..6 {
        std::fs::write(root.join(format!("f{i:04}.txt")), format!("content-{i}")).unwrap();
    }
    let deleted: Vec<PathBuf> = (0..3)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();

    {
        let engine = make_engine(&root, "node-a");
        engine.scan().unwrap();
        let n = engine
            .apply_deletes(&deleted, now_ms(), "remote-peer")
            .unwrap();
        assert_eq!(n, deleted.len());
        assert_eq!(engine.list_trash().len(), deleted.len());
    }

    // Restart: the stale manifest-cache entries for the applied deletes must
    // not be reported as rescan deletions.
    {
        let engine = make_engine(&root, "node-a");
        engine.scan().unwrap();
        let report = engine.take_scan_report().unwrap();
        assert!(
            report.deleted_paths.is_empty(),
            "previously applied deletes re-tripped rescan: {:?}",
            report.deleted_paths
        );
    }

    // A legitimate offline deletion (no tombstone) is still detected.
    let legit = PathBuf::from("f0003.txt");
    std::fs::remove_file(root.join(&legit)).unwrap();
    let engine = make_engine(&root, "node-a");
    engine.scan().unwrap();
    let report = engine.take_scan_report().unwrap();
    assert_eq!(report.deleted_paths, vec![legit]);
}

#[test]
fn applied_rename_does_not_report_old_path_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    std::fs::write(root.join("old.txt"), b"old").unwrap();
    std::fs::create_dir_all(root.join("d")).unwrap();
    std::fs::write(root.join("d/inner.txt"), b"inner").unwrap();

    {
        let engine = make_engine(&root, "node-a");
        engine.scan().unwrap();
        engine
            .apply_rename_at(
                &PathBuf::from("old.txt"),
                &PathBuf::from("new.txt"),
                now_ms(),
                "remote-peer",
            )
            .unwrap();
        engine
            .apply_rename_at(
                &PathBuf::from("d"),
                &PathBuf::from("e"),
                now_ms(),
                "remote-peer",
            )
            .unwrap();
    }

    let engine = make_engine(&root, "node-a");
    engine.scan().unwrap();
    let report = engine.take_scan_report().unwrap();
    assert!(
        report.deleted_paths.is_empty(),
        "old rename paths re-tripped rescan: {:?}",
        report.deleted_paths
    );
}

#[test]
fn capture_delete_event_ignored_when_ledger_covers_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let engine = make_engine(&root, "node-a");
    let gone = PathBuf::from("gone.txt");
    engine.record_delete(gone.clone(), now_ms(), "remote-peer", None, None);
    assert!(engine.ledger_snapshot().contains(&gone));

    engine.capture_fs_event(FsEvent::Deleted(gone));
    assert!(
        engine.journal().snapshot().is_empty(),
        "delayed echo of an applied delete must not create a journal delete"
    );

    // A tombstone-free deletion is still journalled as a user action.
    let other = PathBuf::from("other.txt");
    engine.capture_fs_event(FsEvent::Deleted(other.clone()));
    let snap = engine.journal().snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].path, other);
    assert!(matches!(snap[0].op, JournalOp::Delete));
}

#[test]
fn batch_apply_deletes_removes_files_and_falls_back_for_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    std::fs::create_dir_all(root.join("folder")).unwrap();
    std::fs::write(root.join("folder/child.txt"), b"child").unwrap();
    let mut paths = Vec::new();
    for i in 0..50 {
        let name = format!("f{i:02}.txt");
        std::fs::write(root.join(&name), format!("bulk-{i}")).unwrap();
        paths.push(PathBuf::from(name));
    }

    let engine = make_engine(&root, "node-a");
    engine.scan().unwrap();
    let n = engine
        .apply_deletes(&paths, now_ms(), "remote-peer")
        .unwrap();
    assert_eq!(n, 50);
    for p in &paths {
        assert!(!root.join(p).exists(), "path still on disk: {p:?}");
        assert!(!engine.get_manifest().files.contains_key(p));
    }
    assert_eq!(engine.list_trash().len(), 50);
    assert_eq!(DeletionLedger::load(&root).unwrap().len(), 50);

    // Mixed batch with a directory forces the generic fallback path.
    std::fs::write(root.join("mixed.txt"), b"m").unwrap();
    engine.scan().unwrap();
    let n = engine
        .apply_deletes(
            &[PathBuf::from("mixed.txt"), PathBuf::from("folder")],
            now_ms(),
            "remote-peer",
        )
        .unwrap();
    assert_eq!(n, 2);
    assert!(!root.join("mixed.txt").exists());
    assert!(!root.join("folder").exists());
    assert_eq!(engine.list_trash().len(), 52);
}
