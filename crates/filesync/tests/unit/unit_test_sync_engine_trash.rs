use super::*;
use crate::exclusions::{ExclusionConfig, Exclusions};

fn test_engine_with_expiry(expiry: Option<u64>) -> (tempfile::TempDir, SyncEngine) {
    let dir = tempfile::tempdir().unwrap();
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let eng = SyncEngine::new_configured(
        dir.path().to_path_buf(),
        "test-node".to_string(),
        ex,
        SyncEngineConfig {
            trash_expiry_days: expiry,
            full_scan_interval_secs: None,
        },
    );
    (dir, eng)
}

#[test]
fn restore_to_new_place_with_overwrite_guard() {
    let (dir, eng) = test_engine_with_expiry(None);
    std::fs::write(dir.path().join("a.txt"), b"hello").unwrap();
    eng.scan().unwrap();
    let t = crate::ledger::now_ms() + 5_000;
    eng.apply_deletes(&[PathBuf::from("a.txt")], t, "test-node")
        .unwrap();
    assert!(!dir.path().join("a.txt").exists());
    assert!(eng.ledger.read().contains(Path::new("a.txt")));

    let id = eng.list_trash()[0].id.clone();
    let dest = eng
        .restore_trash_entry_with_dest(&id, Some(Path::new("restored/b.txt")))
        .expect("restore to new place");
    assert_eq!(dest, PathBuf::from("restored/b.txt"));
    assert_eq!(
        std::fs::read(dir.path().join("restored/b.txt")).unwrap(),
        b"hello"
    );
    assert!(!dir.path().join("a.txt").exists());
    // Original-prefix tombstone lifted on restore.
    assert!(!eng.ledger.read().contains(Path::new("a.txt")));
    assert!(crate::ledger::DeletionLedger::load(dir.path()).unwrap().is_empty());
}

#[test]
fn restore_to_existing_dest_is_refused() {
    let (dir, eng) = test_engine_with_expiry(None);
    std::fs::write(dir.path().join("a.txt"), b"aaa").unwrap();
    std::fs::write(dir.path().join("taken.txt"), b"taken").unwrap();
    eng.scan().unwrap();
    let t = crate::ledger::now_ms() + 5_000;
    eng.apply_deletes(&[PathBuf::from("a.txt")], t, "test-node")
        .unwrap();
    let id = eng.list_trash()[0].id.clone();
    let err = eng
        .restore_trash_entry_with_dest(&id, Some(Path::new("taken.txt")))
        .expect_err("existing dest must be refused");
    assert!(
        err.contains("already exists"),
        "overwrite guard message, got: {err}"
    );
    // Entry still in trash; nothing overwritten.
    assert_eq!(eng.list_trash().len(), 1);
    assert_eq!(
        std::fs::read(dir.path().join("taken.txt")).unwrap(),
        b"taken"
    );
}

#[test]
fn purge_clears_tombstone_exact_and_children() {
    let (dir, eng) = test_engine_with_expiry(None);
    std::fs::create_dir_all(dir.path().join("docs")).unwrap();
    std::fs::write(dir.path().join("docs/a.txt"), b"a").unwrap();
    eng.scan().unwrap();
    let t = crate::ledger::now_ms() + 5_000;
    eng.apply_deletes(&[PathBuf::from("docs")], t, "test-node")
        .unwrap();
    // Child tombstone recorded separately (e.g. prior delete) must also
    // lift when the covering trash entry is purged.
    eng.record_delete(PathBuf::from("docs/a.txt"), t, "test-node", None, None);
    assert!(eng.ledger.read().contains(Path::new("docs")));
    assert!(eng.ledger.read().contains(Path::new("docs/a.txt")));

    let id = eng.list_trash()[0].id.clone();
    eng.purge_trash_entry(&id).unwrap();
    assert!(eng.list_trash().is_empty());
    assert!(eng.ledger.read().is_empty());
    assert!(crate::ledger::DeletionLedger::load(dir.path()).unwrap().is_empty());
}

#[test]
fn empty_trash_clears_all_covering_tombstones() {
    let (dir, eng) = test_engine_with_expiry(None);
    std::fs::write(dir.path().join("x.txt"), b"x").unwrap();
    std::fs::write(dir.path().join("y.txt"), b"y").unwrap();
    eng.scan().unwrap();
    let t = crate::ledger::now_ms() + 5_000;
    eng.apply_deletes(
        &[PathBuf::from("x.txt"), PathBuf::from("y.txt")],
        t,
        "test-node",
    )
    .unwrap();
    assert_eq!(eng.ledger.read().len(), 2);
    let n = eng.empty_trash();
    assert_eq!(n, 2);
    assert!(eng.ledger.read().is_empty());
    assert!(crate::ledger::DeletionLedger::load(dir.path()).unwrap().is_empty());
}
