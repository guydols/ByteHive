//! Failure-consistency coverage for `SyncEngine`: partial bundle apply,
//! large-file commit failures, and stale `.part` reclamation across restarts.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use bytehive_filesync::{
    exclusions::{ExclusionConfig, Exclusions},
    ledger::DeletionLedger,
    protocol::{FileBundle, FileData, FileMetadata, FILE_CHUNK_SIZE, TMP_DIR},
    sync_engine::{staging_path, FinishResult, SyncEngine},
    watcher::FsEvent,
};
use tempfile::TempDir;

fn make_engine(root: &Path) -> SyncEngine {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    SyncEngine::new(root.to_path_buf(), "test-node".to_string(), ex)
}

fn hash_of(data: &[u8]) -> [u8; 32] {
    blake3::hash(data).into()
}

fn metadata(rel: &str, data: &[u8], modified_ms: u64) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(rel),
        size: data.len() as u64,
        hash: hash_of(data),
        modified_ms,
        change_sequence: 0,
        is_dir: false,
    }
}

fn bundle_file(rel: &str, data: &[u8], action_ms: Option<u64>) -> FileData {
    FileData {
        metadata: metadata(rel, data, 1_000),
        content: data.to_vec(),
        action_ms,
        base_hash: None,
    }
}

fn transfers_dir(root: &Path) -> PathBuf {
    root.join(TMP_DIR)
}

fn staging_file_count(root: &Path) -> usize {
    match fs::read_dir(transfers_dir(root)) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .count(),
        Err(_) => 0,
    }
}

fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    f()
}

#[test]
fn apply_bundle_partial_failure_flushes_ledger_and_lifts_suppression() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let engine = make_engine(root);

    // Second entry targets an existing directory: `write_atomic` cannot
    // replace a directory with a regular file, giving a deterministic failure
    // after the first entry has already been written.
    fs::create_dir(root.join("is_a_dir")).unwrap();

    let bundle = FileBundle {
        files: vec![
            bundle_file("ok.txt", b"good", Some(1_234_567_890)),
            bundle_file("is_a_dir", b"cannot replace a directory", None),
        ],
        bundle_id: 7,
    };

    let err = engine.apply_bundle(&bundle).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::IsADirectory
                | std::io::ErrorKind::NotADirectory
                | std::io::ErrorKind::PermissionDenied
        ) || err.raw_os_error().is_some(),
        "unexpected error: {err:?}"
    );

    // The already-written entry is fully consistent on disk and in memory.
    assert_eq!(fs::read(root.join("ok.txt")).unwrap(), b"good");
    assert!(root.join("is_a_dir").is_dir());
    assert!(fs::read_dir(root.join("is_a_dir")).unwrap().next().is_none());
    let manifest = engine.get_manifest();
    assert!(manifest.files.contains_key(&PathBuf::from("ok.txt")));
    assert!(!manifest.files.contains_key(&PathBuf::from("is_a_dir")));

    // The live-action ledger record admitted for the successful entry was
    // flushed to disk despite the later failure (not left only in memory).
    assert_eq!(
        engine
            .ledger_snapshot()
            .alive_since(Path::new("ok.txt")),
        1_234_567_890
    );
    let persisted = DeletionLedger::load(root).unwrap();
    assert_eq!(
        persisted.alive_since(Path::new("ok.txt")),
        1_234_567_890,
        "ledger changes must be persisted even on partial apply failure"
    );

    // Suppression for the touched path is scheduled to lift; a stale entry
    // would cause later watcher events to be ignored forever.
    assert!(
        wait_until(Duration::from_secs(6), || {
            !engine.is_suppressed(Path::new("ok.txt"))
        }),
        "suppression for ok.txt was never lifted after partial apply failure"
    );
    engine.capture_fs_event(FsEvent::Changed(PathBuf::from("ok.txt")));
    let journal = engine.journal().snapshot();
    assert!(
        journal
            .iter()
            .any(|e| e.path == PathBuf::from("ok.txt")),
        "journal ignored a later event for ok.txt: {journal:?}"
    );
}

#[test]
fn commit_large_file_failure_cleans_staging_and_keeps_state_consistent() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let engine = make_engine(root);

    let data = vec![0xA5u8; FILE_CHUNK_SIZE + 128];
    let rel = "blocked/out.bin";
    engine
        .begin_large_file(metadata(rel, &data, 2_000), 2)
        .unwrap();
    for (idx, chunk) in data.chunks(FILE_CHUNK_SIZE).enumerate() {
        engine
            .receive_large_file_chunk(&PathBuf::from(rel), idx as u32, chunk)
            .unwrap();
    }
    assert_eq!(staging_file_count(root), 1);

    // Replace the parent directory created by `begin_large_file` with a
    // regular file so commit cannot create the destination parent / rename.
    fs::remove_dir_all(root.join("blocked")).unwrap();
    fs::write(root.join("blocked"), b"blocker").unwrap();

    let err = engine
        .commit_large_file(&PathBuf::from(rel), hash_of(&data))
        .unwrap_err();
    assert!(
        err.kind() == std::io::ErrorKind::NotADirectory
            || err.kind() == std::io::ErrorKind::PermissionDenied
            || err.raw_os_error().is_some(),
        "unexpected commit error: {err:?}"
    );

    // Staging file is gone, destination wasn't created, blocker intact.
    assert_eq!(staging_file_count(root), 0, "stale .part left after failure");
    assert_eq!(fs::read(root.join("blocked")).unwrap(), b"blocker");
    assert!(!engine
        .get_manifest()
        .files
        .contains_key(&PathBuf::from(rel)));

    // A failed commit must not leave the path suppressed forever.
    assert!(
        wait_until(Duration::from_secs(6), || {
            !engine.is_suppressed(Path::new(rel))
        }),
        "suppression for {rel} was never lifted after failed commit"
    );
}

#[test]
fn restart_reclaims_stale_part_files_without_data_loss() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Engine 1: one fully committed file plus one in-flight transfer that is
    // abandoned without finish/abort (simulated process crash).
    let engine1 = make_engine(root);
    let committed = b"committed content must survive";
    engine1
        .apply_bundle(&FileBundle {
            files: vec![bundle_file("committed.txt", committed, None)],
            bundle_id: 1,
        })
        .unwrap();

    let stale = vec![0x11u8; FILE_CHUNK_SIZE + 32];
    let stale_rel = "stale.bin";
    engine1
        .begin_large_file(metadata(stale_rel, &stale, 3_000), 2)
        .unwrap();
    engine1
        .receive_large_file_chunk(
            &PathBuf::from(stale_rel),
            0,
            &stale[..FILE_CHUNK_SIZE],
        )
        .unwrap();
    let stale_path = staging_path(root, Path::new(stale_rel));
    assert!(stale_path.exists(), "expected staging file before restart");
    assert_eq!(staging_file_count(root), 1);

    drop(engine1);

    // Fresh engine on the same root reclaims crash leftovers.
    let engine2 = make_engine(root);
    assert!(
        !stale_path.exists(),
        "stale .part should be removed on fresh engine startup"
    );
    assert_eq!(staging_file_count(root), 0);
    assert_eq!(fs::read(root.join("committed.txt")).unwrap(), committed);
    // Clearing in-progress on the fresh engine is a safe no-op.
    engine2.clear_in_progress();
    assert_eq!(fs::read(root.join("committed.txt")).unwrap(), committed);

    // A live engine's active transfer is not deleted by scan cleanup.
    let active_data = vec![0x22u8; FILE_CHUNK_SIZE + 16];
    let active_rel = "active.bin";
    engine2
        .begin_large_file(metadata(active_rel, &active_data, 4_000), 2)
        .unwrap();
    let active_path = staging_path(root, Path::new(active_rel));
    assert!(active_path.exists());
    engine2.scan().unwrap();
    assert!(
        active_path.exists(),
        "scan must not delete an in-progress transfer's staging file"
    );
    // Finishing the active transfer still works and commits intact data.
    for (idx, chunk) in active_data.chunks(FILE_CHUNK_SIZE).enumerate() {
        engine2
            .receive_large_file_chunk(&PathBuf::from(active_rel), idx as u32, chunk)
            .unwrap();
    }
    let res = engine2
        .finish_large_file(&PathBuf::from(active_rel), hash_of(&active_data))
        .unwrap();
    assert!(matches!(res, FinishResult::Committed), "{res:?}");
    assert_eq!(fs::read(root.join(active_rel)).unwrap(), active_data);
    assert_eq!(fs::read(root.join("committed.txt")).unwrap(), committed);
    assert_eq!(staging_file_count(root), 0);
}
