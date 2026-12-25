//! Integration tests for logic in
//! `crates/filesync/src/sync_engine.rs`: change history/coalescing, marker
//! checks, tripwire scan reports, trash expiry/prefix cleanup, journal capture
//! policy branches, resurrection/tombstone admission, large-file edge cases,
//! rename retransmit/convergence and live-protected deletes.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::Role;
use bytehive_filesync::action_journal::JournalOp;
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::{now_ms, TombstoneOrigin};
use bytehive_filesync::policy::PathPolicy;
use bytehive_filesync::protocol::{FileBundle, FileData, FileMetadata, FILE_CHUNK_SIZE};
use bytehive_filesync::sync_engine::{
    staging_path, ChunkResult, FinishResult, SyncEngine, SyncEngineConfig,
};
use bytehive_filesync::watcher::FsEvent;
use tempfile::tempdir;

fn make_engine(root: &Path, node: &str) -> SyncEngine {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    SyncEngine::new(root.to_path_buf(), node.to_string(), ex)
}

fn make_engine_with(
    root: &Path,
    cfg: SyncEngineConfig,
    exclusions: Arc<Exclusions>,
) -> SyncEngine {
    SyncEngine::new_configured(root.to_path_buf(), "test-node".into(), exclusions, cfg)
}

fn meta(rel: &str, content: &[u8], modified_ms: u64, hash: [u8; 32]) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(rel),
        size: content.len() as u64,
        hash,
        modified_ms,
        change_sequence: 0,
        is_dir: false,
    }
}

fn hash_of(data: &[u8]) -> [u8; 32] {
    blake3::hash(data).into()
}

fn file_bundle(rel: &str, content: &[u8], modified_ms: u64, action_ms: Option<u64>) -> FileBundle {
    FileBundle {
        files: vec![FileData {
            metadata: meta(rel, content, modified_ms, hash_of(content)),
            content: content.to_vec(),
            action_ms,

            base_hash: None,
        }],
        bundle_id: 1,
    }
}

fn dir_bundle(rel: &str) -> FileBundle {
    FileBundle {
        files: vec![FileData {
            metadata: FileMetadata {
                rel_path: PathBuf::from(rel),
                size: 0,
                hash: [0u8; 32],
                modified_ms: 0,
                change_sequence: 0,
                is_dir: true,
            },
            content: vec![],
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 2,
    }
}

fn marker(root: &Path, id: &str, state: MarkerState) {
    fs::create_dir_all(root).unwrap();
    write_marker(
        root,
        &ShareMarker {
            share_id: id.into(),
            state,
        },
    )
    .unwrap();
}

#[test]
fn change_history_sequence_coalescing_and_clear() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = make_engine(root, "test-node");

    assert_eq!(engine.get_current_sequence_number(), 0);
    assert!(!engine.has_recent_rapid_changes(Path::new("a.txt"), 0));

    let s1 = engine.record_file_change(Path::new("a.txt"));
    let s2 = engine.record_file_change(Path::new("a.txt"));
    assert_eq!((s1, s2), (1, 2));
    assert_eq!(engine.get_current_sequence_number(), 2);
    // History tracks repeated changes for the path and coalesces once seen.
    assert!(engine.has_recent_rapid_changes(Path::new("a.txt"), 0));

    engine.clear_change_history(Path::new("a.txt"));
    assert!(!engine.has_recent_rapid_changes(Path::new("a.txt"), 0));
    assert_eq!(engine.get_current_sequence_number(), 2);
    // Clearing an unknown path is a no-op.
    engine.clear_change_history(Path::new("missing.txt"));

    let s3 = engine.record_file_change(Path::new("b.txt"));
    assert_eq!(s3, 3);
    assert!(engine.has_recent_rapid_changes(Path::new("b.txt"), 0));
    let s4 = engine.record_file_change(Path::new("b.txt"));
    assert_eq!(s4, 4);
    assert!(engine.has_recent_rapid_changes(Path::new("b.txt"), 0));

    // Fresh file (future mtime => age 0) is "unstable" until coalesced.
    let future = Path::new("fresh.txt");
    fs::write(root.join(future), b"fresh").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    filetime::set_file_mtime(
        root.join(future),
        filetime::FileTime::from_unix_time(now as i64, 0),
    )
    .unwrap();
    engine.clear_change_history(future);
    assert!(!engine.is_file_stable(future));
    engine.record_file_change(future);
    assert!(engine.is_file_stable(future));
}

#[test]
fn is_file_stable_path_exists_file_size_edge_cases() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("file.txt"), b"12345").unwrap();
    fs::create_dir_all(root.join("subdir")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("file.txt"), root.join("link.txt")).unwrap();
    }
    let engine = make_engine(root, "test-node");

    assert_eq!(engine.file_size(Path::new("file.txt")), Some(5));
    assert_eq!(engine.file_size(Path::new("subdir")), None);
    #[cfg(unix)]
    assert_eq!(engine.file_size(Path::new("link.txt")), None);
    assert!(engine.path_exists(Path::new("file.txt")));
    assert!(engine.path_exists(Path::new("subdir")));
    #[cfg(unix)]
    assert!(!engine.path_exists(Path::new("link.txt")));
    assert!(!engine.path_exists(Path::new("../escape")));
    assert!(!engine.is_file_stable(Path::new("../escape")));
    #[cfg(unix)]
    assert!(!engine.is_file_stable(Path::new("link.txt")));

    // Missing root: every root-opening helper degrades to false/None.
    fs::remove_dir_all(root).unwrap();
    assert!(!engine.is_file_stable(Path::new("file.txt")));
    assert!(!engine.path_exists(Path::new("file.txt")));
    assert_eq!(engine.file_size(Path::new("file.txt")), None);
}

#[test]
fn marker_checks_and_offline_scan_guards() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("root");
    marker(&root, "s1", MarkerState::Bound);
    fs::write(root.join("a.txt"), b"a").unwrap();
    let engine = make_engine(&root, "node");
    engine.set_expected_share_id("s1");
    assert_eq!(engine.check_marker().unwrap().share_id, "s1");
    assert!(engine.scan().is_ok());

    // Mismatched expected id: check_marker and scan both fail offline.
    engine.set_expected_share_id("other");
    let err = engine.check_marker().unwrap_err().to_string();
    assert!(err.contains("id mismatch"), "{err}");
    let scan_err = engine.scan().unwrap_err().to_string();
    assert!(scan_err.contains("offline") && scan_err.contains("mismatch"), "{scan_err}");

    // Missing marker with an expected share id is offline.
    let empty = tempdir().unwrap();
    let missing_engine = make_engine(empty.path(), "node");
    missing_engine.set_expected_share_id("s1");
    assert!(missing_engine
        .check_marker()
        .unwrap_err()
        .to_string()
        .contains("missing"));
    let err = missing_engine.scan().unwrap_err().to_string();
    assert!(err.contains("offline") && err.contains("missing"), "{err}");

    // Binding marker is offline even when the id matches.
    let bind_root = dir.path().join("binding");
    marker(&bind_root, "s1", MarkerState::Binding);
    let binding_engine = make_engine(&bind_root, "node");
    binding_engine.set_expected_share_id("s1");
    assert!(binding_engine
        .check_marker()
        .unwrap_err()
        .to_string()
        .contains("binding"));
    assert!(binding_engine
        .scan()
        .unwrap_err()
        .to_string()
        .contains("offline"));

    // Legacy engine (no expected id) scans without a marker.
    let legacy_root = dir.path().join("legacy");
    fs::create_dir_all(&legacy_root).unwrap();
    fs::write(legacy_root.join("legacy.txt"), b"x").unwrap();
    let legacy = make_engine(&legacy_root, "node");
    assert!(legacy.check_marker().is_err());
    assert!(legacy.scan().unwrap().files.contains_key(Path::new("legacy.txt")));
}

#[test]
fn live_delete_tags_and_tripwire_scan_report() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("a.txt"), b"a").unwrap();
    fs::write(root.join("b.txt"), b"b").unwrap();
    let engine = make_engine(root, "node");
    engine.scan().unwrap();
    assert!(engine.take_scan_report().unwrap().deleted_paths.is_empty());

    fs::remove_file(root.join("a.txt")).unwrap();
    fs::remove_file(root.join("b.txt")).unwrap();
    engine.tag_live_delete(Path::new("a.txt"));
    assert!(engine.live_delete_tags().contains(Path::new("a.txt")));

    engine.scan().unwrap();
    let report = engine.take_scan_report().unwrap();
    assert_eq!(report.pre_manifest_entries, 2);
    assert_eq!(report.deleted_paths, vec![PathBuf::from("b.txt")]);
    assert_eq!(report.removed_entries.len(), 1);
    assert_eq!(report.removed_entries[0].0, PathBuf::from("b.txt"));
    assert!(engine.take_scan_report().is_none());

    // Reappearing path drops its live-delete tag on the next scan.
    fs::write(root.join("a.txt"), b"again").unwrap();
    engine.scan().unwrap();
    assert!(!engine.live_delete_tags().contains(Path::new("a.txt")));
}

#[test]
fn trash_restore_wrapper_and_purge_expired_lifts_tombstones() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = make_engine_with(
        root,
        SyncEngineConfig {
            trash_expiry_days: Some(1),
            full_scan_interval_secs: None,
        },
        ex,
    );

    // Wrapper restore_trash_entry restores to the original path.
    fs::write(root.join("a.txt"), b"a").unwrap();
    engine.scan().unwrap();
    let t = now_ms() + 5_000;
    engine
        .apply_deletes(&[PathBuf::from("a.txt")], t, "node")
        .unwrap();
    assert!(engine.ledger_snapshot().contains(Path::new("a.txt")));
    // Fresh entry is not expired.
    assert_eq!(engine.purge_expired_trash(), 0);
    assert!(engine.ledger_snapshot().contains(Path::new("a.txt")));
    let id = engine.list_trash()[0].id.clone();
    engine.restore_trash_entry(&id).unwrap();
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"a");
    assert!(!engine.ledger_snapshot().contains(Path::new("a.txt")));
    assert!(engine.list_trash().is_empty());

    // Expired entry: age its trash index row, then purge lifts tombstones for
    // the entry prefix (exact + child).
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs/c.txt"), b"c").unwrap();
    engine.scan().unwrap();
    let t2 = now_ms() + 10_000;
    engine
        .apply_deletes(&[PathBuf::from("docs")], t2, "node")
        .unwrap();
    engine.record_delete(PathBuf::from("docs/c.txt"), t2, "node", None, None);
    assert!(engine.ledger_snapshot().contains(Path::new("docs")));
    assert!(engine.ledger_snapshot().contains(Path::new("docs/c.txt")));

    let index_path = root.join(".bh_filesync/trash/index.json");
    let mut index: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&index_path).unwrap()).unwrap();
    for entry in index.as_array_mut().unwrap() {
        entry["deleted_at_ms"] = serde_json::json!(0);
    }
    fs::write(&index_path, serde_json::to_string_pretty(&index).unwrap()).unwrap();

    assert_eq!(engine.purge_expired_trash(), 1);
    assert!(!engine.ledger_snapshot().contains(Path::new("docs")));
    assert!(!engine.ledger_snapshot().contains(Path::new("docs/c.txt")));
    assert!(engine.list_trash().is_empty());
}

#[test]
fn dynamic_exclusions_filter_inbound_scan_capture_and_reinclude() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = make_engine(root, "test-node");
    fs::write(root.join("keep.txt"), b"keep").unwrap();
    fs::write(root.join("secret.log"), b"secret").unwrap();
    engine.scan().unwrap();
    assert!(engine.get_manifest().files.contains_key(Path::new("secret.log")));

    // Toggle exclusion dynamically at runtime.
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig {
        exclude_patterns: vec!["*.log".into()],
        exclude_regex: vec![],
    }));
    engine.set_exclusions(ex);
    assert!(engine.is_excluded(Path::new("secret.log")));
    assert!(!engine.is_excluded(Path::new("keep.txt")));

    // Watcher capture ignores newly excluded changes/deletes/renames.
    engine.capture_fs_event(FsEvent::Changed(PathBuf::from("secret.log")));
    engine.capture_fs_event(FsEvent::Deleted(PathBuf::from("secret.log")));
    engine.capture_fs_event(FsEvent::Renamed(
        PathBuf::from("secret.log"),
        PathBuf::from("moved.log"),
    ));
    engine.capture_fs_event(FsEvent::Changed(PathBuf::from("keep.txt")));
    assert!(engine.live_delete_tags().is_empty());
    let journal_ops: Vec<PathBuf> = engine
        .journal()
        .snapshot()
        .iter()
        .map(|e| e.path.clone())
        .collect();
    assert_eq!(journal_ops, vec![PathBuf::from("keep.txt")]);

    // Inbound bundle skips excluded entries without touching existing or
    // creating new local files.
    let before = fs::read(root.join("secret.log")).unwrap();
    let res = engine
        .apply_bundle(&file_bundle("secret.log", b"new", 2000, None))
        .unwrap();
    assert_eq!(res.written, 0);
    assert_eq!(fs::read(root.join("secret.log")).unwrap(), before);
    let res = engine
        .apply_bundle(&file_bundle("fresh.log", b"new", 2000, None))
        .unwrap();
    assert_eq!(res.written, 0);
    assert!(!root.join("fresh.log").exists());

    // Inbound rename skips when either endpoint is excluded.
    engine
        .apply_rename_at(
            &PathBuf::from("secret.log"),
            &PathBuf::from("kept2.txt"),
            2000,
            "node",
        )
        .unwrap();
    assert!(root.join("secret.log").exists());
    assert!(!root.join("kept2.txt").exists());
    engine
        .apply_rename_at(
            &PathBuf::from("keep.txt"),
            &PathBuf::from("out.log"),
            2000,
            "node",
        )
        .unwrap();
    assert!(root.join("keep.txt").exists());
    assert!(!root.join("out.log").exists());

    // Inbound delete skips excluded target (no count/tombstone/removal).
    let n = engine
        .apply_deletes(&[PathBuf::from("secret.log")], 3000, "node")
        .unwrap();
    assert_eq!(n, 0);
    assert!(root.join("secret.log").exists());
    assert!(!engine.ledger_snapshot().contains(Path::new("secret.log")));

    // Inbound large-file messages skip excluded paths cleanly.
    let big_path = PathBuf::from("big.log");
    let big_meta = meta("big.log", b"data", 2000, hash_of(b"data"));
    engine
        .begin_large_file_with_action(big_meta, 1, None)
        .unwrap();
    assert!(matches!(
        engine
            .receive_large_file_chunk(&big_path, 0, b"data")
            .unwrap(),
        ChunkResult::Pending
    ));
    assert!(matches!(
        engine
            .finish_large_file(&big_path, hash_of(b"data"))
            .unwrap(),
        FinishResult::Committed
    ));
    assert!(!root.join("big.log").exists());

    // Scan removes the now-excluded path from the manifest but does not
    // report it as a deletion/tripwire delete.
    let scanned = engine.scan().unwrap();
    assert!(!scanned.files.contains_key(Path::new("secret.log")));
    assert!(scanned.files.contains_key(Path::new("keep.txt")));
    let report = engine.take_scan_report().unwrap();
    assert!(
        report.deleted_paths.is_empty(),
        "excluded path reported as deleted: {:?}",
        report.deleted_paths
    );
    assert!(report.removed_entries.is_empty());
    assert!(!engine.ledger_snapshot().contains(Path::new("secret.log")));

    // Re-including resumes normal scanning and watcher capture.
    engine.set_exclusions(Arc::new(Exclusions::compile(&ExclusionConfig::default())));
    let reincluded = engine.scan().unwrap();
    assert!(reincluded.files.contains_key(Path::new("secret.log")));
    let _ = engine.take_scan_report();
    engine.capture_fs_event(FsEvent::Changed(PathBuf::from("secret.log")));
    assert!(engine
        .journal()
        .snapshot()
        .iter()
        .any(|e| e.path == Path::new("secret.log")));
}

#[test]
fn capture_fs_event_policy_journal_branches() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig {
        exclude_patterns: vec!["*.log".into()],
        exclude_regex: vec![],
    }));
    let engine = make_engine_with(root, SyncEngineConfig::default(), ex);
    engine.set_policy(PathPolicy::from_regions(vec![
        (String::new(), Role::Editor),
        ("ro".into(), Role::Viewer),
    ]));
    let journal = engine.journal();
    let ops = |engine: &SyncEngine| -> Vec<(String, PathBuf)> {
        engine
            .journal()
            .snapshot()
            .iter()
            .map(|e| {
                let op = match &e.op {
                    JournalOp::Upsert => "upsert",
                    JournalOp::Delete => "delete",
                    JournalOp::Rename { .. } => "rename",
                };
                (op.to_string(), e.path.clone())
            })
            .collect()
    };

    engine.capture_fs_event(FsEvent::Changed(PathBuf::from("ok.txt")));
    assert_eq!(ops(&engine), vec![("upsert".into(), PathBuf::from("ok.txt"))]);

    // Excluded and read-only writes are ignored.
    engine.capture_fs_event(FsEvent::Changed(PathBuf::from("skip.log")));
    engine.capture_fs_event(FsEvent::Changed(PathBuf::from("ro/skip.txt")));
    assert_eq!(ops(&engine).len(), 1);

    // Suppressed path (from apply_bundle) is ignored by Changed/WriteComplete.
    engine
        .apply_bundle(&file_bundle("supp.txt", b"x", 10, None))
        .unwrap();
    assert!(engine.is_suppressed(Path::new("supp.txt")));
    engine.capture_fs_event(FsEvent::Changed(PathBuf::from("supp.txt")));
    engine.capture_fs_event(FsEvent::WriteComplete(PathBuf::from("supp.txt")));
    assert_eq!(ops(&engine).len(), 1);

    engine.capture_fs_event(FsEvent::WriteComplete(PathBuf::from("ok2.txt")));
    assert_eq!(ops(&engine).len(), 2);

    // Deleted: suppressed-delete and excluded paths are ignored before tagging.
    engine
        .apply_deletes(&[PathBuf::from("supdel.txt")], now_ms(), "node")
        .unwrap();
    assert!(engine.is_delete_suppressed(Path::new("supdel.txt")));
    engine.capture_fs_event(FsEvent::Deleted(PathBuf::from("supdel.txt")));
    assert!(!engine.live_delete_tags().contains(Path::new("supdel.txt")));
    engine.capture_fs_event(FsEvent::Deleted(PathBuf::from("skip.log")));
    assert!(!engine.live_delete_tags().contains(Path::new("skip.log")));

    // Read-only delete is tagged live but not journaled.
    engine.capture_fs_event(FsEvent::Deleted(PathBuf::from("ro/del.txt")));
    assert!(engine.live_delete_tags().contains(Path::new("ro/del.txt")));
    assert!(!ops(&engine).iter().any(|(op, p)| op == "delete" && p.ends_with("del.txt")));

    // Allowed delete is tagged and journaled.
    engine.capture_fs_event(FsEvent::Deleted(PathBuf::from("ok.txt")));
    assert!(engine.live_delete_tags().contains(Path::new("ok.txt")));
    assert!(ops(&engine).iter().any(|(op, p)| op == "delete" && p.ends_with("ok.txt")));

    // Renamed: suppressed / excluded / read-only endpoints are ignored.
    engine.capture_fs_event(FsEvent::Renamed(
        PathBuf::from("supp.txt"),
        PathBuf::from("renamed.txt"),
    ));
    engine.capture_fs_event(FsEvent::Renamed(
        PathBuf::from("ok2.txt"),
        PathBuf::from("skip.log"),
    ));
    engine.capture_fs_event(FsEvent::Renamed(
        PathBuf::from("ok2.txt"),
        PathBuf::from("ro/renamed.txt"),
    ));
    assert!(!ops(&engine).iter().any(|(op, _)| op == "rename"));

    // Allowed rename replaces the source upsert with a rename entry.
    engine.capture_fs_event(FsEvent::Renamed(
        PathBuf::from("ok2.txt"),
        PathBuf::from("moved.txt"),
    ));
    assert!(ops(&engine).iter().any(|(op, p)| op == "rename" && p.ends_with("ok2.txt")));
    let _ = journal;
}

#[test]
fn record_live_actions_empty_covering_veto_and_catchup_lift() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = make_engine(root, "node");

    // Empty calls are no-ops.
    engine.record_live_actions(&[]);
    engine.record_deletes_batch(&[], 100, "node", TombstoneOrigin::Held);
    assert!(engine.ledger_snapshot().is_empty());

    engine.record_live_actions(&[(PathBuf::from("live.txt"), 500)]);
    assert_eq!(
        engine.ledger_snapshot().alive_since(Path::new("live.txt")),
        500
    );

    // covering_tombstone_veto boundary: strictly newer wins; equal accepted.
    engine.record_delete(PathBuf::from("f.txt"), 1_000, "node", None, None);
    assert_eq!(
        engine.covering_tombstone_veto(Path::new("f.txt"), 999),
        Some(PathBuf::from("f.txt"))
    );
    assert_eq!(engine.covering_tombstone_veto(Path::new("f.txt"), 1_000), None);
    // Child path is covered by an ancestor tombstone.
    assert_eq!(
        engine.covering_tombstone_veto(Path::new("f.txt/child"), 0),
        Some(PathBuf::from("f.txt"))
    );

    // Live action veto uses action_ms rather than mtime.
    let stale_live = file_bundle("f.txt", b"stale", 5_000, Some(500));
    assert_eq!(engine.apply_bundle(&stale_live).unwrap().written, 0);
    assert!(!root.join("f.txt").exists());

    // Catch-up write whose mtime beats the tombstone lifts it.
    let catchup = file_bundle("f.txt", b"recreated", 2_000, None);
    let res = engine.apply_bundle(&catchup).unwrap();
    assert_eq!(res.written, 1);
    assert_eq!(fs::read(root.join("f.txt")).unwrap(), b"recreated");
    let snap = engine.ledger_snapshot();
    assert!(!snap.contains(Path::new("f.txt")));
    assert_eq!(snap.alive_since(Path::new("f.txt")), 2_000);

    // Catch-up write with older/equal mtime is vetoed.
    engine.record_delete(PathBuf::from("g.txt"), 1_000, "node", None, None);
    let vetoed = file_bundle("g.txt", b"old", 500, None);
    assert_eq!(engine.apply_bundle(&vetoed).unwrap().written, 0);
    assert!(!root.join("g.txt").exists());
}

#[test]
fn large_file_veto_symlink_missing_chunks_and_abort_paths() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = make_engine(root, "node");

    // begin vetoed by newer tombstone: no staging, finish is a no-op.
    engine.record_delete(PathBuf::from("veto.bin"), 1_000, "node", None, None);
    let body = b"veto-content";
    let h = hash_of(body);
    engine
        .begin_large_file_with_action(meta("veto.bin", body, 500, h), 1, Some(500))
        .unwrap();
    assert!(!staging_path(root, Path::new("veto.bin")).exists());
    let res = engine.finish_large_file(&PathBuf::from("veto.bin"), h).unwrap();
    assert!(matches!(res, FinishResult::Committed));
    assert!(!root.join("veto.bin").exists());

    // Symlink target ignored at begin (no staging, no write).
    #[cfg(unix)]
    {
        fs::write(root.join("target.txt"), b"target").unwrap();
        std::os::unix::fs::symlink(root.join("target.txt"), root.join("link.bin")).unwrap();
        engine
            .begin_large_file(meta("link.bin", body, 100, h), 1)
            .unwrap();
        assert!(!staging_path(root, Path::new("link.bin")).exists());
        assert!(fs::symlink_metadata(root.join("link.bin"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(root.join("target.txt")).unwrap(), b"target");
    }

    // MissingChunks, then duplicate chunk, then completing chunk signals
    // ReadyToCommit with the pending final hash.
    let mut full = vec![0x5Au8; FILE_CHUNK_SIZE + 5];
    for (i, b) in full.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let c0 = full[..FILE_CHUNK_SIZE].to_vec();
    let c1 = full[FILE_CHUNK_SIZE..].to_vec();
    let h2 = hash_of(&full);
    let rel2 = PathBuf::from("two.bin");
    engine
        .begin_large_file(meta("two.bin", &full, 100, h2), 2)
        .unwrap();
    assert!(matches!(
        engine
            .receive_large_file_chunk(&rel2, 0, &c0)
            .unwrap(),
        ChunkResult::Pending
    ));
    match engine.finish_large_file(&rel2, h2).unwrap() {
        FinishResult::MissingChunks(m) => assert_eq!(m, vec![1]),
        other => panic!("expected MissingChunks, got {other:?}"),
    }
    // Duplicate chunk: still pending while chunk 1 is missing.
    assert!(matches!(
        engine.receive_large_file_chunk(&rel2, 0, &c0).unwrap(),
        ChunkResult::Pending
    ));
    // Final missing chunk now reports ReadyToCommit(hash).
    match engine.receive_large_file_chunk(&rel2, 1, &c1).unwrap() {
        ChunkResult::ReadyToCommit(got) => assert_eq!(got, h2),
        ChunkResult::Pending => panic!("expected ReadyToCommit"),
    }
    assert!(matches!(
        engine.finish_large_file(&rel2, h2).unwrap(),
        FinishResult::Committed
    ));
    assert_eq!(fs::read(root.join("two.bin")).unwrap(), full);

    // Abort removes staging, is idempotent, and clear_in_progress cleans up.
    let rel3 = PathBuf::from("abort.bin");
    engine
        .begin_large_file(meta("abort.bin", b"abc", 100, hash_of(b"abc")), 1)
        .unwrap();
    assert!(staging_path(root, &rel3).exists());
    engine.abort_large_file(&rel3);
    assert!(!staging_path(root, &rel3).exists());
    engine.abort_large_file(&rel3);

    let rel4 = PathBuf::from("clear.bin");
    engine
        .begin_large_file(meta("clear.bin", b"abc", 100, hash_of(b"abc")), 1)
        .unwrap();
    assert!(staging_path(root, &rel4).exists());
    engine.clear_in_progress();
    assert!(!staging_path(root, &rel4).exists());
}

#[test]
fn clear_in_progress_when_root_missing_clears_map() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let engine = make_engine(&root, "node");
    engine
        .begin_large_file(meta("pending.bin", b"abc", 100, hash_of(b"abc")), 1)
        .unwrap();
    fs::remove_dir_all(&root).unwrap();
    // Root cannot be opened: map is still cleared without panicking.
    engine.clear_in_progress();
    // Recreate so tempdir cleanup is clean.
    fs::create_dir_all(&root).unwrap();
}

#[test]
fn commit_large_file_veto_symlink_and_readonly_conflict_branches() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = make_engine(root, "node");

    // Veto at commit time after begin.
    let body = b"late-veto";
    let h = hash_of(body);
    let rel = PathBuf::from("cv.bin");
    engine.begin_large_file(meta("cv.bin", body, 500, h), 1).unwrap();
    engine
        .receive_large_file_chunk(&rel, 0, body)
        .unwrap();
    engine.record_delete(
        PathBuf::from("cv.bin"),
        2_000,
        "node",
        None,
        None,
    );
    assert!(matches!(
        engine.finish_large_file(&rel, h).unwrap(),
        FinishResult::Committed
    ));
    assert!(!root.join("cv.bin").exists());
    assert!(!staging_path(root, &rel).exists());

    // Symlink target appearing after begin is skipped at commit (staging
    // removed, symlink and its target untouched).
    let body2 = b"sym-content";
    let h2 = hash_of(body2);
    let rel2 = PathBuf::from("csym.bin");
    engine
        .begin_large_file(meta("csym.bin", body2, 500, h2), 1)
        .unwrap();
    engine
        .receive_large_file_chunk(&rel2, 0, body2)
        .unwrap();
    #[cfg(unix)]
    {
        fs::write(root.join("outside.txt"), b"outside").unwrap();
        std::os::unix::fs::symlink(root.join("outside.txt"), root.join("csym.bin")).unwrap();
        let res = engine.finish_large_file(&rel2, h2).unwrap();
        assert!(matches!(res, FinishResult::Committed));
        assert!(!staging_path(root, &rel2).exists());
        let meta_link = fs::symlink_metadata(root.join("csym.bin")).unwrap();
        assert!(meta_link.file_type().is_symlink());
        assert_eq!(fs::read(root.join("outside.txt")).unwrap(), b"outside");
        fs::remove_file(root.join("csym.bin")).unwrap();
    }

    // Read-only path: diverged local file is moved to trash, server wins, and
    // the conflict-copy branch is skipped.
    engine.set_policy(PathPolicy::from_regions(vec![
        (String::new(), Role::Editor),
        ("ro".into(), Role::Viewer),
    ]));
    fs::create_dir_all(root.join("ro")).unwrap();
    fs::write(root.join("ro/big.bin"), b"local-diverged").unwrap();
    let server_body = b"server-wins";
    let hs = hash_of(server_body);
    let rel3 = PathBuf::from("ro/big.bin");
    engine
        .begin_large_file(meta("ro/big.bin", server_body, 500, hs), 1)
        .unwrap();
    engine
        .receive_large_file_chunk(&rel3, 0, server_body)
        .unwrap();
    assert!(matches!(
        engine.finish_large_file(&rel3, hs).unwrap(),
        FinishResult::Committed
    ));
    assert_eq!(fs::read(root.join("ro/big.bin")).unwrap(), server_body);
    assert!(engine
        .list_trash()
        .iter()
        .any(|e| e.original_path == Path::new("ro/big.bin")));
}

#[test]
fn commit_large_file_conflict_parent_and_missing_disk_branches() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = make_engine(root, "node");

    // Nested conflict copy creates its parent directories on success.
    let prior = b"ancestor";
    engine
        .apply_bundle(&file_bundle("nested/conflict.bin", prior, 1_000, None))
        .unwrap();
    fs::write(root.join("nested/conflict.bin"), b"local edit").unwrap();
    let incoming = b"remote edit";
    let hi = hash_of(incoming);
    let rel = PathBuf::from("nested/conflict.bin");
    engine
        .begin_large_file(meta("nested/conflict.bin", incoming, 2_000, hi), 1)
        .unwrap();
    engine
        .receive_large_file_chunk(&rel, 0, incoming)
        .unwrap();
    match engine.finish_large_file(&rel, hi).unwrap() {
        FinishResult::CommittedWithConflict(ci) => {
            assert_eq!(ci.original_path, rel);
            assert!(root.join(&ci.conflict_copy_path).exists());
        }
        other => panic!("expected conflict, got {other:?}"),
    }
    assert_eq!(fs::read(root.join(&rel)).unwrap(), incoming);

    // Manifest has a prior version, but the on-disk file vanished: no
    // conflict copy (hash_file_safe returns None) and commit succeeds.
    let gone_rel = PathBuf::from("ghost.bin");
    engine
        .apply_bundle(&file_bundle("ghost.bin", b"old", 1_000, None))
        .unwrap();
    fs::remove_file(root.join("ghost.bin")).unwrap();
    let body = b"new body";
    let hb = hash_of(body);
    engine
        .begin_large_file(meta("ghost.bin", body, 2_000, hb), 1)
        .unwrap();
    engine
        .receive_large_file_chunk(&gone_rel, 0, body)
        .unwrap();
    assert!(matches!(
        engine.finish_large_file(&gone_rel, hb).unwrap(),
        FinishResult::Committed
    ));
    assert_eq!(fs::read(root.join("ghost.bin")).unwrap(), body);
}

#[test]
fn apply_rename_symlink_and_retransmit_and_convergence() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = make_engine(root, "node");

    // Symlink destination is ignored: rename skipped, source and target
    // remain untouched.
    #[cfg(unix)]
    {
        fs::write(root.join("src.txt"), b"src").unwrap();
        fs::write(root.join("target.txt"), b"target").unwrap();
        std::os::unix::fs::symlink(root.join("target.txt"), root.join("dst-link")).unwrap();
        engine
            .apply_rename(&PathBuf::from("src.txt"), &PathBuf::from("dst-link"))
            .unwrap();
        assert!(root.join("src.txt").exists());
        assert_eq!(fs::read(root.join("target.txt")).unwrap(), b"target");
        assert!(fs::symlink_metadata(root.join("dst-link"))
            .unwrap()
            .file_type()
            .is_symlink());

        // Symlink source is refused without touching either side.
        std::os::unix::fs::symlink(root.join("src.txt"), root.join("src-link")).unwrap();
        engine
            .apply_rename(&PathBuf::from("src-link"), &PathBuf::from("moved-src"))
            .unwrap();
        assert!(!root.join("moved-src").exists());
        assert!(fs::symlink_metadata(root.join("src-link")).is_ok());
    }

    // Idempotent retransmit: source gone on disk, destination exists, manifest
    // still holds from-prefixed keys -> remap manifest only.
    engine
        .apply_bundle(&dir_bundle("retrans"))
        .unwrap();
    engine
        .apply_bundle(&file_bundle("retrans/f.txt", b"data", 1_000, None))
        .unwrap();
    fs::rename(root.join("retrans"), root.join("retrans-to")).unwrap();
    engine
        .apply_rename(&PathBuf::from("retrans"), &PathBuf::from("retrans-to"))
        .unwrap();
    let m = engine.get_manifest();
    assert!(!m.files.contains_key(Path::new("retrans")));
    assert!(!m.files.contains_key(Path::new("retrans/f.txt")));
    assert!(m.files.contains_key(Path::new("retrans-to")));
    assert!(m.files.contains_key(Path::new("retrans-to/f.txt")));
    assert!(engine.is_suppressed(Path::new("retrans-to/f.txt")));

    // Normal directory rename recursively, with nested destination parent
    // directory creation and manifest remap.
    engine.apply_bundle(&dir_bundle("sdir")).unwrap();
    engine
        .apply_bundle(&file_bundle("sdir/a.txt", b"a", 1_000, None))
        .unwrap();
    engine
        .apply_bundle(&file_bundle("sdir/sub/b.txt", b"b", 1_000, None))
        .unwrap();
    engine
        .apply_rename(&PathBuf::from("sdir"), &PathBuf::from("nested/ndir"))
        .unwrap();
    assert!(root.join("nested/ndir/a.txt").is_file());
    assert!(root.join("nested/ndir/sub/b.txt").is_file());
    let m = engine.get_manifest();
    assert!(!m.files.keys().any(|k| k.starts_with("sdir")));
    assert!(m.files.contains_key(Path::new("nested/ndir")));
    assert!(m.files.contains_key(Path::new("nested/ndir/a.txt")));
    assert!(m.files.contains_key(Path::new("nested/ndir/sub/b.txt")));

    // Rename failure with an existing non-empty destination converges the
    // manifest instead of erroring.
    engine.apply_bundle(&dir_bundle("from-dir")).unwrap();
    engine
        .apply_bundle(&file_bundle("from-dir/x.txt", b"x", 1_000, None))
        .unwrap();
    engine.apply_bundle(&dir_bundle("to-dir")).unwrap();
    engine
        .apply_bundle(&file_bundle("to-dir/existing.txt", b"e", 1_000, None))
        .unwrap();
    engine
        .apply_rename(&PathBuf::from("from-dir"), &PathBuf::from("to-dir"))
        .unwrap();
    let m = engine.get_manifest();
    assert!(!m.files.keys().any(|k| k.starts_with("from-dir")));
    assert!(m.files.contains_key(Path::new("to-dir")));
    assert!(m.files.contains_key(Path::new("to-dir/x.txt")));
}

#[test]
fn apply_deletes_symlink_and_live_protected_subtree() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let engine = make_engine(root, "node");

    // Symlink delete removes only the link, never tombstones or follows it.
    #[cfg(unix)]
    {
        fs::write(root.join("target.txt"), b"target").unwrap();
        std::os::unix::fs::symlink(root.join("target.txt"), root.join("link.txt")).unwrap();
        let n = engine
            .apply_deletes(&[PathBuf::from("link.txt")], 1_000, "node")
            .unwrap();
        assert_eq!(n, 0);
        assert!(!root.join("link.txt").exists());
        assert_eq!(fs::read(root.join("target.txt")).unwrap(), b"target");
        assert!(!engine.ledger_snapshot().contains(Path::new("link.txt")));
    }

    // Live-protected subtree delete keeps the recreated child, skips its
    // ancestor dir, removes siblings, and skips already-removed nested paths.
    fs::create_dir_all(root.join("d/sub")).unwrap();
    fs::write(root.join("d/a.txt"), b"a").unwrap();
    fs::write(root.join("d/keep.txt"), b"keep").unwrap();
    fs::write(root.join("d/sub/x.txt"), b"x").unwrap();
    engine.scan().unwrap();

    engine.record_live_actions(&[(PathBuf::from("d/keep.txt"), 2_000)]);
    let n = engine
        .apply_deletes(&[PathBuf::from("d")], 1_000, "node")
        .unwrap();
    assert_eq!(n, 1);
    assert!(root.join("d/keep.txt").is_file());
    assert!(!root.join("d/a.txt").exists());
    assert!(!root.join("d/sub").exists());

    let m = engine.get_manifest();
    assert!(!m.files.contains_key(Path::new("d/a.txt")));
    assert!(!m.files.contains_key(Path::new("d/sub")));
    assert!(!m.files.contains_key(Path::new("d/sub/x.txt")));
    assert!(m.files.contains_key(Path::new("d")));
    assert!(m.files.contains_key(Path::new("d/keep.txt")));
    let trash = engine.list_trash();
    assert!(trash.iter().any(|e| e.original_path == Path::new("d/a.txt")));
    assert!(!trash.iter().any(|e| e.original_path == Path::new("d/keep.txt")));
    assert!(engine.is_delete_suppressed(Path::new("d/a.txt")));
}

#[test]
fn capture_fs_event_records_synced_base_and_rescan_request() {
    let dir = tempdir().unwrap();
    let engine = make_engine(dir.path(), "node");
    let rel = PathBuf::from("a.txt");
    std::fs::write(dir.path().join(&rel), b"v1").unwrap();
    let base: [u8; 32] = blake3::hash(b"v0").into();
    engine.note_synced(&rel, base);
    engine.capture_fs_event(FsEvent::Changed(rel.clone()));
    let entries = engine.journal().snapshot();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, rel);
    assert_eq!(entries[0].base_hash, Some(base));

    // Watcher failure/overflow signal sets the engine rescan request.
    engine.capture_fs_event(FsEvent::RescanRequired);
    assert!(engine.take_rescan_requested());
    assert!(!engine.take_rescan_requested());
}
