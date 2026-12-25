//! Tests for smaller branches in `common.rs`: disk-space checks,
//! PendingChanges event/rescan/delete paths, ancestor expansion edge cases,
//! bundle/large-file/delete/rename handlers (including bus publishing), and
//! the legacy delete entry point + retransmit request.

use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bytehive_core::MessageBus;
use bytehive_filesync::app::{build_client_tls_config, build_server_tls_config};
use bytehive_filesync::common::{
    available_disk_space, check_disk_space, expand_deleted_ancestors, handle_recv_bundle,
    handle_recv_delete, handle_recv_large_file_chunk, handle_recv_large_file_end,
    handle_recv_large_file_start, handle_recv_rename, request_retransmit, ChunkOutcome,
    LargeFileEndOutcome, PendingChanges,
};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::{now_ms, TombstoneOrigin};
use bytehive_filesync::policy::PathPolicy;
use bytehive_filesync::protocol::{
    FileBundle, FileData, FileMetadata, Message,
};
use bytehive_filesync::sync_engine::{SyncEngine, SyncEngineConfig};
use bytehive_filesync::transport::Connection;
use bytehive_filesync::watcher::FsEvent;
use bytehive_core::shares::Role;

const PEER: &str = "peer-node";
const OLD_MTIME: u64 = 1_000_000;

fn exclusions() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn engine(root: &Path, node: &str) -> SyncEngine {
    SyncEngine::new(root.to_path_buf(), node.to_string(), exclusions())
}

fn engine_with_interval(root: &Path, node: &str, secs: u64) -> SyncEngine {
    SyncEngine::new_configured(
        root.to_path_buf(),
        node.to_string(),
        exclusions(),
        SyncEngineConfig {
            full_scan_interval_secs: Some(secs),
            ..Default::default()
        },
    )
}

fn set_old_mtime(path: &Path) {
    filetime::set_file_mtime(
        path,
        filetime::FileTime::from_unix_time((OLD_MTIME / 1000) as i64, 0),
    )
    .unwrap();
}

fn write_old(root: &Path, rel: &str, body: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&full, body).unwrap();
    set_old_mtime(&full);
}

fn meta(rel: &str, body: &[u8], mtime_ms: u64) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(rel),
        size: body.len() as u64,
        hash: blake3::hash(body).into(),
        modified_ms: mtime_ms,
        change_sequence: 0,
        is_dir: false,
    }
}

fn bundle_of(rel: &str, body: &[u8], mtime_ms: u64, action_ms: Option<u64>) -> FileBundle {
    FileBundle {
        files: vec![FileData {
            metadata: meta(rel, body, mtime_ms),
            content: body.to_vec(),
            action_ms,

            base_hash: None,
        }],
        bundle_id: 1,
    }
}

fn drain_bus(rx: &bytehive_core::bus::BusReceiver) -> Vec<String> {
    let mut topics = Vec::new();
    while let Ok(m) = rx.try_recv() {
        topics.push(m.topic.clone());
    }
    topics
}

#[test]
fn disk_space_helpers_report_available_and_storage_full() {
    let dir = tempfile::tempdir().unwrap();
    let available = available_disk_space(dir.path()).unwrap();
    assert!(available > 0);
    let checked = check_disk_space(dir.path(), 0).unwrap();
    assert!(checked > 0);
    // Free space may change between the two syscalls; allow a small drift.
    let diff = available.abs_diff(checked);
    assert!(
        diff <= available / 100 + 1024 * 1024,
        "unexpected disk space drift: {available} vs {checked}"
    );
    let err = check_disk_space(dir.path(), u64::MAX).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::StorageFull);
    assert!(err.to_string().contains("insufficient disk space"));
}

#[test]
fn collect_event_routes_changed_write_complete_and_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), "n");
    let mut p = PendingChanges::new();

    // A path already marked ready must not also be queued as a changed path.
    let ready_path = PathBuf::from("ready.txt");
    p.ready.insert(ready_path.clone());
    p.collect_event(&e, FsEvent::Changed(ready_path.clone()));
    assert!(p.ready.contains(&ready_path));
    assert!(!p.changes.contains(&ready_path));
    assert_eq!(p.live.len(), 1);
    assert_eq!(p.live[0].0, ready_path);

    // Fresh Changed queues in changes and records a live action.
    let changed = PathBuf::from("changed.txt");
    p.deletes.insert(changed.clone());
    p.delete_origins
        .insert(changed.clone(), TombstoneOrigin::Other);
    p.collect_event(&e, FsEvent::Changed(changed.clone()));
    assert!(p.changes.contains(&changed));
    assert!(!p.deletes.contains(&changed));
    assert!(!p.delete_origins.contains_key(&changed));
    assert_eq!(p.live.len(), 2);

    // WriteComplete moves the path from changes to ready.
    p.collect_event(&e, FsEvent::WriteComplete(changed.clone()));
    assert!(!p.changes.contains(&changed));
    assert!(p.ready.contains(&changed));
    assert_eq!(p.live.len(), 3);

    // Deleted removes ready and records a live-watcher origin.
    p.collect_event(&e, FsEvent::Deleted(changed.clone()));
    assert!(p.deletes.contains(&changed));
    assert!(!p.ready.contains(&changed));
    assert_eq!(
        p.delete_origins.get(&changed),
        Some(&TombstoneOrigin::LiveWatcher)
    );
    assert!(e.live_delete_tags().contains(&changed));

    // Excluded paths are ignored entirely.
    let live_before = p.live.len();
    p.collect_event(
        &e,
        FsEvent::Changed(PathBuf::from(".bh_filesync/ignored")),
    );
    assert_eq!(p.live.len(), live_before);

    // Read-only policy: Changed/WriteComplete are ignored, Deleted is tagged
    // but not queued as a delete.
    e.set_policy(PathPolicy::from_regions(vec![(String::new(), Role::Viewer)]));
    let ro_changed = PathBuf::from("ro_changed.txt");
    p.collect_event(&e, FsEvent::Changed(ro_changed.clone()));
    assert!(!p.changes.contains(&ro_changed));
    p.collect_event(&e, FsEvent::WriteComplete(ro_changed.clone()));
    assert!(!p.ready.contains(&ro_changed));
    let ro_deleted = PathBuf::from("ro_deleted.txt");
    p.collect_event(&e, FsEvent::Deleted(ro_deleted.clone()));
    assert!(!p.deletes.contains(&ro_deleted));
    assert!(e.live_delete_tags().contains(&ro_deleted));
}

#[test]
fn collect_event_rename_drops_stale_pending_state() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), "n");
    let mut p = PendingChanges::new();
    let from = PathBuf::from("from.txt");
    let to = PathBuf::from("to.txt");
    p.changes.insert(from.clone());
    p.ready.insert(from.clone());
    p.deletes.insert(from.clone());
    p.delete_origins
        .insert(from.clone(), TombstoneOrigin::Other);
    p.changes.insert(to.clone());
    p.ready.insert(to.clone());

    p.collect_event(&e, FsEvent::Renamed(from.clone(), to.clone()));
    assert!(!p.changes.contains(&from));
    assert!(!p.ready.contains(&from));
    assert!(!p.deletes.contains(&from));
    assert!(!p.delete_origins.contains_key(&from));
    assert!(!p.changes.contains(&to));
    assert!(!p.ready.contains(&to));
    assert_eq!(p.take_renames(), vec![(from, to)]);
    assert!(p.take_renames().is_empty());
}

#[test]
fn periodic_rescan_records_changes_and_deletes_with_report() {
    let dir = tempfile::tempdir().unwrap();
    write_old(dir.path(), "mod.txt", b"old");
    write_old(dir.path(), "gone.txt", b"bye");
    let e = engine_with_interval(dir.path(), "n", 1);
    e.scan().unwrap();

    // Change one, add one, delete one.
    write_old(dir.path(), "mod.txt", b"old-modified-longer");
    write_old(dir.path(), "new.txt", b"fresh");
    std::fs::remove_file(dir.path().join("gone.txt")).unwrap();

    let mut p = PendingChanges::new();
    p.changes.insert(PathBuf::from("gone.txt"));
    p.changes.insert(PathBuf::from("mod.txt"));
    p.deletes.insert(PathBuf::from("gone.txt"));
    p.delete_origins
        .insert(PathBuf::from("gone.txt"), TombstoneOrigin::Other);
    p.last_full_scan = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();

    p.periodic_rescan(&e, "test");
    assert!(p.ready.contains(Path::new("new.txt")));
    assert!(p.ready.contains(Path::new("mod.txt")));
    assert!(!p.changes.contains(Path::new("mod.txt")));
    assert!(p.deletes.contains(Path::new("gone.txt")));
    assert_eq!(
        p.delete_origins.get(Path::new("gone.txt")),
        Some(&TombstoneOrigin::Rescan)
    );
    let report = p.take_scan_report().expect("scan report captured");
    assert!(report.deleted_paths.contains(&PathBuf::from("gone.txt")));
    assert!(p.take_scan_report().is_none());

    // A second call before the interval elapses returns early.
    p.periodic_rescan(&e, "test");
    assert!(p.take_scan_report().is_none());
}

#[test]
fn periodic_rescan_read_only_policy_skips_ready_and_deletes() {
    let dir = tempfile::tempdir().unwrap();
    write_old(dir.path(), "gone.txt", b"bye");
    let e = engine_with_interval(dir.path(), "n", 1);
    e.scan().unwrap();
    e.set_policy(PathPolicy::from_regions(vec![(String::new(), Role::Viewer)]));

    write_old(dir.path(), "new.txt", b"fresh");
    std::fs::remove_file(dir.path().join("gone.txt")).unwrap();

    let mut p = PendingChanges::new();
    p.last_full_scan = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
    p.periodic_rescan(&e, "test");
    assert!(!p.ready.contains(Path::new("new.txt")));
    assert!(!p.deletes.contains(Path::new("gone.txt")));
    assert!(p.take_scan_report().is_some());
}

#[test]
fn periodic_rescan_handles_scan_error() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine_with_interval(dir.path(), "n", 1);
    // Expect a share id with no marker => scan is offline/errors.
    e.set_expected_share_id("share-1");
    let mut p = PendingChanges::new();
    p.last_full_scan = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
    p.periodic_rescan(&e, "test");
    assert!(p.take_scan_report().is_none());
    assert!(p.last_full_scan.elapsed() < Duration::from_secs(1));
}

#[test]
fn take_stable_changes_keeps_unstable_paths_queued() {
    let dir = tempfile::tempdir().unwrap();
    write_old(dir.path(), "stable.txt", b"stable");
    std::fs::write(dir.path().join("fresh.txt"), b"fresh").unwrap();
    let e = engine(dir.path(), "n");
    let stable_path = PathBuf::from("stable.txt");
    let fresh_path = PathBuf::from("fresh.txt");
    // A fresh file with no change history is not yet stable; an old file is.
    let mut p = PendingChanges::new();
    p.changes.insert(stable_path.clone());
    p.changes.insert(fresh_path.clone());
    let stable = p.take_stable_changes(&e);
    assert!(stable.contains(&stable_path));
    assert!(!stable.contains(&fresh_path));
    assert!(!p.changes.contains(&stable_path));
    assert!(p.changes.contains(&fresh_path));
}

#[test]
fn take_deletes_with_engine_records_tombstones_and_origins() {
    let dir = tempfile::tempdir().unwrap();
    write_old(dir.path(), "a.txt", b"aaa");
    write_old(dir.path(), "b.txt", b"bbb");
    let e = engine(dir.path(), "node-1");
    e.scan().unwrap();

    let mut p = PendingChanges::new();
    p.deletes.insert(PathBuf::from("a.txt"));
    p.deletes.insert(PathBuf::from("b.txt"));
    p.delete_origins
        .insert(PathBuf::from("b.txt"), TombstoneOrigin::LiveWatcher);
    p.ready.insert(PathBuf::from("a.txt"));

    let (paths, original_count, batch_ms) = p.take_deletes_with_engine(&e);
    assert_eq!(original_count, 2);
    assert_eq!(paths.len(), 2);
    assert!(batch_ms > 0);
    assert!(p.delete_origins.is_empty());
    assert!(p.deletes.is_empty());

    let ledger = e.ledger_snapshot();
    let a = ledger.get(Path::new("a.txt")).expect("a tombstone");
    assert_eq!(a.deleted_at_ms, batch_ms);
    assert_eq!(a.deleter_node, "node-1");
    let a_hash: [u8; 32] = blake3::hash(b"aaa").into();
    assert_eq!(a.prev_hash.as_deref(), Some(bytehive_filesync::hex(&a_hash).as_str()));
    let b = ledger.get(Path::new("b.txt")).expect("b tombstone");
    assert_eq!(b.origin, TombstoneOrigin::LiveWatcher);
}

#[test]
fn take_deletes_with_engine_prunes_manifest_live_and_suppressed_extras() {
    let dir = tempfile::tempdir().unwrap();
    write_old(dir.path(), "keepdir/child.txt", b"child");
    let e = engine(dir.path(), "node");
    e.scan().unwrap();
    std::fs::remove_file(dir.path().join("keepdir/child.txt")).unwrap();
    std::fs::remove_dir(dir.path().join("keepdir")).unwrap();

    let mut p = PendingChanges::new();
    p.deletes.insert(PathBuf::from("keepdir/child.txt"));
    let (paths, original_count, _) = p.take_deletes_with_engine(&e);
    assert_eq!(original_count, 1);
    assert_eq!(paths, vec![PathBuf::from("keepdir/child.txt")]);

    // Suppressed extras are dropped too: rename X -> Y suppresses X, and a
    // pending delete under the now-absent X would otherwise expand to X.
    let dir2 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir2.path().join("X")).unwrap();
    let e2 = engine(dir2.path(), "node");
    e2.apply_rename_at(
        &PathBuf::from("X"),
        &PathBuf::from("Y"),
        now_ms(),
        "node",
    )
    .unwrap();
    let mut p2 = PendingChanges::new();
    p2.deletes.insert(PathBuf::from("X/f.txt"));
    let (paths2, original2, _) = p2.take_deletes_with_engine(&e2);
    assert_eq!(original2, 1);
    assert_eq!(paths2, vec![PathBuf::from("X/f.txt")]);

    // Empty pending set still returns a stamp and no tombstones.
    let dir3 = tempfile::tempdir().unwrap();
    let e3 = engine(dir3.path(), "node");
    let mut p3 = PendingChanges::new();
    let (paths3, original3, stamp3) = p3.take_deletes_with_engine(&e3);
    assert!(paths3.is_empty());
    assert_eq!(original3, 0);
    assert!(stamp3 > 0);
}

#[test]
fn expand_deleted_ancestors_skips_unsafe_and_unavailable_roots() {
    let dir = tempfile::tempdir().unwrap();
    // Unsafe ancestor (`..`) is treated as existing => no fabricated delete.
    let mut paths = vec![PathBuf::from("../escape/file.txt")];
    expand_deleted_ancestors(dir.path(), &mut paths);
    assert_eq!(paths, vec![PathBuf::from("../escape/file.txt")]);

    // Root unavailable (does not exist): conserve and add nothing.
    let missing_root = dir.path().join("does-not-exist");
    let mut paths2 = vec![PathBuf::from("a/b/file.txt")];
    expand_deleted_ancestors(&missing_root, &mut paths2);
    assert_eq!(paths2, vec![PathBuf::from("a/b/file.txt")]);
}

#[test]
fn handle_recv_bundle_conflict_publishes_bus_events() {
    let dir = tempfile::tempdir().unwrap();
    write_old(dir.path(), "f.txt", b"base");
    let e = engine(dir.path(), "node");
    e.scan().unwrap();
    // Local divergence on disk.
    std::fs::write(dir.path().join("f.txt"), b"local-diverged").unwrap();

    let bus = MessageBus::new();
    let rx = bus.subscribe("*", 64);
    let incoming = bundle_of("f.txt", b"remote", OLD_MTIME, None);
    let applied = handle_recv_bundle(&e, &incoming, PEER, &Some(bus), "test").unwrap();
    assert_eq!(applied.applied, 1);
    assert_eq!(applied.files_count, 1);
    assert_eq!(applied.dirs_count, 0);
    assert_eq!(applied.bytes, 6);
    assert_eq!(applied.conflicts.len(), 1);
    assert_eq!(applied.conflicts[0].original_path, PathBuf::from("f.txt"));
    assert!(dir
        .path()
        .join(&applied.conflicts[0].conflict_copy_path)
        .is_file());

    let topics = drain_bus(&rx);
    assert_eq!(
        topics.iter().filter(|t| *t == "filesync.conflict_copy").count(),
        1
    );
    assert_eq!(
        topics.iter().filter(|t| *t == "filesync.file_changed").count(),
        1
    );
    assert_eq!(
        topics
            .iter()
            .filter(|t| *t == "filesync.incremental_stats")
            .count(),
        1
    );
}

#[test]
fn large_file_start_error_and_chunk_retransmit_outcomes() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), "node");

    // Symlink target is ignored at start; no staging or write happens.
    std::os::unix::fs::symlink("target", dir.path().join("link.bin")).unwrap();
    let data = b"symlink-data";
    handle_recv_large_file_start(
        &e,
        meta("link.bin", data, OLD_MTIME),
        1,
        None,
        None,
        PEER,
        "test",
    )
    .unwrap();
    assert!(std::fs::symlink_metadata(dir.path().join("link.bin"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!std::path::Path::new("target").exists());

    // Pending chunk before any end / final hash.
    let path = PathBuf::from("small.bin");
    handle_recv_large_file_start(
        &e,
        meta("small.bin", data, OLD_MTIME),
        1,
        Some(now_ms()),
        None,
        PEER,
        "test",
    )
    .unwrap();
    let out = handle_recv_large_file_chunk(&e, &path, 0, data, PEER, "test").unwrap();
    assert!(matches!(out, ChunkOutcome::Pending));
    handle_recv_large_file_end(
        &e,
        &path,
        blake3::hash(data).into(),
        PEER,
        &None,
        "test",
    )
    .unwrap();
    assert_eq!(std::fs::read(dir.path().join("small.bin")).unwrap(), data);

    // End before chunks -> MissingChunks; retransmitted chunk commits.
    let path2 = PathBuf::from("retry.bin");
    let data2 = b"retry-data";
    let final_hash: [u8; 32] = blake3::hash(data2).into();
    handle_recv_large_file_start(
        &e,
        meta("retry.bin", data2, OLD_MTIME),
        1,
        None,
        None,
        PEER,
        "test",
    )
    .unwrap();
    let end = handle_recv_large_file_end(&e, &path2, final_hash, PEER, &None, "test").unwrap();
    assert!(matches!(end, LargeFileEndOutcome::MissingChunks(ref v) if v == &vec![0]));
    let out = handle_recv_large_file_chunk(&e, &path2, 0, data2, PEER, "test").unwrap();
    assert!(matches!(out, ChunkOutcome::Committed));
    assert_eq!(std::fs::read(dir.path().join("retry.bin")).unwrap(), data2);

    // Retransmit commit with a conflict copy.
    let dir2 = tempfile::tempdir().unwrap();
    write_old(dir2.path(), "c.bin", b"base");
    let e2 = engine(dir2.path(), "node");
    e2.scan().unwrap();
    std::fs::write(dir2.path().join("c.bin"), b"local-diverged").unwrap();
    let path3 = PathBuf::from("c.bin");
    let incoming = b"remote-data";
    handle_recv_large_file_start(
        &e2,
        meta("c.bin", incoming, OLD_MTIME),
        1,
        None,
        None,
        PEER,
        "test",
    )
    .unwrap();
    let end = handle_recv_large_file_end(
        &e2,
        &path3,
        blake3::hash(incoming).into(),
        PEER,
        &None,
        "test",
    )
    .unwrap();
    assert!(matches!(end, LargeFileEndOutcome::MissingChunks(_)));
    let out = handle_recv_large_file_chunk(&e2, &path3, 0, incoming, PEER, "test").unwrap();
    assert!(matches!(out, ChunkOutcome::Committed));
    assert_eq!(std::fs::read(dir2.path().join("c.bin")).unwrap(), incoming);
}

#[test]
fn large_file_end_committed_and_conflict_publish_bus_events() {
    // Committed path with bus.
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), "node");
    let path = PathBuf::from("lf.bin");
    let body = b"large-file-body";
    handle_recv_large_file_start(
        &e,
        meta("lf.bin", body, OLD_MTIME),
        1,
        None,
        None,
        PEER,
        "test",
    )
    .unwrap();
    let _ = handle_recv_large_file_chunk(&e, &path, 0, body, PEER, "test").unwrap();
    let bus = MessageBus::new();
    let rx = bus.subscribe("*", 64);
    let outcome = handle_recv_large_file_end(
        &e,
        &path,
        blake3::hash(body).into(),
        PEER,
        &Some(bus),
        "test",
    )
    .unwrap();
    assert!(matches!(outcome, LargeFileEndOutcome::Committed));
    let topics = drain_bus(&rx);
    assert_eq!(
        topics.iter().filter(|t| *t == "filesync.file_changed").count(),
        1
    );
    assert_eq!(
        topics
            .iter()
            .filter(|t| *t == "filesync.incremental_stats")
            .count(),
        1
    );

    // CommittedWithConflict path with bus.
    let dir2 = tempfile::tempdir().unwrap();
    write_old(dir2.path(), "cf.bin", b"base");
    let e2 = engine(dir2.path(), "node");
    e2.scan().unwrap();
    std::fs::write(dir2.path().join("cf.bin"), b"local-diverged").unwrap();
    let path2 = PathBuf::from("cf.bin");
    let incoming = b"remote-body";
    handle_recv_large_file_start(
        &e2,
        meta("cf.bin", incoming, OLD_MTIME),
        1,
        None,
        None,
        PEER,
        "test",
    )
    .unwrap();
    let _ = handle_recv_large_file_chunk(&e2, &path2, 0, incoming, PEER, "test").unwrap();
    let bus2 = MessageBus::new();
    let rx2 = bus2.subscribe("*", 64);
    let outcome = handle_recv_large_file_end(
        &e2,
        &path2,
        blake3::hash(incoming).into(),
        PEER,
        &Some(bus2),
        "test",
    )
    .unwrap();
    match outcome {
        LargeFileEndOutcome::CommittedWithConflict(ci) => {
            assert_eq!(ci.original_path, PathBuf::from("cf.bin"));
            assert_eq!(
                std::fs::read(dir2.path().join(&ci.conflict_copy_path)).unwrap(),
                b"local-diverged"
            );
        }
        _ => panic!("expected CommittedWithConflict"),
    }
    let topics2 = drain_bus(&rx2);
    assert_eq!(
        topics2
            .iter()
            .filter(|t| *t == "filesync.conflict_copy")
            .count(),
        1
    );
    assert_eq!(
        topics2
            .iter()
            .filter(|t| *t == "filesync.file_changed")
            .count(),
        1
    );
    assert_eq!(
        topics2
            .iter()
            .filter(|t| *t == "filesync.incremental_stats")
            .count(),
        1
    );
}

#[test]
fn legacy_delete_and_rename_publish_bus_events() {
    let dir = tempfile::tempdir().unwrap();
    write_old(dir.path(), "gone.txt", b"bye");
    let e = engine(dir.path(), "node");
    e.scan().unwrap();
    let bus = MessageBus::new();
    let rx = bus.subscribe("*", 64);
    let n = handle_recv_delete(
        &e,
        &[PathBuf::from("gone.txt")],
        PEER,
        &Some(bus),
        "test",
    )
    .unwrap();
    assert_eq!(n, 1);
    assert!(!dir.path().join("gone.txt").exists());
    let topics = drain_bus(&rx);
    assert_eq!(
        topics.iter().filter(|t| *t == "filesync.file_deleted").count(),
        1
    );
    assert_eq!(
        topics
            .iter()
            .filter(|t| *t == "filesync.incremental_stats")
            .count(),
        1
    );

    write_old(dir.path(), "old.txt", b"move-me");
    let bus2 = MessageBus::new();
    let rx2 = bus2.subscribe("*", 64);
    handle_recv_rename(
        &e,
        &PathBuf::from("old.txt"),
        &PathBuf::from("new.txt"),
        now_ms(),
        PEER,
        &Some(bus2),
        "test",
        Some("s1"),
    )
    .unwrap();
    assert!(dir.path().join("new.txt").is_file());
    let topics2 = drain_bus(&rx2);
    assert_eq!(
        topics2
            .iter()
            .filter(|t| *t == "filesync.file_renamed")
            .count(),
        1
    );
}

#[test]
fn request_retransmit_sends_request_chunks_frame() {
    let dir = tempfile::tempdir().unwrap();
    let server_tls_dir = dir.path().join("srv_tls");
    std::fs::create_dir_all(&server_tls_dir).unwrap();
    let server_tls = build_server_tls_config(&server_tls_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let conn = Connection::new_server(stream, server_tls).unwrap();
        conn.recv_timeout(Duration::from_secs(5))
    });

    let client_id_dir = dir.path().join("client_id");
    std::fs::create_dir_all(&client_id_dir).unwrap();
    let client_tls = build_client_tls_config(&client_id_dir).unwrap();
    let stream = std::net::TcpStream::connect(addr).unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("filesync.local")
        .unwrap()
        .to_owned();
    let conn = Connection::new_client(stream, client_tls, server_name).unwrap();
    request_retransmit(&conn, &PathBuf::from("big.bin"), vec![1, 3], "test");

    let msg = srv.join().unwrap().unwrap();
    match msg {
        Message::RequestChunks {
            path,
            chunk_indices,
        } => {
            assert_eq!(path, PathBuf::from("big.bin"));
            assert_eq!(chunk_indices, vec![1, 3]);
        }
        other => panic!("expected RequestChunks, got {other:?}"),
    }
}

#[test]
fn rescan_required_event_and_engine_flag_force_immediate_scan() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_interval(dir.path(), "node", 3600);
    std::fs::write(dir.path().join("new.txt"), b"x").unwrap();
    let mut pending = PendingChanges::new();
    pending.collect_event(&engine, FsEvent::RescanRequired);
    pending.periodic_rescan(&engine, "test");
    assert!(
        engine
            .get_manifest()
            .files
            .contains_key(&PathBuf::from("new.txt")),
        "RescanRequired must force a scan before the hourly interval"
    );

    let dir2 = tempfile::tempdir().unwrap();
    let engine2 = engine_with_interval(dir2.path(), "node", 3600);
    std::fs::write(dir2.path().join("flagged.txt"), b"y").unwrap();
    engine2.request_rescan();
    let mut pending2 = PendingChanges::new();
    pending2.periodic_rescan(&engine2, "test");
    assert!(
        engine2
            .get_manifest()
            .files
            .contains_key(&PathBuf::from("flagged.txt")),
        "engine rescan flag must force a scan"
    );
    assert!(!engine2.take_rescan_requested());
}
