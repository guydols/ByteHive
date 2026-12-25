use super::*;
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::gui::state::new_shared_state;
use crate::ledger::TombstoneOrigin;
use crate::protocol::{FileMetadata, Manifest};
use crate::sync_engine::SyncEngine;
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::Role;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::SystemTime;

fn tls() -> Arc<rustls::ClientConfig> {
    static TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    TLS.get_or_init(crate::app::build_ephemeral_client_tls_config)
        .clone()
}

fn test_client(root: &Path, node: &str) -> (Client, Arc<SyncEngine>) {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = Arc::new(SyncEngine::new(root.to_path_buf(), node.to_string(), ex));
    let client = Client {
        engine: engine.clone(),
        server_addr: "127.0.0.1:1".to_string(),
        bus: None,
        stopped: Arc::new(AtomicBool::new(false)),
        identity_dir: root.to_path_buf(),
        tls_config: tls(),
        gui_state: None,
        awaiting_approval: Arc::new(AtomicBool::new(false)),
        active_conn: Arc::new(Mutex::new(None)),
        bind_share: Mutex::new(None),
        status: Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default())),
        adopt_requested: Arc::new(AtomicBool::new(false)),
        share_cache_cb: Mutex::new(None),
        timing: Mutex::new(RunTiming::default()),
        wake: Arc::new((Mutex::new(false), Condvar::new())),
        policy_seen: AtomicBool::new(false),
        tripwire: Arc::new(Mutex::new(ClientTripwireState::default())),
    };
    (client, engine)
}

fn old_mtime(path: &Path) {
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    filetime::set_file_mtime(path, filetime::FileTime::from(old)).unwrap();
}

fn write_old(root: &Path, rel: &str, content: &[u8]) -> PathBuf {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, content).unwrap();
    old_mtime(&p);
    PathBuf::from(rel)
}

fn with_marker(root: &Path, id: &str, state: MarkerState) {
    std::fs::create_dir_all(root).unwrap();
    write_marker(
        root,
        &ShareMarker {
            share_id: id.to_string(),
            state,
        },
    )
    .unwrap();
}

#[test]
fn status_label_covers_all_variants() {
    assert_eq!(ClientShareStatus::Connecting.label(), "Connecting…");
    assert_eq!(ClientShareStatus::Online.label(), "Connected");
    assert_eq!(ClientShareStatus::Offline("x".into()).label(), "Offline");
    assert_eq!(
        ClientShareStatus::NeedsAdopt.label(),
        "Offline — needs Adopt"
    );
    assert_eq!(ClientShareStatus::Revoked.label(), "Revoked");
    assert_eq!(ClientShareStatus::HardError("e".into()).label(), "Error");
    assert_eq!(ClientShareStatus::ReadOnly.label(), "Read-only");
    assert_eq!(ClientShareStatus::Detached.label(), "Detached");
    assert_eq!(ClientShareStatus::LocalOnly.label(), "Local-only files");
    assert_eq!(
        ClientShareStatus::WaitingAdmin {
            hold_id: "h".into(),
            count: 1
        }
        .label(),
        "Waiting for admin"
    );
}

#[test]
fn share_list_visible_and_resolve_bind_target_paths() {
    let dir = tempfile::tempdir().unwrap();
    let (client, _engine) = test_client(dir.path(), "cli");
    assert_eq!(client.resolve_bind_target(), (String::new(), None));
    assert!(!client.share_list_visible(&[]));
    let shares = vec![ShareListItem {
        id: "id-1".into(),
        name: "Docs".into(),
        role: Role::Editor,
    }];
    assert!(client.share_list_visible(&shares));

    client.set_share_binding("Docs", None);
    assert_eq!(client.resolve_bind_target(), ("Docs".to_string(), None));
    assert!(client.share_list_visible(&shares));
    assert!(!client.share_list_visible(&[ShareListItem {
        id: "id-1".into(),
        name: "Other".into(),
        role: Role::Editor,
    }]));

    client.set_share_binding("Docs", Some("id-2".into()));
    assert!(!client.share_list_visible(&shares));
    assert!(client.share_list_visible(&[ShareListItem {
        id: "id-2".into(),
        name: "Other".into(),
        role: Role::Viewer,
    }]));

    // Fallback to marker when no explicit binding is set.
    with_marker(dir.path(), "marker-id", MarkerState::Bound);
    let (client2, _e2) = test_client(dir.path(), "cli2");
    assert_eq!(
        client2.resolve_bind_target(),
        (String::new(), Some("marker-id".into()))
    );
    assert!(client2.share_list_visible(&[ShareListItem {
        id: "marker-id".into(),
        name: "x".into(),
        role: Role::Editor,
    }]));
    assert!(!client2.share_list_visible(&shares));

    // Unreadable/corrupt marker falls back to no id.
    std::fs::write(dir.path().join(".bh_filesync/share-id"), b"{bad json").unwrap();
    let (client3, _e3) = test_client(dir.path(), "cli3");
    assert_eq!(client3.resolve_bind_target(), (String::new(), None));
}

#[test]
fn update_policy_first_apply_narrow_detach_and_regrant() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    with_marker(root, "s1", MarkerState::Bound);
    let (client, engine) = test_client(root, "cli");

    // Seed one tracked manifest file, one local disk file not yet in the
    // manifest, one tombstone and one journal entry (incl. rename target)
    // all under the "ro" prefix.
    write_old(root, "ro/manifest.txt", b"m");
    engine.scan().unwrap();
    write_old(root, "ro/disk.txt", b"d");
    engine.record_delete(PathBuf::from("ro/dead.txt"), 10, "peer", None, None);
    engine
        .journal()
        .upsert(PathBuf::from("ro/journal.txt"), 11, None)
        .unwrap();
    engine
        .journal()
        .rename(PathBuf::from("ro/a.txt"), PathBuf::from("ro/b.txt"), 12)
        .unwrap();

    // First policy: read-only editor region on "ro" only.
    let (newly, lost) = client.apply_access_changed(vec![("ro".into(), Role::Editor)]);
    assert!(newly.is_empty(), "first apply never queues");
    assert!(lost.is_empty());
    assert!(!engine.policy().is_full());
    let st = client.status();
    assert!(st.read_only);
    assert!(!st.detached);
    assert_eq!(st.status, ClientShareStatus::ReadOnly);

    // Second apply: drop all visibility -> narrowing forgets metadata,
    // local files are kept, status becomes Detached.
    let (newly, lost) = client.apply_access_changed(vec![]);
    assert!(newly.is_empty());
    assert_eq!(lost, vec!["ro".to_string()]);
    assert!(engine.policy().is_detached());
    assert!(root.join("ro/manifest.txt").exists());
    assert!(root.join("ro/disk.txt").exists());
    assert!(engine.get_manifest().files.is_empty());
    assert!(engine.ledger_snapshot().is_empty());
    assert!(engine.journal().is_empty());
    let st = client.status();
    assert!(st.detached);
    assert_eq!(st.status, ClientShareStatus::Detached);

    // Re-grant editor: manifest + disk local files become newly writable,
    // deduped and sorted; live=true journals them.
    let (newly, lost) = client.apply_access_changed(vec![("".into(), Role::Editor)]);
    assert!(lost.is_empty());
    let ro_newly: Vec<PathBuf> = newly
        .iter()
        .filter(|p| p.starts_with("ro"))
        .cloned()
        .collect();
    assert_eq!(
        ro_newly,
        vec![
            PathBuf::from("ro/disk.txt"),
            PathBuf::from("ro/manifest.txt")
        ]
    );
    let snap = engine.journal().snapshot();
    assert!(snap.iter().any(|e| e.path == Path::new("ro/disk.txt")));
    assert!(snap.iter().any(|e| e.path == Path::new("ro/manifest.txt")));
    assert!(engine.policy().is_full());
    let st = client.status();
    assert!(st.detached, "detached latch stays set");
    assert_eq!(st.status, ClientShareStatus::Detached);

    // Held paths are excluded from newly_writable (stamp ahead of any
    // same-millisecond live-action record so the tombstone is admitted).
    engine.record_deletes_batch(
        &[(PathBuf::from("ro/disk.txt"), None, None)],
        crate::ledger::now_ms() + 10_000,
        "peer",
        TombstoneOrigin::Held,
    );
    let (newly, _) = client.apply_access_changed(vec![("".into(), Role::Viewer)]);
    assert!(newly.is_empty());
    let (newly, _) = client.apply_access_changed(vec![("".into(), Role::Editor)]);
    assert!(
        !newly.contains(&PathBuf::from("ro/disk.txt")),
        "held disk.txt must be skipped"
    );
    assert!(newly.contains(&PathBuf::from("ro/manifest.txt")));
}

#[test]
fn update_policy_live_false_and_special_status_preservation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    // Read-only first so a re-grant produces newly_writable.
    client.update_policy(vec![("".into(), Role::Viewer)], false);
    write_old(root, "f.txt", b"f");
    // live=false must not stage/journal re-granted paths.
    let (newly, _) = client.update_policy(vec![("".into(), Role::Editor)], false);
    assert_eq!(newly, vec![PathBuf::from("f.txt")]);
    assert!(engine.journal().is_empty());

    // Special statuses are preserved across policy updates.
    for special in [
        ClientShareStatus::WaitingAdmin {
            hold_id: "h".into(),
            count: 2,
        },
        ClientShareStatus::Revoked,
        ClientShareStatus::HardError("bad".into()),
        ClientShareStatus::NeedsAdopt,
        ClientShareStatus::Offline("off".into()),
    ] {
        client.set_status(special.clone());
        client.apply_access_changed(vec![("".into(), Role::Viewer)]);
        assert_eq!(client.status().status, special);
    }
}

#[test]
fn push_gui_conflicts_and_format_modified_safe() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    write_old(root, "sub/file.txt", b"orig");
    write_old(root, "sub/file.conflict.txt", b"local");
    assert_eq!(
        format_modified_safe(&engine, Path::new("sub/file.txt")),
        format_unix_secs(1_000_000)
    );
    // Missing file -> unknown.
    assert_eq!(
        format_modified_safe(&engine, Path::new("missing.txt")),
        "unknown"
    );
    // Unsafe relative path -> unknown.
    assert_eq!(
        format_modified_safe(&engine, Path::new("../escape")),
        "unknown"
    );
    // Non-existent root -> unknown.
    let bad_engine = {
        let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
        Arc::new(SyncEngine::new(
            root.join("does-not-exist"),
            "bad".into(),
            ex,
        ))
    };
    assert_eq!(
        format_modified_safe(&bad_engine, Path::new("sub/file.txt")),
        "unknown"
    );

    // Empty conflicts is a no-op.
    let gs = new_shared_state();
    push_gui_conflicts(&Some(gs.clone()), &engine, &[]);
    assert!(gs.read().conflicts.is_empty());
    // None GUI state does not panic.
    let ci = crate::sync_engine::ConflictInfo {
        original_path: PathBuf::from("sub/file.txt"),
        conflict_copy_path: PathBuf::from("sub/file.conflict.txt"),
    };
    push_gui_conflicts(&None, &engine, std::slice::from_ref(&ci));
    // Some GUI state records conflict + event.
    push_gui_conflicts(&Some(gs.clone()), &engine, &[ci]);
    let snap = gs.read().clone();
    assert_eq!(snap.conflicts.len(), 1);
    assert_eq!(snap.conflicts[0].filename, "file.txt");
    assert_eq!(
        snap.conflicts[0].folder_path,
        root.join("sub").to_string_lossy()
    );
    assert_eq!(
        snap.conflicts[0].local_modified,
        format_unix_secs(1_000_000)
    );
    assert_eq!(
        snap.conflicts[0].remote_modified,
        format_unix_secs(1_000_000)
    );
    assert!(snap
        .log
        .entries()
        .iter()
        .any(|e| e.starts_with("Conflict detected:")));
}

#[test]
fn local_disk_files_lists_files_only_and_handles_missing_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("a.txt"), b"a").unwrap();
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/b.txt"), b"b").unwrap();
    let mut files = local_disk_files(root);
    files.sort();
    assert_eq!(
        files,
        vec![PathBuf::from("a.txt"), PathBuf::from("sub/b.txt")]
    );
    assert!(local_disk_files(&root.join("missing")).is_empty());
}

// ---- count_manifest tests ----

fn make_manifest(entries: &[(&str, u64, bool)]) -> Manifest {
    let mut files = HashMap::new();
    for (path, size, is_dir) in entries {
        let p = PathBuf::from(path);
        files.insert(
            p.clone(),
            FileMetadata {
                change_sequence: 0,
                rel_path: p,
                size: *size,
                hash: [0u8; 32],
                modified_ms: 0,
                is_dir: *is_dir,
            },
        );
    }
    Manifest {
        files,
        node_id: "test-node".to_string(),
    }
}

#[test]
fn count_empty_manifest() {
    let (f, d, b) = count_manifest(&make_manifest(&[]));
    assert_eq!(f, 0);
    assert_eq!(d, 0);
    assert_eq!(b, 0);
}

#[test]
fn count_files_only() {
    let m = make_manifest(&[("a.txt", 100, false), ("b.txt", 200, false)]);
    let (f, d, b) = count_manifest(&m);
    assert_eq!(f, 2);
    assert_eq!(d, 0);
    assert_eq!(b, 300);
}

#[test]
fn count_dirs_only() {
    let m = make_manifest(&[("dir1", 0, true), ("dir2", 0, true), ("dir3", 0, true)]);
    let (f, d, b) = count_manifest(&m);
    assert_eq!(f, 0);
    assert_eq!(d, 3);
    assert_eq!(b, 0);
}

#[test]
fn count_mixed_files_and_dirs() {
    let m = make_manifest(&[
        ("src", 0, true),
        ("src/main.rs", 1024, false),
        ("src/lib.rs", 512, false),
        ("target", 0, true),
    ]);
    let (f, d, b) = count_manifest(&m);
    assert_eq!(f, 2);
    assert_eq!(d, 2);
    assert_eq!(b, 1536);
}

#[test]
fn count_dirs_do_not_add_to_byte_total() {
    let m = make_manifest(&[("bigdir", 999_999, true), ("small.txt", 42, false)]);
    let (f, d, b) = count_manifest(&m);
    assert_eq!(f, 1);
    assert_eq!(d, 1);
    assert_eq!(b, 42, "directory sizes must not inflate the byte counter");
}

#[test]
fn count_large_file() {
    let large = 10 * 1024 * 1024 * 1024u64;
    let m = make_manifest(&[("huge.iso", large, false)]);
    let (f, d, b) = count_manifest(&m);
    assert_eq!(f, 1);
    assert_eq!(d, 0);
    assert_eq!(b, large);
}

#[test]
fn count_byte_sum_is_exact() {
    let m = make_manifest(&[
        ("f1.bin", 1, false),
        ("f2.bin", 2, false),
        ("f3.bin", 4, false),
        ("f4.bin", 8, false),
    ]);
    let (f, _, b) = count_manifest(&m);
    assert_eq!(f, 4);
    assert_eq!(b, 15);
}

#[test]
fn count_zero_size_file_counts_as_file() {
    let m = make_manifest(&[("empty.txt", 0, false)]);
    let (f, d, b) = count_manifest(&m);
    assert_eq!(f, 1);
    assert_eq!(d, 0);
    assert_eq!(b, 0);
}

#[test]
fn count_many_files_and_dirs() {
    let m = make_manifest(&[
        ("d1", 0, true),
        ("d1/f.txt", 100, false),
        ("d2", 0, true),
        ("d2/f.txt", 100, false),
        ("d3", 0, true),
        ("d3/f.txt", 100, false),
        ("d4", 0, true),
        ("d4/f.txt", 100, false),
        ("d5", 0, true),
        ("d5/f.txt", 100, false),
    ]);
    let (f, d, b) = count_manifest(&m);
    assert_eq!(f, 5);
    assert_eq!(d, 5);
    assert_eq!(b, 500);
}
