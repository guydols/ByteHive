#![cfg(target_os = "linux")]

//! PathPolicy tests: read-only/mixed server-wins + trash + local-only,
//! narrowing forget (no tombstones, locals kept, Detached), re-grant
//! eligibility, PermissionDenied drop + status.

mod test_support;
use test_support::*;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::Role;
use bytehive_filesync::client::{Client, ClientShareStatus};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::policy::PathPolicy;
use bytehive_filesync::sync_engine::SyncEngine;
use bytehive_filesync::watcher::FsEvent;

fn no_ex() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn local_engine(root: &Path, node: &str) -> Arc<SyncEngine> {
    std::fs::create_dir_all(root).unwrap();
    write_marker(
        root,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    Arc::new(SyncEngine::new(root.to_path_buf(), node.to_string(), no_ex()))
}

fn spawn_client(engine: Arc<SyncEngine>, addr: &str, id_dir: &Path) -> Arc<Client> {
    let client = Arc::new(Client::new_standalone(
        engine,
        addr.to_string(),
        id_dir.to_path_buf(),
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let cli = client.clone();
    thread::spawn(move || {
        let _ = cli.session();
    });
    client
}

#[test]
fn path_policy_roles_full_read_only_and_narrowing() {
    let full = PathPolicy::from_regions(vec![(String::new(), Role::Editor)]);
    assert!(full.is_full());
    assert!(!full.is_read_only());
    assert!(full.can_write(Path::new("a/b.txt")));

    let ro = PathPolicy::from_regions(vec![(String::new(), Role::Viewer)]);
    assert!(!ro.is_full());
    assert!(ro.is_read_only());
    assert!(!ro.can_write(Path::new("a")));
    assert!(ro.can_read(Path::new("a")));

    let mut mixed = PathPolicy::from_regions(vec![
        ("A".into(), Role::Editor),
        ("ro".into(), Role::Viewer),
    ]);
    assert!(!mixed.is_full());
    assert!(!mixed.is_read_only());
    assert!(mixed.can_write(Path::new("A/x.txt")));
    assert!(!mixed.can_write(Path::new("ro/x.txt")));
    assert!(!mixed.can_write(Path::new("A/../B")));

    // Narrowing forgets lost prefix and marks it Detached.
    let lost = mixed.apply_changed(vec![("ro".into(), Role::Viewer)]);
    assert_eq!(lost, vec!["A".to_string()]);
    assert!(mixed.is_detached());
    assert!(!mixed.can_write(Path::new("A/x.txt")));
    assert!(mixed.can_read(Path::new("ro/x.txt")));
}

#[test]
fn read_only_mixed_server_wins_trash_local_only_and_editor_upload() {
    let dir = tmp_dir("ro_mixed");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("ro")).unwrap();
    std::fs::create_dir_all(root.join("ed")).unwrap();
    std::fs::write(root.join("ro/a.txt"), b"server-a").unwrap();
    std::fs::write(root.join("ro/new.txt"), b"server-new").unwrap();
    std::fs::write(root.join("ed/keep.txt"), b"server-keep").unwrap();

    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![
            grant("s1", "alice", "viewer", "ro"),
            grant("s1", "alice", "editor", "ed"),
        ],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );

    let local = dir.join("local");
    std::fs::create_dir_all(local.join("ro")).unwrap();
    std::fs::create_dir_all(local.join("ed")).unwrap();
    std::fs::write(local.join("ro/a.txt"), b"local-diverged").unwrap();
    std::fs::write(local.join("ro/local-only.txt"), b"local-only").unwrap();
    std::fs::write(local.join("ed/client.txt"), b"from-client").unwrap();
    // ro/new.txt is deleted locally -> must be re-downloaded (server wins).
    let engine = local_engine(&local, "cli-ro");
    let client = spawn_client(engine.clone(), &srv.addr, &id_dir);

    wait_until("editor upload", Duration::from_secs(8), || {
        root.join("ed/client.txt").exists()
    });
    wait_until("server-wins redownload", Duration::from_secs(8), || {
        std::fs::read(local.join("ro/a.txt")).ok().as_deref() == Some(b"server-a".as_slice())
            && local.join("ro/new.txt").exists()
            && std::fs::read(local.join("ro/new.txt")).ok().as_deref()
                == Some(b"server-new".as_slice())
    });
    wait_until("local-only status", Duration::from_secs(5), || {
        client
            .status()
            .local_only
            .iter()
            .any(|p| p == Path::new("ro/local-only.txt"))
    });
    // Local-only kept untouched, never uploaded.
    assert_eq!(
        std::fs::read(local.join("ro/local-only.txt")).unwrap(),
        b"local-only"
    );
    assert!(!root.join("ro/local-only.txt").exists());
    assert_eq!(
        std::fs::read(root.join("ro/a.txt")).unwrap(),
        b"server-a",
        "diverged local read-only file must not be uploaded"
    );
    // Diverged local file was moved to trash before server copy landed.
    let trash = engine.list_trash();
    assert!(
        trash
            .iter()
            .any(|e| e.original_path == Path::new("ro/a.txt")),
        "diverged local file should be in trash: {trash:?}"
    );
    let st = client.status();
    assert!(st.read_only);
    assert!(matches!(
        st.status,
        ClientShareStatus::ReadOnly | ClientShareStatus::LocalOnly
    ));

    client.shutdown();
    srv.server.shutdown();
}

#[test]
fn narrowing_forgets_metadata_keeps_locals_no_upload_then_regrant_uploads() {
    let dir = tmp_dir("narrow");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("A")).unwrap();
    std::fs::create_dir_all(root.join("B")).unwrap();
    std::fs::write(root.join("A/a.txt"), b"a").unwrap();
    std::fs::write(root.join("B/keep.txt"), b"b-keep").unwrap();

    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let local = dir.join("local");
    let engine = local_engine(&local, "cli-narrow");
    let client = spawn_client(engine.clone(), &srv.addr, &id_dir);
    wait_until("initial sync", Duration::from_secs(8), || {
        local.join("B/keep.txt").exists() && local.join("A/a.txt").exists()
    });
    wait_until("client online", Duration::from_secs(5), || {
        client.status().status == ClientShareStatus::Online
    });

    // Seed metadata under B that must be forgotten with no tombstones.
    engine.record_delete("B/tomb.txt".into(), 5_000_000_000_000, "cli", None, None);
    engine.journal().delete("B/tomb-j.txt".into(), 5_000_000_000_001).unwrap();

    // Narrow access: drop root grant, keep only A editor.
    srv.shares
        .remove_grant("s1", "user", "alice", "")
        .unwrap();
    srv.shares
        .add_grant("s1", "user", "alice", Role::Editor, "A")
        .unwrap();
    srv.server.recompute_access("s1");

    wait_until("narrowing applied", Duration::from_secs(6), || {
        client.status().detached
    });
    // Locals never deleted.
    assert!(local.join("B/keep.txt").exists());
    assert_eq!(std::fs::read(local.join("B/keep.txt")).unwrap(), b"b-keep");
    // Metadata forgotten from manifest/ledger/journal; no tombstones added.
    let engine_manifest = engine.get_manifest();
    assert!(
        engine_manifest.files.keys().all(|p| !p.starts_with("B")),
        "manifest still has B: {:?}",
        engine_manifest.files.keys().collect::<Vec<_>>()
    );
    let snap = engine.ledger_snapshot();
    assert!(snap.iter().all(|(p, _)| !p.starts_with("B")), "ledger kept B");
    assert!(snap
        .alive_iter()
        .all(|(p, _)| !p.starts_with("B")));
    assert!(engine.journal().snapshot().iter().all(|e| !e.path.starts_with("B")));
    let cache_raw = std::fs::read_to_string(local.join(".bh_filesync/manifest-cache.json"))
        .unwrap_or_default();
    assert!(!cache_raw.contains("B/"), "manifest cache still has B: {cache_raw}");
    // No tombstone for the forgotten B paths (except those not created).
    assert!(!snap.contains(Path::new("B/keep.txt")));

    // Local edit under read-only B is not journaled/uploaded. Deliver the
    // watcher events synchronously (as the live capture thread would) so the
    // policy drop is exercised deterministically without a fixed sleep.
    std::fs::write(local.join("B/new-local.txt"), b"new").unwrap();
    let edited = PathBuf::from("B/new-local.txt");
    engine.capture_fs_event(FsEvent::Changed(edited.clone()));
    engine.capture_fs_event(FsEvent::WriteComplete(edited));
    assert!(!root.join("B/new-local.txt").exists());
    assert!(engine.journal().snapshot().iter().all(|e| !e.path.starts_with("B")));

    // Re-grant editor on root: local B files become eligible and upload.
    srv.shares
        .add_grant("s1", "user", "alice", Role::Editor, "")
        .unwrap();
    srv.server.recompute_access("s1");
    wait_until("re-grant upload", Duration::from_secs(8), || {
        root.join("B/new-local.txt").exists()
    });
    assert_eq!(
        std::fs::read(root.join("B/new-local.txt")).unwrap(),
        b"new"
    );

    client.shutdown();
    srv.server.shutdown();
}

#[test]
fn permission_denied_paths_ack_drop_no_retry_and_update_status() {
    let dir = tmp_dir("denied");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("A")).unwrap();
    std::fs::create_dir_all(root.join("B")).unwrap();
    std::fs::write(root.join("A/a.txt"), b"a").unwrap();
    std::fs::write(root.join("B/b.txt"), b"secret").unwrap();

    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "A")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let local = dir.join("local");
    let engine = local_engine(&local, "cli-denied");
    // Seed a tombstone + journal delete for a non-editor path; server denies
    // the ledger entry and the journal entry must drop/ack without retry.
    engine.record_delete("B/stolen.txt".into(), 5_000_000_000_000, "cli", None, None);
    engine.journal().delete("B/b.txt".into(), 5_000_000_000_001).unwrap();
    let client = spawn_client(engine.clone(), &srv.addr, &id_dir);

    wait_until("denied status", Duration::from_secs(8), || {
        client
            .status()
            .permission_denied
            .iter()
            .any(|p| p == Path::new("B/stolen.txt"))
    });
    wait_until("journal dropped", Duration::from_secs(8), || {
        engine.journal().is_empty()
    });
    assert!(
        !engine.ledger_snapshot().contains(Path::new("B/stolen.txt")),
        "denied ledger entry should be dropped"
    );
    assert_eq!(
        std::fs::read(root.join("B/b.txt")).unwrap(),
        b"secret",
        "server file untouched"
    );
    assert!(!local.join("B/b.txt").exists());

    client.shutdown();
    srv.server.shutdown();
}
