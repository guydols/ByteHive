#![cfg(target_os = "linux")]

//! Phase 4b handshake/adopt/cache tests: missing marker requires explicit
//! Adopt (empty and non-empty locals), config cache write-back, unknown
//! cached id hard error, same-name-different-id never auto-syncs, same-path
//! new id.

mod phase4b_common;
use phase4b_common::*;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytehive_core::app::{App, AppContext};
use bytehive_core::config::{FrameworkConfig, SpacesConfig};
use bytehive_core::safefs::{read_marker, write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::ShareStore;
use bytehive_core::users::UserStore;
use bytehive_core::MessageBus;
use bytehive_filesync::app::cache_share_id_in_config;
use bytehive_filesync::client::{Client, ClientShareStatus};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::sync_engine::SyncEngine;

fn no_ex() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn client_for(engine: Arc<SyncEngine>, addr: &str, id_dir: &Path) -> Arc<Client> {
    Arc::new(Client::new_standalone(
        engine,
        addr.to_string(),
        id_dir.to_path_buf(),
        None,
    ))
}

fn write_client_config(path: &Path, local: &Path, server: &str) {
    std::fs::write(
        path,
        format!(
            r#"[apps.filesync]
mode = "client"

[[apps.filesync.shares]]
name = "Docs"
server_addr = "{server}"
local = {:?}
share_id = ""
adopt = false
"#,
            local.to_string_lossy()
        ),
    )
    .unwrap();
}

#[test]
fn missing_marker_empty_local_needs_adopt_then_adopt_creates_marker_and_caches_id() {
    let dir = tmp_dir("adopt_empty");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let local = dir.join("local");
    std::fs::create_dir_all(local.join(".bh_filesync/transfers")).unwrap();
    std::fs::write(local.join(".bh_filesync/deletion-ledger.json"), b"stale").unwrap();
    std::fs::write(local.join(".bh_filesync/transfers/part"), b"junk").unwrap();
    let sch_path = dir.join("client_config.toml");
    write_client_config(&sch_path, &local, &srv.addr);

    let engine = Arc::new(SyncEngine::new(local.clone(), "cli-a".into(), no_ex()));
    let client = client_for(engine.clone(), &srv.addr, &id_dir);
    client.set_share_binding("Docs", None);
    let name = "Docs".to_string();
    let cfg_path = sch_path.clone();
    client.set_share_cache_callback(Arc::new(move |n, id| {
        assert_eq!(n, name);
        cache_share_id_in_config(&cfg_path, n, id).unwrap();
    }));

    // Missing marker: non-empty metadata and empty root both stay Offline.
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("needs_adopt"), "err: {err}");
    assert_eq!(client.status().status, ClientShareStatus::NeedsAdopt);
    assert!(read_marker(&local).unwrap().is_none(), "marker must never be auto-created");
    assert!(!local.join(".bh_filesync/prev-quarantine").exists());
    assert!(srv.server.list_holds("s1").is_empty());

    // Explicit Adopt: quarantine moves stale metadata, writes marker, caches id.
    client.request_adopt();
    let cli = client.clone();
    let session = thread::spawn(move || {
        let _ = cli.session();
    });
    wait_until("adopt marker bound", Duration::from_secs(5), || {
        matches!(
            read_marker(&local),
            Ok(Some(ShareMarker { ref share_id, state: MarkerState::Bound }))
                if share_id == "s1"
        )
    });
    wait_until("client online", Duration::from_secs(5), || {
        client.status().status == ClientShareStatus::Online
    });
    assert!(local
        .join(".bh_filesync/prev-quarantine/deletion-ledger.json")
        .exists());
    assert_eq!(
        std::fs::read(local.join(".bh_filesync/prev-quarantine/deletion-ledger.json")).unwrap(),
        b"stale"
    );
    assert!(!local.join(".bh_filesync/transfers/part").exists());
    assert!(!client.adopt_requested());

    // Config cache write-back updated the TOML file.
    wait_until("config cache written", Duration::from_secs(3), || {
        let raw = std::fs::read_to_string(&sch_path).unwrap();
        raw.contains("share_id = \"s1\"")
    });
    let fw = FrameworkConfig::load(&sch_path).unwrap();
    let cfg: bytehive_filesync::app::FileSyncConfig = fw.app_config("filesync").get().unwrap();
    assert_eq!(cfg.shares[0].share_id, "s1");

    client.shutdown();
    srv.server.shutdown();
    let _ = session.join();
}

#[test]
fn missing_marker_non_empty_local_stays_offline_until_adopt_then_syncs() {
    let dir = tmp_dir("adopt_nonempty");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let local = dir.join("local");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(local.join("hello.txt"), b"hello").unwrap();
    std::fs::write(local.join(".bh_filesync/placeholder"), b"x").ok();
    let engine = Arc::new(SyncEngine::new(local.clone(), "cli-b".into(), no_ex()));
    let client = client_for(engine.clone(), &srv.addr, &id_dir);
    client.set_share_binding("Docs", None);

    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("needs_adopt"));
    assert!(!root.join("hello.txt").exists(), "no sync before Adopt");
    assert!(read_marker(&local).unwrap().is_none());

    client.request_adopt();
    let cli = client.clone();
    let session = thread::spawn(move || {
        let _ = cli.session();
    });
    wait_until("local file synced after adopt", Duration::from_secs(5), || {
        root.join("hello.txt").exists()
    });
    assert_eq!(std::fs::read(root.join("hello.txt")).unwrap(), b"hello");
    assert!(matches!(
        read_marker(&local).unwrap(),
        Some(ShareMarker { ref share_id, state: MarkerState::Bound }) if share_id == "s1"
    ));
    client.shutdown();
    srv.server.shutdown();
    let _ = session.join();
}

#[test]
fn unknown_cached_id_is_hard_error_and_never_auto_rebinds() {
    let dir = tmp_dir("unknown_cached");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let local = dir.join("local");
    std::fs::create_dir_all(&local).unwrap();
    write_marker(
        &local,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let engine = Arc::new(SyncEngine::new(local.clone(), "cli-c".into(), no_ex()));
    let client = client_for(engine, &srv.addr, &id_dir);
    client.set_share_binding("Docs", Some("deleted-share-id".into()));
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("unknown_cached_id"), "err: {err}");
    assert!(matches!(
        client.status().status,
        ClientShareStatus::HardError(_)
    ));
    // Binding state still holds the cached id (no auto-rebind by name).
    assert_eq!(
        client.share_binding().unwrap().1.as_deref(),
        Some("deleted-share-id")
    );
    // Second explicit attempt still uses the cached id and fails the same way.
    let err2 = client.session().unwrap_err();
    assert!(err2.to_string().contains("unknown_cached_id"));
    assert!(read_marker(&local).unwrap().unwrap().share_id == "s1");
}

#[test]
fn same_name_different_id_never_auto_syncs_until_explicit_adopt() {
    let dir = tmp_dir("same_name_diff_id");
    let root = make_share_root(&dir, "root", "new-share", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("new-share", "Docs", &root)],
        vec![grant("new-share", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let local = dir.join("local");
    std::fs::create_dir_all(local.join(".bh_filesync")).unwrap();
    std::fs::write(local.join("secret-local.txt"), b"mine").unwrap();
    std::fs::write(local.join(".bh_filesync/deletion-ledger.json"), b"old").unwrap();
    write_marker(
        &local,
        &ShareMarker {
            share_id: "old-share".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let engine = Arc::new(SyncEngine::new(local.clone(), "cli-d".into(), no_ex()));
    let client = client_for(engine, &srv.addr, &id_dir);
    client.set_share_binding("Docs", None);

    // Marker mismatch: offline needs adopt; never syncs.
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("needs_adopt"), "err: {err}");
    assert_eq!(client.status().status, ClientShareStatus::NeedsAdopt);
    assert!(!root.join("secret-local.txt").exists());
    assert_eq!(
        read_marker(&local).unwrap().unwrap().share_id,
        "old-share"
    );

    client.request_adopt();
    let cli = client.clone();
    let session = thread::spawn(move || {
        let _ = cli.session();
    });
    wait_until("adopt new id sync", Duration::from_secs(5), || {
        root.join("secret-local.txt").exists()
    });
    assert!(matches!(
        read_marker(&local).unwrap(),
        Some(ShareMarker { ref share_id, state: MarkerState::Bound }) if share_id == "new-share"
    ));
    assert!(local
        .join(".bh_filesync/prev-quarantine/deletion-ledger.json")
        .exists());
    client.shutdown();
    srv.server.shutdown();
    let _ = session.join();
}

#[test]
fn same_path_recreation_gets_new_id_and_old_client_errors() {
    let dir = tmp_dir("same_path_new_id");
    let base = dir.join("base");
    std::fs::create_dir_all(&base).unwrap();
    let share_path = base.join("Docs");
    std::fs::create_dir_all(&share_path).unwrap();
    let cfg = FrameworkConfig {
        spaces: SpacesConfig {
            base_dirs: vec![base.to_string_lossy().into_owned()],
        },
        ..Default::default()
    };
    let store = ShareStore::from_config(&cfg, None);
    let first = store.create_share("Docs", &share_path, "admin").unwrap();
    let old_id = first.id.clone();
    assert_eq!(
        read_marker(&share_path).unwrap().unwrap().share_id,
        old_id
    );
    store.delete_share(&old_id).unwrap();
    assert!(read_marker(&share_path).unwrap().is_none());
    let second = store.create_share("Docs", &share_path, "admin").unwrap();
    assert_ne!(second.id, old_id, "same-path reuse must get a fresh id");
    assert_eq!(
        read_marker(&share_path).unwrap().unwrap().share_id,
        second.id
    );

    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def(&second.id, "Docs", &share_path)],
        vec![grant(&second.id, "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let local = dir.join("local");
    std::fs::create_dir_all(&local).unwrap();
    write_marker(
        &local,
        &ShareMarker {
            share_id: old_id.clone(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let engine = Arc::new(SyncEngine::new(local, "cli-e".into(), no_ex()));
    let client = client_for(engine, &srv.addr, &id_dir);
    client.set_share_binding("Docs", Some(old_id.clone()));
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("unknown_cached_id"), "err: {err}");
    assert!(matches!(
        client.status().status,
        ClientShareStatus::HardError(_)
    ));
}

#[test]
fn client_mode_app_rejects_empty_share_config() {
    let dir = tmp_dir("app_empty_shares");
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        "[framework]\nhttp_addr=\"127.0.0.1:0\"\n\n[apps.filesync]\nmode=\"client\"\n",
    )
    .unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).unwrap();
    let shares = ShareStore::from_config(&cfg, None);
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus: MessageBus::new(),
        config: cfg.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path.clone(),
        shares,
    };
    let app = bytehive_filesync::FileSyncApp::new();
    assert!(app.start(ctx).is_err());
    app.stop();
}
