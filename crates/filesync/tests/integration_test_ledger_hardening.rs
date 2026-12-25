#![cfg(target_os = "linux")]

//! Regression tests for filesync ledger audit items 25, 28 and 31:
//! held tombstone hiding, future-timestamp clamping, and corrupt/unreadable
//! ledger suspension (engine + server bind + app status/rescan + client).

mod test_support;
use test_support::*;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytehive_core::app::{App, AppContext};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::http::{HttpRequest, HttpResponse};
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::ShareStore;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore, GROUP_ADMIN};
use bytehive_core::MessageBus;
use bytehive_filesync::client::{Client, ClientShareStatus};
use bytehive_filesync::common::{clamp_ledger_entries, MAX_FUTURE_SKEW_MS};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::{now_ms, DeletionLedger, TombstoneOrigin};
use bytehive_filesync::manifest;
use bytehive_filesync::protocol::{
    serialise_message, FileMetadata, Manifest, Message, RejectCode, TombstoneDto,
    PRE_APPROVAL_MAX_FRAME_BYTES,
};
use bytehive_filesync::sync_engine::{SyncEngine, SyncEngineConfig};
use bytehive_filesync::tripwire::HoldDecision;
use bytehive_filesync::FileSyncApp;

fn no_ex() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn make_engine(root: &Path, node: &str) -> SyncEngine {
    SyncEngine::new_configured(
        root.to_path_buf(),
        node.to_string(),
        no_ex(),
        SyncEngineConfig {
            full_scan_interval_secs: Some(3600),
            ..Default::default()
        },
    )
}

fn corrupt_ledger(root: &Path) -> PathBuf {
    let bh = root.join(".bh_filesync");
    std::fs::create_dir_all(&bh).unwrap();
    let path = bh.join("deletion-ledger.json");
    std::fs::write(&path, b"{ corrupt ledger json").unwrap();
    path
}

fn admin_auth() -> Option<AuthContext> {
    Some(AuthContext {
        username: "admin".into(),
        display_name: "admin".into(),
        groups: vec![GROUP_ADMIN.into(), "user".into()],
        method: AuthMethod::Session,
    })
}

fn http_req(method: &str, sub: &str, auth: Option<AuthContext>) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/filesync{sub}"),
        query: "share=s1".into(),
        headers: HashMap::new(),
        body: Vec::new(),
        auth,
    }
}

fn body_json(resp: &HttpResponse) -> serde_json::Value {
    serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null)
}

#[test]
fn held_tombstones_are_hidden_from_sync_paths_but_visible_to_holds() {
    let dir = tempfile::tempdir().unwrap();
    let engine = make_engine(dir.path(), "server");
    let f = PathBuf::from("f.txt");
    let d = PathBuf::from("dir");
    let held_at = now_ms() + 5_000;
    engine.record_deletes_batch(
        &[(f.clone(), None, None), (d.clone(), None, None)],
        held_at,
        "server",
        TombstoneOrigin::Held,
    );

    // Default ledger view hides Held.
    let snap = engine.ledger_snapshot();
    assert!(snap.is_empty());
    assert!(!snap.contains(&f));
    assert!(snap.get(&f).is_none());
    assert!(snap.covering_tombstone(Path::new("dir/child")).is_none());
    assert!(engine.ledger_entries().is_empty());
    assert!(engine.ledger_entries_unheld().is_empty());

    // Acting paths ignore Held.
    assert_eq!(engine.covering_tombstone_veto(&f, 0), None);
    assert_eq!(engine.tombstone_beating(&f, 0), None);
    assert!(!engine.has_tombstone_newer_than(&f, 0));

    // Admin/hold bookkeeping still sees them.
    assert!(engine.is_path_held(&f));
    assert!(engine.is_path_held(Path::new("dir/child")));
    assert_eq!(engine.held_tombstone_infos().len(), 2);
    assert_eq!(
        engine.tombstone_paths_with_origin(TombstoneOrigin::Held).len(),
        2
    );
    assert!(snap.get_including_held(&f).is_some());
    assert_eq!(snap.len_including_held(), 2);

    // filter_resurrected ignores Held (no veto / no recreate report).
    let mut local = Manifest {
        files: HashMap::new(),
        node_id: "client".into(),
    };
    local.files.insert(
        f.clone(),
        FileMetadata {
            rel_path: f.clone(),
            size: 3,
            hash: [0u8; 32],
            modified_ms: 100,
            change_sequence: 0,
            is_dir: false,
        },
    );
    let (to_send, recreated) =
        manifest::filter_resurrected(vec![f.clone()], &local, Some(&snap));
    assert_eq!(to_send, vec![f.clone()]);
    assert!(recreated.is_empty());

    // Pending local delete flush drops held paths.
    let mut pending = bytehive_filesync::common::PendingChanges::new();
    pending.deletes.insert(f.clone());
    let (flushed, _, _) = pending.take_deletes_with_engine(&engine);
    assert!(
        !flushed.contains(&f),
        "held path must not flush as a new delete"
    );

    // Prune keeps Held (old alive records may still prune).
    let _ = engine.prune_ledger();
    assert!(engine.is_path_held(&f));
    // Recreate clear must not remove Held.
    engine.clear_tombstones(&[f.clone(), d.clone()]);
    assert!(engine.is_path_held(&f));
    assert!(engine.is_path_held(&d));

    // Non-held record/merge must not clobber an existing Held tombstone.
    engine.record_delete(
        f.clone(),
        held_at + 5_000,
        "other",
        None,
        None,
    );
    engine.merge_ledger(vec![TombstoneDto {
        path: f.clone(),
        deleted_at_ms: held_at + 9_000,
        deleter_node: "peer".into(),
        prev_hash: None,
        prev_mtime_ms: None,
        alive: false,
    }]);
    let snap = engine.ledger_snapshot();
    let held = snap.get_including_held(&f).unwrap();
    assert_eq!(held.origin, TombstoneOrigin::Held);
    assert_eq!(held.deleted_at_ms, held_at);

    // Discard releases/forgets Held via forget_paths.
    engine.forget_paths(&[f.clone()]);
    assert!(!engine.is_path_held(&f));

    // Confirm releases Held -> Other, making it visible/acting.
    engine.set_tombstone_origin(&[d.clone()], TombstoneOrigin::Other);
    assert!(!engine.is_path_held(&d));
    let snap = engine.ledger_snapshot();
    assert!(snap.contains(&d));
    assert_eq!(
        engine.covering_tombstone_veto(Path::new("dir/child"), 0),
        Some(d.clone())
    );
}

#[test]
fn merge_ledger_clamps_far_future_tombstones_and_alive_stamps() {
    let dir = tempfile::tempdir().unwrap();
    let engine = make_engine(dir.path(), "node");
    let f = PathBuf::from("f.txt");
    let live = PathBuf::from("live.txt");
    let merged = engine.merge_ledger(vec![
        TombstoneDto {
            path: f.clone(),
            deleted_at_ms: u64::MAX,
            deleter_node: "peer".into(),
            prev_hash: None,
            prev_mtime_ms: None,
            alive: false,
        },
        TombstoneDto {
            path: live.clone(),
            deleted_at_ms: u64::MAX,
            deleter_node: String::new(),
            prev_hash: None,
            prev_mtime_ms: None,
            alive: true,
        },
    ]);
    assert_eq!(merged, 2);
    let now = now_ms();
    let limit = now.saturating_add(MAX_FUTURE_SKEW_MS);
    let snap = engine.ledger_snapshot();
    let tomb = snap.get(&f).expect("tombstone merged");
    assert!(tomb.deleted_at_ms <= limit, "tombstone clamped: {}", tomb.deleted_at_ms);
    assert_ne!(tomb.deleted_at_ms, u64::MAX);
    let alive = snap.alive_since(&live);
    assert!(alive <= limit, "alive clamped: {alive}");
    assert_ne!(alive, u64::MAX);

    // A recreate after the clamped stamp is not blocked forever.
    let mut local = Manifest {
        files: HashMap::new(),
        node_id: "node".into(),
    };
    local.files.insert(
        f.clone(),
        FileMetadata {
            rel_path: f.clone(),
            size: 3,
            hash: [0u8; 32],
            modified_ms: tomb.deleted_at_ms + 1,
            change_sequence: 0,
            is_dir: false,
        },
    );
    let (to_send, recreated) =
        manifest::filter_resurrected(vec![f.clone()], &local, Some(&snap));
    assert_eq!(to_send, vec![f.clone()]);
    assert_eq!(recreated, vec![f.clone()]);

    // Boundary helper also clamps both DTO kinds.
    let mut dtos = vec![
        TombstoneDto {
            path: PathBuf::from("a"),
            deleted_at_ms: u64::MAX,
            deleter_node: "p".into(),
            prev_hash: None,
            prev_mtime_ms: None,
            alive: false,
        },
        TombstoneDto {
            path: PathBuf::from("b"),
            deleted_at_ms: u64::MAX,
            deleter_node: String::new(),
            prev_hash: None,
            prev_mtime_ms: None,
            alive: true,
        },
    ];
    assert_eq!(clamp_ledger_entries(&mut dtos, "peer", "test"), 2);
    assert!(dtos.iter().all(|d| d.deleted_at_ms != u64::MAX));
}

#[test]
fn engine_started_before_root_suspends_then_scan_recovers_existing_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let missing_root = dir.path().join("not-mounted-yet");
    // Engine starts while the share root/mount is absent: must suspend, not
    // treat the missing root as an empty ledger.
    let engine = make_engine(&missing_root, "server");
    assert!(engine.ledger_suspended());
    assert!(engine.ledger_error().is_some());
    let err = engine.scan().unwrap_err();
    let _ = err; // offline while root is absent
    assert!(engine.ledger_suspended());
    assert!(engine.ledger_error().is_some());

    // Root appears later carrying an existing ledger.
    std::fs::create_dir_all(&missing_root).unwrap();
    let stamp = now_ms().saturating_sub(1_000);
    let mut existing = DeletionLedger::new();
    existing.record(
        PathBuf::from("kept.txt"),
        stamp,
        "peer".into(),
        None,
        None,
    );
    existing.save_atomic(&missing_root).unwrap();
    let ledger_path = missing_root.join(".bh_filesync/deletion-ledger.json");
    let before = std::fs::read(&ledger_path).unwrap();

    // Scan retry reloads the ledger, clears suspension, and preserves it.
    engine.scan().unwrap();
    assert!(!engine.ledger_suspended());
    assert!(engine.ledger_error().is_none());
    let snap = engine.ledger_snapshot();
    let tomb = snap.get(Path::new("kept.txt")).expect("existing ledger loaded");
    assert_eq!(tomb.deleted_at_ms, stamp);
    let after = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(
        after.contains("kept.txt"),
        "existing ledger must not be emptied/overwritten"
    );
    assert!(!before.is_empty());
}

#[test]
fn corrupt_ledger_suspends_engine_preserves_file_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("keep.txt"), b"keep").unwrap();
    let ledger_path = corrupt_ledger(root);
    let corrupt = std::fs::read(&ledger_path).unwrap();

    let engine = make_engine(root, "node");
    assert!(engine.ledger_error().is_some());
    assert!(engine.ledger_suspended());

    // Scan fails without modifying manifests/cache or the corrupt file.
    let err = engine.scan().unwrap_err();
    assert!(err.to_string().contains("sync_suspended"), "err: {err}");
    assert_eq!(std::fs::read(&ledger_path).unwrap(), corrupt);
    assert!(engine.get_manifest().files.is_empty());
    assert!(!root.join(".bh_filesync/manifest-cache.json").exists());

    // Ledger mutations/flush/merge are no-ops while suspended.
    engine.record_delete(PathBuf::from("x.txt"), now_ms(), "node", None, None);
    assert_eq!(
        engine.merge_ledger(vec![TombstoneDto {
            path: PathBuf::from("y.txt"),
            deleted_at_ms: now_ms(),
            deleter_node: "peer".into(),
            prev_hash: None,
            prev_mtime_ms: None,
            alive: false,
        }]),
        0
    );
    assert_eq!(engine.prune_ledger(), 0);
    engine.flush_ledger();
    assert_eq!(std::fs::read(&ledger_path).unwrap(), corrupt);
    assert!(engine.ledger_snapshot().is_empty());

    // Repairing the file lets the next scan recover and clear suspension.
    std::fs::write(&ledger_path, b"{\"entries\":{},\"alive\":{}}").unwrap();
    let m = engine.scan().unwrap();
    assert!(m.files.contains_key(Path::new("keep.txt")));
    assert!(engine.ledger_error().is_none());
    assert!(!engine.ledger_suspended());
    engine.record_delete(PathBuf::from("gone.txt"), now_ms(), "node", None, None);
    let loaded = DeletionLedger::load(root).unwrap();
    assert!(loaded.contains(Path::new("gone.txt")));
}

#[test]
fn handshake_does_not_push_held_tombstone_deletes() {
    let dir = tmp_dir("held_handshake");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let gone = PathBuf::from("gone.txt");
    srv.engines["s1"].record_deletes_batch(
        &[(gone.clone(), None, None)],
        now_ms() + 5_000,
        "test-srv",
        TombstoneOrigin::Held,
    );

    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, Vec::new());
    let mut client_manifest = Manifest {
        files: HashMap::new(),
        node_id: "alice".into(),
    };
    client_manifest.files.insert(
        gone.clone(),
        FileMetadata {
            rel_path: gone.clone(),
            size: 3,
            hash: [1u8; 32],
            modified_ms: 100,
            change_sequence: 0,
            is_dir: false,
        },
    );
    conn.send(&Message::ManifestExchange(client_manifest)).unwrap();
    let mut saw_delete = false;
    loop {
        match recv(&conn) {
            Message::Delete { paths, .. } if paths.contains(&gone) => saw_delete = true,
            Message::SyncComplete => break,
            _ => {}
        }
    }
    assert!(!saw_delete, "held tombstone must not be pushed to clients");
    conn.send(&Message::SyncComplete).unwrap();
}

fn start_app_fixture(label: &str) -> (tempfile::TempDir, Arc<FileSyncApp>, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let root = dir.join(format!("root-{label}"));
    std::fs::create_dir_all(&root).unwrap();
    write_marker(
        &root,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let ledger_path = corrupt_ledger(&root);
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\n\n\
             [[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = {root:?}\nowner = \"admin\"\n\
             \n[[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"alice\"\nrole = \"editor\"\nprefix = \"\"\n",
            root = root.to_string_lossy(),
        ),
    )
    .unwrap();
    let framework = FrameworkConfig::load(&cfg_path).unwrap();
    let shares = ShareStore::from_config(&framework, Some(cfg_path.clone()));
    let bus = MessageBus::new();
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus,
        config: framework.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path,
        shares,
    };
    let app = FileSyncApp::new();
    app.start(ctx).expect("app starts");
    (tmp, app, root, ledger_path)
}

#[test]
fn server_and_app_surface_ledger_suspension_and_recover() {
    // Server bind rejection + hold resolution refusal with corrupt ledger.
    let dir = tmp_dir("ledger_suspend_server");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let ledger_path = corrupt_ledger(&root);
    let corrupt = std::fs::read(&ledger_path).unwrap();
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let err = srv
        .server
        .resolve_hold("s1", "missing", HoldDecision::Confirm)
        .unwrap_err();
    assert!(err.contains("sync_suspended"), "err: {err}");

    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    match bind(&conn, "Docs", None) {
        Err(Message::Rejected { code, reason }) => {
            assert_eq!(code, RejectCode::Offline);
            assert!(
                reason.contains("sync suspended") && reason.contains("ledger"),
                "reason: {reason}"
            );
        }
        other => panic!("expected suspended bind rejection, got {other:?}"),
    }
    assert_eq!(std::fs::read(&ledger_path).unwrap(), corrupt);

    // App /status fields + POST /rescan 503 sync_suspended, then recovery.
    let (_tmp, app, root, ledger_path) = start_app_fixture("ledger_status");
    let resp = app
        .handle_http(&http_req("GET", "/status", admin_auth()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let share = j["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["share_id"] == "s1")
        .unwrap();
    assert_eq!(share["sync_suspended"], true);
    assert_eq!(share["offline"], true);
    assert!(share["ledger_error"].as_str().is_some());

    let resp = app
        .handle_http(&http_req("POST", "/rescan", admin_auth()))
        .unwrap();
    assert_eq!(resp.status, 503);
    let j = body_json(&resp);
    assert_eq!(j["sync_suspended"], true);
    assert!(j["error"].as_str().unwrap_or("").contains("sync suspended"));

    // Repair and rescan recovers.
    std::fs::write(&ledger_path, b"{\"entries\":{},\"alive\":{}}").unwrap();
    let resp = app
        .handle_http(&http_req("POST", "/rescan", admin_auth()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = app
        .handle_http(&http_req("GET", "/status", admin_auth()))
        .unwrap();
    let j = body_json(&resp);
    let share = j["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["share_id"] == "s1")
        .unwrap();
    assert_eq!(share["sync_suspended"], false);
    assert!(share["ledger_error"].is_null());
    assert_eq!(share["offline"], false);
    let _ = root;
    app.stop();
}

#[test]
fn client_surfaces_local_ledger_suspension_as_offline_and_recovers() {
    let dir = tmp_dir("ledger_suspend_client");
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
    let local_ledger = corrupt_ledger(&local);
    let engine = Arc::new(SyncEngine::new(local.clone(), "cli-ledger".into(), no_ex()));
    let client = Arc::new(Client::new_standalone(engine, srv.addr.clone(), id_dir, None));
    client.set_share_binding("Docs", Some("s1".into()));

    let err = client.session().unwrap_err();
    assert!(
        err.to_string().contains("sync_suspended"),
        "err: {err}"
    );
    match client.status().status {
        ClientShareStatus::Offline(msg) => {
            assert!(msg.contains("sync_suspended"), "status msg: {msg}");
        }
        other => panic!("expected Offline status, got {other:?}"),
    }
    assert!(local_ledger.exists());

    // Repairing the local file allows the next session to connect/sync.
    std::fs::write(&local_ledger, b"{\"entries\":{},\"alive\":{}}").unwrap();
    let cli = Arc::clone(&client);
    let handle = std::thread::spawn(move || cli.session());
    wait_until("client online after ledger repair", Duration::from_secs(8), || {
        matches!(
            client.status().status,
            ClientShareStatus::Online
                | ClientShareStatus::LocalOnly
                | ClientShareStatus::ReadOnly
        )
    });
    client.shutdown();
    let _ = handle.join();
}

#[test]
fn client_raises_frame_limits_after_hello_for_large_server_ledger() {
    let dir = tmp_dir("large_ledger_frame");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let server_engine = srv.engines["s1"].clone();
    server_engine.scan().unwrap();
    let stamp = now_ms().saturating_sub(10_000);
    let entries: Vec<(PathBuf, Option<String>, Option<u64>)> = (0..1500)
        .map(|i| {
            let tag = &blake3::hash(format!("entry-{i}").as_bytes()).to_hex()[..20];
            (
                PathBuf::from(format!("deleted/{tag}-{i:04}.txt")),
                None,
                None,
            )
        })
        .collect();
    server_engine.record_deletes_batch(
        &entries,
        stamp,
        "srv",
        bytehive_filesync::ledger::TombstoneOrigin::Other,
    );
    let outbound = server_engine.ledger_entries_unheld();
    assert!(outbound.len() >= 1500);
    let frame_len =
        serialise_message(&Message::LedgerExchange { entries: outbound }).unwrap().len();
    assert!(
        frame_len > PRE_APPROVAL_MAX_FRAME_BYTES,
        "large ledger frame {frame_len} B must exceed pre-approval limit"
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
    let engine = Arc::new(SyncEngine::new(local, "cli-large-ledger".into(), no_ex()));
    let client = Arc::new(Client::new_standalone(
        engine.clone(),
        srv.addr.clone(),
        id_dir,
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let cli = Arc::clone(&client);
    let handle = std::thread::spawn(move || {
        cli.run();
    });
    wait_until("client merged large server ledger", Duration::from_secs(12), || {
        let snap = engine.ledger_snapshot();
        snap.len() >= 1500
    });
    let snap = engine.ledger_snapshot();
    let first_path = entries[0].0.clone();
    let last_path = entries[entries.len() - 1].0.clone();
    assert!(snap.contains(&first_path));
    assert!(snap.contains(&last_path));
    client.shutdown();
    srv.server.shutdown();
    let _ = handle.join();
}
