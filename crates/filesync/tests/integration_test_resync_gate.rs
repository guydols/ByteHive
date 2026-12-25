#![cfg(target_os = "linux")]

//! TODO item 31: stale-device resync gate (handshake block, sticky flag,
//! one-shot admin approval consumed only after initial sync) and admin API.

mod test_support;
use test_support::*;

use bytehive_core::app::{App, AppContext};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::http::HttpRequest;
use bytehive_core::safefs::MarkerState;
use bytehive_core::shares::ShareStore;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore, GROUP_ADMIN};
use bytehive_core::MessageBus;
use bytehive_filesync::known_hosts::KnownClients;
use bytehive_filesync::ledger::{now_ms, DELETION_LEDGER_TTL_MS};
use bytehive_filesync::protocol::*;
use bytehive_filesync::FileSyncApp;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

fn seed_files(root: &Path, n: usize) {
    std::fs::create_dir_all(root).unwrap();
    for i in 0..n {
        std::fs::write(root.join(format!("f{i:04}.txt")), format!("content-{i}")).unwrap();
    }
}

#[allow(clippy::too_many_arguments)]
fn write_known_client(
    path: &Path,
    node: &str,
    fp: &str,
    status: &str,
    bound_user: Option<&str>,
    first_seen_ms: u64,
    last_seen_ms: u64,
    last_sync_ms: Option<u64>,
    resync_required: Option<bool>,
    resync_approved_ms: Option<u64>,
) {
    let mut s = format!(
        "[[filesync_known_clients]]\nnode_id = {node:?}\nfingerprint = {fp:?}\n\
         status = {status:?}\nfirst_seen_ms = {first_seen_ms}\nlast_seen_ms = {last_seen_ms}\n"
    );
    if let Some(user) = bound_user {
        s.push_str(&format!("bound_user = {user:?}\n"));
    }
    if let Some(ms) = last_sync_ms {
        s.push_str(&format!("last_sync_ms = {ms}\n"));
    }
    if let Some(flag) = resync_required {
        s.push_str(&format!("resync_required = {flag}\n"));
    }
    if let Some(ms) = resync_approved_ms {
        s.push_str(&format!("resync_approved_ms = {ms}\n"));
    }
    std::fs::write(path, s).unwrap();
}

fn hello_reject_code(conn: &bytehive_filesync::transport::Connection) -> (RejectCode, String) {
    conn.send(&Message::Hello {
        node_id: "alice-node".into(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })
    .unwrap();
    match recv(conn) {
        Message::Rejected { code, reason } => (code, reason),
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn stale_device_rejected_sticky_then_approval_survives_abort_and_sync_consumes() {
    let dir = tmp_dir("resync_handshake");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 5);
    let (id_dir, fp) = make_identity(&dir, "id");
    let kc_path = dir.join("known_clients.toml");
    let now = now_ms();
    let stale = now.saturating_sub(DELETION_LEDGER_TTL_MS + 60_000);
    // Legacy record: no last_sync_ms/resync_* fields; fallback to last_seen_ms.
    write_known_client(
        &kc_path,
        "alice-node",
        &fp,
        "allowed",
        Some("alice"),
        stale,
        stale,
        None,
        None,
        None,
    );
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    srv.engines["s1"].clone().scan().unwrap();

    // First handshake: stale -> Rejected(ResyncRequired).
    let conn = connect(&srv.addr, &id_dir);
    let (code, reason) = hello_reject_code(&conn);
    assert_eq!(code, RejectCode::ResyncRequired);
    assert!(reason.contains("90-day"), "reason={reason}");
    assert!(reason.contains("admin approval"), "reason={reason}");
    conn.shutdown();

    let persisted = KnownClients::load_from_config(&kc_path);
    let c = persisted.get(&fp).unwrap();
    assert!(c.resync_required, "flag persisted");
    assert_eq!(c.last_sync_ms, stale);
    assert!(c.resync_approved_ms.is_none());
    assert!(c.last_seen_ms > stale, "handshake still bounced presence");

    // Sticky flag keeps blocking even though last_seen is now recent.
    let conn2 = connect(&srv.addr, &id_dir);
    let (code2, _) = hello_reject_code(&conn2);
    assert_eq!(code2, RejectCode::ResyncRequired);
    conn2.shutdown();

    // Admin approves resync; approval persists and unblocks handshake.
    let approved_at = now_ms();
    assert!(srv
        .server
        .known_clients_handle()
        .lock()
        .approve_resync(&fp, approved_at));
    let reloaded = KnownClients::load_from_config(&kc_path);
    let c = reloaded.get(&fp).unwrap();
    assert!(c.resync_approved_ms.is_some());
    assert!(!c.resync_required);

    // Aborted handshake before initial sync completes must NOT consume approval.
    let aborted = connect(&srv.addr, &id_dir);
    hello_ok(&aborted, "alice-node");
    bind(&aborted, "Docs", None).unwrap();
    exchange_ledger(&aborted, vec![]);
    aborted.shutdown();
    std::thread::sleep(std::time::Duration::from_millis(150));
    {
        let kc = srv.server.known_clients_handle();
        let kc = kc.lock();
        let c = kc.get(&fp).unwrap();
        assert!(
            c.resync_approved_ms.is_some(),
            "aborted handshake keeps approval"
        );
        assert_eq!(c.last_sync_ms, stale, "aborted handshake does not mark synced");
    }

    // Complete initial sync: approval consumed, last_sync_ms updated + persisted.
    let conn3 = connect(&srv.addr, &id_dir);
    hello_ok(&conn3, "alice-node");
    bind(&conn3, "Docs", None).unwrap();
    exchange_ledger(&conn3, vec![]);
    finish_to_live(&conn3, "alice-node");
    wait_until("mark_synced after initial sync", std::time::Duration::from_secs(5), || {
        srv.server
            .known_clients_handle()
            .lock()
            .get(&fp)
            .map(|c| c.last_sync_ms >= approved_at && c.resync_approved_ms.is_none() && !c.resync_required)
            .unwrap_or(false)
    });
    let persisted = KnownClients::load_from_config(&kc_path);
    let c = persisted.get(&fp).unwrap();
    assert!(c.last_sync_ms >= approved_at);
    assert!(!c.resync_required);
    assert!(c.resync_approved_ms.is_none());
    conn3.shutdown();
}

#[test]
fn only_stale_allowed_devices_are_gated() {
    let dir = tmp_dir("resync_only_stale");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 3);
    let (fresh_dir, fp_fresh) = make_identity(&dir, "fresh");
    let (pending_dir, _fp_pending) = make_identity(&dir, "pending");
    let (rej_dir, fp_rej) = make_identity(&dir, "rej");
    let now = now_ms();
    let old = now.saturating_sub(DELETION_LEDGER_TTL_MS + 1_000);
    let kc_path = dir.join("known_clients.toml");
    // Fresh allowed client (recent last_seen, no last_sync_ms).
    write_known_client(
        &kc_path,
        "fresh-node",
        &fp_fresh,
        "allowed",
        Some("alice"),
        now,
        now,
        None,
        None,
        None,
    );
    // Old rejected client: stale but must stay Rejected/Forbidden, not resync.
    {
        let existing = std::fs::read_to_string(&kc_path).unwrap();
        std::fs::write(
            &kc_path,
            format!(
                "{existing}\n[[filesync_known_clients]]\nnode_id = \"rejected-node\"\nfingerprint = \"{fp_rej}\"\n\
                 status = \"rejected\"\nfirst_seen_ms = {old}\nlast_seen_ms = {old}\n"
            ),
        )
        .unwrap();
    }
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    srv.engines["s1"].clone().scan().unwrap();

    // Fresh allowed client handshakes normally.
    let fresh = connect(&srv.addr, &fresh_dir);
    hello_ok(&fresh, "fresh-node");
    bind(&fresh, "Docs", None).unwrap();
    fresh.shutdown();

    // Brand-new/unknown client remains Pending (not ResyncRequired).
    let pending = connect(&srv.addr, &pending_dir);
    pending
        .send(&Message::Hello {
            node_id: "new-node".into(),
            protocol_version: PROTOCOL_VERSION,
            credential: None,
        })
        .unwrap();
    match recv(&pending) {
        Message::ApprovalPending { .. } => {}
        other => panic!("expected ApprovalPending for new client, got {other:?}"),
    }
    pending.shutdown();

    // Stale rejected client remains rejected by admin, not resync-required.
    let rej = connect(&srv.addr, &rej_dir);
    let (code, reason) = hello_reject_code(&rej);
    assert_eq!(code, RejectCode::Forbidden);
    assert!(reason.contains("rejected"));
    rej.shutdown();
}

#[test]
fn permissive_known_clients_never_gate_stale_devices() {
    let dir = temp_dir("resync_permissive");
    let path = dir.join("config.toml");
    let stale = now_ms().saturating_sub(DELETION_LEDGER_TTL_MS + 60_000);
    write_known_client(
        &path,
        "old",
        &"1".repeat(64),
        "allowed",
        Some("admin"),
        stale,
        stale,
        None,
        None,
        None,
    );
    let kc = KnownClients::load_from_config_permissive(&path);
    assert!(kc.is_permissive());
    assert!(!kc.needs_resync(&"1".repeat(64), now_ms()));
}

#[test]
fn legacy_allowed_handshake_refresh_does_not_hide_staleness() {
    let dir = temp_dir("resync_legacy_refresh");
    let path = dir.join("known_clients.toml");
    let fp = "a".repeat(64);
    let now = now_ms();
    let old = now.saturating_sub(DELETION_LEDGER_TTL_MS + 60_000);
    write_known_client(
        &path,
        "legacy-node",
        &fp,
        "allowed",
        Some("alice"),
        old,
        old,
        None,
        None,
        None,
    );
    let mut kc = KnownClients::load_from_config(&path);
    let c = kc.get(&fp).unwrap();
    assert_eq!(c.last_sync_ms, old, "migration freezes last_sync_ms");
    // Repeated handshakes refresh last_seen_ms but never move the sync
    // baseline; the legacy device stays stale.
    for _ in 0..5 {
        assert!(!kc.upsert_pending("legacy-node", &fp, "127.0.0.1:1"));
    }
    let c = kc.get(&fp).unwrap();
    assert!(c.last_seen_ms > old, "handshakes update presence");
    assert_eq!(c.last_sync_ms, old, "handshakes keep migrated baseline");
    assert!(kc.needs_resync(&fp, now_ms()), "legacy device remains stale");
    let reloaded = KnownClients::load_from_config(&path);
    assert_eq!(reloaded.get(&fp).unwrap().last_sync_ms, old);

    // New/pending clients are unaffected by legacy migration.
    let new_fp = "b".repeat(64);
    assert!(kc.upsert_pending("new-node", &new_fp, "127.0.0.1:2"));
    assert!(!kc.needs_resync(&new_fp, now_ms()));
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bh_{label}_{:x}",
        bytehive_filesync::timestamp_id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn admin() -> Option<AuthContext> {
    Some(AuthContext {
        username: "admin".into(),
        display_name: "Admin".into(),
        groups: vec![GROUP_ADMIN.into(), "user".into()],
        method: AuthMethod::Session,
    })
}

fn user(name: &str) -> Option<AuthContext> {
    Some(AuthContext {
        username: name.into(),
        display_name: name.into(),
        groups: vec!["user".into()],
        method: AuthMethod::Session,
    })
}

fn http_req(method: &str, path: &str, auth: Option<AuthContext>) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/filesync{path}"),
        query: String::new(),
        headers: HashMap::new(),
        body: Vec::new(),
        auth,
    }
}

fn start_app(cfg_path: &Path) -> Arc<FileSyncApp> {
    let cfg = FrameworkConfig::load(cfg_path).expect("config loads");
    let shares = ShareStore::from_config(&cfg, None);
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus: MessageBus::new(),
        config: cfg.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path.to_path_buf(),
        shares,
    };
    let app = FileSyncApp::new();
    app.start(ctx).expect("filesync starts");
    app
}

#[test]
fn admin_known_clients_list_fields_and_approve_resync_endpoint() {
    let dir = temp_dir("resync_api");
    let cfg_path = dir.join("config.toml");
    let fp = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let stale = now_ms().saturating_sub(DELETION_LEDGER_TTL_MS + 60_000);
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\n\n\
             [[filesync_known_clients]]\nnode_id = \"old-node\"\nfingerprint = \"{fp}\"\n\
             status = \"allowed\"\nfirst_seen_ms = {stale}\nlast_seen_ms = {stale}\n\
             bound_user = \"alice\"\n"
        ),
    )
    .unwrap();
    let app = start_app(&cfg_path);
    let unknown = "f".repeat(64);

    // Response fields exposed to the admin UI.
    let r = app
        .handle_http(&http_req("GET", "/known-clients", admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let entry = j["clients"].as_array().unwrap().first().unwrap();
    assert_eq!(entry["fingerprint"], fp);
    assert_eq!(entry["last_sync_ms"], stale);
    assert_eq!(entry["resync_required"], false);
    assert!(entry["resync_approved_ms"].is_null());

    // Admin gate: non-admin 403, unauthenticated 401.
    let route = format!("/known-clients/{fp}/approve-resync");
    let r = app
        .handle_http(&http_req("POST", &route, user("alice")))
        .unwrap();
    assert_eq!(r.status, 403);
    let r = app.handle_http(&http_req("POST", &route, None)).unwrap();
    assert_eq!(r.status, 401);

    // Unknown fingerprint -> 404 JSON error.
    let r = app
        .handle_http(&http_req(
            "POST",
            &format!("/known-clients/{unknown}/approve-resync"),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 404);
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(j["error"].as_str().unwrap().contains("no client"));

    // Known fingerprint -> 200 contract; persisted in config.
    let r = app.handle_http(&http_req("POST", &route, admin())).unwrap();
    assert_eq!(r.status, 200);
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(j["ok"], true);
    assert_eq!(j["fingerprint"], fp);
    assert_eq!(j["resync_required"], false);
    let approved_ms = j["resync_approved_ms"].as_u64().expect("approved timestamp");
    assert!(approved_ms > 0);
    let persisted = KnownClients::load_from_config(&cfg_path);
    let c = persisted.get(fp).unwrap();
    assert_eq!(c.resync_approved_ms, Some(approved_ms));
    assert!(!c.resync_required);

    let r = app
        .handle_http(&http_req("GET", "/known-clients", admin()))
        .unwrap();
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let entry = j["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["fingerprint"] == fp)
        .unwrap();
    assert_eq!(entry["resync_approved_ms"], approved_ms);
    assert_eq!(entry["resync_required"], false);
    assert_eq!(entry["last_sync_ms"], stale);
    app.stop();
}

#[test]
fn failed_bind_does_not_consume_resync_approval() {
    let dir = tmp_dir("resync_failed_bind");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let kc_path = dir.join("known_clients.toml");
    let now = now_ms();
    let stale = now.saturating_sub(DELETION_LEDGER_TTL_MS + 1000);
    write_known_client(
        &kc_path,
        "alice-node",
        &fp,
        "allowed",
        Some("alice"),
        stale,
        stale,
        None,
        Some(true),
        Some(now),
    );
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice-node");
    // Invalid share bind rejects the handshake after approval was accepted.
    let err = bind(&conn, "NoSuchShare", None).unwrap_err();
    assert!(matches!(err, Message::Rejected { .. }));
    conn.shutdown();
    let kc = srv.server.known_clients_handle();
    let kc = kc.lock();
    let c = kc.get(&fp).unwrap();
    assert!(
        c.resync_approved_ms.is_some(),
        "failed bind must keep one-shot approval"
    );
    assert_eq!(c.last_sync_ms, stale);
}
