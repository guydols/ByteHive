//! KnownClient.bound_user / requested_user: approval bind, list/response
//! shape, persistence, validation and clear-on-user-delete helper.

use bytehive_core::app::{App, AppContext};
use bytehive_core::bus::{BusMessage, MessageBus};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::http::HttpRequest;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore, GROUP_ADMIN};
use bytehive_core::ShareStore;
use bytehive_filesync::{ClientStatus, FileSyncApp, KnownClients};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const FP: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const FP2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NODE: &str = "gui-bind";

fn admin() -> Option<AuthContext> {
    Some(AuthContext {
        username: "admin".into(),
        display_name: "Admin".into(),
        groups: vec![GROUP_ADMIN.into(), "user".into()],
        method: AuthMethod::Session,
    })
}

fn req(method: &str, path: &str, body: &str, auth: Option<AuthContext>) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers: HashMap::new(),
        body: body.as_bytes().to_vec(),
        auth,
    }
}

fn tmp_dir(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("bh_bind_{}_{name}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

fn server_fixture(name: &str) -> (PathBuf, PathBuf) {
    let dir = tmp_dir(name);
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nroot = {:?}\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\n",
            root.display().to_string()
        ),
    )
    .unwrap();
    let mut kc = KnownClients::load_from_config(&cfg_path);
    kc.upsert_pending(NODE, FP, "10.0.0.7:4000");
    (dir, cfg_path)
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
fn known_client_bound_user_roundtrip_persist_and_clear() {
    let dir = tmp_dir("direct");
    let path = dir.join("config.toml");
    let mut kc = KnownClients::load_from_config(&path);
    kc.upsert_pending(NODE, FP, "10.0.0.7:4000");
    assert_eq!(kc.get(FP).unwrap().bound_user, None);
    assert!(kc.set_bound_user(FP, Some("  alice  ".into())));
    assert_eq!(kc.get(FP).unwrap().bound_user.as_deref(), Some("alice"));

    let reloaded = KnownClients::load_from_config(&path);
    assert_eq!(reloaded.get(FP).unwrap().bound_user.as_deref(), Some("alice"));

    // Missing bound_user in TOML defaults to None (legacy config compat).
    let legacy = tmp_dir("legacy");
    let legacy_cfg = legacy.join("config.toml");
    std::fs::write(
        &legacy_cfg,
        format!(
            "[[filesync_known_clients]]\nnode_id = \"n\"\nfingerprint = \"{FP}\"\n\
             status = \"allowed\"\nfirst_seen_ms = 1\nlast_seen_ms = 2\n"
        ),
    )
    .unwrap();
    let legacy_kc = KnownClients::load_from_config(&legacy_cfg);
    assert_eq!(legacy_kc.get(FP).unwrap().bound_user, None);

    // Clearing by username removes it and persists.
    let mut kc = KnownClients::load_from_config(&path);
    assert_eq!(kc.clear_bound_user("other"), 0);
    assert_eq!(kc.clear_bound_user("alice"), 1);
    assert_eq!(
        KnownClients::load_from_config(&path)
            .get(FP)
            .unwrap()
            .bound_user,
        None
    );
    assert!(!kc.set_bound_user("missing", Some("x".into())));
}

#[test]
fn known_client_requested_user_roundtrip_insert_and_pipeline_helpers() {
    let dir = tmp_dir("requested");
    let path = dir.join("config.toml");
    let mut kc = KnownClients::load_from_config(&path);
    assert!(kc.upsert_pending(NODE, FP, "10.0.0.7:4000"));
    assert_eq!(kc.get(FP).unwrap().requested_user, None);

    // Inserting a request for an existing fingerprint is a no-op.
    assert!(!kc.insert_pending_request("other", FP, Some("bob".into())));
    assert_eq!(kc.get(FP).unwrap().node_id, NODE);
    assert_eq!(kc.get(FP).unwrap().requested_user, None);

    // New request inserts a Pending client with requested_user.
    assert!(kc.insert_pending_request("node-req", FP2, Some("  carol  ".into())));
    let c = kc.get(FP2).unwrap();
    assert_eq!(c.status, ClientStatus::Pending);
    assert_eq!(c.node_id, "node-req");
    assert_eq!(c.label, "");
    assert_eq!(c.addr, "");
    assert_eq!(c.bound_user, None);
    assert_eq!(c.requested_user.as_deref(), Some("carol"));
    assert!(c.first_seen_ms > 0);
    assert!(c.last_seen_ms >= c.first_seen_ms);

    // set_requested_user updates an existing Pending client and persists.
    assert!(kc.set_requested_user(FP2, Some("dave".into())));
    let reloaded = KnownClients::load_from_config(&path);
    assert_eq!(
        reloaded.get(FP2).unwrap().requested_user.as_deref(),
        Some("dave")
    );

    // Existing requested_user survives a re-handshake upsert.
    assert!(!kc.upsert_pending("node-req", FP2, "10.0.0.8:1"));
    assert_eq!(kc.get(FP2).unwrap().requested_user.as_deref(), Some("dave"));

    // Non-pending records are not changed by set_requested_user.
    assert!(kc.set_status(FP2, ClientStatus::Allowed));
    assert!(!kc.set_requested_user(FP2, Some("eve".into())));
    assert_eq!(kc.get(FP2).unwrap().requested_user.as_deref(), Some("dave"));
    assert!(!kc.set_requested_user("missing", Some("eve".into())));

    // Legacy record without requested_user loads as None.
    let legacy_cfg = dir.join("legacy.toml");
    let recent_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    std::fs::write(
        &legacy_cfg,
        format!(
            "[[filesync_known_clients]]\nnode_id = \"n\"\nfingerprint = \"{FP}\"\n\
             status = \"pending\"\nfirst_seen_ms = 1\nlast_seen_ms = {recent_ms}\n"
        ),
    )
    .unwrap();
    assert_eq!(
        KnownClients::load_from_config(&legacy_cfg)
            .get(FP)
            .unwrap()
            .requested_user,
        None
    );
}

#[test]
fn approve_accepts_optional_bound_user_and_list_includes_it() {
    let (_dir, cfg) = server_fixture("approve");
    let app = start_app(&cfg);
    let approve_path = format!("/api/filesync/known-clients/{FP}/approve");

    // Invalid control char / wrong type are 400 and change nothing.
    let r = app
        .handle_http(&req(
            "POST",
            &approve_path,
            r#"{"bound_user":"bad\nuser"}"#,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 400);
    let r = app
        .handle_http(&req(
            "POST",
            &approve_path,
            r#"{"bound_user":123}"#,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 400);
    assert_eq!(
        KnownClients::load_from_config(&cfg).status(FP),
        Some(ClientStatus::Pending)
    );

    // Approve with bound_user (trimmed).
    let r = app
        .handle_http(&req(
            "POST",
            &approve_path,
            r#"{"bound_user":"  alice  "}"#,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["bound_user"], "alice");
    let disk = KnownClients::load_from_config(&cfg);
    assert_eq!(disk.get(FP).unwrap().bound_user.as_deref(), Some("alice"));
    assert_eq!(disk.status(FP), Some(ClientStatus::Allowed));

    // List includes bound_user.
    let r = app
        .handle_http(&req(
            "GET",
            "/api/filesync/known-clients",
            "",
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["clients"][0]["bound_user"], "alice");

    // Re-approving with an empty body preserves the existing binding.
    let r = app
        .handle_http(&req("POST", &approve_path, "", admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["bound_user"], "alice");

    // Explicit empty string clears it.
    let r = app
        .handle_http(&req(
            "POST",
            &approve_path,
            r#"{"bound_user":""}"#,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v["bound_user"].is_null());
    assert_eq!(
        KnownClients::load_from_config(&cfg)
            .get(FP)
            .unwrap()
            .bound_user,
        None
    );
    app.stop();
}

#[test]
fn approve_omitted_bound_user_defaults_to_requested_user() {
    let (_dir, cfg) = server_fixture("approve_default");
    let fp_default = "c".repeat(64);
    let fp_override = "d".repeat(64);
    let fp_clear = "e".repeat(64);
    let fp_overwrite = "f".repeat(64);
    let mut kc = KnownClients::load_from_config(&cfg);
    for (node, fp, req_user) in [
        ("node-default", &fp_default, "bob"),
        ("node-override", &fp_override, "carol"),
        ("node-clear", &fp_clear, "dave"),
        ("node-overwrite", &fp_overwrite, "new"),
    ] {
        assert!(kc.upsert_pending(node, fp, "10.0.0.9:1"));
        assert!(kc.set_requested_user(fp, Some(req_user.into())));
    }
    assert!(kc.set_bound_user(&fp_overwrite, Some("old".into())));
    let app = start_app(&cfg);

    // List exposes requested_user.
    let r = app
        .handle_http(&req(
            "GET",
            "/api/filesync/known-clients",
            "",
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let client_for = |fp: &str| {
        v["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["fingerprint"] == fp)
            .cloned()
            .expect("client in list")
    };
    assert_eq!(client_for(&fp_default)["requested_user"], "bob");
    assert!(client_for(&fp_default)["bound_user"].is_null());
    assert_eq!(client_for(&fp_overwrite)["requested_user"], "new");
    assert_eq!(client_for(&fp_overwrite)["bound_user"], "old");

    // Empty body (bound_user omitted) defaults to requested_user.
    let path = format!("/api/filesync/known-clients/{fp_default}/approve");
    let r = app.handle_http(&req("POST", &path, "", admin())).unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["bound_user"], "bob");
    let disk = KnownClients::load_from_config(&cfg);
    assert_eq!(disk.status(&fp_default), Some(ClientStatus::Allowed));
    assert_eq!(
        disk.get(&fp_default).unwrap().bound_user.as_deref(),
        Some("bob")
    );
    assert_eq!(
        disk.get(&fp_default).unwrap().requested_user.as_deref(),
        Some("bob")
    );

    // Existing bound_user is overwritten by requested_user when omitted.
    let path = format!("/api/filesync/known-clients/{fp_overwrite}/approve");
    let r = app.handle_http(&req("POST", &path, "", admin())).unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["bound_user"], "new");
    assert_eq!(
        KnownClients::load_from_config(&cfg)
            .get(&fp_overwrite)
            .unwrap()
            .bound_user
            .as_deref(),
        Some("new")
    );

    // Explicit bound_user overrides requested_user.
    let path = format!("/api/filesync/known-clients/{fp_override}/approve");
    let r = app
        .handle_http(&req("POST", &path, r#"{"bound_user":"zoe"}"#, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["bound_user"], "zoe");
    assert_eq!(
        KnownClients::load_from_config(&cfg)
            .get(&fp_override)
            .unwrap()
            .bound_user
            .as_deref(),
        Some("zoe")
    );

    // Explicit null still clears the binding (does not fall back).
    let path = format!("/api/filesync/known-clients/{fp_clear}/approve");
    let r = app
        .handle_http(&req(
            "POST",
            &path,
            r#"{"bound_user":null}"#,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v["bound_user"].is_null());
    let disk = KnownClients::load_from_config(&cfg);
    assert_eq!(disk.get(&fp_clear).unwrap().bound_user, None);
    assert_eq!(disk.status(&fp_clear), Some(ClientStatus::Allowed));
    app.stop();
}

#[test]
fn core_user_deleted_bus_message_clears_known_client_binding() {
    let (_dir, cfg) = server_fixture("bus_clear");
    let app = start_app(&cfg);
    let approve_path = format!("/api/filesync/known-clients/{FP}/approve");
    let r = app
        .handle_http(&req(
            "POST",
            &approve_path,
            r#"{"bound_user":"alice"}"#,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        KnownClients::load_from_config(&cfg)
            .get(FP)
            .unwrap()
            .bound_user
            .as_deref(),
        Some("alice")
    );

    let msg = Arc::new(BusMessage {
        id: 1,
        source: "core".into(),
        topic: "core.user.deleted".into(),
        payload: serde_json::json!({"username": "alice"}),
        timestamp_ms: 0,
    });
    app.on_message(&msg);
    assert_eq!(
        KnownClients::load_from_config(&cfg)
            .get(FP)
            .unwrap()
            .bound_user,
        None
    );
    app.stop();
}
