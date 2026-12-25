//! Integration tests for logic in
//! `crates/filesync/src/app.rs`: config validation/caching edges, TLS identity
//! reuse, app lifecycle errors, HTTP auth/selection/decode branches,
//! known-clients management, holds resolution, role-gated trash restore/purge,
//! rescan offline guard, client-mode HTTP/registry paths and bus messages.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytehive_core::app::{App, AppContext};
use bytehive_core::bus::{BusMessage, MessageBus};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::http::{HttpRequest, HttpResponse};
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::ShareStore;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore, GROUP_ADMIN};
use bytehive_core::TrashManager;
use bytehive_filesync::app::{
    build_client_tls_config, build_ephemeral_client_tls_config, build_server_tls_config,
    cache_share_id_in_config, validate_client_shares, ClientShareConfig, FileSyncApp,
};
use bytehive_filesync::{ClientStatus, KnownClients};
use serde_json::{json, Value};
use tempfile::TempDir;

const FP1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FP2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FP_MISSING: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn ctx_user(username: &str, groups: &[&str]) -> Option<AuthContext> {
    Some(AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    })
}

fn admin() -> Option<AuthContext> {
    ctx_user("admin", &[GROUP_ADMIN, "user"])
}

fn alice() -> Option<AuthContext> {
    ctx_user("alice", &["user"])
}

fn bob() -> Option<AuthContext> {
    ctx_user("bob", &["user"])
}

fn carol() -> Option<AuthContext> {
    ctx_user("carol", &["user"])
}

fn req_full(
    method: &str,
    sub: &str,
    query: &str,
    body: Vec<u8>,
    auth: Option<AuthContext>,
    headers: HashMap<String, String>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/filesync{sub}"),
        query: query.into(),
        headers,
        body,
        auth,
    }
}

fn req(
    method: &str,
    sub: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    req_full(
        method,
        sub,
        query,
        body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default(),
        auth,
        HashMap::new(),
    )
}

fn req_bytes(method: &str, sub: &str, query: &str, body: &[u8], auth: Option<AuthContext>) -> HttpRequest {
    req_full(method, sub, query, body.to_vec(), auth, HashMap::new())
}

fn body_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn write_marked_root(root: &Path, id: &str) {
    std::fs::create_dir_all(root).unwrap();
    write_marker(
        root,
        &ShareMarker {
            share_id: id.into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
}

fn make_app(cfg_path: &Path, shares_store: Option<Arc<ShareStore>>) -> (Arc<FileSyncApp>, Arc<MessageBus>) {
    let cfg = FrameworkConfig::load(cfg_path).expect("config loads");
    let shares = shares_store.unwrap_or_else(|| ShareStore::from_config(&cfg, Some(cfg_path.to_path_buf())));
    let bus = MessageBus::new();
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus: Arc::clone(&bus),
        config: cfg.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path.to_path_buf(),
        shares,
    };
    let app = FileSyncApp::new();
    app.start(ctx).expect("filesync starts");
    (app, bus)
}

fn status_json(app: &FileSyncApp) -> Value {
    let resp = app
        .handle_http(&req("GET", "/status", "", None, admin()))
        .unwrap();
    assert_eq!(resp.status, 200);
    body_json(&resp)
}

fn start_app_error(tmp: &Path, name: &str, body: &str) -> String {
    let dir = tmp.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.toml");
    std::fs::write(&cfg_path, body).unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).unwrap();
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus: MessageBus::new(),
        config: cfg.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path,
        shares: ShareStore::from_config(&cfg, None),
    };
    let a = FileSyncApp::new();
    a.start(ctx).unwrap_err().to_string()
}

struct ServerFixture {
    _tmp: TempDir,
    app: Arc<FileSyncApp>,
    root1: PathBuf,
    #[allow(dead_code)]
    root2: PathBuf,
    #[allow(dead_code)]
    cfg_path: PathBuf,
}

impl Drop for ServerFixture {
    fn drop(&mut self) {
        self.app.stop();
    }
}

fn server_fixture() -> ServerFixture {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let root1 = dir.join("root1");
    let root2 = dir.join("root2");
    write_marked_root(&root1, "s1");
    write_marked_root(&root2, "s2");
    std::fs::create_dir_all(root1.join("A/sub")).unwrap();
    std::fs::create_dir_all(root1.join("B")).unwrap();
    std::fs::write(root1.join("A/a1.txt"), b"a1").unwrap();
    std::fs::write(root1.join("A/a2.txt"), b"a2").unwrap();
    std::fs::write(root1.join("A/sub/a3.txt"), b"a3").unwrap();
    std::fs::write(root1.join("B/b.txt"), b"b").unwrap();
    std::fs::write(root1.join("root.txt"), b"r").unwrap();
    std::fs::write(root2.join("s2.txt"), b"s2").unwrap();

    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\ntrash_expiry_days = 1\n\n\
             [[shares]]\nid = \"s1\"\nname = \"One\"\npath = {s1:?}\nowner = \"admin\"\n\n\
             [[shares]]\nid = \"s2\"\nname = \"Two\"\npath = {s2:?}\nowner = \"admin\"\n\n\
             [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"alice\"\nrole = \"viewer\"\nprefix = \"A\"\n\n\
             [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"bob\"\nrole = \"viewer\"\nprefix = \"\"\n\n\
             [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"bob\"\nrole = \"editor\"\nprefix = \"A\"\n\n\
             [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"carol\"\nrole = \"viewer\"\nprefix = \"\"\n\n\
             [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"carol\"\nrole = \"editor\"\nprefix = \"A/special\"\n",
            s1 = root1.display().to_string(),
            s2 = root2.display().to_string(),
        ),
    )
    .unwrap();
    let mut kc = KnownClients::load_from_config(&cfg_path);
    assert!(kc.upsert_pending("node-1", FP1, "10.0.0.1:1"));
    assert!(kc.set_bound_user(FP1, Some("alice".into())));
    assert!(kc.upsert_pending("node-2", FP2, "10.0.0.2:2"));
    assert!(kc.set_status(FP2, ClientStatus::Allowed));
    assert!(kc.set_label(FP2, "Laptop"));

    let (app, _bus) = make_app(&cfg_path, None);

    // Wait for the initial scans of both shares.
    wait_until("initial scans", Duration::from_secs(10), || {
        let j = status_json(&app);
        let shares = j["shares"].as_array().cloned().unwrap_or_default();
        let files = |id: &str| {
            shares
                .iter()
                .find(|s| s["share_id"] == id)
                .and_then(|s| s["file_count"].as_u64())
                .unwrap_or(0)
        };
        files("s1") == 5 && files("s2") == 1
    });

    ServerFixture {
        _tmp: tmp,
        app,
        root1,
        root2,
        cfg_path,
    }
}

fn seed_trash(root: &Path, rel: &str) -> String {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&full, b"trashed").unwrap();
    let tm = TrashManager::new(root.to_path_buf(), None);
    tm.move_to_trash(&full, Path::new(rel), "tester").unwrap();
    tm.list_trash()
        .into_iter()
        .find(|e| e.original_path == Path::new(rel))
        .expect("seeded trash entry")
        .id
}

fn trash_id_for(root: &Path, rel: &str) -> String {
    TrashManager::new(root.to_path_buf(), None)
        .list_trash()
        .into_iter()
        .find(|e| e.original_path == Path::new(rel))
        .expect("trash entry")
        .id
}

// ---------------------------------------------------------------------------
// Manifest / config validation / TLS / lifecycle errors
// ---------------------------------------------------------------------------

#[test]
fn manifest_metadata_and_messages_before_start_are_safe() {
    // App manifest metadata.
    let app = FileSyncApp::new();
    let m = app.manifest();
    assert_eq!(m.name, "filesync");
    assert_eq!(m.http_prefix, Some("/api/filesync"));
    assert!(m.subscriptions.contains(&"core.user.deleted"));
    for topic in [
        "security.known_client.pending",
        "security.known_client.approved",
        "security.known_client.resync_approved",
        "security.known_client.rejected",
        "security.known_client.revoked",
        "security.known_client.updated",
    ] {
        assert!(m.publishes.contains(&topic), "manifest publishes {topic}");
    }
    assert!(!m.publishes.contains(&"filesync.client_approved"));
    assert!(!m.publishes.contains(&"filesync.client_approval_needed"));
    assert!(!m.publishes.contains(&"filesync.client_rejected"));
    assert!(!m.show_in_nav);

    // Messages before start are ignored safely.
    for (topic, payload) in [
        ("core.user.deleted", json!({"username": "alice"})),
        ("share.created", json!({})),
        ("share.deleted", json!({"share_id": "s1"})),
        ("grant_added", json!({})),
        ("grant_revoked", json!({})),
        ("unknown.topic", json!({})),
    ] {
        app.on_message(&Arc::new(BusMessage {
            id: 1,
            source: "test".into(),
            topic: topic.into(),
            payload,
            timestamp_ms: 0,
        }));
    }
}

#[test]
fn validate_client_shares_rejects_empty_server_addr() {
    // validate_client_shares rejects empty server_addr (other branches are in
    // test_phase4b_config).
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir_all(&local).unwrap();
    let err = validate_client_shares(&[ClientShareConfig {
        name: "Docs".into(),
        server_addr: "   ".into(),
        local: local.clone(),
        share_id: String::new(),
        adopt: false,
    }])
    .unwrap_err();
    assert!(err.contains("server_addr"), "{err}");
}

#[test]
fn cache_share_id_in_config_error_and_mixed_array_branches() {
    let tmp = tempfile::tempdir().unwrap();

    // cache_share_id_in_config: missing shares table, invalid TOML, and a
    // shares array containing a non-table entry that is skipped.
    let no_shares = tmp.path().join("no_shares.toml");
    std::fs::write(
        &no_shares,
        "[framework]\nhttp_addr = \"127.0.0.1:1\"\n\n[apps.filesync]\nmode = \"client\"\n",
    )
    .unwrap();
    let err = cache_share_id_in_config(&no_shares, "Docs", "id").unwrap_err();
    assert!(err.contains("not found in config"), "{err}");

    let bad_toml = tmp.path().join("bad.toml");
    std::fs::write(&bad_toml, "not = [valid").unwrap();
    let err = cache_share_id_in_config(&bad_toml, "Docs", "id").unwrap_err();
    assert!(err.contains("TOML parse"), "{err}");

    let mixed = tmp.path().join("mixed.toml");
    std::fs::write(
        &mixed,
        "[framework]\nhttp_addr = \"127.0.0.1:1\"\n\n\
         [apps.filesync]\nmode = \"client\"\nshares = [\"skip-me\", { name = \"Docs\", share_id = \"\" }]\n",
    )
    .unwrap();
    cache_share_id_in_config(&mixed, "Docs", "sid-1").unwrap();
    let doc: toml::Value = toml::from_str(&std::fs::read_to_string(&mixed).unwrap()).unwrap();
    let shares = doc["apps"]["filesync"]["shares"].as_array().unwrap();
    assert_eq!(shares[0].as_str(), Some("skip-me"));
    assert_eq!(shares[1]["share_id"].as_str(), Some("sid-1"));
}

#[test]
fn tls_identity_configs_build_and_reuse() {
    let tmp = tempfile::tempdir().unwrap();

    // Ephemeral client TLS config builds.
    let _eph1 = build_ephemeral_client_tls_config();
    let eph2 = build_ephemeral_client_tls_config();
    let _clone = Arc::clone(&eph2);

    // TLS identities are reused from disk on the second call.
    let tls_dir = tmp.path().join("tls");
    let _cfg1 = build_server_tls_config(&tls_dir).unwrap();
    assert!(tls_dir.join("server.der").exists());
    assert!(tls_dir.join("server.key.der").exists());
    let _cfg2 = build_server_tls_config(&tls_dir).unwrap();
    let _ccfg1 = build_client_tls_config(&tls_dir).unwrap();
    let _ccfg2 = build_client_tls_config(&tls_dir).unwrap();

    // Identity dir cannot be created when it is an existing regular file.
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"file").unwrap();
    let err = build_server_tls_config(&blocker).unwrap_err();
    assert!(err.contains("cannot create dir"), "{err}");
}

#[test]
fn app_start_rejects_unknown_mode_and_missing_bind_addr() {
    let tmp = tempfile::tempdir().unwrap();

    // start() error paths: unknown mode and server mode missing bind_addr.
    let err = start_app_error(
        tmp.path(),
        "bad_mode",
        "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n[apps.filesync]\nmode = \"bogus\"\n",
    );
    assert!(err.contains("unknown mode"), "{err}");
    let err = start_app_error(
        tmp.path(),
        "no_bind",
        "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n[apps.filesync]\nmode = \"server\"\n",
    );
    assert!(err.contains("bind_addr required"), "{err}");
}

// ---------------------------------------------------------------------------
// Server HTTP: auth, selectors, decoding, known-clients, holds
// ---------------------------------------------------------------------------

#[test]
fn server_http_requires_auth_on_protected_routes() {
    let fx = server_fixture();

    // Unauthenticated access is 401 on every share/trash/status route.
    let unauth_endpoints = [
        ("GET", "/status"),
        ("GET", "/manifest"),
        ("POST", "/rescan"),
        ("GET", "/trash"),
        ("POST", "/trash/any/restore"),
        ("DELETE", "/trash/any"),
        ("DELETE", "/trash"),
        ("POST", "/trash/purge-expired"),
    ];
    for (method, sub) in unauth_endpoints {
        let r = fx
            .app
            .handle_http(&req(method, sub, "share=s1", None, None))
            .unwrap();
        assert_eq!(r.status, 401, "{method} {sub}");
    }
}

#[test]
fn server_http_requires_explicit_share_selector() {
    let fx = server_fixture();

    // Multiple shares require an explicit share selector on each handler.
    let select_errs = [
        ("GET", "/manifest"),
        ("POST", "/rescan"),
        ("GET", "/trash"),
        ("POST", "/trash/any/restore"),
        ("DELETE", "/trash/any"),
        ("DELETE", "/trash"),
        ("POST", "/trash/purge-expired"),
    ];
    for (method, sub) in select_errs {
        let r = fx
            .app
            .handle_http(&req(method, sub, "", None, admin()))
            .unwrap();
        assert_eq!(r.status, 400, "{method} {sub}");
    }
}

#[test]
fn server_http_manifest_prefix_decoding_and_share_header() {
    let fx = server_fixture();

    // Invalid manifest prefix.
    let r = fx
        .app
        .handle_http(&req(
            "GET",
            "/manifest",
            "share=s1&prefix=../../etc",
            None,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 400);

    // Percent decoding: valid escape, '+', invalid hex, short trailing escape,
    // missing '=' and invalid UTF-8.
    let r = fx
        .app
        .handle_http(&req(
            "GET",
            "/manifest",
            "share=s1&prefix=A%2Fsub",
            None,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let paths: Vec<String> = body_json(&r)["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert!(paths.contains(&"A/sub/a3.txt".to_string()), "{paths:?}");
    for query in [
        "share=s1&prefix=A+sub",
        "share=s1&%4z=1",
        "share=s1&%2",
        "share=s1&flag",
        "share=s1&%FF=1",
    ] {
        let r = fx
            .app
            .handle_http(&req("GET", "/manifest", query, None, admin()))
            .unwrap();
        assert_eq!(r.status, 200, "query={query}");
    }

    // x-bytehive-share header selector fallback.
    let mut headers = HashMap::new();
    headers.insert("x-bytehive-share".to_string(), "s1".to_string());
    let r = fx
        .app
        .handle_http(&req_full("GET", "/manifest", "", Vec::new(), admin(), headers))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["share_id"], "s1");
}

#[test]
fn server_http_known_clients_list_and_approve_variants() {
    let fx = server_fixture();

    // Known-clients management branches.
    let r = fx
        .app
        .handle_http(&req("GET", "/known-clients", "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let clients = body_json(&r)["clients"].as_array().unwrap().len();
    assert_eq!(clients, 2);

    let approve = |fp: &str| format!("/known-clients/{fp}/approve");

    // Approve: unknown fp -> 404; malformed JSON/non-object/bad type -> 400.
    let r = fx
        .app
        .handle_http(&req("POST", &approve(FP_MISSING), "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 404);
    for body in [&b"not json"[..], &b"[]"[..], &br#"{"bound_user":123}"#[..]] {
        let r = fx
            .app
            .handle_http(&req_bytes("POST", &approve(FP1), "", body, admin()))
            .unwrap();
        assert_eq!(r.status, 400, "body={}", String::from_utf8_lossy(body));
    }
    // Object without bound_user preserves binding.
    let r = fx
        .app
        .handle_http(&req("POST", &approve(FP1), "", Some(json!({"x": 1})), admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["bound_user"], "alice");
    // Explicit null clears binding.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &approve(FP1),
            "",
            Some(json!({"bound_user": Value::Null})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(body_json(&r)["bound_user"].is_null());
    // String binding is trimmed and applied.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &approve(FP1),
            "",
            Some(json!({"bound_user": "  bob  "})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["bound_user"], "bob");
}

#[test]
fn server_http_known_clients_reject_label_delete_and_missing_hold() {
    let fx = server_fixture();

    let reject = |fp: &str| format!("/known-clients/{fp}/reject");
    let label = |fp: &str| format!("/known-clients/{fp}/label");
    let delete = |fp: &str| format!("/known-clients/{fp}");

    // Reject: unknown fp -> 404, known fp -> 200.
    let r = fx
        .app
        .handle_http(&req("POST", &reject(FP_MISSING), "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 404);
    let r = fx
        .app
        .handle_http(&req("POST", &reject(FP1), "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 200);

    // Label: unknown fp -> 404; missing field/invalid -> 400; set and clear.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &label(FP_MISSING),
            "",
            Some(json!({"label": "X"})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 404);
    for body in [json!({}), json!({"label": "bad\nlabel"})] {
        let r = fx
            .app
            .handle_http(&req("POST", &label(FP1), "", Some(body), admin()))
            .unwrap();
        assert_eq!(r.status, 400);
    }
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &label(FP1),
            "",
            Some(json!({"label": "Work Laptop"})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["label"], "Work Laptop");
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &label(FP1),
            "",
            Some(json!({"label": ""})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["label"], "");

    // Delete: existing -> 200, missing -> 404.
    let r = fx
        .app
        .handle_http(&req("DELETE", &delete(FP1), "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let r = fx
        .app
        .handle_http(&req("DELETE", &delete(FP1), "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 404);

    // Resolving a non-existent hold is 404.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            "/spaces/s1/holds/no-such-hold",
            "",
            Some(json!({"decision": "confirm"})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 404);
}

// ---------------------------------------------------------------------------
// Trash restore / purge roles and destinations
// ---------------------------------------------------------------------------

#[test]
fn server_trash_restore_missing_invalid_dest_and_role_denials() {
    let fx = server_fixture();
    let id_victim = seed_trash(&fx.root1, "A/victim.txt");
    let id_victim2 = seed_trash(&fx.root1, "A/victim2.txt");
    let id_bob = seed_trash(&fx.root1, "B/bob.txt");

    // Restore missing entry -> 404.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            "/trash/no-such-id/restore",
            "share=s1",
            Some(json!({})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 404);

    // Invalid destination -> 400.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{id_victim}/restore"),
            "share=s1",
            Some(json!({"dest": "../escape"})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 400);

    // Viewer-only user (no editor anywhere) is forbidden.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{id_victim}/restore"),
            "share=s1",
            Some(json!({})),
            alice(),
        ))
        .unwrap();
    assert_eq!(r.status, 403);

    // Bob has editor on A but only viewer on B: restore/purge under B denied.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{id_bob}/restore"),
            "share=s1",
            Some(json!({})),
            bob(),
        ))
        .unwrap();
    assert_eq!(r.status, 403);
    let r = fx
        .app
        .handle_http(&req(
            "DELETE",
            &format!("/trash/{id_bob}"),
            "share=s1",
            None,
            bob(),
        ))
        .unwrap();
    assert_eq!(r.status, 403);

    // Carol is editor on A/special but viewer on parent A: restoring to
    // A/special succeeds the target check but fails the parent check.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{id_victim2}/restore"),
            "share=s1",
            Some(json!({"dest": "A/special"})),
            carol(),
        ))
        .unwrap();
    assert_eq!(r.status, 403);
    // Carol can restore under A/special/... (target + parent both editor).
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{id_victim2}/restore"),
            "share=s1",
            Some(json!({"dest": "A/special/restored.txt"})),
            carol(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(fx.root1.join("A/special/restored.txt").is_file());
}

#[test]
fn server_trash_restore_nested_original_conflict_and_blocked_parent() {
    let fx = server_fixture();
    let id_victim = seed_trash(&fx.root1, "A/victim.txt");
    let _id_taken = seed_trash(&fx.root1, "taken.txt");
    let _id_move = seed_trash(&fx.root1, "move.txt");
    let id_orig = seed_trash(&fx.root1, "orig.txt");
    // Existing destination for the restore conflict case.
    std::fs::write(fx.root1.join("taken.txt"), b"taken").unwrap();
    // Regular file blocking a restore destination parent.
    std::fs::write(fx.root1.join("blocked"), b"blocked").unwrap();

    // Admin restores with an explicit nested dest; JSON parsing path.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{id_victim}/restore"),
            "share=s1",
            Some(json!({"dest": "restored/new/victim.txt"})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["path"], "restored/new/victim.txt");
    assert!(fx.root1.join("restored/new/victim.txt").is_file());

    // Empty dest string is treated as absent (restores to original path).
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{id_orig}/restore"),
            "share=s1",
            Some(json!({"dest": ""})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(fx.root1.join("orig.txt").is_file());

    // Destination already exists -> 409 conflict.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{}/restore", trash_id_for(&fx.root1, "taken.txt")),
            "share=s1",
            Some(json!({})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 409);

    // Non-conflict restore error (blocked parent) maps to 400.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/trash/{}/restore", trash_id_for(&fx.root1, "move.txt")),
            "share=s1",
            Some(json!({"dest": "blocked/x.txt"})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 400);
}

#[test]
fn server_trash_purge_missing_and_existing() {
    let fx = server_fixture();
    let id_purge = seed_trash(&fx.root1, "purge.txt");

    // Purge missing entry -> 404; purge existing admin -> 200.
    let r = fx
        .app
        .handle_http(&req(
            "DELETE",
            "/trash/no-such-id",
            "share=s1",
            None,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 404);
    let r = fx
        .app
        .handle_http(&req(
            "DELETE",
            &format!("/trash/{id_purge}"),
            "share=s1",
            None,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(
        TrashManager::new(fx.root1.clone(), None)
            .list_trash()
            .iter()
            .all(|e| e.id != id_purge),
        "purged trash entry must no longer be listed"
    );
}

// ---------------------------------------------------------------------------
// Rescan hold confirm and offline guard
// ---------------------------------------------------------------------------

struct RescanFixture {
    _tmp: TempDir,
    root: PathBuf,
    app: Arc<FileSyncApp>,
}

impl Drop for RescanFixture {
    fn drop(&mut self) {
        self.app.stop();
    }
}

fn rescan_fixture() -> RescanFixture {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let root = dir.join("root");
    write_marked_root(&root, "s1");
    for i in 0..30 {
        std::fs::write(root.join(format!("f{i:04}.txt")), format!("content-{i}")).unwrap();
    }
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\n\n\
             [[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = {root:?}\nowner = \"admin\"\n\n\
             [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"alice\"\nrole = \"editor\"\nprefix = \"\"\n",
            root = root.display().to_string(),
        ),
    )
    .unwrap();
    let (app, _bus) = make_app(&cfg_path, None);
    wait_until("initial scan 30 files", Duration::from_secs(10), || {
        let j = status_json(&app);
        j["file_count"].as_u64() == Some(30)
    });
    RescanFixture {
        _tmp: tmp,
        root,
        app,
    }
}

#[test]
fn server_rescan_hold_confirm() {
    let fx = rescan_fixture();
    for i in 0..20 {
        std::fs::remove_file(fx.root.join(format!("f{i:04}.txt"))).unwrap();
    }
    let r = fx
        .app
        .handle_http(&req("POST", "/rescan", "share=s1", None, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let hold_id = body_json(&r)["hold_id"]
        .as_str()
        .expect("rescan must trip server-rescan hold")
        .to_string();

    // Confirm resolution path.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/spaces/s1/holds/{hold_id}"),
            "",
            Some(json!({"decision": "confirm"})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let j = body_json(&r);
    assert_eq!(j["decision"], "confirm");
    assert_eq!(j["hold_id"], hold_id);
}

#[test]
fn server_rescan_offline_guard_when_marker_binding() {
    let fx = rescan_fixture();

    // Offline guard: binding marker makes rescan return 503 with offline error.
    write_marker(
        &fx.root,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Binding,
        },
    )
    .unwrap();
    let r = fx
        .app
        .handle_http(&req("POST", "/rescan", "share=s1", None, admin()))
        .unwrap();
    assert_eq!(r.status, 503);
    let j = body_json(&r);
    assert!(
        j["error"].as_str().unwrap_or("").contains("offline"),
        "{j}"
    );

    // Restoring the bound marker allows scans again.
    write_marker(
        &fx.root,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let r = fx
        .app
        .handle_http(&req("POST", "/rescan", "share=s1", None, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
}

// ---------------------------------------------------------------------------
// Client-mode app
// ---------------------------------------------------------------------------

struct ClientModeFixture {
    _tmp: TempDir,
    app: Arc<FileSyncApp>,
}

impl Drop for ClientModeFixture {
    fn drop(&mut self) {
        self.app.stop();
    }
}

fn client_mode_fixture() -> ClientModeFixture {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let local = dir.join("local");
    write_marked_root(&local, "s1");
    let share_root = dir.join("share_root");
    write_marked_root(&share_root, "s1");
    std::fs::write(share_root.join("srvfile.txt"), b"srv").unwrap();

    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"client\"\ntrash_expiry_days = 1\n\n\
             [[apps.filesync.shares]]\nname = \"Docs\"\nserver_addr = \"127.0.0.1:1\"\nlocal = {local:?}\nshare_id = \"s1\"\nadopt = false\n\n\
             [[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = {share_root:?}\nowner = \"admin\"\n",
            local = local.display().to_string(),
            share_root = share_root.display().to_string(),
        ),
    )
    .unwrap();
    let (app, _bus) = make_app(&cfg_path, None);
    ClientModeFixture { _tmp: tmp, app }
}

#[test]
fn client_mode_known_clients_endpoints_read_only() {
    let fx = client_mode_fixture();

    // Client mode known-clients endpoints: GET returns the note, mutations 400.
    let r = fx
        .app
        .handle_http(&req("GET", "/known-clients", "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let j = body_json(&r);
    assert_eq!(j["clients"].as_array().unwrap().len(), 0);
    assert!(j["note"].as_str().unwrap().contains("server mode"), "{j}");
    let r = fx
        .app
        .handle_http(&req_bytes("POST", &format!("/known-clients/{FP1}/approve"), "", b"", admin()))
        .unwrap();
    assert_eq!(r.status, 400);
    let r = fx
        .app
        .handle_http(&req_bytes("POST", &format!("/known-clients/{FP1}/reject"), "", b"", admin()))
        .unwrap();
    assert_eq!(r.status, 400);
    let r = fx
        .app
        .handle_http(&req_bytes(
            "POST",
            &format!("/known-clients/{FP1}/approve-resync"),
            "",
            b"",
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 400);
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &format!("/known-clients/{FP1}/label"),
            "",
            Some(json!({"label": "x"})),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 400);
    let r = fx
        .app
        .handle_http(&req("DELETE", &format!("/known-clients/{FP1}"), "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 400);
}

#[test]
fn client_mode_status_and_share_actions() {
    let fx = client_mode_fixture();

    // Status: share has no engine yet (None branch -> offline true, 0 files),
    // and the client share is listed.
    let j = status_json(&fx.app);
    assert_eq!(j["mode"], "client");
    let shares = j["shares"].as_array().unwrap();
    let s1 = shares.iter().find(|s| s["share_id"] == "s1").unwrap();
    assert_eq!(s1["offline"], true);
    assert_eq!(s1["file_count"], 0);
    let cs = j["client_shares"].as_array().unwrap();
    assert_eq!(cs.len(), 1);
    assert_eq!(cs[0]["name"], "Docs");
    assert_eq!(cs[0]["share_id"], "s1");
    assert_eq!(cs[0]["adopt_requested"], false);

    // Client share actions: unknown -> 404, retry/adopt -> 200, percent-decoded
    // name in path works too.
    let r = fx
        .app
        .handle_http(&req("POST", "/shares/Missing/retry", "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 404);
    let r = fx
        .app
        .handle_http(&req("POST", "/shares/Docs/retry", "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["adopt_requested"], false);
    let r = fx
        .app
        .handle_http(&req("POST", "/shares/D%6fcs/adopt", "", None, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["adopt_requested"], true);
}

#[test]
fn client_mode_bus_messages_and_registry_lifecycle() {
    let fx = client_mode_fixture();
    assert_eq!(status_json(&fx.app)["client_shares"].as_array().unwrap().len(), 1);

    // Bus messages in client mode: user_deleted guards, grants no-op, unknown
    // share ignored, then share.created registers an engine and scans.
    for (topic, payload) in [
        ("core.user.deleted", json!({})),
        ("core.user.deleted", json!({"username": "   "})),
        ("core.user.deleted", json!({"username": "ghost"})),
        ("grant_added", json!({"share_id": "s1"})),
        ("grant_revoked", json!({})),
        ("share.created", json!({"share_id": "nope"})),
        ("share.deleted", json!({})),
        ("unknown.topic", json!({})),
    ] {
        fx.app.on_message(&Arc::new(BusMessage {
            id: 1,
            source: "test".into(),
            topic: topic.into(),
            payload,
            timestamp_ms: 0,
        }));
    }

    let created = Arc::new(BusMessage {
        id: 10,
        source: "test".into(),
        topic: "share.created".into(),
        payload: json!({"share_id": "s1"}),
        timestamp_ms: 0,
    });
    fx.app.on_message(&created);
    wait_until("client-mode share engine scans", Duration::from_secs(8), || {
        let j = status_json(&fx.app);
        j["shares"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["share_id"] == "s1")
            .map(|s| s["file_count"].as_u64() == Some(1) && s["offline"] == false)
            .unwrap_or(false)
    });
    // Re-sending the same share id is skipped (already registered).
    fx.app.on_message(&created);

    // share.created with no id infers missing shares from the store.
    let created_no_id = Arc::new(BusMessage {
        id: 11,
        source: "test".into(),
        topic: "share.created".into(),
        payload: json!({}),
        timestamp_ms: 0,
    });
    fx.app.on_message(&created_no_id);

    // share.deleted removes the client-mode registry engine.
    let deleted = Arc::new(BusMessage {
        id: 12,
        source: "test".into(),
        topic: "share.deleted".into(),
        payload: json!({"id": "s1"}),
        timestamp_ms: 0,
    });
    fx.app.on_message(&deleted);
    let j = status_json(&fx.app);
    let s1 = j["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["share_id"] == "s1")
        .unwrap();
    assert_eq!(s1["offline"], true);
    assert_eq!(s1["file_count"], 0);
}

// ---------------------------------------------------------------------------
// Server-mode bus events and offline engine HTTP errors
// ---------------------------------------------------------------------------

#[test]
fn server_user_deleted_clears_known_client_binding() {
    let fx = server_fixture();

    // user_deleted guards + real clear.
    for payload in [json!({}), json!({"username": "  "})] {
        fx.app.on_message(&Arc::new(BusMessage {
            id: 1,
            source: "core".into(),
            topic: "core.user.deleted".into(),
            payload,
            timestamp_ms: 0,
        }));
    }
    fx.app.on_message(&Arc::new(BusMessage {
        id: 2,
        source: "core".into(),
        topic: "core.user.deleted".into(),
        payload: json!({"username": "alice"}),
        timestamp_ms: 0,
    }));
    let r = fx
        .app
        .handle_http(&req("GET", "/known-clients", "", None, admin()))
        .unwrap();
    let clients = body_json(&r)["clients"].as_array().unwrap().clone();
    let fp1 = clients
        .iter()
        .find(|c| c["fingerprint"] == FP1)
        .unwrap();
    assert!(fp1["bound_user"].is_null());
}

#[test]
fn server_share_deleted_makes_routes_offline_and_created_reregisters() {
    let fx = server_fixture();

    // share.created: unknown id ignored, existing id skipped.
    for payload in [json!({"share_id": "nope"}), json!({"share_id": "s1"})] {
        fx.app.on_message(&Arc::new(BusMessage {
            id: 3,
            source: "core".into(),
            topic: "share.created".into(),
            payload,
            timestamp_ms: 0,
        }));
    }

    // share.deleted missing id ignored.
    fx.app.on_message(&Arc::new(BusMessage {
        id: 4,
        source: "core".into(),
        topic: "share.deleted".into(),
        payload: json!({}),
        timestamp_ms: 0,
    }));

    // Unregister s2 (still present in the shares store): status shows the
    // no-engine tuple, and engine-backed routes return 503.
    fx.app.on_message(&Arc::new(BusMessage {
        id: 5,
        source: "core".into(),
        topic: "share.deleted".into(),
        payload: json!({"share_id": "s2"}),
        timestamp_ms: 0,
    }));
    let j = status_json(&fx.app);
    let s2 = j["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["share_id"] == "s2")
        .unwrap();
    assert_eq!(s2["offline"], true);
    assert_eq!(s2["file_count"], 0);
    assert_eq!(s2["scan_incomplete"], false);

    let offline_routes: Vec<(&str, String, Option<Value>)> = vec![
        ("GET", "/manifest".into(), None),
        ("POST", "/rescan".into(), None),
        ("GET", "/trash".into(), None),
        ("POST", "/trash/any/restore".into(), Some(json!({}))),
        ("DELETE", "/trash/any".into(), None),
        ("DELETE", "/trash".into(), None),
        ("POST", "/trash/purge-expired".into(), None),
    ];
    for (method, sub, body) in offline_routes {
        let r = fx
            .app
            .handle_http(&req(method, &sub, "share=s2", body, admin()))
            .unwrap();
        assert_eq!(r.status, 503, "{method} {sub}");
        let j = body_json(&r);
        assert_eq!(j["error"], "share engine offline", "{j}");
    }

    // share.created with no id re-registers the missing share from the store,
    // spawning its scan (and trash GC with expiry configured).
    fx.app.on_message(&Arc::new(BusMessage {
        id: 6,
        source: "core".into(),
        topic: "share.created".into(),
        payload: json!({}),
        timestamp_ms: 0,
    }));
    wait_until("re-registered share s2 scans", Duration::from_secs(8), || {
        let j = status_json(&fx.app);
        j["shares"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["share_id"] == "s2")
            .map(|s| s["file_count"].as_u64() == Some(1) && s["offline"] == false)
            .unwrap_or(false)
    });
}

#[test]
fn server_grant_events_without_peers_are_safe() {
    let fx = server_fixture();

    // grant_added/grant_revoked with and without share_id (no peers, no panic).
    for (topic, payload) in [
        ("grant_added", json!({})),
        ("grant_revoked", json!({"share_id": "s1"})),
        ("grant_added", json!({"share_id": "s1"})),
    ] {
        fx.app.on_message(&Arc::new(BusMessage {
            id: 7,
            source: "core".into(),
            topic: topic.into(),
            payload,
            timestamp_ms: 0,
        }));
    }
    let j = status_json(&fx.app);
    assert_eq!(j["shares"].as_array().unwrap().len(), 2);
    let s1 = j["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["share_id"] == "s1")
        .unwrap();
    assert_eq!(s1["file_count"], 5);
}
