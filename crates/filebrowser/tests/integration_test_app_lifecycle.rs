use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::{
    App, AppRegistry, CoreError, FrameworkConfig, HttpRequest, HttpResponse, MessageBus, ShareDef,
    ShareStore,
};
use bytehive_filebrowser::app::{PasswordAttempt, SHARE_PASSWORD_WINDOW_MS};
use bytehive_filebrowser::{now_ms, FileBrowserApp, Inner, PublicLink};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;

struct Running {
    registry: Arc<AppRegistry>,
    app: Arc<FileBrowserApp>,
    _shares: Arc<ShareStore>,
    _config_dir: TempDir,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.registry.stop_all();
    }
}

fn start_from_toml(raw: &str) -> Result<Running, CoreError> {
    let cfg = FrameworkConfig::from_toml(raw)?;
    let shares = ShareStore::from_config(&cfg, None);
    let bus = MessageBus::new();
    let config_dir = TempDir::new().unwrap();
    let config_path = config_dir.path().join("config.toml");
    let registry = AppRegistry::new(
        Arc::clone(&bus),
        Arc::new(cfg.clone()),
        UserStore::empty(),
        config_path,
        Arc::clone(&shares),
    );
    let app = FileBrowserApp::new(&cfg);
    registry.register(app.clone())?;
    Ok(Running {
        registry,
        app,
        _shares: shares,
        _config_dir: config_dir,
    })
}

fn make_app(root: &Path, mut cfg: FrameworkConfig) -> Arc<FileBrowserApp> {
    if cfg.shares.is_empty() {
        cfg.shares.push(ShareDef {
            id: "s1".into(),
            name: "Docs".into(),
            path: root.to_string_lossy().into_owned(),
            owner: "alice".into(),
        });
    }
    let app = FileBrowserApp::new(&cfg);
    *app.inner.write() = Some(Inner {
        max_upload_bytes: 10 * 1024 * 1024,
        allow_delete: true,
    });
    app
}

fn req(
    method: &str,
    path: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<AuthContext>,
    headers: &[(&str, &str)],
) -> HttpRequest {
    let mut h = HashMap::new();
    for (k, v) in headers {
        h.insert((*k).into(), (*v).into());
    }
    HttpRequest {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers: h,
        body: body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default(),
        auth,
    }
}

fn body_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

fn user_ctx(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    }
}

fn get_user_header(username: &str, role: &str) -> Vec<(&'static str, &'static str)> {
    // Headers are static keys; values are leaked only in tests to keep a
    // simple helper signature.
    vec![
        ("x-bytehive-user", Box::leak(username.to_string().into_boxed_str()) as &str),
        ("x-bytehive-role", Box::leak(role.to_string().into_boxed_str()) as &str),
    ]
}

#[test]
fn accessors_dir_size_handle_and_share_store_swap() {
    let tmp = TempDir::new().unwrap();
    let default_cfg = FrameworkConfig::default();
    let app = make_app(tmp.path(), default_cfg);

    // dir_size_cache_handle shares the same Arc.
    let handle = app.dir_size_cache_handle();
    assert!(Arc::ptr_eq(&handle, &app.dir_size_cache));

    // set_share_store replaces the store.
    let share_root = tmp.path().join("share");
    std::fs::create_dir_all(&share_root).unwrap();
    let cfg = FrameworkConfig {
        shares: vec![bytehive_core::ShareDef {
            id: "s1".into(),
            name: "S".into(),
            path: share_root.to_string_lossy().into_owned(),
            owner: "alice".into(),
        }],
        ..Default::default()
    };
    let store = ShareStore::from_config(&cfg, None);
    app.set_share_store(Arc::clone(&store));
    assert!(Arc::ptr_eq(&app.share_store(), &store));
    assert_eq!(app.share_store().shares().len(), 1);
    // Empty share store means share-scoped endpoints reject with 409.
    app.set_share_store(ShareStore::from_config(&FrameworkConfig::default(), None));
    assert!(app.share_store().shares().is_empty());
}

#[test]
fn password_attempt_tracking_window_and_reset() {
    let tmp = TempDir::new().unwrap();
    let default_cfg = FrameworkConfig::default();
    let app = make_app(tmp.path(), default_cfg);

    // Password attempts: empty, increment, limit, clear.
    assert!(app.password_attempt_allowed("t1"));
    app.record_password_failure("t1");
    assert!(app.password_attempt_allowed("t1"));
    for _ in 0..4 {
        app.record_password_failure("t1");
    }
    assert!(!app.password_attempt_allowed("t1"));
    app.clear_password_failures("t1");
    assert!(app.password_attempt_allowed("t1"));
    assert!(app.shares.read().is_empty());

    // Expired attempt window is reset on check.
    app.password_attempts.write().insert(
        "old".into(),
        PasswordAttempt {
            count: 5,
            window_start_ms: now_ms().saturating_sub(SHARE_PASSWORD_WINDOW_MS + 10),
        },
    );
    assert!(app.password_attempt_allowed("old"));
    assert!(!app.password_attempts.read().contains_key("old"));

    // Expired entry is replaced on record.
    app.password_attempts.write().insert(
        "stale".into(),
        PasswordAttempt {
            count: 3,
            window_start_ms: now_ms().saturating_sub(SHARE_PASSWORD_WINDOW_MS + 10),
        },
    );
    app.record_password_failure("stale");
    let rec = app.password_attempts.read().get("stale").cloned().unwrap();
    assert_eq!(rec.count, 1);
}

#[test]
fn http_auth_header_role_and_readonly_fallbacks() {
    let tmp = TempDir::new().unwrap();
    let default_cfg = FrameworkConfig::default();
    let app = make_app(tmp.path(), default_cfg);

    // Auth resolution paths via handle_http: header fallback when auth
    // context has blank username.
    let status_req = req(
        "GET",
        "/api/filebrowser/status",
        "",
        None,
        Some(user_ctx("   ", &["user"])),
        &[("x-bytehive-user", "alice"), ("x-bytehive-role", "user")],
    );
    assert_eq!(app.handle_http(&status_req).unwrap().status, 200);

    // Auth context admin / readonly users.
    let admin_req = req(
        "GET",
        "/api/filebrowser/status",
        "",
        None,
        Some(user_ctx("admin", &["admin", "user"])),
        &[],
    );
    assert_eq!(app.handle_http(&admin_req).unwrap().status, 200);
    let readonly_req = req(
        "POST",
        "/api/filebrowser/upload",
        "name=up.txt",
        None,
        Some(user_ctx("ro", &[])),
        &[],
    );
    let mut readonly_req = readonly_req;
    readonly_req.body = b"x".to_vec();
    assert_eq!(app.handle_http(&readonly_req).unwrap().status, 401);

    // Header-auth with unknown role -> readonly groups -> upload denied.
    let header_req = req(
        "POST",
        "/api/filebrowser/upload",
        "name=up2.txt",
        None,
        None,
        &[("x-bytehive-user", "alice"), ("x-bytehive-role", "weird")],
    );
    let mut header_req = header_req;
    header_req.body = b"x".to_vec();
    assert_eq!(app.handle_http(&header_req).unwrap().status, 401);

    // Header-auth admin role works.
    let admin_header = req(
        "GET",
        "/api/filebrowser/status",
        "",
        None,
        None,
        &[("x-bytehive-user", "alice"), ("x-bytehive-role", "admin")],
    );
    assert_eq!(app.handle_http(&admin_header).unwrap().status, 200);

    // No credentials at all -> 401.
    let anon = req("GET", "/api/filebrowser/status", "", None, None, &[]);
    assert_eq!(app.handle_http(&anon).unwrap().status, 401);
}

#[test]
fn http_routes_readonly_denies_mutation_routes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let app = make_app(&root, FrameworkConfig::default());

    let readonly = get_user_header("alice", "readonly");
    for (method, path, body) in [
        ("POST", "/api/filebrowser/download-zip", Some(json!({"paths": ["a.txt"]}))),
        ("POST", "/api/filebrowser/batch-delete", Some(json!({"paths": ["a.txt"]}))),
        ("POST", "/api/filebrowser/batch-share", Some(json!({"paths": ["a.txt"]}))),
        (
            "POST",
            "/api/filebrowser/batch-copy",
            Some(json!({"copies": [{"from": "a.txt", "to": "b.txt"}]})),
        ),
        ("POST", "/api/filebrowser/trash/x/restore", Some(json!({}))),
        ("DELETE", "/api/filebrowser/trash/x", None),
        ("DELETE", "/api/filebrowser/trash", None),
        ("POST", "/api/filebrowser/trash/purge-expired", None),
    ] {
        let r = req(method, path, "", body, None, &readonly);
        assert_eq!(
            app.handle_http(&r).unwrap().status,
            401,
            "{method} {path}"
        );
    }
}

#[test]
fn http_routes_read_routes_and_readonly_reads() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let app = make_app(&root, FrameworkConfig::default());

    // Read routes with a normal user.
    let user = get_user_header("alice", "user");
    for (path, query) in [
        ("/api/filebrowser/preview", "path=a.txt"),
        ("/api/filebrowser/read", "path=a.txt"),
        ("/api/filebrowser/search", "q=a"),
        ("/api/filebrowser/thumb", "path=a.txt"),
        ("/api/filebrowser/detect", "path=a.txt"),
        ("/api/filebrowser/download", "path=a.txt"),
        ("/api/filebrowser/ls", ""),
        ("/api/filebrowser/status", ""),
        ("/api/filebrowser/shares", ""),
    ] {
        let r = req("GET", path, query, None, None, &user);
        let resp = app.handle_http(&r).unwrap();
        assert_eq!(resp.status, 200, "GET {path}?{query}");
    }

    // Readonly can hit read routes too.
    let readonly = get_user_header("alice", "readonly");
    let r = req("GET", "/api/filebrowser/status", "", None, None, &readonly);
    let resp = app.handle_http(&r).unwrap();
    assert_eq!(resp.status, 200);
    assert!(body_json(&resp)["allow_delete"] == true);
}

#[test]
fn http_routes_mutation_and_share_success_paths() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let app = make_app(&root, FrameworkConfig::default());
    let user = get_user_header("alice", "user");

    // Mutation success routes.
    let r = req(
        "POST",
        "/api/filebrowser/download-zip",
        "",
        Some(json!({"paths": ["a.txt"]})),
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req("POST", "/api/filebrowser/upload", "name=up.txt", None, None, &user);
    let mut r = r;
    r.body = b"uploaded".to_vec();
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "POST",
        "/api/filebrowser/mkdir",
        "",
        Some(json!({"path": "newdir"})),
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "POST",
        "/api/filebrowser/rename",
        "",
        Some(json!({"from": "newdir", "to": "newdir2"})),
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "POST",
        "/api/filebrowser/write",
        "",
        Some(json!({"path": "a.txt", "content": "updated"})),
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "POST",
        "/api/filebrowser/copy",
        "",
        Some(json!({"from": "a.txt", "to": "copy.txt"})),
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "POST",
        "/api/filebrowser/batch-copy",
        "",
        Some(json!({"copies": [{"from": "a.txt", "to": "batchcopy.txt"}]})),
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "POST",
        "/api/filebrowser/batch-delete",
        "",
        Some(json!({"paths": ["copy.txt"]})),
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);

    // Share create + delete through HTTP routes.
    let r = req(
        "POST",
        "/api/filebrowser/share",
        "",
        Some(json!({"share": "s1", "prefix": "a.txt"})),
        None,
        &user,
    );
    let created = app.handle_http(&r).unwrap();
    assert_eq!(created.status, 200);
    let token = body_json(&created)["token"].as_str().unwrap().to_string();
    let r = req(
        "DELETE",
        "/api/filebrowser/share",
        &format!("token={token}"),
        None,
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "DELETE",
        "/api/filebrowser/share",
        &format!("token={token}"),
        None,
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 404);
}

#[test]
fn http_trash_routes_flow_and_delete_method_gate() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    std::fs::write(root.join("batchcopy.txt"), b"hello").unwrap();
    let app = make_app(&root, FrameworkConfig::default());
    let user = get_user_header("alice", "user");

    // Trash routes: delete -> list -> restore -> delete -> purge -> empty.
    let r = req(
        "DELETE",
        "/api/filebrowser/delete",
        "path=batchcopy.txt",
        None,
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req("GET", "/api/filebrowser/trash", "", None, None, &user);
    let listed = app.handle_http(&r).unwrap();
    assert_eq!(listed.status, 200);
    let id = body_json(&listed)["entries"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = req(
        "POST",
        &format!("/api/filebrowser/trash/{id}/restore"),
        "",
        Some(json!({})),
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "DELETE",
        "/api/filebrowser/delete",
        "path=batchcopy.txt",
        None,
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req("GET", "/api/filebrowser/trash", "", None, None, &user);
    let listed = app.handle_http(&r).unwrap();
    let id = body_json(&listed)["entries"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = req(
        "DELETE",
        &format!("/api/filebrowser/trash/{id}"),
        "",
        None,
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req("DELETE", "/api/filebrowser/trash", "", None, None, &user);
    assert_eq!(app.handle_http(&r).unwrap().status, 200);
    let r = req(
        "POST",
        "/api/filebrowser/trash/purge-expired",
        "",
        None,
        None,
        &user,
    );
    assert_eq!(app.handle_http(&r).unwrap().status, 200);

    // POST /delete route (wired through DELETE only, verify non-delete is None).
    let r = req("POST", "/api/filebrowser/delete", "", None, None, &user);
    assert!(app.handle_http(&r).is_none());
}

#[test]
fn start_without_shares_succeeds_and_share_endpoints_conflict() {
    let running = start_from_toml("[apps.filebrowser]\nmax_upload_mb = 1\n")
        .expect("start without shares must succeed");
    assert!(running.app.root().is_none());
    let status = body_json(&running.app.handle_status());
    assert_eq!(status["root"], "");
    assert_eq!(status["max_upload_mb"], 1);

    let admin = get_user_header("admin", "admin");
    let r = req("GET", "/api/filebrowser/ls", "", None, None, &admin);
    let resp = running.app.handle_http(&r).unwrap();
    assert_eq!(resp.status, 409);
    assert_eq!(body_json(&resp)["error"], "no shares configured");

    let r = req("GET", "/api/filebrowser/spaces-defs", "", None, None, &admin);
    let resp = running.app.handle_http(&r).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["shares"].as_array().unwrap().len(), 0);
}

#[test]
fn start_creates_configured_share_root_and_applies_settings() {
    let tmp = TempDir::new().unwrap();
    let new_root = tmp.path().join("newroot");
    let raw = format!(
        "[apps.filebrowser]\nroot = \"/ignored/legacy\"\nmax_upload_mb = 2\nallow_delete = false\n\n\
         [[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = {:?}\nowner = \"admin\"\n",
        new_root.to_string_lossy()
    );
    let running = start_from_toml(&raw).unwrap();
    assert_eq!(running.app.root().unwrap(), new_root);
    assert!(new_root.is_dir());
    let status = body_json(&running.app.handle_status());
    assert_eq!(status["root"], new_root.to_string_lossy().as_ref());
    assert_eq!(status["max_upload_mb"], 2);
    assert_eq!(status["allow_delete"], false);
    // Second start with existing share root also works.
    let running2 = start_from_toml(&raw).unwrap();
    assert_eq!(running2.app.root().unwrap(), new_root);
}

#[test]
fn start_symlink_share_root_returns_error() {
    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let raw = format!(
        "[[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = {:?}\nowner = \"admin\"\n",
        link.to_string_lossy()
    );
    assert!(start_from_toml(&raw).is_err());
}

#[test]
fn start_filesync_root_fallback_bus_publish_and_trash_gc() {
    let tmp = TempDir::new().unwrap();
    let fs_root = tmp.path().join("fsroot");
    let base = tmp.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let raw = format!(
        "[apps.filesync]\nroot = {:?}\ntrash_expiry_days = 2\n\n[spaces]\nbase_dirs = [{:?}]\n",
        fs_root.to_string_lossy(),
        base.to_string_lossy()
    );
    let cfg = FrameworkConfig::from_toml(&raw).unwrap();
    let shares = ShareStore::from_config(&cfg, None);
    let bus = MessageBus::new();
    let rx_created = bus.sub("share.created");
    let rx_added = bus.sub("grant_added");
    let rx_revoked = bus.sub("grant_revoked");
    let rx_deleted = bus.sub("share.deleted");
    let config_dir = TempDir::new().unwrap();
    let config_path = config_dir.path().join("config.toml");
    let registry = AppRegistry::new(
        Arc::clone(&bus),
        Arc::new(cfg.clone()),
        UserStore::empty(),
        config_path,
        Arc::clone(&shares),
    );
    let app = FileBrowserApp::new(&cfg);
    registry.register(app.clone()).unwrap();
    let _running = Running {
        registry,
        app: app.clone(),
        _shares: shares,
        _config_dir: config_dir,
    };

    // Legacy [apps.filesync].root is ignored; no shares configured.
    assert!(app.root().is_none());
    assert!(!fs_root.exists());

    let admin = user_ctx("admin", &["admin", "user"]);
    let resp = app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/spaces",
            "",
            Some(json!({"name": "BusDocs", "path": base.join("busdocs")})),
            Some(admin.clone()),
            &[],
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(app.root().unwrap(), base.join("busdocs"));
    let sid = body_json(&resp)["share"]["id"].as_str().unwrap().to_string();
    let msg = rx_created.try_recv().expect("share.created published");
    assert_eq!(msg.source, "filebrowser");
    assert_eq!(msg.payload["share_id"], sid);

    let resp = app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/space-grants",
            "",
            Some(json!({
                "share_id": sid,
                "principal_type": "user",
                "principal": "bob",
                "role": "viewer",
                "prefix": ""
            })),
            Some(admin.clone()),
            &[],
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let msg = rx_added.try_recv().expect("grant_added published");
    assert_eq!(msg.payload["principal"], "bob");

    let resp = app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/space-grants",
            &format!("share_id={sid}&principal_type=user&principal=bob&prefix="),
            None,
            Some(admin.clone()),
            &[],
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let msg = rx_revoked.try_recv().expect("grant_revoked published");
    assert_eq!(msg.payload["principal"], "bob");

    let resp = app
        .handle_http(&req(
            "DELETE",
            &format!("/api/filebrowser/spaces/{sid}"),
            "",
            None,
            Some(admin),
            &[],
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let msg = rx_deleted.try_recv().expect("share.deleted published");
    assert_eq!(msg.payload["share_id"], sid);
}

struct ScopeFixture {
    _tmp: TempDir,
    share_a: PathBuf,
    root_inner: PathBuf,
    raw: String,
}

fn scope_fixture() -> ScopeFixture {
    let tmp = TempDir::new().unwrap();
    let share_a = tmp.path().join("share_a");
    let share_b = tmp.path().join("share_b");
    let root_inner = tmp.path().join("inner");
    std::fs::create_dir_all(&share_a).unwrap();
    std::fs::create_dir_all(&share_b).unwrap();
    std::fs::create_dir_all(&root_inner).unwrap();
    std::fs::write(share_a.join("fa.txt"), b"a").unwrap();
    std::fs::write(share_b.join("fb.txt"), b"b").unwrap();

    let raw = format!(
        "[[shares]]\nid = \"s1\"\nname = \"Alpha\"\npath = {:?}\nowner = \"alice\"\n\
         [[shares]]\nid = \"s2\"\nname = \"Beta\"\npath = {:?}\nowner = \"carol\"\n\
         [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"bob\"\nrole = \"viewer\"\nprefix = \"\"\n",
        share_a.to_string_lossy(),
        share_b.to_string_lossy()
    );
    ScopeFixture {
        _tmp: tmp,
        share_a,
        root_inner,
        raw,
    }
}

#[test]
fn start_shares_fallback_and_auth_service_share_access() {
    let fx = scope_fixture();

    // Start fallback: root comes from the first share when no app root is set.
    let running = start_from_toml(&fx.raw).unwrap();
    assert_eq!(running.app.root().unwrap(), fx.share_a);

    // auth_service Some branch in share access: link created by grantee.
    running.app.shares.write().insert(
        "tokstart".into(),
        PublicLink {
            token: "tokstart".into(),
            share_id: "s1".into(),
            prefix: "fa.txt".into(),
            path: "fa.txt".into(),
            is_dir: false,
            name: "fa.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: "bob".into(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/s/tokstart",
            "",
            None,
            None,
            &[],
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"a");
}

#[test]
fn share_scope_resolution_selection_and_error_branches() {
    let fx = scope_fixture();

    // Build an app whose inner root is not one of the shares to exercise
    // accessible-share / header / name resolution.
    let cfg = FrameworkConfig::from_toml(&fx.raw).unwrap();
    let app = make_app(&fx.root_inner, cfg);
    let bob = user_ctx("bob", &["user"]);
    let dave = user_ctx("dave", &["user"]);

    // resolve_scope: shares configured but no auth -> 401 from direct handler.
    assert_eq!(
        app.handle_ls(&req("GET", "/api/filebrowser/ls", "", None, None, &[]))
            .status,
        401
    );

    // Sole accessible share chosen automatically.
    let resp = app.handle_ls(&req(
        "GET",
        "/api/filebrowser/ls",
        "",
        None,
        Some(bob.clone()),
        &[],
    ));
    assert_eq!(
        resp.status,
        200,
        "body: {} grants={:?}",
        String::from_utf8_lossy(&resp.body),
        app.share_store().grants_for_share("s1")
    );
    let entries = body_json(&resp)["entries"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "fa.txt");

    // Explicit share by id, by name (case-insensitive), by headers.
    for (query, headers) in [
        ("share=s1", vec![]),
        ("share=alpha", vec![]),
        ("", vec![("x-bytehive-share", "s1")]),
        ("", vec![("share", "s1")]),
    ] {
        let resp = app
            .handle_http(&req(
                "GET",
                "/api/filebrowser/ls",
                query,
                None,
                Some(bob.clone()),
                &headers,
            ))
            .unwrap();
        assert_eq!(resp.status, 200, "query={query} headers={headers:?}");
    }

    // Unknown explicit share -> 404.
    let resp = app.handle_ls(&req(
        "GET",
        "/api/filebrowser/ls",
        "share=ghost",
        None,
        Some(bob.clone()),
        &[],
    ));
    assert_eq!(resp.status, 404);

    // Nobody with no accessible shares among multiple -> 404 share required.
    let resp = app.handle_ls(&req(
        "GET",
        "/api/filebrowser/ls",
        "",
        None,
        Some(dave.clone()),
        &[],
    ));
    assert_eq!(resp.status, 404);
    assert!(String::from_utf8_lossy(&resp.body).contains("share parameter required"));

    // Single-share store fallback when accessible is empty for the user.
    let single_raw = format!(
        "[[shares]]\nid = \"s1\"\nname = \"Only\"\npath = {:?}\nowner = \"owner\"\n",
        fx.share_a.to_string_lossy()
    );
    let single_cfg = FrameworkConfig::from_toml(&single_raw).unwrap();
    let single_app = make_app(&fx.root_inner, single_cfg);
    // resolve picks the only share, then root-level access check denies dave.
    let resp = single_app.handle_ls(&req(
        "GET",
        "/api/filebrowser/ls",
        "",
        None,
        Some(dave.clone()),
        &[],
    ));
    assert_eq!(resp.status, 403);
}

#[test]
fn share_scope_resolution_without_legacy_root_branch() {
    let fx = scope_fixture();
    let bob = user_ctx("bob", &["user"]);

    // Selection is ACL based (no legacy inner-root matching).
    let cfg2 = FrameworkConfig::from_toml(&fx.raw).unwrap();
    let by_root_app = make_app(&fx.share_a, cfg2);
    let resp = by_root_app.handle_ls(&req(
        "GET",
        "/api/filebrowser/ls",
        "",
        None,
        Some(bob),
        &[],
    ));
    assert_eq!(resp.status, 200);
    let entries = body_json(&resp)["entries"].as_array().unwrap().clone();
    assert_eq!(entries[0]["name"], "fa.txt");
}
