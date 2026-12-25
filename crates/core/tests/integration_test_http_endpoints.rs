use bytehive_core::app::{App, AppContext, AppManifest};
use bytehive_core::error::CoreError;
use bytehive_core::http::{ApiServerHandle, HttpRequest, HttpResponse};
use bytehive_core::users::{ApiKey, Group, UserEntry, UserStore};
use bytehive_core::{
    ApiServer, AppRegistry, FrameworkConfig, MessageBus, ShareDef, ShareStore,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ───────────────────────────────────────────────────────────────────────────
// Harness
// ───────────────────────────────────────────────────────────────────────────

struct Harness {
    base: String,
    handle: Option<ApiServerHandle>,
    bus: Arc<MessageBus>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown();
        }
    }
}

impl Harness {
    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }
}

fn start_harness(
    users: Arc<UserStore>,
    config_dir: &Path,
    configure: impl FnOnce(&Arc<AppRegistry>),
) -> Harness {
    start_harness_with_config(
        users,
        config_dir,
        Arc::new(FrameworkConfig::default()),
        configure,
    )
}

fn start_harness_with_config(
    users: Arc<UserStore>,
    config_dir: &Path,
    config: Arc<FrameworkConfig>,
    configure: impl FnOnce(&Arc<AppRegistry>),
) -> Harness {
    let bus = MessageBus::new();
    let shares = ShareStore::from_config(&config, None);
    let registry = AppRegistry::new(
        bus.clone(),
        config,
        users.clone(),
        config_dir.join("config.toml"),
        shares.clone(),
    );
    configure(&registry);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = ApiServer::new(
        addr.clone(),
        registry.clone(),
        bus.clone(),
        users.clone(),
        shares,
    );
    let handle = server.start_with_listener_shutdown(listener).unwrap();

    Harness {
        base: format!("http://{addr}"),
        handle: Some(handle),
        bus,
    }
}

fn admin_users_with_token() -> Arc<UserStore> {
    let users = UserStore::new(vec![], vec![], vec![], None, String::new());
    users.complete_setup("adminpass123").unwrap();
    users
}

fn admin_users() -> Arc<UserStore> {
    let users = UserStore::empty();
    users.complete_setup("adminpass123").unwrap();
    users
}

async fn login(
    client: &reqwest::Client,
    h: &Harness,
    username: &str,
    password: &str,
) -> (String, String) {
    let resp = client
        .post(h.url("/api/auth/login"))
        .json(&json!({"username": username, "password": password}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "login failed for {username}");
    let cookie = resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let token = cookie
        .strip_prefix("cc_session=")
        .expect("cookie should carry cc_session")
        .to_string();
    (cookie, token)
}

async fn body_json(resp: reqwest::Response) -> Value {
    resp.json().await.unwrap()
}

// ───────────────────────────────────────────────────────────────────────────
// Mock app used for proxy/share/lifecycle tests
// ───────────────────────────────────────────────────────────────────────────

struct EchoApp {
    name: &'static str,
    http_prefix: &'static str,
    ui_prefix: &'static str,
    fail_start: AtomicBool,
    start_count: AtomicUsize,
    stop_count: AtomicUsize,
}

impl EchoApp {
    fn new(name: &'static str, http_prefix: &'static str, ui_prefix: &'static str) -> Arc<Self> {
        Arc::new(Self {
            name,
            http_prefix,
            ui_prefix,
            fail_start: AtomicBool::new(false),
            start_count: AtomicUsize::new(0),
            stop_count: AtomicUsize::new(0),
        })
    }
}

impl App for EchoApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: self.name,
            version: "1.0",
            description: "echo test app",
            http_prefix: Some(self.http_prefix),
            ui_prefix: Some(self.ui_prefix),
            nav_label: "Echo",
            nav_icon: "E",
            show_in_nav: true,
            subscriptions: &[],
            publishes: &[],
        }
    }

    fn start(&self, _ctx: AppContext) -> Result<(), CoreError> {
        self.start_count.fetch_add(1, Ordering::SeqCst);
        if self.fail_start.load(Ordering::SeqCst) {
            return Err(CoreError::App("intentional start failure".into()));
        }
        Ok(())
    }

    fn stop(&self) {
        self.stop_count.fetch_add(1, Ordering::SeqCst);
    }

    fn handle_http(&self, req: &HttpRequest) -> Option<HttpResponse> {
        if req.path.contains("panic") {
            panic!("intentional handler panic");
        }
        Some(HttpResponse::ok_json(json!({
            "app": self.name,
            "method": req.method,
            "path": req.path,
            "query": req.query,
            "body_len": req.body.len(),
            "auth_user": req.auth.as_ref().map(|a| a.username.clone()),
            "auth_method": req.auth.as_ref().map(|a| format!("{:?}", a.method)),
            "user_header": req.headers.get("x-bytehive-user"),
            "role_header": req.headers.get("x-bytehive-role"),
        })))
    }
}

// ───────────────────────────────────────────────────────────────────────────
// Tests
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn setup_flow_pages_icons_and_static_files() {
    let tmp = tempfile::tempdir().unwrap();

    let users = UserStore::empty();
    let h = start_harness(users.clone(), tmp.path(), |_| {});
    let c = h.client();

    // Before setup everything funnels to /setup.
    let r = c.get(h.url("/")).send().await.unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "/setup");

    let r = c.get(h.url("/setup")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let html = r.text().await.unwrap();
    assert!(html.to_lowercase().contains("<html"));

    for path in ["/admin", "/api/core/status", "/api/auth/me", "/apps/mock/x"] {
        let r = c.get(h.url(path)).send().await.unwrap();
        assert_eq!(r.status(), 302, "path {path}");
        assert_eq!(r.headers()["location"], "/setup", "path {path}");
    }

    // Setup password validation failure.
    let r = c
        .post(h.url("/api/auth/setup"))
        .json(&json!({"password": "short"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(body_json(r).await["ok"], false);
    assert!(users.needs_setup());

    // Successful setup auto-logs-in as admin.
    let r = c
        .post(h.url("/api/auth/setup"))
        .json(&json!({"password": "longenough"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers().contains_key("set-cookie"));
    let body = body_json(r).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["user"]["username"], "admin");
    assert!(body["user"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g == "admin"));

    // Second setup attempt is forbidden.
    let r = c
        .post(h.url("/api/auth/setup"))
        .json(&json!({"password": "longenough2"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(body_json(r).await["ok"], false);

    // /setup now redirects to portal; portal renders HTML.
    let r = c.get(h.url("/setup")).send().await.unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "/");
    let r = c.get(h.url("/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let portal = r.text().await.unwrap();
    assert!(portal.to_lowercase().contains("<html"));

    // Icon routes.
    for (path, ct) in [
        ("/bytehive-icon.svg", "image/svg+xml"),
        ("/bytehive-logo-full.svg", "image/svg+xml"),
        ("/bytehive_icon_32x32.png", "image/png"),
        ("/bytehive_icon_64x64.png", "image/png"),
    ] {
        let r = c.get(h.url(path)).send().await.unwrap();
        assert_eq!(r.status(), 200, "path {path}");
        assert_eq!(r.headers()["content-type"], ct, "path {path}");
        assert!(!r.bytes().await.unwrap().is_empty());
    }

    // The old /web static route has been removed entirely.
    let r = c.get(h.url("/web/hello.txt")).send().await.unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn static_web_route_is_gone_even_if_legacy_web_root_is_configured() {
    let tmp = tempfile::tempdir().unwrap();
    let web_root = tmp.path().join("web");
    std::fs::create_dir_all(&web_root).unwrap();
    std::fs::write(web_root.join("hello.txt"), b"hi there").unwrap();
    let config = Arc::new(FrameworkConfig::from_toml(&format!(
        "[framework]\nhttp_addr = \"127.0.0.1:0\"\nweb_root = {:?}\n",
        web_root.to_string_lossy()
    ))
    .unwrap());
    let h = start_harness_with_config(UserStore::empty(), tmp.path(), config, |_| {});
    let c = h.client();
    let r = c.get(h.url("/web/hello.txt")).send().await.unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn middleware_me_logout_and_role_injection() {
    let tmp = tempfile::tempdir().unwrap();
    let users = admin_users_with_token();
    users
        .add_user(UserEntry {
            username: "bob".into(),
            password_hash: UserStore::hash_password("bobpass123"),
            display_name: "Bob".into(),
            id: String::new(),
        })
        .unwrap();
    users.add_member_to_group("user", "bob").unwrap();
    users
        .add_user(UserEntry {
            username: "ro".into(),
            password_hash: UserStore::hash_password("ropass123"),
            display_name: "Read Only".into(),
            id: String::new(),
        })
        .unwrap();

    let echo = EchoApp::new("mock", "/api/mock", "/apps/mock");
    let h = start_harness(users.clone(), tmp.path(), |reg| {
        reg.register(echo.clone()).unwrap();
    });
    let c = h.client();

    // Unauthenticated admin-page / API rejections. axum strips the nest
    // prefix before nested middleware runs, so the special-case "/admin"
    // redirect branch is not reachable through the nested router.
    let r = c.get(h.url("/admin")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = c.get(h.url("/admin/")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let r = c.get(h.url("/api/core/status")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(body_json(r).await["error"], "authentication required");
    // Nested /apps proxy loses its prefix in req.uri() so it yields 401.
    let r = c.get(h.url("/apps/mock/hello")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = c.get(h.url("/api/mock/hello")).send().await.unwrap();
    assert_eq!(r.status(), 401);

    let (admin_cookie, admin_token) = login(&c, &h, "admin", "adminpass123").await;
    let (bob_cookie, bob_token) = login(&c, &h, "bob", "bobpass123").await;
    let (ro_cookie, _) = login(&c, &h, "ro", "ropass123").await;

    // Admin page and status with cookie.
    let r = c
        .get(h.url("/admin"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().to_lowercase().contains("<html"));

    let r = c
        .get(h.url("/api/core/status"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["status"], "ok");
    assert!(body["apps"].is_array());

    // Removed admin token/query-token auth: both are rejected now.
    let r = c
        .get(h.url("/api/core/status?token=admin-token-xyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = c
        .get(h.url("/api/core/status"))
        .header("Authorization", "Bearer admin-token-xyz")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Session token as bearer (triggers refresh via bearer fallback).
    let r = c
        .get(h.url("/api/core/status"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // Invalid cookie does not prevent valid bearer fallback.
    let r = c
        .get(h.url("/api/core/status"))
        .header("Cookie", "cc_session=bogus")
        .header("Authorization", format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // Non-admin user: forbidden on admin page and admin API.
    let r = c
        .get(h.url("/admin"))
        .header("Cookie", &bob_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let r = c
        .get(h.url("/api/core/status"))
        .header("Cookie", &bob_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(body_json(r).await["error"], "admin role required");

    // /me with cookie and bearer session token.
    let r = c
        .get(h.url("/api/auth/me"))
        .header("Cookie", &bob_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["user"]["username"], "bob");
    assert_eq!(body["user"]["groups"], json!(["user"]));
    let r = c
        .get(h.url("/api/auth/me"))
        .header("Authorization", format!("Bearer {bob_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_json(r).await["user"]["username"], "bob");

    // Proxy injection: role header differs per principal.
    let r = c
        .get(h.url("/api/mock/echo?x=1"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["path"], "/api/mock/echo");
    assert_eq!(body["query"], "x=1");
    assert_eq!(body["method"], "GET");
    assert_eq!(body["auth_user"], "admin");
    assert_eq!(body["user_header"], "admin");
    assert_eq!(body["role_header"], "admin");

    let r = c
        .get(h.url("/api/mock/echo"))
        .header("Cookie", &bob_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(body_json(r).await["role_header"], "user");

    let r = c
        .get(h.url("/api/mock/echo"))
        .header("Cookie", &ro_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["user_header"], "ro");
    assert_eq!(body["role_header"], "readonly");

    // POST body is forwarded.
    let r = c
        .post(h.url("/api/mock/upload"))
        .header("Cookie", &admin_cookie)
        .body("abcde")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["method"], "POST");
    assert_eq!(body["body_len"], 5);

    // UI prefix route also proxies.
    let r = c
        .get(h.url("/apps/mock/ui"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_json(r).await["path"], "/apps/mock/ui");

    // Logout with cookie, then session is rejected.
    let r = c
        .post(h.url("/api/auth/logout"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_json(r).await["ok"], true);
    let r = c
        .get(h.url("/api/auth/me"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Logout authenticated via bearer has no cookie header to clear.
    let r = c
        .post(h.url("/api/auth/logout"))
        .header("Authorization", format!("Bearer {bob_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_json(r).await["ok"], true);
}

#[tokio::test]
async fn admin_users_groups_apikeys_crud_and_export() {
    let tmp = tempfile::tempdir().unwrap();
    let users = admin_users();
    let h = start_harness(users.clone(), tmp.path(), |_| {});
    let c = h.client();
    let (admin_cookie, _) = login(&c, &h, "admin", "adminpass123").await;

    // Users: list.
    let r = c
        .get(h.url("/api/core/users"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_json(r).await["users"][0]["username"], "admin");

    // Create default-group user.
    let r = c
        .post(h.url("/api/core/users"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"username": "alice", "password": "alicepass1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    // Duplicate -> conflict.
    let r = c
        .post(h.url("/api/core/users"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"username": "alice", "password": "alicepass1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);

    // Explicit groups incl. unknown group (warn, still succeeds).
    let r = c
        .post(h.url("/api/core/users"))
        .header("Cookie", &admin_cookie)
        .json(&json!({
            "username": "carol",
            "password": "carolpass1",
            "display_name": "Carol",
            "groups": ["admin", "missing-group"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let r = c
        .get(h.url("/api/core/users"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    let body = body_json(r).await;
    let list = body["users"].as_array().unwrap();
    let alice = list.iter().find(|u| u["username"] == "alice").unwrap();
    assert_eq!(alice["groups"], json!(["user"]));
    let carol = list.iter().find(|u| u["username"] == "carol").unwrap();
    assert_eq!(carol["display_name"], "Carol");
    assert!(carol["groups"].as_array().unwrap().iter().any(|g| g == "admin"));

    // Update display_name + password.
    let r = c
        .put(h.url("/api/core/users/alice"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"display_name": "Alice A", "password": "newalicepass"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    // Old password fails, new one works.
    let r = c
        .post(h.url("/api/auth/login"))
        .json(&json!({"username": "alice", "password": "alicepass1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    login(&c, &h, "alice", "newalicepass").await;
    // Missing user update/delete.
    let r = c
        .put(h.url("/api/core/users/nobody"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"display_name": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .delete(h.url("/api/core/users/nobody"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .delete(h.url("/api/core/users/alice"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(!users.list_users().iter().any(|u| u.username == "alice"));

    // Groups CRUD.
    let r = c
        .get(h.url("/api/core/groups"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(body_json(r).await["groups"].is_array());

    let r = c
        .post(h.url("/api/core/groups"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"name": "team", "description": "Team", "members": ["admin"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = c
        .post(h.url("/api/core/groups"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"name": "team"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);

    let r = c
        .post(h.url("/api/core/groups/team/members/carol"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = c
        .post(h.url("/api/core/groups/nope/members/carol"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .delete(h.url("/api/core/groups/team/members/carol"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = c
        .delete(h.url("/api/core/groups/nope/members/carol"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .delete(h.url("/api/core/groups/nope"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .delete(h.url("/api/core/groups/team"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // API keys.
    let r = c
        .post(h.url("/api/core/apikeys"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"name": "bad", "as_user": "  "}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let r = c
        .post(h.url("/api/core/apikeys"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"name": "k_exp", "as_user": "admin", "expires_ms": 9_999_999_999_999u64}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    let key = body["key"].as_str().unwrap().to_string();
    assert!(!key.is_empty());
    let r = c
        .post(h.url("/api/core/apikeys"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"name": "k_exp", "as_user": "admin"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);
    let r = c
        .post(h.url("/api/core/apikeys"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"name": "k_noexp", "as_user": "ghost"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let key_noexp = body_json(r).await["key"].as_str().unwrap().to_string();

    let r = c
        .get(h.url("/api/core/apikeys"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let list = body_json(r).await;
    assert_eq!(list["api_keys"].as_array().unwrap().len(), 2);

    // API key inherits its as_user's group memberships (admin key can call an
    // admin endpoint, unknown-user key cannot).
    let r = c
        .get(h.url("/api/core/status"))
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = c
        .get(h.url("/api/core/status"))
        .header("Authorization", format!("Bearer {key_noexp}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let r = c
        .delete(h.url("/api/core/apikeys/k_exp"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = c
        .delete(h.url("/api/core/apikeys/k_exp"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    // Export config (with users, groups and api keys incl. optional expiry).
    let r = c
        .get(h.url("/api/core/config/export"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().contains("text/plain"));
    let out = r.text().await.unwrap();
    assert!(out.contains("[[users]]"), "{out}");
    assert!(out.contains("username = \"admin\""), "{out}");
    assert!(out.contains("[[groups]]"), "{out}");
    assert!(out.contains("[[api_keys]]"), "{out}");
    assert!(out.contains("name = \"k_noexp\""), "{out}");
    assert!(out.contains("as_user = \"ghost\""), "{out}");
    assert!(out.contains("key value omitted for security"), "{out}");
    let _: toml::Value = toml::from_str(&out).expect("export is valid TOML");
}

#[tokio::test]
async fn export_config_with_invalid_raw_snapshot_and_expiring_key() {
    let tmp = tempfile::tempdir().unwrap();
    let users = UserStore::new(
        vec![UserEntry {
            username: "admin".into(),
            password_hash: UserStore::hash_password("adminpass123"),
            display_name: "Admin".into(),
            id: String::new(),
        }],
        vec![],
        vec![],
        None,
        "{ this is not valid toml".to_string(),
    );
    users.add_member_to_group("admin", "admin").unwrap();
    users
        .create_api_key("expiring", "admin", Some(9_999_999_999_999))
        .unwrap();
    let h = start_harness(users, tmp.path(), |_| {});
    let c = h.client();
    let (cookie, _) = login(&c, &h, "admin", "adminpass123").await;
    let r = c
        .get(h.url("/api/core/config/export"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let out = r.text().await.unwrap();
    assert!(out.contains("[[api_keys]]"), "{out}");
    assert!(out.contains("expires_ms = 9999999999999"), "{out}");
    assert!(out.contains("\"expiring\""), "{out}");
    assert!(!out.contains("[spaces]"), "{out}");
}

#[tokio::test]
async fn list_shares_endpoint_returns_configured_shares_for_admin() {
    let tmp = tempfile::tempdir().unwrap();
    let users = admin_users();
    let config = Arc::new(FrameworkConfig {
        shares: vec![
            ShareDef {
                id: "s1".into(),
                name: "Docs".into(),
                path: "/srv/data/docs".into(),
                owner: "admin".into(),
            },
            ShareDef {
                id: "s2".into(),
                name: "Photos".into(),
                path: "/srv/data/photos".into(),
                owner: "alice".into(),
            },
        ],
        ..FrameworkConfig::default()
    });
    let h = start_harness_with_config(users, tmp.path(), config, |_| {});
    let c = h.client();

    // Unauthenticated requests are rejected by the admin middleware.
    let r = c.get(h.url("/api/core/shares")).send().await.unwrap();
    assert_eq!(r.status(), 401);

    let (cookie, _) = login(&c, &h, "admin", "adminpass123").await;
    let r = c
        .get(h.url("/api/core/shares"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    let shares = body["shares"].as_array().expect("shares array");
    assert_eq!(shares.len(), 2);
    assert_eq!(shares[0]["id"], "s1");
    assert_eq!(shares[0]["name"], "Docs");
    assert_eq!(shares[0]["path"], "/srv/data/docs");
    assert_eq!(shares[0]["owner"], "admin");
    assert_eq!(shares[1]["name"], "Photos");
}

#[tokio::test]
async fn list_share_folders_endpoint_lists_nested_dirs_safely_for_admin() {
    let tmp = tempfile::tempdir().unwrap();
    let share_root = tmp.path().join("share");
    std::fs::create_dir_all(share_root.join("Notes/Archive")).unwrap();
    std::fs::create_dir_all(share_root.join(".bh_filesync")).unwrap();
    std::fs::write(share_root.join("Notes/readme.md"), b"hi").unwrap();
    // Symlink pointing at an outside directory must never be followed.
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(outside.path().join("Secret")).unwrap();
    std::os::unix::fs::symlink(outside.path(), share_root.join("Linked")).unwrap();
    // Non-UTF-8 directory name is skipped.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let bad = std::ffi::OsString::from_vec(b"bad\xff".to_vec());
        std::fs::create_dir_all(share_root.join(bad)).unwrap();
    }

    let users = admin_users();
    let config = Arc::new(FrameworkConfig {
        shares: vec![ShareDef {
            id: "s1".into(),
            name: "Docs".into(),
            path: share_root.to_string_lossy().into_owned(),
            owner: "admin".into(),
        }],
        ..FrameworkConfig::default()
    });
    let h = start_harness_with_config(users, tmp.path(), config, |_| {});
    let c = h.client();

    // Unauthenticated -> 401.
    let r = c
        .get(h.url("/api/core/shares/s1/folders"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    let (admin_cookie, _) = login(&c, &h, "admin", "adminpass123").await;

    // Admin -> 200 with sorted nested folders only (no root/file/symlink/bh).
    let r = c
        .get(h.url("/api/core/shares/s1/folders"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["share_id"], "s1");
    assert_eq!(body["name"], "Docs");
    assert_eq!(
        body["folders"],
        json!([
            {"name": "Notes", "path": "Notes"},
            {"name": "Archive", "path": "Notes/Archive"}
        ])
    );

    // Resolve fallback by share name works too.
    let r = c
        .get(h.url("/api/core/shares/Docs/folders"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_json(r).await["share_id"], "s1");

    // Unknown share -> 404 JSON error.
    let r = c
        .get(h.url("/api/core/shares/missing/folders"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(body_json(r).await, json!({"error": "share not found"}));

    // Regular (non-admin) user -> 403.
    let r = c
        .post(h.url("/api/core/users"))
        .header("Cookie", &admin_cookie)
        .json(&json!({"username": "bob", "password": "bobpass123"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (bob_cookie, _) = login(&c, &h, "bob", "bobpass123").await;
    let r = c
        .get(h.url("/api/core/shares/s1/folders"))
        .header("Cookie", &bob_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
}

#[tokio::test]
async fn app_lifecycle_handlers_and_share_and_panic_dispatch() {
    let tmp = tempfile::tempdir().unwrap();
    let users = admin_users();
    let mock = EchoApp::new("mock", "/api/mock", "/apps/mock");
    let fb = EchoApp::new("fb", "/api/filebrowser", "/apps/fb");
    let h = start_harness(users, tmp.path(), |reg| {
        reg.register(mock.clone()).unwrap();
        reg.register(fb.clone()).unwrap();
    });
    let c = h.client();
    let (cookie, _) = login(&c, &h, "admin", "adminpass123").await;

    // List and info.
    let r = c
        .get(h.url("/api/core/apps"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let apps = body_json(r).await;
    assert_eq!(apps["apps"].as_array().unwrap().len(), 2);

    let r = c
        .get(h.url("/api/core/apps/mock"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let info = body_json(r).await;
    assert_eq!(info["name"], "mock");
    assert_eq!(info["status"], "running");

    let r = c
        .get(h.url("/api/core/apps/nope"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    // Config update: valid, invalid TOML, missing app.
    let r = c
        .put(h.url("/api/core/apps/mock/config"))
        .header("Cookie", &cookie)
        .json(&json!({"toml": "hello = \"world\""}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_json(r).await["ok"], true);
    let r = c
        .put(h.url("/api/core/apps/mock/config"))
        .header("Cookie", &cookie)
        .json(&json!({"toml": "broken = ["}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let r = c
        .put(h.url("/api/core/apps/nope/config"))
        .header("Cookie", &cookie)
        .json(&json!({"toml": "a = 1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // Stop/start/restart lifecycle.
    let r = c
        .post(h.url("/api/core/apps/mock/stop"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_json(r).await["ok"], true);
    let r = c
        .get(h.url("/api/core/apps/mock"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(body_json(r).await["status"], "stopped");
    // Stopped app is skipped during dispatch.
    let r = c
        .get(h.url("/api/mock/hello"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    // Stop is idempotent.
    let r = c
        .post(h.url("/api/core/apps/mock/stop"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let r = c
        .post(h.url("/api/core/apps/mock/start"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = c
        .post(h.url("/api/core/apps/mock/start"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // Failed start surfaces as 500 and status failed; then recovers.
    mock.fail_start.store(true, Ordering::SeqCst);
    c.post(h.url("/api/core/apps/mock/stop"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    let r = c
        .post(h.url("/api/core/apps/mock/start"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    let r = c
        .get(h.url("/api/core/apps/mock"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(body_json(r).await["status"], "failed");
    mock.fail_start.store(false, Ordering::SeqCst);
    let r = c
        .post(h.url("/api/core/apps/mock/start"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let r = c
        .post(h.url("/api/core/apps/mock/restart"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(mock.stop_count.load(Ordering::SeqCst) >= 1);
    assert!(mock.start_count.load(Ordering::SeqCst) >= 3);

    // Missing app lifecycle actions return 500.
    for action in ["stop", "start", "restart"] {
        let r = c
            .post(h.url(&format!("/api/core/apps/nope/{action}")))
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 500, "action {action}");
    }

    // Panic inside app handler is caught by spawn_blocking wrapper.
    let r = c
        .get(h.url("/api/mock/panic"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    assert_eq!(body_json(r).await["error"], "handler panicked");

    // Share route dispatches with rewritten path and no auth context.
    for (method, expected_body) in [(reqwest::Method::GET, 0), (reqwest::Method::POST, 2)] {
        let mut req = c
            .request(method, h.url("/s/tok123"))
            .header("Cookie", &cookie);
        if expected_body == 2 {
            req = req.body("xy");
        }
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), 200);
        let body = body_json(r).await;
        assert_eq!(body["path"], "/api/filebrowser/s/tok123");
        assert_eq!(body["app"], "fb");
        assert!(body["auth_user"].is_null());
        assert_eq!(body["body_len"], expected_body);
    }
}

#[tokio::test]
async fn me_settings_get_patch_and_events_sse() {
    let tmp = tempfile::tempdir().unwrap();
    let users = admin_users();
    let h = start_harness(users, tmp.path(), |_| {});
    let c = h.client();
    let (cookie, _) = login(&c, &h, "admin", "adminpass123").await;

    // Default settings.
    let r = c
        .get(h.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["settings"]["theme"], "dark");

    // Corrupt settings file -> Io error -> 500.
    let users_dir = tmp.path().join("users");
    std::fs::create_dir_all(&users_dir).unwrap();
    let settings_file = users_dir.join("admin.toml");
    std::fs::write(&settings_file, b"theme = [not valid").unwrap();
    let r = c
        .get(h.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    std::fs::remove_file(&settings_file).unwrap();

    // Valid patch and read-back.
    let r = c
        .patch(h.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .json(&json!({
            "theme": "light",
            "language": "fr",
            "files_view": "list",
            "notes_default_share": "docs",
            "notes_default_folder": "folder"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = body_json(r).await;
    assert_eq!(body["settings"]["theme"], "light");
    assert_eq!(body["settings"]["language"], "fr");
    assert_eq!(body["settings"]["files_view"], "list");
    assert_eq!(body["settings"]["notes_default_share"], "docs");
    assert_eq!(body["settings"]["notes_default_folder"], "folder");

    let r = c
        .get(h.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(body_json(r).await["settings"]["theme"], "light");

    // Invalid JSON body.
    let r = c
        .patch(h.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .header("Content-Type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    // Invalid values -> Invalid error -> 400.
    let r = c
        .patch(h.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .json(&json!({"theme": "blue"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    // Unknown field is rejected by serde.
    let r = c
        .patch(h.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .json(&json!({"nope": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // SSE events endpoint streams bus messages as data frames. reqwest's
    // streaming feature is not enabled in dev-dependencies, so talk HTTP/1.1
    // over a raw localhost socket.
    let addr = h.base.strip_prefix("http://").unwrap();
    let mut socket = std::net::TcpStream::connect(addr).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let request = format!(
        "GET /api/core/events HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nAccept: text/event-stream\r\n\r\n"
    );
    socket.write_all(request.as_bytes()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let mut read_until = |pred: &dyn Fn(&[u8]) -> bool, buf: &mut Vec<u8>| loop {
        if pred(buf) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out; got {:?}", String::from_utf8_lossy(buf));
        match socket.read(&mut tmp) {
            Ok(0) => panic!("connection closed early; got {:?}", String::from_utf8_lossy(buf)),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => panic!("read error: {e}"),
        }
    };

    // Wait for response headers so the handler has subscribed to the bus.
    read_until(&|b| b.windows(4).any(|w| w == b"\r\n\r\n"), &mut buf);
    let head = String::from_utf8_lossy(&buf).to_string();
    assert!(head.contains("200 OK"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("text/event-stream"),
        "{head}"
    );

    h.bus
        .publish("cover-test", "coverage.event", json!({"hello": "world"}));
    read_until(
        &|b| String::from_utf8_lossy(b).contains("coverage.event"),
        &mut buf,
    );
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("\"source\":\"cover-test\""), "{text}");
    assert!(text.contains("\"hello\":\"world\""), "{text}");
}


struct StreamTestApp {
    file_path: std::path::PathBuf,
    file_len: u64,
}

impl App for StreamTestApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: "streamtest",
            version: "1.0",
            description: "streaming test app",
            http_prefix: Some("/api/streamtest"),
            ui_prefix: None,
            nav_label: "Stream",
            nav_icon: "S",
            show_in_nav: false,
            subscriptions: &[],
            publishes: &[],
        }
    }

    fn start(&self, _ctx: AppContext) -> Result<(), CoreError> {
        Ok(())
    }

    fn stop(&self) {}

    fn handle_http(&self, req: &HttpRequest) -> Option<HttpResponse> {
        use std::io::{Seek, SeekFrom};
        match req.path.as_str() {
            "/api/streamtest/file" => {
                let file = std::fs::File::open(&self.file_path).ok()?;
                let headers = std::collections::HashMap::from([(
                    "x-stream-test".to_string(),
                    "yes".to_string(),
                )]);
                Some(HttpResponse::streaming_file(
                    200,
                    "application/octet-stream",
                    headers,
                    file,
                    Some(self.file_len),
                ))
            }
            "/api/streamtest/partial" => {
                let mut file = std::fs::File::open(&self.file_path).ok()?;
                file.seek(SeekFrom::Start(4)).ok()?;
                Some(HttpResponse::streaming_file(
                    206,
                    "application/octet-stream",
                    std::collections::HashMap::new(),
                    file,
                    Some(6),
                ))
            }
            "/api/streamtest/badheader" => {
                let file = std::fs::File::open(&self.file_path).ok()?;
                let mut headers = std::collections::HashMap::new();
                headers.insert("x-bad".to_string(), "bad\nheader".to_string());
                Some(HttpResponse::streaming_file(
                    200,
                    "application/octet-stream",
                    headers,
                    file,
                    Some(0),
                ))
            }
            _ => Some(HttpResponse::raw(
                200,
                "text/plain",
                std::collections::HashMap::new(),
                b"raw-body".to_vec(),
            )),
        }
    }
}

#[tokio::test]
async fn streaming_http_response_over_real_server() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("stream.bin");
    let content: Vec<u8> = (0..(150 * 1024 + 17)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &content).unwrap();
    let len = content.len() as u64;

    let users = admin_users();
    let h = start_harness(users, tmp.path(), |reg| {
        reg.register(Arc::new(StreamTestApp {
            file_path: path.clone(),
            file_len: len,
        }))
        .unwrap();
    });
    let c = h.client();
    let (cookie, _) = login(&c, &h, "admin", "adminpass123").await;

    let r = c
        .get(h.url("/api/streamtest/file"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-stream-test"], "yes");
    assert_eq!(r.headers()["content-type"], "application/octet-stream");
    assert_eq!(r.headers()["content-length"], len.to_string());
    assert_eq!(r.bytes().await.unwrap().as_ref(), content.as_slice());

    let r = c
        .get(h.url("/api/streamtest/partial"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.headers()["content-length"], "6");
    assert_eq!(r.bytes().await.unwrap().as_ref(), &content[4..10]);

    // Buffered raw responses still work.
    let r = c
        .get(h.url("/api/streamtest/raw"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "raw-body");

    // Invalid response header from an app becomes a logged 500, not empty 200.
    let r = c
        .get(h.url("/api/streamtest/badheader"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    let body: Value = r.json().await.unwrap();
    assert!(body["error"].as_str().is_some(), "{body}");
}

#[tokio::test]
async fn user_group_key_persist_failures_return_500_and_keep_validation_statuses() {
    let tmp = tempfile::tempdir().unwrap();
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let users = UserStore::new(
        vec![UserEntry {
            username: "admin".into(),
            password_hash: UserStore::hash_password("adminpass123"),
            display_name: "Administrator".into(),
            id: "admin-id".into(),
        }],
        vec![
            Group {
                name: "admin".into(),
                description: "admins".into(),
                members: vec!["admin".into()],
            },
            Group {
                name: "user".into(),
                description: "users".into(),
                members: vec![],
            },
            Group {
                name: "custom".into(),
                description: "custom".into(),
                members: vec!["admin".into()],
            },
        ],
        vec![ApiKey {
            name: "existing".into(),
            key: "existing-key".into(),
            as_user: "admin".into(),
            expires_ms: None,
            created_at: 1,
        }],
        Some(blocker.join("config.toml")),
        "[framework]\nhttp_addr = \"127.0.0.1:0\"\n".into(),
    );
    let h = start_harness(users.clone(), tmp.path(), |_| {});
    let c = h.client();
    let (cookie, _) = login(&c, &h, "admin", "adminpass123").await;

    async fn expect_status(
        resp: reqwest::Response,
        expected: u16,
        context: &str,
    ) -> Value {
        let status = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        assert_eq!(status, expected, "{context}: body={body}");
        body
    }

    // Create / update / delete user all fail to persist -> 500.
    let r = c
        .post(h.url("/api/core/users"))
        .header("Cookie", &cookie)
        .json(&json!({"username": "alice", "password": "alicepass123"}))
        .send()
        .await
        .unwrap();
    let body = expect_status(r, 500, "create user persist failure").await;
    assert!(
        body["error"].as_str().unwrap().contains("persist"),
        "{body}"
    );
    assert!(users.list_users().iter().all(|u| u.username != "alice"));

    let r = c
        .put(h.url("/api/core/users/admin"))
        .header("Cookie", &cookie)
        .json(&json!({"display_name": "Changed"}))
        .send()
        .await
        .unwrap();
    expect_status(r, 500, "update user persist failure").await;
    assert_eq!(users.list_users()[0].display_name, "Administrator");

    let r = c
        .delete(h.url("/api/core/users/admin"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    expect_status(r, 500, "delete user persist failure").await;
    assert!(users.list_users().iter().any(|u| u.username == "admin"));

    // Groups and membership mutations -> 500.
    let r = c
        .post(h.url("/api/core/groups"))
        .header("Cookie", &cookie)
        .json(&json!({"name": "team"}))
        .send()
        .await
        .unwrap();
    expect_status(r, 500, "create group persist failure").await;
    let r = c
        .delete(h.url("/api/core/groups/custom"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    expect_status(r, 500, "delete group persist failure").await;
    let r = c
        .post(h.url("/api/core/groups/custom/members/bob"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    expect_status(r, 500, "add member persist failure").await;
    let r = c
        .delete(h.url("/api/core/groups/custom/members/admin"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    expect_status(r, 500, "remove member persist failure").await;

    // API keys -> 500.
    let r = c
        .post(h.url("/api/core/apikeys"))
        .header("Cookie", &cookie)
        .json(&json!({"name": "newkey", "as_user": "admin"}))
        .send()
        .await
        .unwrap();
    expect_status(r, 500, "create key persist failure").await;
    let r = c
        .delete(h.url("/api/core/apikeys/existing"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    expect_status(r, 500, "revoke key persist failure").await;

    // Not-found/conflict statuses are unchanged.
    let r = c
        .put(h.url("/api/core/users/nobody"))
        .header("Cookie", &cookie)
        .json(&json!({"display_name": "x"}))
        .send()
        .await
        .unwrap();
    expect_status(r, 404, "missing user").await;
    let r = c
        .delete(h.url("/api/core/users/nobody"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    expect_status(r, 404, "delete missing user").await;
    let r = c
        .post(h.url("/api/core/users"))
        .header("Cookie", &cookie)
        .json(&json!({"username": "admin", "password": "x"}))
        .send()
        .await
        .unwrap();
    expect_status(r, 409, "duplicate user").await;
    let r = c
        .post(h.url("/api/core/groups"))
        .header("Cookie", &cookie)
        .json(&json!({"name": "admin"}))
        .send()
        .await
        .unwrap();
    expect_status(r, 409, "duplicate group").await;
    let r = c
        .post(h.url("/api/core/apikeys"))
        .header("Cookie", &cookie)
        .json(&json!({"name": "existing", "as_user": "admin"}))
        .send()
        .await
        .unwrap();
    expect_status(r, 409, "duplicate key").await;
}

#[tokio::test]
async fn setup_persist_failure_returns_500_and_leaves_setup_pending() {
    let tmp = tempfile::tempdir().unwrap();
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let users = UserStore::new(
        vec![],
        vec![],
        vec![],
        Some(blocker.join("config.toml")),
        "[framework]\nhttp_addr = \"127.0.0.1:0\"\n".into(),
    );
    let h = start_harness(users.clone(), tmp.path(), |_| {});
    let c = h.client();
    let r = c
        .post(h.url("/api/auth/setup"))
        .json(&json!({"password": "adminpass123"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    let body: Value = r.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap().contains("persist"),
        "{body}"
    );
    assert!(users.needs_setup());
    assert!(users.list_users().is_empty());
}
