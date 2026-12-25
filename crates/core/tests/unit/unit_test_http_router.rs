//! Full-router tests using `tower::ServiceExt::oneshot`.
//!
//! These exercise the real `build_router(state)` stack (CORS, nested routers,
//! auth/admin middleware, extractors, handlers, headers/cookies/redirects)
//! without binding a socket or spawning a server runtime.

use super::*;
use crate::app::{App, AppContext, AppManifest};
use crate::config::{FrameworkConfig, GrantDef, ShareDef};
use crate::error::CoreError;
use axum::http::{header, HeaderName, Method};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tower::ServiceExt;

// ───────────────────────────────────────────────────────────────────────────
// Helpers
// ───────────────────────────────────────────────────────────────────────────

fn router_with(
    tmp: &tempfile::TempDir,
    users: Arc<UserStore>,
    configure: impl FnOnce(&Arc<AppRegistry>),
) -> (Router, ApiState, Arc<MessageBus>, Arc<ShareStore>) {
    router_with_config(
        tmp,
        users,
        Arc::new(FrameworkConfig::default()),
        configure,
    )
}

fn router_with_config(
    tmp: &tempfile::TempDir,
    users: Arc<UserStore>,
    config: Arc<FrameworkConfig>,
    configure: impl FnOnce(&Arc<AppRegistry>),
) -> (Router, ApiState, Arc<MessageBus>, Arc<ShareStore>) {
    let bus = MessageBus::new();
    let config_path = tmp.path().join("config.toml");
    let shares = ShareStore::from_config(&config, Some(config_path.clone()));
    let registry = AppRegistry::new(
        bus.clone(),
        config,
        users.clone(),
        config_path,
        shares.clone(),
    );
    configure(&registry);
    let state = ApiState {
        registry,
        bus: bus.clone(),
        users,
        shares: shares.clone(),
        settings: SettingsStore::new(tmp.path()),
        login_limiter: Arc::new(crate::ratelimit::AttemptLimiter::new(
            crate::ratelimit::LOGIN_MAX_ATTEMPTS,
            crate::ratelimit::LOGIN_WINDOW_MS,
        )),
        login_ip_limiter: Arc::new(crate::ratelimit::AttemptLimiter::new(
            crate::ratelimit::LOGIN_IP_MAX_ATTEMPTS,
            crate::ratelimit::LOGIN_IP_WINDOW_MS,
        )),
    };
    let router = build_router(state.clone());
    (router, state, bus, shares)
}

fn admin_users() -> Arc<UserStore> {
    let users = UserStore::empty();
    users.complete_setup("adminpass123").unwrap();
    users
}

fn users_with_roles() -> Arc<UserStore> {
    let users = UserStore::new(
        vec![],
        vec![],
        vec![],
        None,
        String::new(),
    );
    users.complete_setup("adminpass123").unwrap();
    for (username, display_name, password) in
        [("bob", "Bob", "bobpass123"), ("ro", "Read Only", "ropass123")]
    {
        users
            .add_user(UserEntry {
                username: username.into(),
                display_name: display_name.into(),
                password_hash: UserStore::hash_password(password),
                id: String::new(),
            })
            .unwrap();
    }
    // bob has read/write via the default `user` group; ro has no groups.
    users.add_member_to_group("user", "bob").unwrap();
    users
}

fn request(method: Method, uri: &str) -> Request {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

fn json_request(method: Method, uri: &str, body: Value) -> Request {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn with_cookie(mut req: Request, cookie: &str) -> Request {
    req.headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    req
}

fn with_bearer(mut req: Request, token: &str) -> Request {
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    req
}

fn with_peer(mut req: Request, ip: &str) -> Request {
    let ip: std::net::IpAddr = ip.parse().expect("valid peer ip");
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        std::net::SocketAddr::new(ip, 12345),
    ));
    req
}

async fn send(router: &Router, req: Request) -> Response {
    router.clone().oneshot(req).await.expect("router call failed")
}

async fn response_bytes(resp: Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read response body")
        .to_vec()
}

async fn response_text(resp: Response) -> String {
    String::from_utf8_lossy(&response_bytes(resp).await).into_owned()
}

async fn response_json(resp: Response) -> Value {
    let bytes = response_bytes(resp).await;
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("expected JSON body, got {e}: {:?}", String::from_utf8_lossy(&bytes)))
}

fn header_str(resp: &Response, name: HeaderName) -> String {
    resp.headers()
        .get(&name)
        .unwrap_or_else(|| panic!("missing header {name}"))
        .to_str()
        .unwrap()
        .to_string()
}

async fn login(router: &Router, username: &str, password: &str) -> (String, String, Value) {
    let resp = send(
        router,
        json_request(
            Method::POST,
            "/api/auth/login",
            json!({"username": username, "password": password}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "login failed for {username}");
    let set_cookie = header_str(&resp, header::SET_COOKIE);
    let cookie = set_cookie.split(';').next().unwrap().to_string();
    let token = cookie
        .strip_prefix("cc_session=")
        .expect("cookie should carry cc_session")
        .to_string();
    let body = response_json(resp).await;
    (cookie, token, body)
}

struct EchoApp {
    name: &'static str,
    http_prefix: &'static str,
    ui_prefix: &'static str,
    fail_start: AtomicBool,
    start_count: AtomicUsize,
    stop_count: AtomicUsize,
    handle_count: AtomicUsize,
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
            handle_count: AtomicUsize::new(0),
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
        self.handle_count.fetch_add(1, Ordering::SeqCst);
        if req.path.contains("panic") {
            panic!("intentional handler panic");
        }
        if req.path.ends_with("/teapot") {
            return Some(HttpResponse {
                status: 418,
                content_type: "text/plain".into(),
                headers: HashMap::from([("x-echo-app".to_string(), self.name.to_string())]),
                body: b"short and stout".to_vec(),
                stream: None,
            });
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
            "client_ip": req.headers.get("x-bytehive-client-ip"),
        })))
    }
}

// ───────────────────────────────────────────────────────────────────────────
// CORS
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn cors_is_same_origin_only_no_acao_headers() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});

    let preflight = Request::builder()
        .method(Method::OPTIONS)
        .uri("/api/auth/login")
        .header(header::ORIGIN, "https://example.test")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
        .body(Body::empty())
        .unwrap();
    let resp = send(&router, preflight).await;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_METHODS).is_none());
    assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_HEADERS).is_none());

    let actual = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header(header::ORIGIN, "https://example.test")
        .body(Body::empty())
        .unwrap();
    let resp = send(&router, actual).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
}

// ───────────────────────────────────────────────────────────────────────────
// Setup flow, portal/setup pages, redirects
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn setup_redirects_setup_flow_and_portal_pages() {
    let tmp = tempfile::tempdir().unwrap();
    let users = UserStore::empty();
    let (router, _state, _bus, _shares) = router_with(&tmp, users.clone(), |_| {});

    let resp = send(&router, request(Method::GET, "/")).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(header_str(&resp, header::LOCATION), "/setup");

    let resp = send(&router, request(Method::GET, "/setup")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = response_text(resp).await;
    assert!(html.to_ascii_lowercase().contains("<html"));

    for path in [
        "/admin",
        "/api/core/status",
        "/api/auth/me",
        "/apps/mock/x",
        "/api/mock/x",
    ] {
        let resp = send(&router, request(Method::GET, path)).await;
        assert_eq!(resp.status(), StatusCode::FOUND, "path {path}");
        assert_eq!(
            header_str(&resp, header::LOCATION),
            "/setup",
            "path {path}"
        );
    }

    // Weak password is rejected without completing setup.
    let resp = send(
        &router,
        json_request(
            Method::POST,
            "/api/auth/setup",
            json!({"password": "short"}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = response_json(resp).await;
    assert_eq!(body["ok"], false);
    assert!(
        body["error"].as_str().unwrap().contains("at least 8"),
        "{body}"
    );
    assert!(users.needs_setup());

    // Successful setup auto-logs-in as admin and emits a session cookie.
    let resp = send(
        &router,
        json_request(
            Method::POST,
            "/api/auth/setup",
            json!({"password": "longenough"}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = header_str(&resp, header::SET_COOKIE);
    assert!(set_cookie.starts_with("cc_session="), "{set_cookie}");
    for attr in ["Path=/", "HttpOnly", "SameSite=Lax", "Max-Age="] {
        assert!(
            set_cookie.contains(attr),
            "cookie missing {attr}: {set_cookie}"
        );
    }
    let body = response_json(resp).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["user"]["username"], "admin");
    assert!(
        body["user"]["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "admin"),
        "{body}"
    );

    // Second setup attempt is forbidden.
    let resp = send(
        &router,
        json_request(
            Method::POST,
            "/api/auth/setup",
            json!({"password": "longenough2"}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = response_json(resp).await;
    assert_eq!(body["ok"], false);
    assert!(
        body["error"].as_str().unwrap().contains("already been completed"),
        "{body}"
    );

    // /setup redirects to the portal once complete.
    let resp = send(&router, request(Method::GET, "/setup")).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(header_str(&resp, header::LOCATION), "/");

    let resp = send(&router, request(Method::GET, "/")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let portal = response_text(resp).await;
    assert!(portal.to_ascii_lowercase().contains("<html"));
}

// ───────────────────────────────────────────────────────────────────────────
// Auth middleware, login/logout/me, settings, error shapes
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn login_logout_me_settings_and_auth_error_shapes() {
    let tmp = tempfile::tempdir().unwrap();
    let users = users_with_roles();
    let (router, _state, _bus, _shares) = router_with(&tmp, users, |_| {});

    // Unauthenticated /me is rejected by auth_middleware.
    let resp = send(&router, request(Method::GET, "/api/auth/me")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(header_str(&resp, header::CONTENT_TYPE).split(';').next(), Some("application/json"));
    assert_eq!(
        response_json(resp).await,
        json!({"error": "authentication required"})
    );

    // Malformed JSON and missing fields are rejected by the Json extractor.
    let malformed = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{ invalid json"))
        .unwrap();
    let resp = send(&router, malformed).await;
    assert!(
        resp.status() == StatusCode::BAD_REQUEST
            || resp.status() == StatusCode::UNPROCESSABLE_ENTITY,
        "malformed JSON should be rejected, got {}",
        resp.status()
    );
    assert!(!response_text(resp).await.is_empty());

    let resp = send(
        &router,
        json_request(
            Method::POST,
            "/api/auth/login",
            json!({"username": "admin"}),
        ),
    )
    .await;
    assert!(
        resp.status() == StatusCode::BAD_REQUEST
            || resp.status() == StatusCode::UNPROCESSABLE_ENTITY,
        "missing password should be rejected, got {}",
        resp.status()
    );

    // Wrong password and unknown user both return the same 401 JSON shape.
    for (username, password) in [("admin", "wrongpassword"), ("ghost", "whatever123")] {
        let resp = send(
            &router,
            json_request(
                Method::POST,
                "/api/auth/login",
                json!({"username": username, "password": password}),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response_json(resp).await,
            json!({"ok": false, "error": "invalid username or password"})
        );
    }

    // Valid login sets an HttpOnly session cookie and returns user info.
    let (admin_cookie, _admin_token, admin_body) =
        login(&router, "admin", "adminpass123").await;
    assert_eq!(admin_body["ok"], true);
    assert_eq!(admin_body["user"]["username"], "admin");
    assert_eq!(admin_body["user"]["display_name"], "Administrator");
    assert!(admin_body["user"]["groups"].is_array());

    let (bob_cookie, bob_token, bob_body) = login(&router, "bob", "bobpass123").await;
    assert_eq!(bob_body["user"]["username"], "bob");
    assert_eq!(bob_body["user"]["display_name"], "Bob");
    assert_eq!(bob_body["user"]["groups"], json!(["user"]));

    // /me accepts cookie or session bearer; invalid credentials yield 401.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/auth/me"), &bob_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["user"]["username"], "bob");
    assert_eq!(body["user"]["groups"], json!(["user"]));

    let resp = send(
        &router,
        with_bearer(request(Method::GET, "/api/auth/me"), &bob_token),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["user"]["username"], "bob");

    for req in [
        with_cookie(request(Method::GET, "/api/auth/me"), "cc_session=bogus"),
        with_bearer(request(Method::GET, "/api/auth/me"), "bogus-token"),
    ] {
        let resp = send(&router, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response_json(resp).await,
            json!({"error": "authentication required"})
        );
    }

    // Settings: defaults, valid PATCH, invalid bodies/values/fields, IO error.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/auth/me/settings"), &bob_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["settings"]["theme"], "dark");
    assert_eq!(body["settings"]["language"], "en");
    assert_eq!(body["settings"]["files_view"], "grid");

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::PATCH,
                "/api/auth/me/settings",
                json!({
                    "theme": "light",
                    "language": "fr",
                    "files_view": "list",
                    "notes_default_share": "docs",
                    "notes_default_folder": "folder"
                }),
            ),
            &bob_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["settings"]["theme"], "light");
    assert_eq!(body["settings"]["language"], "fr");
    assert_eq!(body["settings"]["files_view"], "list");
    assert_eq!(body["settings"]["notes_default_share"], "docs");
    assert_eq!(body["settings"]["notes_default_folder"], "folder");

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/auth/me/settings"), &bob_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["settings"]["theme"], "light");

    let malformed_patch = Request::builder()
        .method(Method::PATCH)
        .uri("/api/auth/me/settings")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let resp = send(&router, with_cookie(malformed_patch, &bob_cookie)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(response_json(resp).await["error"]
        .as_str()
        .unwrap()
        .contains("invalid settings JSON"));

    for bad in [json!({"theme": "blue"}), json!({"nope": true})] {
        let resp = send(
            &router,
            with_cookie(
                json_request(Method::PATCH, "/api/auth/me/settings", bad),
                &bob_cookie,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    let users_dir = tmp.path().join("users");
    std::fs::create_dir_all(&users_dir).unwrap();
    let settings_file = users_dir.join("bob.toml");
    std::fs::write(&settings_file, b"theme = [not valid").unwrap();
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/auth/me/settings"), &bob_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response_json(resp).await["error"].is_string());
    std::fs::remove_file(&settings_file).unwrap();

    // Logout clears the cookie and invalidates the session server-side.
    let resp = send(
        &router,
        with_cookie(request(Method::POST, "/api/auth/logout"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let clear_cookie = header_str(&resp, header::SET_COOKIE);
    assert!(clear_cookie.contains("cc_session=;"), "{clear_cookie}");
    assert!(clear_cookie.contains("Max-Age=0"), "{clear_cookie}");
    assert_eq!(response_json(resp).await, json!({"ok": true}));

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/auth/me"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Logout via bearer still succeeds (clears any cookie header if present).
    let resp = send(
        &router,
        with_bearer(request(Method::POST, "/api/auth/logout"), &bob_token),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await, json!({"ok": true}));
}

// ───────────────────────────────────────────────────────────────────────────
// Admin middleware: 401/403 JSON shapes and admin access
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn admin_middleware_unauthorized_forbidden_and_admin_access() {
    let tmp = tempfile::tempdir().unwrap();
    let users = users_with_roles();
    let (router, _state, _bus, _shares) = router_with(&tmp, users, |_| {});

    // Unauthenticated: nested admin routes see "/" (prefix stripped), so
    // /admin yields 401 JSON; the "/admin/" variant is not matched (404).
    let resp = send(&router, request(Method::GET, "/api/core/status")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(resp).await,
        json!({"error": "authentication required"})
    );
    let resp = send(&router, request(Method::GET, "/admin")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(resp).await,
        json!({"error": "authentication required"})
    );
    let resp = send(&router, request(Method::GET, "/admin/")).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Non-admin user: 403 JSON on both admin API and admin page.
    let (bob_cookie, _bob_token, _) = login(&router, "bob", "bobpass123").await;
    for path in ["/api/core/status", "/admin"] {
        let resp = send(
            &router,
            with_cookie(request(Method::GET, path), &bob_cookie),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path {path}");
        assert_eq!(
            response_json(resp).await,
            json!({"error": "admin role required"})
        );
    }

    // Admin cookie sees the core status JSON and admin dashboard HTML.
    let (admin_cookie, admin_session, _) = login(&router, "admin", "adminpass123").await;
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/status"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["status"], "ok");
    assert_eq!(body["framework"], env!("CARGO_PKG_VERSION"));
    assert!(body["apps"].is_array());

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/admin"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(response_text(resp).await.to_ascii_lowercase().contains("<html"));

    // Removed static admin token and query-token auth are rejected; a
    // session token works as bearer, and invalid cookies fall back to it.
    for req in [
        with_bearer(request(Method::GET, "/api/core/status"), "admin-token-xyz"),
        request(Method::GET, "/api/core/status?token=admin-token-xyz"),
    ] {
        let resp = send(&router, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    for req in [
        with_bearer(
            request(Method::GET, "/api/core/status"),
            &admin_session,
        ),
        with_cookie(
            with_bearer(request(Method::GET, "/api/core/status"), &admin_session),
            "cc_session=bogus",
        ),
    ] {
        let resp = send(&router, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

// ───────────────────────────────────────────────────────────────────────────
// Core admin routes: users, groups, API keys, config export
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn core_users_groups_apikeys_and_config_export_routes() {
    let tmp = tempfile::tempdir().unwrap();
    let users = admin_users();
    let (router, _state, _bus, _shares) = router_with(&tmp, users.clone(), |_| {});
    let (cookie, _, _) = login(&router, "admin", "adminpass123").await;

    // Users: list, create default-group user, conflict, explicit groups.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/users"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["users"][0]["username"], "admin");

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/users",
                json!({"username": "alice", "password": "alicepass1"}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["ok"], true);

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/users",
                json!({"username": "alice", "password": "alicepass1"}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert!(response_json(resp).await["error"]
        .as_str()
        .unwrap()
        .contains("already exists"));

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/users",
                json!({
                    "username": "carol",
                    "password": "carolpass1",
                    "display_name": "Carol",
                    "groups": ["admin", "missing-group"]
                }),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/users"), &cookie),
    )
    .await;
    let body = response_json(resp).await;
    let list = body["users"].as_array().unwrap();
    let alice = list.iter().find(|u| u["username"] == "alice").unwrap();
    assert_eq!(alice["groups"], json!(["user"]));
    let carol = list.iter().find(|u| u["username"] == "carol").unwrap();
    assert_eq!(carol["display_name"], "Carol");
    assert!(carol["groups"].as_array().unwrap().iter().any(|g| g == "admin"));

    // Update user, verify old password fails/new works, 404 for missing.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/users/alice",
                json!({"display_name": "Alice A", "password": "newalicepass"}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = send(
        &router,
        json_request(
            Method::POST,
            "/api/auth/login",
            json!({"username": "alice", "password": "alicepass1"}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    login(&router, "alice", "newalicepass").await;

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/users/nobody",
                json!({"display_name": "x"}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(response_json(resp).await["error"].is_string());

    let resp = send(
        &router,
        with_cookie(request(Method::DELETE, "/api/core/users/nobody"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = send(
        &router,
        with_cookie(request(Method::DELETE, "/api/core/users/alice"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!users.list_users().iter().any(|u| u.username == "alice"));

    // Groups CRUD.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/groups"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(response_json(resp).await["groups"].is_array());

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/groups",
                json!({"name": "team", "description": "Team", "members": ["admin"]}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = send(
        &router,
        with_cookie(
            json_request(Method::POST, "/api/core/groups", json!({"name": "team"})),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    for (method, path, expected) in [
        (Method::POST, "/api/core/groups/team/members/carol", StatusCode::OK),
        (Method::POST, "/api/core/groups/nope/members/carol", StatusCode::NOT_FOUND),
        (Method::DELETE, "/api/core/groups/team/members/carol", StatusCode::OK),
        (Method::DELETE, "/api/core/groups/nope/members/carol", StatusCode::NOT_FOUND),
        (Method::DELETE, "/api/core/groups/nope", StatusCode::NOT_FOUND),
        (Method::DELETE, "/api/core/groups/admin", StatusCode::NOT_FOUND),
        (Method::DELETE, "/api/core/groups/team", StatusCode::OK),
    ] {
        let resp = send(&router, with_cookie(request(method, path), &cookie)).await;
        assert_eq!(resp.status(), expected, "path {path}");
        if expected != StatusCode::OK {
            assert!(response_json(resp).await["error"].is_string());
        }
    }

    // API keys: validation, creation, duplicate, list, auth behavior, revoke.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/apikeys",
                json!({"name": "bad", "as_user": "  "}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(response_json(resp).await["error"]
        .as_str()
        .unwrap()
        .contains("non-empty"));

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/apikeys",
                json!({"name": "k_exp", "as_user": "admin", "expires_ms": 9_999_999_999_999u64}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    let key = body["key"].as_str().unwrap().to_string();
    assert!(!key.is_empty());
    assert!(body["note"].as_str().unwrap().contains("not be shown again"));

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/apikeys",
                json!({"name": "k_exp", "as_user": "admin"}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/apikeys",
                json!({"name": "k_noexp", "as_user": "ghost"}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let key_noexp = response_json(resp).await["key"].as_str().unwrap().to_string();

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apikeys"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let list = response_json(resp).await;
    assert_eq!(list["api_keys"].as_array().unwrap().len(), 2);

    // API key inherits its as_user's groups: admin key can call admin routes,
    // a key for an unknown user cannot.
    let resp = send(
        &router,
        with_bearer(request(Method::GET, "/api/core/status"), &key),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &router,
        with_bearer(request(Method::GET, "/api/core/status"), &key_noexp),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = send(
        &router,
        with_cookie(request(Method::DELETE, "/api/core/apikeys/k_exp"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &router,
        with_cookie(request(Method::DELETE, "/api/core/apikeys/k_exp"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Config export: text/plain TOML, secrets omitted, valid TOML.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/config/export"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(header_str(&resp, header::CONTENT_TYPE).contains("text/plain"));
    let out = response_text(resp).await;
    for needle in [
        "[[users]]",
        "username = \"admin\"",
        "[[groups]]",
        "[[api_keys]]",
        "name = \"k_noexp\"",
        "as_user = \"ghost\"",
        "key value omitted for security",
    ] {
        assert!(out.contains(needle), "missing {needle:?} in export:\n{out}");
    }
    let _: toml::Value = toml::from_str(&out).expect("export is valid TOML");
}

// ───────────────────────────────────────────────────────────────────────────
// App routes, proxy dispatch injection, shares, panic handling
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn apps_lifecycle_proxy_injection_share_and_panic_routes() {
    let tmp = tempfile::tempdir().unwrap();
    let users = users_with_roles();
    let mock = EchoApp::new("mock", "/api/mock", "/apps/mock");
    let fb = EchoApp::new("fb", "/api/filebrowser", "/apps/fb");
    let (router, _state, _bus, _shares) = router_with(&tmp, users, |reg| {
        reg.register(mock.clone()).unwrap();
        reg.register(fb.clone()).unwrap();
    });

    let (admin_cookie, _, _) = login(&router, "admin", "adminpass123").await;
    let (bob_cookie, _, _) = login(&router, "bob", "bobpass123").await;
    let (ro_cookie, _, _) = login(&router, "ro", "ropass123").await;

    // Apps list/info/404.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        response_json(resp).await["apps"].as_array().unwrap().len(),
        2
    );

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/mock"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let info = response_json(resp).await;
    assert_eq!(info["name"], "mock");
    assert_eq!(info["status"], "running");

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/nope"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(response_json(resp).await["error"]
        .as_str()
        .unwrap()
        .contains("'nope' not found"));

    // Config update: valid, invalid TOML, missing app.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/apps/mock/config",
                json!({"toml": "hello = \"world\""}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["ok"], true);

    for (path, payload, expected) in [
        ("/api/core/apps/mock/config", json!({"toml": "broken = ["}), StatusCode::BAD_REQUEST),
        ("/api/core/apps/nope/config", json!({"toml": "a = 1"}), StatusCode::BAD_REQUEST),
    ] {
        let resp = send(
            &router,
            with_cookie(json_request(Method::PUT, path, payload), &admin_cookie),
        )
        .await;
        assert_eq!(resp.status(), expected, "path {path}");
        assert!(response_json(resp).await["error"].is_string());
    }

    // Stop/start lifecycle, stopped dispatch, idempotency, failed start.
    let stop = send(
        &router,
        with_cookie(request(Method::POST, "/api/core/apps/mock/stop"), &admin_cookie),
    )
    .await;
    assert_eq!(stop.status(), StatusCode::OK);
    assert_eq!(response_json(stop).await["ok"], true);

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/mock"), &admin_cookie),
    )
    .await;
    assert_eq!(response_json(resp).await["status"], "stopped");

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/mock/hello"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let stop = send(
        &router,
        with_cookie(request(Method::POST, "/api/core/apps/mock/stop"), &admin_cookie),
    )
    .await;
    assert_eq!(stop.status(), StatusCode::OK);

    for _ in 0..2 {
        let resp = send(
            &router,
            with_cookie(request(Method::POST, "/api/core/apps/mock/start"), &admin_cookie),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    mock.fail_start.store(true, Ordering::SeqCst);
    send(
        &router,
        with_cookie(request(Method::POST, "/api/core/apps/mock/stop"), &admin_cookie),
    )
    .await;
    let resp = send(
        &router,
        with_cookie(request(Method::POST, "/api/core/apps/mock/start"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/mock"), &admin_cookie),
    )
    .await;
    assert_eq!(response_json(resp).await["status"], "failed");
    mock.fail_start.store(false, Ordering::SeqCst);
    let resp = send(
        &router,
        with_cookie(request(Method::POST, "/api/core/apps/mock/start"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    for action in ["stop", "start", "restart"] {
        let resp = send(
            &router,
            with_cookie(
                request(Method::POST, &format!("/api/core/apps/nope/{action}")),
                &admin_cookie,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR, "action {action}");
        assert!(response_json(resp).await["error"].is_string());
    }

    // Unauthenticated proxy routes: nested prefixes are stripped before the
    // middleware's "/apps/" check, so both yield 401 JSON.
    for path in ["/api/mock/echo", "/apps/mock/echo"] {
        let resp = send(&router, request(Method::GET, path)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path {path}");
        assert_eq!(
            response_json(resp).await,
            json!({"error": "authentication required"})
        );
    }

    // Proxy injection: role headers differ per principal; path/query/body kept.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/mock/echo?x=1"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(header_str(&resp, header::CONTENT_TYPE).contains("application/json"));
    let body = response_json(resp).await;
    assert_eq!(body["path"], "/api/mock/echo");
    assert_eq!(body["query"], "x=1");
    assert_eq!(body["method"], "GET");
    assert_eq!(body["auth_user"], "admin");
    assert_eq!(body["auth_method"], "Session");
    assert_eq!(body["user_header"], "admin");
    assert_eq!(body["role_header"], "admin");

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/mock/echo"), &bob_cookie),
    )
    .await;
    assert_eq!(response_json(resp).await["role_header"], "user");

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/mock/echo"), &ro_cookie),
    )
    .await;
    let body = response_json(resp).await;
    assert_eq!(body["user_header"], "ro");
    assert_eq!(body["role_header"], "readonly");

    let post = Request::builder()
        .method(Method::POST)
        .uri("/api/mock/upload")
        .body(Body::from("abcde"))
        .unwrap();
    let resp = send(&router, with_cookie(post, &admin_cookie)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["method"], "POST");
    assert_eq!(body["body_len"], 5);

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/apps/mock/ui"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["path"], "/apps/mock/ui");

    // Custom status/content-type/header from an app response are preserved.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/mock/teapot"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(header_str(&resp, header::CONTENT_TYPE), "text/plain");
    assert_eq!(header_str(&resp, HeaderName::from_static("x-echo-app")), "mock");
    assert_eq!(response_text(resp).await, "short and stout");

    // Panic inside app handler is caught and converted to a 500 JSON error.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/mock/panic"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response_json(resp).await,
        json!({"error": "handler panicked"})
    );

    // Share route rewrites the path and passes no auth context.
    let resp = send(&router, request(Method::GET, "/s/tok123")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["path"], "/api/filebrowser/s/tok123");
    assert_eq!(body["app"], "fb");
    assert!(body["auth_user"].is_null());
    assert_eq!(body["body_len"], 0);

    let share_post = Request::builder()
        .method(Method::POST)
        .uri("/s/tok123")
        .body(Body::from("xy"))
        .unwrap();
    let resp = send(&router, with_cookie(share_post, &admin_cookie)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["path"], "/api/filebrowser/s/tok123");
    assert!(body["auth_user"].is_null());
    assert_eq!(body["body_len"], 2);
}

// ───────────────────────────────────────────────────────────────────────────
// Static/embedded assets, 404s, method validation
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn onboarding_get_legacy_heuristic_and_explicit_marker() {
    let tmp = tempfile::tempdir().unwrap();
    let config_path = tmp.path().join("config.toml");
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});
    let (cookie, _, _) = login(&router, "admin", "adminpass123").await;

    let get_completed = |router: Router, cookie: String| async move {
        let resp = send(
            &router,
            with_cookie(request(Method::GET, "/api/core/onboarding"), &cookie),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        response_json(resp).await
    };

    // Missing config file -> false.
    let body = get_completed(router.clone(), cookie.clone()).await;
    assert_eq!(body, json!({"completed": false}));

    // Empty config file -> false.
    std::fs::write(&config_path, "").unwrap();
    let body = get_completed(router.clone(), cookie.clone()).await;
    assert_eq!(body, json!({"completed": false}));

    // Framework section only (no [apps]) -> false.
    std::fs::write(
        &config_path,
        "# comment\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n",
    )
    .unwrap();
    let body = get_completed(router.clone(), cookie.clone()).await;
    assert_eq!(body, json!({"completed": false}));

    // Legacy install with a non-empty [apps] table -> true.
    std::fs::write(&config_path, "[apps.notes]\nfolder = \"docs\"\n").unwrap();
    let body = get_completed(router.clone(), cookie.clone()).await;
    assert_eq!(body, json!({"completed": true}));

    // Explicit onboarding.completed marker wins (false overrides heuristic).
    std::fs::write(
        &config_path,
        "[apps.notes]\nfolder = \"docs\"\n\n[onboarding]\ncompleted = false\n",
    )
    .unwrap();
    let body = get_completed(router.clone(), cookie.clone()).await;
    assert_eq!(body, json!({"completed": false}));

    // Unparseable config -> false (no error).
    std::fs::write(&config_path, "[framework\nnot valid").unwrap();
    let body = get_completed(router, cookie).await;
    assert_eq!(body, json!({"completed": false}));
}

#[tokio::test]
async fn onboarding_complete_preserves_config_and_requires_admin() {
    let tmp = tempfile::tempdir().unwrap();
    let config_path = tmp.path().join("config.toml");
    let initial = "# top-level comment\n[framework]\n# framework comment\nhttp_addr = \"127.0.0.1:9000\"\n\n# users comment\n[[users]]\nusername = \"admin\"\npassword_hash = \"hash\"\n\n# apps comment\n[apps.notes]\nfolder = \"docs\"\n\n# trailing comment\n";
    std::fs::write(&config_path, initial).unwrap();

    let users = users_with_roles();
    let (router, _state, _bus, _shares) = router_with(&tmp, users, |_| {});
    let (bob_cookie, _, _) = login(&router, "bob", "bobpass123").await;
    let (admin_cookie, _, _) = login(&router, "admin", "adminpass123").await;

    // Unauthenticated and non-admin requests are rejected by admin middleware.
    for (cookie, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(bob_cookie.as_str()), StatusCode::FORBIDDEN),
    ] {
        for (method, path) in [
            (Method::GET, "/api/core/onboarding"),
            (Method::POST, "/api/core/onboarding/complete"),
        ] {
            let mut req = request(method.clone(), path);
            if let Some(c) = cookie {
                req = with_cookie(req, c);
            }
            let resp = send(&router, req).await;
            assert_eq!(resp.status(), expected, "{path}");
            assert!(response_json(resp).await["error"].is_string());
        }
    }

    // Legacy heuristic sees the configured [apps.notes] table as complete.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/onboarding"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await, json!({"completed": true}));

    // POST complete writes the marker and returns ok JSON.
    let resp = send(
        &router,
        with_cookie(
            request(Method::POST, "/api/core/onboarding/complete"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        response_json(resp).await,
        json!({"ok": true, "completed": true})
    );

    let raw = std::fs::read_to_string(&config_path).unwrap();
    for needle in [
        "# top-level comment",
        "# framework comment",
        "http_addr = \"127.0.0.1:9000\"",
        "# users comment",
        "[[users]]",
        "username = \"admin\"",
        "# apps comment",
        "[apps.notes]",
        "folder = \"docs\"",
        "# trailing comment",
        "[onboarding]",
        "completed = true",
    ] {
        assert!(raw.contains(needle), "missing {needle:?} in:\n{raw}");
    }
    let parsed: toml::Value = toml::from_str(&raw).expect("valid TOML");
    assert_eq!(parsed["onboarding"]["completed"].as_bool(), Some(true));

    // Subsequent GET reports completion from the persisted marker.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/onboarding"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await, json!({"completed": true}));
}

#[tokio::test]
async fn catalog_app_http_routes_available_config_start_failure_retry() {
    use crate::AppFactory;

    let tmp = tempfile::tempdir().unwrap();
    let mock = EchoApp::new("catalogmock", "/api/catalogmock", "/apps/catalogmock");
    let factory_mock = mock.clone();
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |reg| {
        let factory: AppFactory = Arc::new(move |_fw: &FrameworkConfig| -> Arc<dyn App> {
            let app: Arc<dyn App> = factory_mock.clone();
            app
        });
        reg.define_app(factory);
    });
    let (cookie, _, _) = login(&router, "admin", "adminpass123").await;

    // Available endpoints include the unconfigured catalog app; slot-only
    // endpoints stay empty.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    let apps = body["apps"].as_array().unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0]["name"], "catalogmock");
    assert_eq!(apps[0]["status"], "not_configured");
    assert_eq!(apps[0]["status_detail"], "Not configured");

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/status"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["apps"][0]["status"], "not_configured");

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/catalogmock"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let info = response_json(resp).await;
    assert_eq!(info["status"], "not_configured");
    assert_eq!(info["config_json"], json!({}));

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/auth/me/apps"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["apps"], json!([]));

    // Start before any config section fails clearly and leaves no slot.
    let resp = send(
        &router,
        with_cookie(
            request(Method::POST, "/api/core/apps/catalogmock/start"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let err = response_json(resp).await["error"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(err.contains("not configured"), "{err}");
    assert!(err.contains("apps.catalogmock"), "{err}");
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/catalogmock"), &cookie),
    )
    .await;
    assert_eq!(response_json(resp).await["status"], "not_configured");

    // Config PUT persists for the catalog app and info reflects stopped.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/apps/catalogmock/config",
                json!({"toml": "theme = \"dark\""}),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["ok"], true);
    assert!(std::fs::read_to_string(tmp.path().join("config.toml"))
        .unwrap()
        .contains("[apps.catalogmock]"));
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/catalogmock"), &cookie),
    )
    .await;
    let info = response_json(resp).await;
    assert_eq!(info["status"], "stopped");
    assert_eq!(info["status_detail"], "Not started");
    assert_eq!(info["config_json"]["theme"], "dark");

    // Failed start is retained as failed with detail; retry succeeds.
    mock.fail_start.store(true, Ordering::SeqCst);
    let resp = send(
        &router,
        with_cookie(
            request(Method::POST, "/api/core/apps/catalogmock/start"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response_json(resp).await["error"]
        .as_str()
        .unwrap()
        .contains("intentional start failure"));
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/catalogmock"), &cookie),
    )
    .await;
    let info = response_json(resp).await;
    assert_eq!(info["status"], "failed");
    assert!(info["status_detail"]
        .as_str()
        .unwrap()
        .contains("intentional start failure"));

    mock.fail_start.store(false, Ordering::SeqCst);
    let resp = send(
        &router,
        with_cookie(
            request(Method::POST, "/api/core/apps/catalogmock/start"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/catalogmock"), &cookie),
    )
    .await;
    assert_eq!(response_json(resp).await["status"], "running");
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/auth/me/apps"), &cookie),
    )
    .await;
    let apps = response_json(resp).await;
    assert_eq!(apps["apps"][0]["name"], "catalogmock");
    assert_eq!(apps["apps"][0]["status"], "running");

    // Stop and restart work through the HTTP lifecycle routes.
    let resp = send(
        &router,
        with_cookie(
            request(Method::POST, "/api/core/apps/catalogmock/stop"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/catalogmock"), &cookie),
    )
    .await;
    assert_eq!(response_json(resp).await["status"], "stopped");

    let resp = send(
        &router,
        with_cookie(
            request(Method::POST, "/api/core/apps/catalogmock/restart"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/catalogmock"), &cookie),
    )
    .await;
    assert_eq!(response_json(resp).await["status"], "running");
}

#[tokio::test]
async fn core_spaces_routes_admin_only_validate_and_persist() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    let nested = base.join("nested");
    std::fs::create_dir_all(&base).unwrap();
    let config_path = tmp.path().join("config.toml");
    let initial = "# keep comment\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n# apps comment\n[apps.notes]\nfolder = \"docs\"\n";
    std::fs::write(&config_path, initial).unwrap();

    let users = users_with_roles();
    let (router, _state, _bus, _shares) = router_with(&tmp, users, |_| {});
    let (bob_cookie, _, _) = login(&router, "bob", "bobpass123").await;
    let (admin_cookie, _, _) = login(&router, "admin", "adminpass123").await;

    let base_str = base.to_string_lossy().into_owned();
    let nested_str = nested.to_string_lossy().into_owned();
    let payload = json!({
        "base_dirs": [format!(" {base_str}/ "), nested_str.clone(), base_str.clone()],
    });

    // Unauthenticated / non-admin requests are rejected by admin middleware.
    let resp = send(&router, request(Method::GET, "/api/core/spaces")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/spaces"), &bob_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = send(
        &router,
        json_request(Method::PUT, "/api/core/spaces", payload.clone()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = send(
        &router,
        with_cookie(
            json_request(Method::PUT, "/api/core/spaces", payload.clone()),
            &bob_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/spaces"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await, json!({"base_dirs": []}));

    // PUT normalises/dedups, creates the missing nested base dir, and persists.
    let resp = send(
        &router,
        with_cookie(
            json_request(Method::PUT, "/api/core/spaces", payload.clone()),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        response_json(resp).await,
        json!({"ok": true, "base_dirs": [&base_str, &nested_str]})
    );
    assert!(nested.is_dir(), "missing nested base dir created");

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/spaces"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        response_json(resp).await,
        json!({"base_dirs": [&base_str, &nested_str]})
    );

    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(raw.contains("# keep comment"), "{raw}");
    assert!(raw.contains("# apps comment"), "{raw}");
    assert!(raw.contains("[apps.notes]"), "{raw}");
    assert!(raw.contains("[spaces]"), "{raw}");
    assert!(raw.contains(&base_str), "{raw}");
    assert!(raw.contains(&nested_str), "{raw}");
    let cfg = FrameworkConfig::load(&config_path).unwrap();
    assert_eq!(
        cfg.spaces.base_dirs,
        vec![base_str.clone(), nested_str.clone()]
    );

    // Invalid path -> 400 JSON error, state unchanged.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/spaces",
                json!({"base_dirs": ["relative/path"]}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(response_json(resp).await["error"].is_string());
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/spaces"), &admin_cookie),
    )
    .await;
    assert_eq!(
        response_json(resp).await,
        json!({"base_dirs": [&base_str, &nested_str]})
    );

    // Empty list clears [spaces] while preserving other sections/comments.
    let resp = send(
        &router,
        with_cookie(
            json_request(Method::PUT, "/api/core/spaces", json!({"base_dirs": []})),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        response_json(resp).await,
        json!({"ok": true, "base_dirs": []})
    );
    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(raw.contains("# keep comment"), "{raw}");
    assert!(raw.contains("[apps.notes]"), "{raw}");
    assert!(!raw.contains("[spaces]"), "{raw}");
}

#[tokio::test]
async fn core_shares_routes_create_adopt_delete_persist_and_publish() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let outside = tmp.path().join("outside");
    let config_path = tmp.path().join("config.toml");
    let initial = "# top comment\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n";
    std::fs::write(&config_path, initial).unwrap();

    let users = users_with_roles();
    let (router, _state, bus, _shares) = router_with(&tmp, users, |_| {});
    let (bob_cookie, _, _) = login(&router, "bob", "bobpass123").await;
    let (admin_cookie, _, _) = login(&router, "admin", "adminpass123").await;

    let base_str = base.to_string_lossy().into_owned();
    let share_path = base.join("team-docs");
    let payload = json!({
        "name": "Team Docs",
        "path": share_path.to_string_lossy(),
        "adopt_id": "",
    });

    // Auth checks on create/delete routes.
    let resp = send(
        &router,
        json_request(Method::POST, "/api/core/shares", payload.clone()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = send(
        &router,
        with_cookie(
            json_request(Method::POST, "/api/core/shares", payload.clone()),
            &bob_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = send(&router, request(Method::DELETE, "/api/core/shares/any-id")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = send(
        &router,
        with_cookie(
            request(Method::DELETE, "/api/core/shares/any-id"),
            &bob_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Configure base dir, then create a share.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/spaces",
                json!({"base_dirs": [base_str]}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let created_rx = bus.sub("share.created");
    let deleted_rx = bus.sub("share.deleted");

    let resp = send(
        &router,
        with_cookie(
            json_request(Method::POST, "/api/core/shares", payload.clone()),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["share"]["name"], "Team Docs");
    assert_eq!(body["share"]["owner"], "admin");
    assert_eq!(
        body["share"]["path"].as_str(),
        Some(share_path.to_string_lossy().as_ref())
    );
    let id = body["share"]["id"].as_str().unwrap().to_string();
    assert!(share_path.is_dir(), "share dir created");
    let marker = crate::safefs::read_marker(&share_path)
        .unwrap()
        .expect("share marker written");
    assert_eq!(marker.share_id, id);
    assert_eq!(marker.state, crate::safefs::MarkerState::Bound);

    let msg = created_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("share.created event");
    assert_eq!(msg.source, "core");
    assert_eq!(msg.topic, "share.created");
    assert_eq!(msg.payload["share_id"], id);
    assert_eq!(msg.payload["id"], id);
    assert_eq!(msg.payload["name"], "Team Docs");
    assert_eq!(
        msg.payload["path"].as_str(),
        Some(share_path.to_string_lossy().as_ref())
    );
    assert_eq!(msg.payload["owner"], "admin");

    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(raw.contains("# top comment"), "{raw}");
    assert!(raw.contains("[[shares]]"), "{raw}");
    assert!(raw.contains("Team Docs"), "{raw}");
    let cfg = FrameworkConfig::load(&config_path).unwrap();
    assert_eq!(cfg.shares.len(), 1);
    assert_eq!(cfg.shares[0].id, id);

    // Existing GET /shares shape remains {"shares":[...]}.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/shares"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body.as_object().unwrap().len(), 1);
    assert_eq!(body["shares"].as_array().unwrap().len(), 1);
    assert_eq!(body["shares"][0]["id"], id);

    // Duplicate name -> 409 conflict.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/shares",
                json!({"name": "team docs", "path": base.join("team-docs-2").to_string_lossy()}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert!(response_json(resp).await["error"].is_string());

    // Outside configured base_dirs -> 400 invalid.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/shares",
                json!({"name": "Outside", "path": outside.to_string_lossy()}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(response_json(resp).await["error"]
        .as_str()
        .unwrap()
        .contains("base_dirs"));
    assert!(!outside.exists());

    // DELETE by id removes state/config/marker but keeps data, publishes event.
    let resp = send(
        &router,
        with_cookie(
            request(Method::DELETE, &format!("/api/core/shares/{id}")),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["share"]["id"], id);
    assert!(share_path.is_dir(), "data directory kept");
    assert!(crate::safefs::read_marker(&share_path).unwrap().is_none());
    let msg = deleted_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("share.deleted event");
    assert_eq!(msg.source, "core");
    assert_eq!(msg.topic, "share.deleted");
    assert_eq!(msg.payload["share_id"], id);
    assert_eq!(msg.payload["id"], id);
    assert_eq!(msg.payload["name"], "Team Docs");
    let cfg = FrameworkConfig::load(&config_path).unwrap();
    assert!(cfg.shares.is_empty());
    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(!raw.contains("[[shares]]"), "{raw}");
    assert!(raw.contains("# top comment"), "{raw}");

    // Adopt existing marker via POST adopt_id, then DELETE by share name.
    let adopt_path = base.join("adopted");
    std::fs::create_dir_all(&adopt_path).unwrap();
    crate::safefs::write_marker(
        &adopt_path,
        &crate::safefs::ShareMarker {
            share_id: "adopt-http-1".into(),
            state: crate::safefs::MarkerState::Binding,
        },
    )
    .unwrap();
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/shares",
                json!({
                    "name": "Adopted",
                    "path": adopt_path.to_string_lossy(),
                    "adopt_id": "adopt-http-1",
                }),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["share"]["id"], "adopt-http-1");
    assert_eq!(body["share"]["name"], "Adopted");
    assert_eq!(body["share"]["owner"], "admin");
    assert_eq!(
        crate::safefs::read_marker(&adopt_path)
            .unwrap()
            .unwrap()
            .state,
        crate::safefs::MarkerState::Bound
    );
    let msg = created_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("adopt share.created event");
    assert_eq!(msg.payload["id"], "adopt-http-1");

    let resp = send(
        &router,
        with_cookie(
            request(Method::DELETE, "/api/core/shares/Adopted"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["share"]["id"], "adopt-http-1");
    assert!(crate::safefs::read_marker(&adopt_path).unwrap().is_none());
    let msg = deleted_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("adopt share.deleted event");
    assert_eq!(msg.payload["share_id"], "adopt-http-1");
    assert_eq!(msg.payload["name"], "Adopted");
    let cfg = FrameworkConfig::load(&config_path).unwrap();
    assert!(cfg.shares.is_empty());

    // Unknown share -> 404 JSON error.
    let resp = send(
        &router,
        with_cookie(
            request(Method::DELETE, "/api/core/shares/missing-share"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response_json(resp).await,
        json!({"error": "share not found"})
    );
}

#[tokio::test]
async fn delete_app_config_route_admin_only_stops_slot_and_preserves_other_config() {
    let tmp = tempfile::tempdir().unwrap();
    let config_path = tmp.path().join("config.toml");
    let initial = "# top comment\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n# keep other\n[apps.other]\nroot = \"/tmp/other\"\n";
    std::fs::write(&config_path, initial).unwrap();
    let mock = EchoApp::new("mock", "/api/mock", "/apps/mock");
    let users = users_with_roles();
    let (router, state, _bus, _shares) = router_with(&tmp, users, |reg| {
        reg.register(mock.clone()).unwrap();
    });
    let (bob_cookie, _, _) = login(&router, "bob", "bobpass123").await;
    let (admin_cookie, _, _) = login(&router, "admin", "adminpass123").await;

    let resp = send(
        &router,
        request(Method::DELETE, "/api/core/apps/mock/config"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = send(
        &router,
        with_cookie(
            request(Method::DELETE, "/api/core/apps/mock/config"),
            &bob_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/apps/mock/config",
                json!({"toml": "theme = \"dark\""}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(raw.contains("[apps.mock]"), "{raw}");
    assert!(raw.contains("# top comment"), "{raw}");
    assert!(raw.contains("[apps.other]"), "{raw}");

    let resp = send(
        &router,
        with_cookie(
            request(Method::DELETE, "/api/core/apps/mock/config"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await, json!({"ok": true}));
    assert!(mock.stop_count.load(Ordering::SeqCst) >= 1);
    assert!(state.registry.all_app_infos().is_empty());
    assert!(state.registry.app_info("mock").is_none());

    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/apps/mock"), &admin_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(!raw.contains("[apps.mock]"), "{raw}");
    assert!(!raw.contains("theme = \"dark\""), "{raw}");
    assert!(raw.contains("# top comment"), "{raw}");
    assert!(raw.contains("# keep other"), "{raw}");
    assert!(raw.contains("[apps.other]"), "{raw}");
    assert!(raw.contains("root = \"/tmp/other\""), "{raw}");
    let cfg = FrameworkConfig::load(&config_path).unwrap();
    assert!(!cfg.apps.contains_key("mock"));
    assert_eq!(cfg.apps["other"]["root"].as_str(), Some("/tmp/other"));

    let resp = send(
        &router,
        with_cookie(
            request(Method::DELETE, "/api/core/apps/nope/config"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(response_json(resp).await["error"]
        .as_str()
        .unwrap()
        .contains("not found"));
}

#[tokio::test]
async fn static_files_icons_not_found_and_method_validation() {
    let tmp = tempfile::tempdir().unwrap();
    // A legacy `web_root` key is ignored on load and /web/* is not served.
    let web_dir = tmp.path().join("web");
    std::fs::create_dir_all(&web_dir).unwrap();
    std::fs::write(web_dir.join("hello.txt"), b"hi there").unwrap();
    std::fs::write(
        tmp.path().join("config.toml"),
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\nweb_root = {:?}\n",
            web_dir.to_string_lossy()
        ),
    )
    .unwrap();

    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});
    let (cookie, _, _) = login(&router, "admin", "adminpass123").await;

    // Embedded icons.
    for (path, ct) in [
        ("/bytehive-icon.svg", "image/svg+xml"),
        ("/bytehive-logo-full.svg", "image/svg+xml"),
        ("/bytehive_icon_32x32.png", "image/png"),
        ("/bytehive_icon_64x64.png", "image/png"),
    ] {
        let resp = send(&router, request(Method::GET, path)).await;
        assert_eq!(resp.status(), StatusCode::OK, "path {path}");
        assert_eq!(header_str(&resp, header::CONTENT_TYPE), ct, "path {path}");
        assert!(!response_bytes(resp).await.is_empty(), "path {path}");
    }

    // The old unauthenticated /web route is gone entirely.
    for path in ["/web/hello.txt", "/web/missing.txt", "/web/anything.txt"] {
        let resp = send(&router, request(Method::GET, path)).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path {path}");
    }

    // Admin dashboard HTML (authenticated).
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/admin"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(response_text(resp).await.to_ascii_lowercase().contains("<html"));

    // Unknown top-level route: default 404. Wrong method: 405 with Allow.
    let resp = send(&router, request(Method::GET, "/nonexistent/route/xyz")).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = send(&router, request(Method::GET, "/api/auth/login")).await;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(header_str(&resp, header::ALLOW).contains("POST"));
}

// ───────────────────────────────────────────────────────────────────────────
// SSE events endpoint
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn events_sse_requires_auth_and_streams_bus_messages() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, _state, bus, _shares) = router_with(&tmp, admin_users(), |_| {});
    let (cookie, _, _) = login(&router, "admin", "adminpass123").await;

    let resp = send(&router, request(Method::GET, "/api/core/events")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(resp).await,
        json!({"error": "authentication required"})
    );

    let resp = send(
        &router,
        with_cookie(
            Request::builder()
                .method(Method::GET)
                .uri("/api/core/events")
                .header(header::ACCEPT, "text/event-stream")
                .body(Body::empty())
                .unwrap(),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(header_str(&resp, header::CONTENT_TYPE).contains("text/event-stream"));

    // The handler subscribed to the bus before returning the streaming body.
    let mut stream = resp.into_body().into_data_stream();
    bus.publish("unit-test", "coverage.event", json!({"hello": "world"}));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut saw_event = false;
    while !saw_event {
        let chunk = tokio::time::timeout_at(deadline, stream.next())
            .await
            .expect("timed out waiting for SSE frame")
            .expect("SSE stream ended before event")
            .expect("SSE stream error");
        let text = String::from_utf8_lossy(&chunk);
        if text.contains("coverage.event") {
            assert!(text.contains("\"source\":\"unit-test\""), "{text}");
            assert!(text.contains("\"hello\":\"world\""), "{text}");
            saw_event = true;
        }
    }
}

#[tokio::test]
async fn user_events_sse_requires_auth_and_filters_by_share_acl() {
    let tmp = tempfile::tempdir().unwrap();
    let config = Arc::new(FrameworkConfig {
        shares: vec![ShareDef {
            id: "s1".into(),
            name: "Docs".into(),
            path: "/tmp/s1".into(),
            owner: "admin".into(),
        }],
        grants: vec![GrantDef {
            share_id: "s1".into(),
            principal_type: "user".into(),
            principal: "bob".into(),
            role: "viewer".into(),
            prefix: "docs".into(),
        }],
        ..Default::default()
    });
    let (router, _state, bus, _shares) =
        router_with_config(&tmp, users_with_roles(), config, |_| {});
    let (cookie, _, _) = login(&router, "bob", "bobpass123").await;

    let resp = send(&router, request(Method::GET, "/api/events")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(resp).await,
        json!({"error": "authentication required"})
    );

    let resp = send(
        &router,
        with_cookie(
            Request::builder()
                .method(Method::GET)
                .uri("/api/events")
                .header(header::ACCEPT, "text/event-stream")
                .body(Body::empty())
                .unwrap(),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(header_str(&resp, header::CONTENT_TYPE).contains("text/event-stream"));

    let mut stream = resp.into_body().into_data_stream();
    // Publish an event for an unreadable sibling path first, then an allowed
    // event. Bus delivery is FIFO; if the sibling leaked it would arrive
    // before (or alongside) the allowed frame we wait for.
    bus.publish(
        "unit-test",
        "filebrowser.upload",
        json!({"share_id": "s1", "path": "private/secret.txt", "actor": "admin"}),
    );
    bus.publish(
        "unit-test",
        "filebrowser.upload",
        json!({"share_id": "s1", "path": "docs/readme.txt", "actor": "admin", "extra": 1}),
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut text = String::new();
    while !text.contains("docs/readme.txt") {
        let chunk = tokio::time::timeout_at(deadline, stream.next())
            .await
            .expect("timed out waiting for filtered SSE frame")
            .expect("SSE stream ended before allowed event")
            .expect("SSE stream error");
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(
        !text.contains("private/secret.txt"),
        "unreadable path leaked: {text}"
    );
    let data_line = text
        .lines()
        .find(|line| line.starts_with("data: "))
        .unwrap_or_else(|| panic!("missing SSE data frame: {text}"));
    let frame: Value = serde_json::from_str(&data_line["data: ".len()..]).expect("SSE frame JSON");
    assert_eq!(frame["topic"], "filebrowser.upload");
    assert_eq!(frame["source"], "unit-test");
    assert!(frame["id"].as_u64().is_some(), "{frame}");
    assert!(frame["ts"].as_u64().is_some(), "{frame}");
    assert_eq!(frame["payload"]["path"], "docs/readme.txt");
    assert_eq!(frame["payload"]["actor"], "admin");
    assert_eq!(frame["payload"]["extra"], 1);
}

// ───────────────────────────────────────────────────────────────────────────
// Log history API
// ───────────────────────────────────────────────────────────────────────────

fn write_logging_config(tmp: &tempfile::TempDir, logs_root: &std::path::Path) {
    let cfg = format!(
        "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n[logging]\ndir = {:?}\n",
        logs_root.to_string_lossy()
    );
    std::fs::write(tmp.path().join("config.toml"), cfg).unwrap();
}

#[tokio::test]
async fn logs_endpoints_auth_validation_filters_pagination_and_rotated_files() {
    let tmp = tempfile::tempdir().unwrap();
    let logs_root = tmp.path().join("logs");
    std::fs::create_dir_all(&logs_root).unwrap();
    write_logging_config(&tmp, &logs_root);

    std::fs::create_dir_all(logs_root.join("bus")).unwrap();
    std::fs::write(
        logs_root.join("bus/bus.jsonl.1"),
        concat!(
            "{\"timestamp\":\"1970-01-01T00:00:01.000Z\",\"id\":1,\"source\":\"filesync\",\"topic\":\"filesync.x\",\"payload\":{\"k\":\"v1\"}}\n",
            "not json at all\n",
            "{\"timestamp\":\"1970-01-01T00:00:02.000Z\",\"id\":2,\"source\":\"core\",\"topic\":\"core.user.created\",\"payload\":{\"username\":\"Alice\"}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        logs_root.join("bus/bus.jsonl"),
        concat!(
            "{\"timestamp\":\"1970-01-01T00:00:03.000Z\",\"id\":3,\"source\":\"core\",\"topic\":\"share.created\",\"payload\":{\"name\":\"Docs\"}}\n",
            "{\"timestamp\":\"1970-01-01T00:00:04.000Z\",\"id\":4,\"source\":\"core\",\"topic\":\"core.app.started\",\"payload\":{\"app\":\"notes\"}}\n"
        ),
    )
    .unwrap();

    std::fs::create_dir_all(logs_root.join("server")).unwrap();
    std::fs::write(
        logs_root.join("server/server.log.1"),
        concat!(
            "1970-01-01T00:00:01.000Z INFO  [audit] rotated one\n",
            "garbage line\n",
            "1970-01-01T00:00:02.000Z WARN  [core] rotated two\n"
        ),
    )
    .unwrap();
    std::fs::write(
        logs_root.join("server/server.log"),
        concat!(
            "1970-01-01T00:00:03.000Z INFO  [audit] active one\n",
            "1970-01-01T00:00:04.000Z ERROR [audit] active error\n"
        ),
    )
    .unwrap();

    let (router, _state, _bus, _shares) = router_with(&tmp, users_with_roles(), |_| {});

    // Unauthenticated -> 401 JSON.
    for path in ["/api/core/logs/events", "/api/core/logs/server"] {
        let resp = send(&router, request(Method::GET, path)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert!(response_json(resp).await["error"].is_string());
    }

    // Non-admin -> 403 JSON.
    let (bob_cookie, _, _) = login(&router, "bob", "bobpass123").await;
    for path in ["/api/core/logs/events", "/api/core/logs/server"] {
        let resp = send(
            &router,
            with_cookie(request(Method::GET, path), &bob_cookie),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
        assert!(response_json(resp).await["error"].is_string());
    }

    let (admin_cookie, _, _) = login(&router, "admin", "adminpass123").await;

    // Bad query params -> 400 JSON.
    for path in [
        "/api/core/logs/events?since=abc",
        "/api/core/logs/events?until=x",
        "/api/core/logs/events?before_id=xyz",
        "/api/core/logs/events?limit=nope",
        "/api/core/logs/server?since=abc",
        "/api/core/logs/server?until=-2",
        "/api/core/logs/server?limit=nope",
        "/api/core/logs/server?before=bogus",
        "/api/core/logs/server?before=v1:0:999",
    ] {
        let resp = send(
            &router,
            with_cookie(request(Method::GET, path), &admin_cookie),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
        assert!(response_json(resp).await["error"].is_string(), "{path}");
    }

    // Events: newest-first pagination across rotated files, malformed skipped.
    let resp = send(
        &router,
        with_cookie(
            request(Method::GET, "/api/core/logs/events?limit=2"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["has_more"], true);
    assert_eq!(body["next_before_id"], 3);
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["id"], 4);
    assert_eq!(events[0]["ts"], 4000);
    assert_eq!(events[0]["source"], "core");
    assert_eq!(events[0]["topic"], "core.app.started");
    assert_eq!(events[0]["payload"]["app"], "notes");
    assert_eq!(events[1]["id"], 3);

    let resp = send(
        &router,
        with_cookie(
            request(
                Method::GET,
                "/api/core/logs/events?limit=2&before_id=3",
            ),
            &admin_cookie,
        ),
    )
    .await;
    let body = response_json(resp).await;
    assert_eq!(body["has_more"], false);
    assert_eq!(body["next_before_id"], Value::Null);
    let ids: Vec<u64> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![2, 1]);

    for (query, expected_ids) in [
        ("topic=user.", vec![2]),
        ("source=filesync", vec![1]),
        ("q=ALICE", vec![2]),
        ("since=2000&until=3000", vec![3, 2]),
        ("q=DOCS", vec![3]),
    ] {
        let resp = send(
            &router,
            with_cookie(
                request(Method::GET, &format!("/api/core/logs/events?{query}")),
                &admin_cookie,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{query}");
        let body = response_json(resp).await;
        let ids: Vec<u64> = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, expected_ids, "{query}");
    }

    // Server log: newest-first pagination with opaque cursor across rotations.
    let resp = send(
        &router,
        with_cookie(
            request(Method::GET, "/api/core/logs/server?limit=2"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["has_more"], true);
    let cursor = body["next_cursor"].as_str().unwrap().to_string();
    let lines = body["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["message"], "active error");
    assert_eq!(lines[0]["level"], "ERROR");
    assert_eq!(lines[0]["target"], "audit");
    assert_eq!(lines[0]["ts"], 4000);
    assert!(lines[0]["raw"].as_str().unwrap().contains("active error"));
    assert_eq!(lines[1]["message"], "active one");

    let resp = send(
        &router,
        with_cookie(
            request(
                Method::GET,
                &format!(
                    "/api/core/logs/server?limit=2&before={}",
                    urlencoded(&cursor)
                ),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    assert_eq!(body["has_more"], false);
    assert_eq!(body["next_cursor"], Value::Null);
    let msgs: Vec<&str> = body["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["message"].as_str().unwrap())
        .collect();
    assert_eq!(msgs, vec!["rotated two", "rotated one"]);

    for (query, expected) in [
        ("level=warn", vec!["rotated two"]),
        ("q=ACTIVE", vec!["active error", "active one"]),
        ("q=core", vec!["rotated two"]),
        ("since=2000&until=3000", vec!["active one", "rotated two"]),
    ] {
        let resp = send(
            &router,
            with_cookie(
                request(Method::GET, &format!("/api/core/logs/server?{query}")),
                &admin_cookie,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{query}");
        let body = response_json(resp).await;
        let msgs: Vec<&str> = body["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["message"].as_str().unwrap())
            .collect();
        assert_eq!(msgs, expected, "{query}");
    }
}

#[tokio::test]
async fn logs_endpoints_missing_logs_dir_return_empty_lists() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("no-such-logs-dir");
    write_logging_config(&tmp, &missing);
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});
    let (cookie, _, _) = login(&router, "admin", "adminpass123").await;

    let resp = send(
        &router,
        with_cookie(
            request(Method::GET, "/api/core/logs/events"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        response_json(resp).await,
        json!({"events": [], "has_more": false, "next_before_id": null})
    );

    let resp = send(
        &router,
        with_cookie(
            request(Method::GET, "/api/core/logs/server"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        response_json(resp).await,
        json!({"lines": [], "has_more": false, "next_cursor": null})
    );
}

// ───────────────────────────────────────────────────────────────────────────
// Audit events + audit log lines
// ───────────────────────────────────────────────────────────────────────────

static AUDIT_LOG_RECORDS: std::sync::Mutex<Vec<(log::Level, String, String)>> =
    std::sync::Mutex::new(Vec::new());

struct AuditCaptureLogger;

impl log::Log for AuditCaptureLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record) {
        if record.target() == "audit" {
            AUDIT_LOG_RECORDS.lock().unwrap().push((
                record.level(),
                record.target().to_string(),
                record.args().to_string(),
            ));
        }
    }

    fn flush(&self) {}
}

fn assert_audit_log(parts: &[&str], level: log::Level) {
    let logs = AUDIT_LOG_RECORDS.lock().unwrap();
    let found = logs.iter().any(|(lvl, target, msg)| {
        *lvl == level
            && target == "audit"
            && parts.iter().all(|part| msg.contains(part))
    });
    if !found {
        let dump: Vec<String> = logs
            .iter()
            .map(|(lvl, target, msg)| format!("{lvl:?} [{target}] {msg}"))
            .collect();
        panic!("missing audit log level={level:?} containing {parts:?}; captured:\n{}", dump.join("\n"));
    }
}

fn assert_no_audit_log_contains(secret: &str) {
    let logs = AUDIT_LOG_RECORDS.lock().unwrap();
    for (_, _, msg) in logs.iter() {
        assert!(!msg.contains(secret), "secret {secret:?} leaked in audit log: {msg}");
    }
}

fn find_event<'a>(
    events: &'a [Arc<crate::bus::BusMessage>],
    topic: &str,
    predicate: impl Fn(&serde_json::Value) -> bool,
) -> &'a Arc<crate::bus::BusMessage> {
    events
        .iter()
        .find(|m| m.topic == topic && m.source == "core" && predicate(&m.payload))
        .unwrap_or_else(|| panic!("missing event {topic}"))
}

#[tokio::test]
async fn core_mutations_publish_audit_events_and_audit_logs() {
    // Install a capturing logger once for this test binary.
    assert!(log::set_boxed_logger(Box::new(AuditCaptureLogger)).is_ok());
    log::set_max_level(log::LevelFilter::Info);

    let tmp = tempfile::tempdir().unwrap();
    let config_path = tmp.path().join("config.toml");
    std::fs::write(
        &config_path,
        "# top comment\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n",
    )
    .unwrap();
    let base = tmp.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let base_str = base.to_string_lossy().into_owned();

    let mock = EchoApp::new("mock", "/api/mock", "/apps/mock");
    let (router, _state, bus, _shares) = router_with(&tmp, users_with_roles(), |reg| {
        reg.register(mock.clone()).unwrap();
    });
    let rx = bus.subscribe("*", 4096);

    let client = &router;

    // Failed login (warn).
    let resp = send(
        client,
        json_request(
            Method::POST,
            "/api/auth/login",
            json!({"username": "audit_ghost", "password": "wrongpass_audit"}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Admin login (success).
    let (admin_cookie, _, _) = login(client, "admin", "adminpass123").await;

    // Users CRUD + user login.
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/users",
                json!({
                    "username": "audit_alice",
                    "password": "alicepass123",
                    "display_name": "Audit Alice",
                    "groups": ["user"]
                }),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/users/audit_alice",
                json!({"display_name": "Audit Alice B", "password": "newalicepass99"}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let (alice_cookie, _, _) = login(client, "audit_alice", "newalicepass99").await;
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::PATCH,
                "/api/auth/me/settings",
                json!({"theme": "light", "language": "fr"}),
            ),
            &alice_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Groups CRUD.
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/groups",
                json!({"name": "audit_team", "description": "Audit Team", "members": ["audit_alice"]}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        client,
        with_cookie(
            request(
                Method::POST,
                "/api/core/groups/audit_team/members/bob",
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        client,
        with_cookie(
            request(
                Method::DELETE,
                "/api/core/groups/audit_team/members/bob",
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        client,
        with_cookie(
            request(Method::DELETE, "/api/core/groups/audit_team"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // API keys: raw key must never enter the bus payload or audit log.
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/apikeys",
                json!({"name": "audit_key", "as_user": "ci", "expires_ms": 123456789}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_json(resp).await;
    let raw_key = body["key"].as_str().unwrap().to_string();
    assert!(!raw_key.is_empty());

    let resp = send(
        client,
        with_cookie(
            request(Method::DELETE, "/api/core/apikeys/audit_key"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Framework config (changed, then preserved).
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/framework/config",
                json!({
                    "http_addr": "0.0.0.0:9101",
                    "log_level": "debug"
                }),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/framework/config",
                json!({
                    "http_addr": "0.0.0.0:9101",
                    "log_level": "debug"
                }),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Onboarding.
    let resp = send(
        client,
        with_cookie(
            request(Method::POST, "/api/core/onboarding/complete"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Spaces + share create/delete.
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/spaces",
                json!({"base_dirs": [base_str]}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let share_path = base.join("audit-docs");
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/shares",
                json!({"name": "Audit Docs", "path": share_path.to_string_lossy()}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let share_id = response_json(resp).await["share"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = send(
        client,
        with_cookie(
            request(
                Method::DELETE,
                &format!("/api/core/shares/{share_id}"),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // App config + lifecycle.
    let resp = send(
        client,
        with_cookie(
            json_request(
                Method::PUT,
                "/api/core/apps/mock/config",
                json!({"toml": "a = 1"}),
            ),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        client,
        with_cookie(
            request(Method::POST, "/api/core/apps/mock/start"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        client,
        with_cookie(
            request(Method::POST, "/api/core/apps/mock/stop"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    mock.fail_start.store(true, Ordering::SeqCst);
    let resp = send(
        client,
        with_cookie(
            request(Method::POST, "/api/core/apps/mock/start"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    mock.fail_start.store(false, Ordering::SeqCst);
    let resp = send(
        client,
        with_cookie(
            request(Method::POST, "/api/core/apps/mock/restart"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        client,
        with_cookie(
            request(Method::DELETE, "/api/core/apps/mock/config"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Delete user (after group/share cleanup) and logout.
    let resp = send(
        client,
        with_cookie(
            request(Method::DELETE, "/api/core/users/audit_alice"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        client,
        with_cookie(
            request(Method::POST, "/api/auth/logout"),
            &admin_cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Setup completion on a fresh instance (public route).
    let tmp_setup = tempfile::tempdir().unwrap();
    let (setup_router, _state2, setup_bus, _shares2) =
        router_with(&tmp_setup, UserStore::empty(), |_| {});
    let setup_rx = setup_bus.subscribe("*", 256);
    let resp = send(
        &setup_router,
        json_request(
            Method::POST,
            "/api/auth/setup",
            json!({"password": "setuppass123"}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let setup_events: Vec<Arc<crate::bus::BusMessage>> = setup_rx.try_iter().collect();

    // Drain bus events and verify payloads.
    let events: Vec<Arc<crate::bus::BusMessage>> = rx.try_iter().collect();
    for msg in events.iter().chain(setup_events.iter()) {
        assert_eq!(msg.source, "core", "topic {}", msg.topic);
        assert!(msg.payload["actor"].as_str().is_some(), "missing actor on {}", msg.topic);
    }

    let login_failed = find_event(&events, "auth.login_failed", |p| {
        p["username"] == "audit_ghost"
    });
    assert_eq!(login_failed.payload["reason"], "invalid_credentials");
    assert_eq!(login_failed.payload["actor"], "audit_ghost");

    let admin_login = find_event(&events, "auth.login", |p| p["actor"] == "admin");
    assert_eq!(admin_login.payload["username"], "admin");
    assert_eq!(admin_login.payload["method"], "password");
    let alice_login = find_event(&events, "auth.login", |p| {
        p["actor"] == "audit_alice"
    });
    assert_eq!(alice_login.payload["username"], "audit_alice");

    let logout = find_event(&events, "auth.logout", |_| true);
    assert_eq!(logout.payload["username"], "admin");

    let setup_event = find_event(&setup_events, "auth.setup_completed", |_| true);
    assert_eq!(setup_event.payload["username"], "admin");
    assert_eq!(setup_event.payload["actor"], "admin");

    let user_created = find_event(&events, "core.user.created", |p| {
        p["username"] == "audit_alice"
    });
    assert_eq!(user_created.payload["display_name"], "Audit Alice");
    assert_eq!(user_created.payload["groups"], json!(["user"]));
    assert_eq!(user_created.payload["actor"], "admin");

    let user_updated = find_event(&events, "core.user.updated", |p| {
        p["username"] == "audit_alice"
    });
    assert_eq!(user_updated.payload["display_name_changed"], true);
    assert_eq!(user_updated.payload["password_changed"], true);
    assert_eq!(user_updated.payload["actor"], "admin");

    let user_deleted = find_event(&events, "core.user.deleted", |p| {
        p["username"] == "audit_alice"
    });
    assert_eq!(user_deleted.payload["actor"], "admin");

    let group_created = find_event(&events, "core.group.created", |_| true);
    assert_eq!(group_created.payload["name"], "audit_team");
    assert_eq!(group_created.payload["description"], "Audit Team");
    assert_eq!(group_created.payload["members"], json!(["audit_alice"]));

    let member_added = find_event(&events, "core.group.member_added", |_| true);
    assert_eq!(member_added.payload["group"], "audit_team");
    assert_eq!(member_added.payload["username"], "bob");
    let member_removed = find_event(&events, "core.group.member_removed", |_| true);
    assert_eq!(member_removed.payload["group"], "audit_team");
    assert_eq!(member_removed.payload["username"], "bob");
    let group_deleted = find_event(&events, "core.group.deleted", |_| true);
    assert_eq!(group_deleted.payload["name"], "audit_team");

    let key_created = find_event(&events, "security.apikey.created", |_| true);
    assert_eq!(key_created.payload["name"], "audit_key");
    assert_eq!(key_created.payload["as_user"], "ci");
    assert_eq!(key_created.payload["expires_ms"], 123456789_u64);
    let key_revoked = find_event(&events, "security.apikey.revoked", |_| true);
    assert_eq!(key_revoked.payload["name"], "audit_key");

    let framework_events: Vec<&Arc<crate::bus::BusMessage>> = events
        .iter()
        .filter(|m| m.topic == "core.framework.config_updated")
        .collect();
    assert_eq!(framework_events.len(), 2);
    assert_eq!(framework_events[0].payload["http_addr"], "0.0.0.0:9101");
    assert_eq!(framework_events[0].payload["log_level"], "debug");
    for ev in &framework_events {
        assert!(ev.payload.get("web_root").is_none());
        assert!(ev.payload.get("http_token").is_none());
        assert!(ev.payload.get("http_token_changed").is_none());
    }

    let onboarding = find_event(&events, "core.onboarding.completed", |_| true);
    assert_eq!(onboarding.payload["actor"], "admin");

    let spaces = find_event(&events, "core.spaces.updated", |_| true);
    assert_eq!(spaces.payload["base_dirs"], json!([base_str]));

    let share_created = find_event(&events, "share.created", |_| true);
    assert_eq!(share_created.payload["id"], share_id);
    assert_eq!(share_created.payload["share_id"], share_id);
    assert_eq!(share_created.payload["name"], "Audit Docs");
    assert_eq!(share_created.payload["owner"], "admin");
    assert_eq!(share_created.payload["actor"], "admin");
    let share_deleted = find_event(&events, "share.deleted", |_| true);
    assert_eq!(share_deleted.payload["id"], share_id);
    assert_eq!(share_deleted.payload["actor"], "admin");

    let app_config_updated = find_event(&events, "core.app.config_updated", |_| true);
    assert_eq!(app_config_updated.payload["app"], "mock");
    let app_started = find_event(&events, "core.app.started", |_| true);
    assert_eq!(app_started.payload["app"], "mock");
    let app_stopped = find_event(&events, "core.app.stopped", |_| true);
    assert_eq!(app_stopped.payload["app"], "mock");
    let app_failed = find_event(&events, "core.app.failed", |_| true);
    assert_eq!(app_failed.payload["app"], "mock");
    assert!(app_failed.payload["error"]
        .as_str()
        .unwrap()
        .contains("intentional start failure"));
    let app_restarted = find_event(&events, "core.app.restarted", |_| true);
    assert_eq!(app_restarted.payload["app"], "mock");
    let app_config_removed = find_event(&events, "core.app.config_removed", |_| true);
    assert_eq!(app_config_removed.payload["app"], "mock");

    let settings = find_event(&events, "core.settings.updated", |_| true);
    assert_eq!(settings.payload["keys"], json!(["theme", "language"]));
    assert_eq!(settings.payload["actor"], "audit_alice");

    // Secrets never appear in event payloads.
    let all_event_json = serde_json::to_string(
        &events
            .iter()
            .chain(setup_events.iter())
            .map(|m| json!({"topic": &m.topic, "payload": &m.payload}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    for secret in [
        "adminpass123",
        "alicepass123",
        "newalicepass99",
        "wrongpass_audit",
        "new-secret-token",
        "setuppass123",
        raw_key.as_str(),
    ] {
        assert!(
            !all_event_json.contains(secret),
            "secret {secret:?} leaked in event payloads: {all_event_json}"
        );
    }

    // Audit log lines exist with target "audit" and accurate levels.
    assert_audit_log(&["actor=audit_ghost", "topic=auth.login_failed", "audit_ghost"], log::Level::Warn);
    assert_audit_log(&["actor=admin", "topic=auth.login"], log::Level::Info);
    assert_audit_log(&["actor=audit_alice", "topic=auth.login"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=auth.logout"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=auth.setup_completed"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.user.created", "audit_alice"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.user.updated", "audit_alice"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.user.deleted", "audit_alice"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.group.created", "audit_team"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.group.member_added", "audit_team"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.group.member_removed", "audit_team"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.group.deleted", "audit_team"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=security.apikey.created", "audit_key"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=security.apikey.revoked", "audit_key"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.framework.config_updated"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.onboarding.completed"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.spaces.updated"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=share.created", "Audit Docs"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=share.deleted", "Audit Docs"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.app.config_updated", "mock"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.app.started", "mock"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.app.stopped", "mock"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.app.failed", "mock"], log::Level::Warn);
    assert_audit_log(&["actor=admin", "topic=core.app.restarted", "mock"], log::Level::Info);
    assert_audit_log(&["actor=admin", "topic=core.app.config_removed", "mock"], log::Level::Info);
    assert_audit_log(&["actor=audit_alice", "topic=core.settings.updated", "theme"], log::Level::Info);

    // Secrets never appear in audit log lines.
    for secret in [
        "alicepass123",
        "newalicepass99",
        "wrongpass_audit",
        "new-secret-token",
        "setuppass123",
        raw_key.as_str(),
    ] {
        assert_no_audit_log_contains(secret);
    }
}

// ───────────────────────────────────────────────────────────────────────────
// Login rate limiting, secure cookies, client IP forwarding
// ───────────────────────────────────────────────────────────────────────────

fn login_request(username: &str, password: &str) -> Request {
    json_request(
        Method::POST,
        "/api/auth/login",
        json!({"username": username, "password": password}),
    )
}

#[tokio::test]
async fn login_rate_limit_blocks_after_five_attempts_and_is_keyed_by_ip_and_user() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});

    for _ in 0..5 {
        let resp = send(&router, login_request("admin", "wrongpass")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    // Even the correct password is rejected while the key is locked.
    let resp = send(&router, login_request("admin", "adminpass123")).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = header_str(&resp, HeaderName::from_static("retry-after"))
        .parse()
        .unwrap();
    assert!(retry > 0 && retry <= 900, "retry-after={retry}");
    let body = response_json(resp).await;
    assert_eq!(body["ok"], false);
    assert!(body["error"].as_str().unwrap().contains("too many"));

    // Different username from same IP is independent.
    let resp = send(&router, login_request("other", "whatever")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Different client IP for the same username is independent. Only a
    // trusted proxy peer (loopback by default) may supply forwarding headers.
    let mut req = with_peer(login_request("admin", "adminpass123"), "127.0.0.1");
    req.headers_mut()
        .insert("x-forwarded-for", "203.0.113.9, 127.0.0.1".parse().unwrap());
    let resp = send(&router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // A client-supplied internal IP header is overwritten by the middleware,
    // so it cannot bypass the lock on the original IP.
    let mut req = login_request("admin", "adminpass123");
    req.headers_mut()
        .insert("x-bytehive-client-ip", "198.51.100.77".parse().unwrap());
    let resp = send(&router, req).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // Usernames are trimmed and lowercased for keying.
    let tmp2 = tempfile::tempdir().unwrap();
    let (router2, _state2, _bus2, _shares2) = router_with(&tmp2, admin_users(), |_| {});
    for _ in 0..5 {
        let resp = send(&router2, login_request(" ADMIN ", "wrongpass")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let resp = send(&router2, login_request("admin", "adminpass123")).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn login_rate_limit_success_clears_attempts() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});

    for _ in 0..4 {
        let resp = send(&router, login_request("admin", "wrongpass")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let resp = send(&router, login_request("admin", "adminpass123")).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Counter was cleared: five more failures are allowed before locking.
    for _ in 0..5 {
        let resp = send(&router, login_request("admin", "wrongpass")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let resp = send(&router, login_request("admin", "adminpass123")).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn login_rate_limit_ignores_spoofed_headers_from_untrusted_peer() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});

    for i in 0..5 {
        let mut req = with_peer(login_request("admin", "wrongpass"), "198.51.100.10");
        req.headers_mut().insert(
            "x-forwarded-for",
            format!("203.0.113.{i}").parse().unwrap(),
        );
        let resp = send(&router, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Changing forwarding headers and spoofing the internal IP header from an
    // untrusted public peer must not bypass the per-account lock.
    let mut req = with_peer(login_request("admin", "adminpass123"), "198.51.100.10");
    req.headers_mut()
        .insert("x-forwarded-for", "203.0.113.200, 10.0.0.1".parse().unwrap());
    req.headers_mut()
        .insert("x-bytehive-client-ip", "192.0.2.99".parse().unwrap());
    let resp = send(&router, req).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn login_ip_aggregate_limit_bounds_rotating_usernames() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});
    let ip_limit = crate::ratelimit::LOGIN_IP_MAX_ATTEMPTS as usize;

    for i in 0..ip_limit {
        let req = with_peer(
            login_request(&format!("random-user-{i}"), "wrongpass"),
            "127.0.0.1",
        );
        let resp = send(&router, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "attempt {i}");
    }

    // Rotating to a brand-new username still hits the per-IP aggregate cap.
    let resp = send(
        &router,
        with_peer(login_request("another-new-user", "wrongpass"), "127.0.0.1"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = header_str(&resp, HeaderName::from_static("retry-after"))
        .parse()
        .unwrap();
    assert!(retry > 0 && retry <= 900, "retry-after={retry}");

    // Even valid credentials for an existing user are blocked by the IP cap.
    let resp = send(
        &router,
        with_peer(login_request("admin", "adminpass123"), "127.0.0.1"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    assert!(
        state.login_ip_limiter.len() <= 1,
        "per-IP limiter should track only the single peer IP, got {}",
        state.login_ip_limiter.len()
    );
    assert!(
        state.login_limiter.len() <= ip_limit,
        "per-account limiter grew beyond IP ceiling: {}",
        state.login_limiter.len()
    );
}

#[tokio::test]
async fn login_rejects_invalid_usernames_before_limiting_or_hashing() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});

    let oversized = "a".repeat(129);
    for username in [
        oversized.as_str(),
        "bad\nname",
        "bad\0name",
        "bad\tname",
        "   ",
        "",
    ] {
        let resp = send(
            &router,
            with_peer(login_request(username, "adminpass123"), "127.0.0.1"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "username {username:?}");
    }

    // No limiter entries or hashing work were recorded for invalid usernames.
    assert_eq!(state.login_limiter.len(), 0);
    assert_eq!(state.login_ip_limiter.len(), 0);

    let resp = send(
        &router,
        with_peer(login_request("admin", "adminpass123"), "127.0.0.1"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(state.login_ip_limiter.len(), 1);
    assert!(state.login_limiter.len() <= 1);
}

#[tokio::test]
async fn session_cookie_max_age_reflects_absolute_lifetime() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});

    let resp = send(&router, login_request("admin", "adminpass123")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = header_str(&resp, header::SET_COOKIE);
    let max_age: u64 = cookie
        .split(';')
        .find_map(|part| part.trim().strip_prefix("Max-Age="))
        .expect("Max-Age attribute")
        .parse()
        .unwrap();
    let seven_days = crate::users::SESSION_ABSOLUTE_TTL_MS / 1000;
    assert!(
        max_age <= seven_days && max_age + 120 >= seven_days,
        "login cookie Max-Age={max_age}, expected ~{seven_days}s"
    );

    // Setup auto-login issues the same absolute-lifetime cookie.
    let tmp2 = tempfile::tempdir().unwrap();
    let (router2, _state2, _bus2, _shares2) =
        router_with(&tmp2, UserStore::empty(), |_| {});
    let resp = send(
        &router2,
        json_request(
            Method::POST,
            "/api/auth/setup",
            json!({"password": "adminpass123"}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = header_str(&resp, header::SET_COOKIE);
    let max_age: u64 = cookie
        .split(';')
        .find_map(|part| part.trim().strip_prefix("Max-Age="))
        .expect("Max-Age attribute")
        .parse()
        .unwrap();
    assert!(
        max_age <= seven_days && max_age + 120 >= seven_days,
        "setup cookie Max-Age={max_age}, expected ~{seven_days}s"
    );
}

#[tokio::test]
async fn secure_cookie_flag_follows_forwarded_https_on_login_and_logout() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |_| {});

    // Plain HTTP login: no Secure attribute.
    let resp = send(&router, login_request("admin", "adminpass123")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let plain_cookie = header_str(&resp, header::SET_COOKIE);
    assert!(plain_cookie.contains("HttpOnly"), "{plain_cookie}");
    assert!(plain_cookie.contains("SameSite=Lax"), "{plain_cookie}");
    assert!(!plain_cookie.contains("Secure"), "{plain_cookie}");

    // X-Forwarded-Proto: https adds Secure.
    let mut req = login_request("admin", "adminpass123");
    req.headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    let resp = send(&router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let https_cookie = header_str(&resp, header::SET_COOKIE);
    assert!(https_cookie.contains("; Secure"), "{https_cookie}");

    // RFC 7239 Forwarded: proto=https also adds Secure.
    let mut req = login_request("admin", "adminpass123");
    req.headers_mut()
        .insert("forwarded", "for=203.0.113.1;proto=https".parse().unwrap());
    let resp = send(&router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(header_str(&resp, header::SET_COOKIE).contains("; Secure"));

    // Plain HTTP logout clear cookie has no Secure attribute.
    let resp = send(
        &router,
        with_cookie(request(Method::POST, "/api/auth/logout"), &plain_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let clear = header_str(&resp, header::SET_COOKIE);
    assert!(clear.contains("cc_session=;"), "{clear}");
    assert!(!clear.contains("Secure"), "{clear}");

    // Secure-request logout clear cookie carries Secure.
    let resp = send(&router, login_request("admin", "adminpass123")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let fresh_cookie = header_str(&resp, header::SET_COOKIE);
    let mut req = with_cookie(request(Method::POST, "/api/auth/logout"), &fresh_cookie);
    req.headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    let resp = send(&router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let clear = header_str(&resp, header::SET_COOKIE);
    assert!(clear.contains("cc_session=;"), "{clear}");
    assert!(clear.contains("; Secure"), "{clear}");
}

#[tokio::test]
async fn secure_cookie_flag_on_setup_auto_login() {
    let tmp = tempfile::tempdir().unwrap();
    let users = UserStore::empty();
    let (router, _state, _bus, _shares) = router_with(&tmp, users, |_| {});
    let resp = send(
        &router,
        json_request(
            Method::POST,
            "/api/auth/setup",
            json!({"password": "adminpass123"}),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = header_str(&resp, header::SET_COOKIE);
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Lax"), "{cookie}");
    assert!(!cookie.contains("Secure"), "{cookie}");

    let tmp2 = tempfile::tempdir().unwrap();
    let (router2, _state2, _bus2, _shares2) =
        router_with(&tmp2, UserStore::empty(), |_| {});
    let mut req = json_request(
        Method::POST,
        "/api/auth/setup",
        json!({"password": "adminpass123"}),
    );
    req.headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    let resp = send(&router2, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        header_str(&resp, header::SET_COOKIE).contains("; Secure"),
        "setup cookie should be Secure behind https proxy"
    );
}

#[test]
fn request_is_https_detection() {
    let mut h = HeaderMap::new();
    assert!(!request_is_https(&h));

    h.insert("x-forwarded-proto", "https".parse().unwrap());
    assert!(request_is_https(&h));
    h.insert("x-forwarded-proto", "HTTPS, http".parse().unwrap());
    assert!(request_is_https(&h));
    h.insert("x-forwarded-proto", "http".parse().unwrap());
    assert!(!request_is_https(&h));

    let mut h = HeaderMap::new();
    h.insert("forwarded", "for=1.2.3.4;proto=https;host=example.test".parse().unwrap());
    assert!(request_is_https(&h));
    let mut h = HeaderMap::new();
    h.insert("forwarded", "for=1.2.3.4;proto=\"https\"".parse().unwrap());
    assert!(request_is_https(&h));
    let mut h = HeaderMap::new();
    h.insert("forwarded", "for=1.2.3.4;proto=http".parse().unwrap());
    assert!(!request_is_https(&h));
}

#[tokio::test]
async fn query_token_auth_is_rejected_and_client_ip_header_is_injected() {
    let tmp = tempfile::tempdir().unwrap();
    let echo = EchoApp::new("mock", "/api/mock", "/apps/mock");
    let (router, _state, _bus, _shares) = router_with(&tmp, admin_users(), |reg| {
        reg.register(echo.clone()).unwrap();
    });
    let (cookie, session_token, _) = login(&router, "admin", "adminpass123").await;

    // Session token via ?token= no longer authenticates.
    let resp = send(
        &router,
        request(
            Method::GET,
            &format!("/api/auth/me?token={session_token}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Default test router has no ConnectInfo/proxy headers -> "unknown".
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/mock/ip"), &cookie),
    )
    .await;
    assert_eq!(response_json(resp).await["client_ip"], "unknown");

    // Public peer: forwarding headers are ignored and the peer is canonical.
    let mut req = with_cookie(request(Method::GET, "/api/mock/ip"), &cookie);
    req.headers_mut()
        .insert("x-bytehive-client-ip", "6.6.6.6".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-for", "203.0.113.7".parse().unwrap());
    req.headers_mut()
        .insert("x-real-ip", "198.51.100.4".parse().unwrap());
    let resp = send(&router, with_peer(req, "198.51.100.33")).await;
    assert_eq!(response_json(resp).await["client_ip"], "198.51.100.33");

    // Loopback peer (trusted proxy): walk XFF right-to-left skipping trusted
    // proxy IPs and invalid entries; inbound internal header is overwritten.
    let mut req = with_cookie(request(Method::GET, "/api/mock/ip"), &cookie);
    req.headers_mut()
        .insert("x-bytehive-client-ip", "6.6.6.6".parse().unwrap());
    req.headers_mut().insert(
        "x-forwarded-for",
        "6.6.6.6, 203.0.113.7, not-an-ip, 127.0.0.1".parse().unwrap(),
    );
    let resp = send(&router, with_peer(req, "127.0.0.1")).await;
    assert_eq!(response_json(resp).await["client_ip"], "203.0.113.7");

    // Invalid XFF entries are ignored; fall back to valid X-Real-IP.
    let mut req = with_cookie(request(Method::GET, "/api/mock/ip"), &cookie);
    req.headers_mut()
        .insert("x-forwarded-for", "garbage, also-bad".parse().unwrap());
    req.headers_mut()
        .insert("x-real-ip", "198.51.100.4".parse().unwrap());
    let resp = send(&router, with_peer(req, "127.0.0.1")).await;
    assert_eq!(response_json(resp).await["client_ip"], "198.51.100.4");

    // Trusted proxy with only invalid forwarding headers falls back to peer.
    let mut req = with_cookie(request(Method::GET, "/api/mock/ip"), &cookie);
    req.headers_mut()
        .insert("x-forwarded-for", "not-an-ip".parse().unwrap());
    req.headers_mut()
        .insert("x-real-ip", "also not an ip".parse().unwrap());
    let resp = send(&router, with_peer(req, "127.0.0.1")).await;
    assert_eq!(response_json(resp).await["client_ip"], "127.0.0.1");

    // IPv6 forwarding addresses are validated and canonicalized.
    let mut req = with_cookie(request(Method::GET, "/api/mock/ip"), &cookie);
    req.headers_mut()
        .insert("x-forwarded-for", "2001:0db8::1, 127.0.0.1".parse().unwrap());
    let resp = send(&router, with_peer(req, "127.0.0.1")).await;
    assert_eq!(response_json(resp).await["client_ip"], "2001:db8::1");

    // A spoofed internal header alone is overwritten with "unknown".
    let mut req = with_cookie(request(Method::GET, "/api/mock/ip"), &cookie);
    req.headers_mut()
        .insert("x-bytehive-client-ip", "6.6.6.6".parse().unwrap());
    let resp = send(&router, req).await;
    assert_eq!(response_json(resp).await["client_ip"], "unknown");
}

#[test]
fn trusted_proxy_list_parses_valid_addresses_only() {
    let parsed = parse_trusted_proxy_list(" 10.0.0.1, not-an-ip, fd00::1 ,, 192.168.1.5 ");
    assert_eq!(
        parsed,
        vec![
            "10.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "fd00::1".parse::<std::net::IpAddr>().unwrap(),
            "192.168.1.5".parse::<std::net::IpAddr>().unwrap(),
        ]
    );
    assert!(!is_trusted_proxy_with(
        "10.0.0.1".parse().unwrap(),
        &[]
    ));
    assert!(is_trusted_proxy_with(
        "127.0.0.1".parse().unwrap(),
        &[]
    ));
    assert!(is_trusted_proxy_with(
        "10.0.0.1".parse().unwrap(),
        &parsed
    ));
}

#[tokio::test]
async fn user_ids_flow_through_export_and_delete_event() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, state, bus, _shares) = router_with(&tmp, admin_users(), |_| {});
    let (cookie, _, _) = login(&router, "admin", "adminpass123").await;

    let admin_id = state.users.user_id_for_username("admin").unwrap();
    assert!(!admin_id.trim().is_empty());

    // Export includes the stable id for existing users.
    let resp = send(
        &router,
        with_cookie(request(Method::GET, "/api/core/config/export"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = response_text(resp).await;
    let parsed: toml::Value = toml::from_str(&body).expect("valid export TOML");
    assert_eq!(parsed["users"][0]["id"].as_str(), Some(admin_id.as_str()));

    // Created users receive ids that appear in the deletion audit event.
    let resp = send(
        &router,
        with_cookie(
            json_request(
                Method::POST,
                "/api/core/users",
                json!({
                    "username": "alice",
                    "password": "alicepass123",
                    "display_name": "Alice",
                    "groups": ["user"]
                }),
            ),
            &cookie,
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let alice_id = state.users.user_id_for_username("alice").unwrap();
    assert!(!alice_id.trim().is_empty());
    assert_ne!(alice_id, admin_id);

    let rx = bus.subscribe("core.user.deleted", 8);
    let resp = send(
        &router,
        with_cookie(request(Method::DELETE, "/api/core/users/alice"), &cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let msg = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("deleted event");
    assert_eq!(msg.payload["username"], "alice");
    assert_eq!(msg.payload["user_id"], alice_id);
}

// ───────────────────────────────────────────────────────────────────────────
// SSE bridge lifecycle (audit item 24g)
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn sse_bridge_exits_promptly_and_drops_subscription_without_bus_messages() {
    let bus = MessageBus::new();
    let rx = bus.sub("*");
    let (tx, rx_tok) = tokio::sync::mpsc::unbounded_channel::<Arc<BusMessage>>();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let bus_for_bridge = bus.clone();
    let handle = std::thread::spawn(move || {
        bridge_bus_to_tokio(bus_for_bridge, rx, tx, |msg| Some(msg));
        let _ = done_tx.send(());
    });

    // Drop the tokio receiver with no bus traffic: the bridge must notice
    // closure via its timeout poll, exit promptly, and prune the subscription.
    drop(rx_tok);
    done_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("SSE bridge did not exit after receiver drop");
    handle.join().expect("bridge thread panicked");

    // Bridge cleanup released the BusReceiver and called bus.gc() itself.
    assert!(
        bus.patterns().is_empty(),
        "bus subscription leaked: {:?}",
        bus.patterns()
    );
}

#[tokio::test]
async fn sse_bridge_preserves_order_and_filtering() {
    let bus = MessageBus::new();
    let rx = bus.sub("*");
    let (tx, mut rx_tok) =
        tokio::sync::mpsc::unbounded_channel::<(u64, String)>();
    let handle = spawn_sse_bridge(
        bus.clone(),
        "test-sse-bridge",
        rx,
        tx,
        |msg: Arc<BusMessage>| {
            if msg.topic == "drop.me" {
                return None;
            }
            Some((msg.id, msg.topic.clone()))
        },
    )
    .expect("spawn bridge");

    bus.publish("src", "drop.me", json!({}));
    bus.publish("src", "keep.one", json!({}));
    bus.publish("src", "keep.two", json!({}));

    let first = tokio::time::timeout(Duration::from_secs(2), rx_tok.recv())
        .await
        .expect("timed out")
        .expect("channel closed");
    let second = tokio::time::timeout(Duration::from_secs(2), rx_tok.recv())
        .await
        .expect("timed out")
        .expect("channel closed");
    assert_eq!(first.1, "keep.one");
    assert_eq!(second.1, "keep.two");
    assert!(first.0 < second.0, "order not preserved: {first:?} {second:?}");
    assert!(rx_tok.try_recv().is_err());

    drop(rx_tok);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        // No manual bus.gc(): bridge cleanup must prune the subscription.
        if bus.patterns().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "subscription not released: {:?}",
            bus.patterns()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    handle.join().expect("bridge thread panicked");
}

#[tokio::test]
async fn sse_handlers_release_bus_subscriptions_after_client_drop() {
    for path in ["/api/core/events", "/api/events"] {
        let tmp = tempfile::tempdir().unwrap();
        let (router, _state, bus, _shares) = router_with(&tmp, admin_users(), |_| {});
        let (cookie, _, _) = login(&router, "admin", "adminpass123").await;
        assert!(bus.patterns().is_empty(), "unexpected subs for {path}");

        let resp = send(
            &router,
            with_cookie(request(Method::GET, path), &cookie),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "path {path}");
        assert!(
            bus.patterns().iter().any(|p| p == "*"),
            "SSE handler did not subscribe for {path}"
        );

        // Simulate the client disconnecting: drop the response/body stream.
        drop(resp);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            // No manual bus.gc(): the bridge cleanup must prune the entry.
            if bus.patterns().is_empty() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "SSE bridge for {path} did not release subscription: {:?}",
                    bus.patterns()
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
